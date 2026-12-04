#!/usr/bin/env python3
"""Remote Keyfile key server: holds each Unraid server's array passphrase, encrypted to that server's own
certificate, and hands it out over mutual TLS. It never stores a passphrase in plain text, nor the private
key or certificate a passphrase is encrypted to: only the certificate's serial (to recognise and revoke the
client) and the encrypted passphrase. A web UI (ADMIN_PORT) and this command line manage it.

  keyserver serve                 run the server (the container's default command)
  keyserver add NAME --code CODE  add an Unraid server: asks for its passphrase. CODE is the one the plugin
                                    shows (Generate pairing code); this prints the key server's own code,
                                    to enter in the plugin. Both codes are needed to pair.
      --bundle                      print the client bundle (to paste into the plugin) to stdout; --code is
                                    then optional
      --replace                     NAME exists: new passphrase and certificate (the old one stops working), also
                                    to renew it. The Unraid server must pair again (Re-pair in the plugin)
      --minutes N                   pairing code validity (default 15)
      --expires 1y|2y|5y|10y|90d    when the server's certificate expires (default 1y). It renews itself before
                                    then (see auto-renew); once expired, the server has to pair again (replace)
  keyserver list                  servers: created, certificate expiry, last fetch
  keyserver renew NAME            allow NAME to renew now (early, or when it needs approval): same key and passphrase,
      [--expires 1y] [--cancel]     no re-pairing; as long as its current certificate unless --expires. Its plugin
                                    collects it within 7 days (daily, or Renew certificate)
  keyserver auto-renew NAME on|off  on (default): the plugin renews on its own in the last 30 days; off: every
                                    renewal needs keyserver renew / Renew
  keyserver remove NAME           remove a server: its certificate is refused from the next connection
  keyserver pending               open pairing codes            keyserver cancel NAME   drop them
  keyserver set-admin-password    set your own web UI password (asked, or read from stdin)
  keyserver reset-admin-password  forgot it? make a new temporary password, print it, log everyone out
  keyserver ca                    print the CA certificates the Unraid servers trust (current, and next during a rollover)
  keyserver ca-lifetime [YEARS]   how long new CAs last (default 20, 2 to 50); the current one keeps its date
  keyserver ca-rollover           start a CA rollover now (normally automatic, before the CA expires);
      [--switch]                    --switch: move the server certificate to the new CA now, even if some
                                    Unraid servers have not collected it yet (those must pair again)

The passphrase is asked twice on a terminal (docker exec -it), or read from stdin (one line).
"""
import base64
import getpass
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote

DATA = os.environ.get("DATA_DIR", "/data")
CA_KEY, CA_CRT = f"{DATA}/ca.key", f"{DATA}/ca.pem"            # the CA of the server certificate
CA_NEXT_KEY, CA_NEXT_CRT = f"{DATA}/ca-next.key", f"{DATA}/ca-next.pem"   # its successor, during a rollover
CA_OLD_CRT = f"{DATA}/ca-old.pem"                              # its predecessor: client certificates still accepted
ROLL_START = 3 * 365              # days before the CA expires when its successor is made and offered to the plugins
ROLL_SWITCH = 365                 # by then the server certificate moves to the new CA, even if some plugins never took it
                                  # (both at most a quarter / a twelfth of the CA's lifetime, for short-lived CAs)
SETTINGS = f"{DATA}/settings.json"
SRV_KEY, SRV_CRT = f"{DATA}/server.key", f"{DATA}/server.pem"
ADMIN = f"{DATA}/admin.json"
CLIENTS, PENDING = f"{DATA}/clients", f"{DATA}/pending"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # 32 symbols, no 0/O/1/I: 16 of them = 80 bits
SERVER_DAYS, CLIENT_DAYS, RENEW_DAYS = 825, 3650, 30
APP_TITLE = "Remote Keyfile - for Unraid"   # the web UI's name (header, browser tab, footer)
CA_YEARS_DEFAULT, CA_YEARS_MIN, CA_YEARS_MAX = 20, 2, 50   # lifetime of new CAs (setting, or CA_YEARS)
EXPIRY_CHOICES = [("1y", "1 year"), ("2y", "2 years"), ("5y", "5 years"), ("10y", "10 years"),
                  ("90d", "90 days"), ("30d", "30 days")]
DEFAULT_EXPIRY = "1y"             # client certificates; they renew themselves (RENEW_WINDOW), so they can be short
RENEW_WINDOW = 30                 # days before expiry when a plugin may renew on its own (at most a third of the lifetime)


# Add an Unraid server form: show the custom-days box only for "Custom", with the length in words and the end date beside it
EXPIRY_JS = r"""
var x=document.getElementById("x");
if(x){var row=document.getElementById("xc"),d=document.getElementById("xd"),h=document.getElementById("xh");
 function plural(n,w){return n+" "+w+(n===1?"":"s");}
 function human(n){var y=Math.floor(n/365),r=n%365,m=Math.floor(r/30),dd=r%30,p=[];
  if(y)p.push(plural(y,"year"));if(m)p.push(plural(m,"month"));if(dd||!p.length)p.push(plural(dd,"day"));return p.join(", ");}
 function upd(){var c=x.value==="custom";row.style.display=c?"":"none";d.required=c;if(!c)return;
  var n=Number(d.value);if(!Number.isInteger(n)||n<1||n>7305){h.textContent="1 to 7305 days (20 years)";return;}
  h.textContent="\u2248 "+human(n)+" \u00b7 until "+new Date(Date.now()+n*864e5).toLocaleDateString(undefined,{year:"numeric",month:"short",day:"numeric"});}
 x.addEventListener("change",upd);d.addEventListener("input",upd);upd();}
"""


def expiry_days(v):
    """'10y' / '18m' / '90d' (or a plain number of days) -> days, 1 day to 20 years."""
    m = re.fullmatch(r"\s*(\d{1,5})\s*([dmy]?)\s*", str(v or DEFAULT_EXPIRY).lower())
    if not m:
        raise Fail("certificate expiry: give it like 10y, 18m or 90d")
    days = int(m[1]) * {"": 1, "d": 1, "m": 30, "y": 365}[m[2]]
    if not 1 <= days <= 7305:
        raise Fail("certificate expiry must be 1 day to 20 years")
    return days


def ca_days_left(path=CA_CRT):
    end = openssl("x509", "-in", path, "-noout", "-enddate").decode().strip().removeprefix("notAfter=")
    return int((ssl.cert_time_to_seconds(end) - time.time()) // 86400)


def ca_end(path=CA_CRT):
    return openssl("x509", "-in", path, "-noout", "-enddate").decode().strip().removeprefix("notAfter=")


def ca_fp(path):
    """SHA-256 fingerprint of a CA certificate, as the plugin reports the CAs it trusts."""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(path).read())).hexdigest()


def offered_cas():
    """The CAs the plugins should trust: the server certificate's, and its successor once made."""
    return [p for p in (CA_CRT, CA_NEXT_CRT) if os.path.exists(p)]


def trusted_cas():
    """Client certificates are accepted from these: also the previous CA, until it expires."""
    old = [CA_OLD_CRT] if os.path.exists(CA_OLD_CRT) and ca_days_left(CA_OLD_CRT) >= 0 else []
    return offered_cas() + old


def ca_bundle():
    return "".join(open(p).read() for p in offered_cas())
PBKDF2_ITER = 600000
LOCK = threading.Lock()


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, file=sys.stderr, flush=True)


def die(msg):
    print(f"keyserver: {msg}", file=sys.stderr)
    sys.exit(1)


class Fail(Exception):
    pass


def openssl(*args, stdin=None, files=(), env=None):
    """Run openssl. Each item of files is passed through a pipe and named /dev/fd/N where the arguments say
    {0}, {1}...: certificates and keys never touch the disk."""
    fds, keep = [], []
    for data in files:
        r, w = os.pipe()
        os.write(w, data)          # small (< 64 KiB pipe buffer)
        os.close(w)
        fds.append(r)
        keep.append(f"/dev/fd/{r}")
    args = [a.format(*keep) if "{" in a else a for a in args]
    try:
        p = subprocess.run(["openssl", *args], input=stdin, capture_output=True, pass_fds=fds,
                           env={**os.environ, **(env or {})})
    finally:
        for r in fds:
            os.close(r)
    if p.returncode:
        raise Fail("openssl " + args[0] + ": " + p.stderr.decode(errors="replace").strip()[:300])
    return p.stdout


def write_private(path, data, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.replace(tmp, path)


def check_name(name):
    if not NAME_RE.fullmatch(name or ""):
        raise Fail("name: letters, digits, dot, dash, underscore; up to 64, starting with a letter or digit")
    return name


def check_passphrase(p):
    if not p:
        raise Fail("the passphrase is empty")
    if not re.fullmatch(r"[ -~]{1,256}", p):
        raise Fail("the passphrase must be printable ASCII (space to ~), up to 256 characters, as Unraid requires")
    return p.encode()


# --- pairing codes ----------------------------------------------------------------------------------------------
def norm_code(code):
    c = re.sub(r"[^A-Za-z0-9]", "", code or "").upper()
    if len(c) != 16 or any(ch not in CODE_ALPHABET for ch in c):
        raise Fail("that is not a pairing code (16 letters and digits, like ABCD-EFGH-JKLM-NPQR)")
    return c


def new_code():
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(16))


def show_code(c):
    return "-".join(c[i:i + 4] for i in range(0, 16, 4))


def mac(code, label, data=b""):
    return hmac.new(code.encode(), label.encode() + data, hashlib.sha256).hexdigest()


# --- certificates -----------------------------------------------------------------------------------------------
def ensure_dirs():
    for d in (DATA, CLIENTS, PENDING):
        os.makedirs(d, mode=0o700, exist_ok=True)


def ensure_ca():
    ensure_dirs()
    if os.path.exists(CA_CRT) and os.path.exists(CA_KEY):
        return
    log("creating the CA (ca.pem / ca.key)")
    make_ca(CA_KEY, CA_CRT, ca_name())


def ca_name():
    """Each CA gets its own name: during a rollover two are trusted at once, and names must not repeat."""
    return f"Remote Keyfile CA {time.strftime('%Y-%m-%d')} {secrets.token_hex(3)}"


def load_settings():
    try:
        return json.load(open(SETTINGS))
    except (OSError, ValueError):
        return {}


def check_ca_years(v):
    try:
        y = int(str(v).strip().lower().removesuffix("y"))
    except ValueError:
        raise Fail(f"CA lifetime: a whole number of years, {CA_YEARS_MIN} to {CA_YEARS_MAX}")
    if not CA_YEARS_MIN <= y <= CA_YEARS_MAX:
        raise Fail(f"CA lifetime: {CA_YEARS_MIN} to {CA_YEARS_MAX} years")
    return y


def ca_years():
    """Lifetime of new CAs: the setting, else CA_YEARS, else 20 years."""
    for v in (load_settings().get("ca_years"), os.environ.get("CA_YEARS")):
        if v:
            try:
                return check_ca_years(v)
            except Fail as e:
                log(f"{e}; using {CA_YEARS_DEFAULT}")
    return CA_YEARS_DEFAULT


def set_ca_years(v):
    y = check_ca_years(v)
    st = load_settings()
    st["ca_years"] = y
    write_private(SETTINGS, json.dumps(st))
    log(f"new CAs will last {y} years (the current one is unchanged until a rollover)")
    return y


def ca_lifetime(path=CA_CRT):
    """Days from the CA's start to its end."""
    txt = openssl("x509", "-in", path, "-noout", "-startdate", "-enddate").decode()
    d = dict(l.split("=", 1) for l in txt.strip().splitlines())
    return int((ssl.cert_time_to_seconds(d["notAfter"]) - ssl.cert_time_to_seconds(d["notBefore"])) // 86400)


def roll_start():
    return min(ROLL_START, ca_lifetime() // 4)


def roll_switch():
    return min(ROLL_SWITCH, ca_lifetime() // 12)


def make_ca(key_path, crt_path, cn):
    key = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    crt = openssl("req", "-x509", "-key", "{0}", "-days", str(round(ca_years() * 365.25)), "-subj", "/CN=" + cn,
                  "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                  "-addext", "keyUsage=critical,keyCertSign,cRLSign", files=[key])
    write_private(key_path, key)
    write_private(crt_path, crt, 0o644)


def client_ca(m):
    """(cert, key) of the CA that signs this client's certificates: the next CA once its plugin trusts it."""
    if os.path.exists(CA_NEXT_CRT) and ca_fp(CA_NEXT_CRT) in (m or {}).get("cas", []):
        return CA_NEXT_CRT, CA_NEXT_KEY
    return CA_CRT, CA_KEY


def ca_rollover(stage=False, switch=False):
    """Daily, and from the command line: make the next CA in time, move the server certificate to it once every
    plugin trusts it (or a year before the current CA expires), and retire the previous CA when it expires."""
    with LOCK:
        if os.path.exists(CA_OLD_CRT) and ca_days_left(CA_OLD_CRT) < 0:
            os.remove(CA_OLD_CRT)
            log("the previous CA has expired and is no longer trusted")
        if not os.path.exists(CA_NEXT_CRT) and (stage or switch or ca_days_left() <= roll_start()):
            make_ca(CA_NEXT_KEY, CA_NEXT_CRT, ca_name())
            log(f"CA rollover: made the next CA (the current one expires {ca_end()}); the plugins collect it "
                "on their next check")
        if not os.path.exists(CA_NEXT_CRT):
            return
        missing = ca_missing()
        if not (switch or not missing or ca_days_left() <= roll_switch()):
            return
        os.replace(CA_CRT, CA_OLD_CRT)        # still trusted for client certificates until it expires
        os.replace(CA_NEXT_KEY, CA_KEY)       # replaces the old CA key: nothing is signed with it any more
        os.replace(CA_NEXT_CRT, CA_CRT)
    log("CA rollover: the server certificate now comes from the new CA"
        + (f"; servers that never collected it must pair again: {', '.join(missing)}" if missing else ""))
    ensure_server_cert()


def ca_status():
    """One line about the CAs, for list, the log and the web UI."""
    t = f"CA expires {ca_end()}"
    if os.path.exists(CA_NEXT_CRT):
        miss = ca_missing()
        t += (f"; rollover in progress: the next CA (expires {ca_end(CA_NEXT_CRT)}) is waiting for "
              + (", ".join(miss) if miss else "no one: every server has it, it switches at the next daily check"))
    elif ca_days_left() > roll_start():
        t += f"; a rollover starts on its own {fmt_days(roll_start())} before"
    if os.path.exists(CA_OLD_CRT):
        t += f"; previous CA still accepted for client certificates until {ca_end(CA_OLD_CRT)}"
    return t


def fmt_days(d):
    return f"{d // 365} years" if d >= 730 else f"{d // 30} months" if d >= 60 else f"{d} days"


def ca_missing():
    """Servers whose plugin has not reported trusting the next CA."""
    if not os.path.exists(CA_NEXT_CRT):
        return []
    fp = ca_fp(CA_NEXT_CRT)
    return [n for n in client_names() if fp not in (meta(n) or {}).get("cas", [])]


def note_cas(name, cas):
    """Record which CAs a plugin trusts (it says so in each request)."""
    with LOCK:
        m = meta(name)
        if m is not None and m.get("cas") != cas:
            m["cas"] = cas
            write_meta(name, m)


def cert_days(name, expires, ca=CA_CRT):
    """Days a client certificate is valid: as asked, but never past the CA that vouches for it."""
    days, left = expiry_days(expires), ca_days_left(ca)
    if days > left:
        if days - left > 7:
            log(f"certificate expiry for {name} shortened to the CA's remaining {left} days")
        days = max(1, left)
    return days


def sign_pubkey(pub, cn, ext, days, ca=(CA_CRT, CA_KEY)):
    """A new certificate for an existing public key (renewal: the client keeps its key, so the passphrase
    encrypted to it stays valid). Returns (cert_pem, serial)."""
    serial = secrets.token_hex(16).upper().lstrip("0") or "1"
    crt = openssl("x509", "-new", "-force_pubkey", "{0}", "-subj", "/CN=" + cn, "-CA", ca[0], "-CAkey", ca[1],
                  "-set_serial", "0x" + serial, "-days", str(days), "-sha256", "-extfile", "{1}", files=[pub, ext.encode()])
    return crt, serial


def sign(key, cn, ext, days):
    """Certificate for key (PEM bytes), signed by the CA. Returns (cert_pem, serial)."""
    serial = secrets.token_hex(16).upper().lstrip("0") or "1"
    csr = openssl("req", "-new", "-key", "{0}", "-subj", "/CN=" + cn, files=[key])
    crt = openssl("x509", "-req", "-in", "{0}", "-CA", CA_CRT, "-CAkey", CA_KEY, "-set_serial", "0x" + serial,
                  "-days", str(days), "-sha256", "-extfile", "{1}", files=[csr, ext.encode()])
    return crt, serial


def server_names():
    """Names in the server certificate: SERVER_NAMES, the host names and/or IPs clients use to reach this server."""
    names = configured_names()
    if not names:
        raise Fail("SERVER_NAMES is required: the host names and/or IP addresses clients use to reach this server")
    san = []
    for n in names:
        try:
            san.append("IP:" + str(ipaddress.ip_address(n)))
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9*]([A-Za-z0-9.-]*[A-Za-z0-9])?", n):
                raise Fail(f"invalid name in SERVER_NAMES: {n}")
            san.append("DNS:" + n)
    return names, ",".join(san)


def configured_names():
    return [n for n in re.split(r"[\s,]+", os.environ.get("SERVER_NAMES", "")) if n]


def public_addr():
    """(host, port) the Unraid servers use: what the plugin asks for as Key server and API port."""
    u = public_url().removeprefix("https://").rstrip("/")
    host, _, port = u.rpartition(":") if ":" in u else (u, "", "8443")
    return host, port


def show_addr():
    h, p = public_addr()
    return f"key server {h}, API port {p}"


def public_url():
    return os.environ.get("PUBLIC_URL") or f"https://{server_names()[0][0]}:{os.environ.get('PORT', '8443')}"


def server_cert_ok(san):
    if not (os.path.exists(SRV_CRT) and os.path.exists(SRV_KEY)):
        return False
    r = subprocess.run(["openssl", "x509", "-in", SRV_CRT, "-noout", "-checkend", str(RENEW_DAYS * 86400),
                        "-ext", "subjectAltName"], capture_output=True, text=True)
    line = next((l for l in r.stdout.splitlines() if "DNS:" in l or "IP Address:" in l), "")
    have = sorted(x.strip().replace("IP Address:", "IP:") for x in line.split(",") if x.strip())
    ours = subprocess.run(["openssl", "verify", "-CAfile", CA_CRT, SRV_CRT], capture_output=True).returncode == 0
    return r.returncode == 0 and have == sorted(san.split(",")) and ours


def ensure_server_cert():
    """(Re)issue the server certificate when missing, expiring soon, or SERVER_NAMES changed. True if renewed."""
    names, san = server_names()
    if server_cert_ok(san):
        return False
    log(f"issuing the server certificate for {san}")
    key = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    crt, _ = sign(key, names[0], "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                  f"extendedKeyUsage=serverAuth\nsubjectAltName={san}\n", SERVER_DAYS)
    write_private(SRV_KEY, key)
    write_private(SRV_CRT, crt)
    return True


# --- clients ----------------------------------------------------------------------------------------------------
def cdir(name):
    return f"{CLIENTS}/{name}"


def client_names():
    return sorted(n for n in os.listdir(CLIENTS) if os.path.isfile(f"{cdir(n)}/meta.json"))


def meta(name):
    try:
        return json.load(open(f"{cdir(name)}/meta.json"))
    except (OSError, ValueError):
        return None


def norm_serial(s):
    return s.strip().upper().lstrip("0")


def client_by_serial(serial):
    serial = norm_serial(serial)
    for name in client_names():
        m = meta(name)
        if m and serial in (norm_serial(m["serial"]), norm_serial(m.get("old_serial", ""))):
            return name
    return None


def write_meta(name, m):
    write_private(f"{cdir(name)}/meta.json", json.dumps(m))


def request_renewal(name, expires=None):
    """Allow name's plugin to collect a new certificate for its key (POST /v1/renew) within 7 days.
    expires None: as long as its current certificate."""
    with LOCK:
        m = meta(name)
        if not m:
            raise Fail(f"no server named {name}")
        expires = expires or f"{lifetime(m)}d"
        m["renew"] = {"days": cert_days(name, expires, client_ca(m)[0]), "asked": expiry_days(expires),
                      "until": time.time() + 7 * 86400}
        write_meta(name, m)
    log(f"renewal of {name}'s certificate allowed ({m['renew']['days']} days); waiting for its plugin to collect it")
    return m["renew"]["days"]


def cancel_renewal(name):
    with LOCK:
        m = meta(name)
        if not m:
            raise Fail(f"no server named {name}")
        if m.pop("renew", None):
            write_meta(name, m)
            log(f"renewal of {name}'s certificate cancelled")


def renewal_waiting(m):
    """An early renewal the administrator allowed (Renew), still open."""
    r = (m or {}).get("renew")
    return bool(r) and r.get("until", 0) > time.time()


def days_left(m):
    try:
        return (ssl.cert_time_to_seconds(m["expires"]) - time.time()) / 86400
    except (KeyError, ValueError, TypeError):
        return 0


def lifetime(m):
    return int(m.get("lifetime") or m.get("renew_days") or 365)


def fmt_lifetime(days):
    y = round(days / 365.25)
    if y and abs(days - y * 365.25) <= 2:
        return f"{y} year{'s' if y != 1 else ''}"
    return f"{days} day{'s' if days != 1 else ''}"


def renew_window(m):
    return min(RENEW_WINDOW, max(1, lifetime(m) // 3))


def auto_renew_due(m):
    """The plugin may renew on its own: automatic renewal is on and the certificate is in its last days."""
    return bool(m) and m.get("auto_renew", True) and days_left(m) <= renew_window(m)


def set_auto_renew(name, on):
    with LOCK:
        m = meta(name)
        if not m:
            raise Fail(f"no server named {name}")
        m["auto_renew"] = bool(on)
        write_meta(name, m)
    log(f"automatic renewal for {name} turned {'on' if on else 'off (each renewal needs approval)'}")


def renew_client(name, serial, der):
    """Issue the renewed certificate for the key in the presented one. The presented certificate keeps working
    until the new one is first used, so a lost answer can be collected again with it."""
    with LOCK:
        m = meta(name)
        again = norm_serial(serial) == norm_serial(m.get("old_serial", ""))   # previous answer never arrived
        ca = client_ca(m)
        if renewal_waiting(m):                       # approved: early, or any time for a server that needs approval
            days = cert_days(name, f'{m["renew"].get("asked") or m["renew"]["days"]}d', ca[0])
        elif again:
            days = m.get("renew_days") or cert_days(name, f"{lifetime(m)}d", ca[0])
        elif auto_renew_due(m):                      # on its own, in the last days only
            days = cert_days(name, f"{lifetime(m)}d", ca[0])
        elif not m.get("auto_renew", True):
            return "approval"
        else:
            return "early"
        pub = openssl("x509", "-inform", "DER", "-in", "{0}", "-noout", "-pubkey", files=[der])
        crt, new = sign_pubkey(pub, name, CLIENT_EXT, days, ca)
        end = openssl("x509", "-in", "{0}", "-noout", "-enddate", files=[crt]).decode().strip().removeprefix("notAfter=")
        if not again:
            m["old_serial"] = m["serial"]
        m.update(serial=new, expires=end, renewed=time.time(), renew_days=days, lifetime=days)
        m.pop("renew", None)
        write_meta(name, m)
    log(f"renewed {name}'s certificate (serial {new}, expires {end})")
    return crt


def used_serial(name, serial):
    """The renewed certificate is in use: the previous one stops working."""
    with LOCK:
        m = meta(name)
        if m and m.get("old_serial") and norm_serial(serial) == norm_serial(m["serial"]):
            m.pop("old_serial")
            write_meta(name, m)
            log(f"{name} uses its renewed certificate; the previous one is refused from now on")


def last_seen(name):
    try:
        return float(open(f"{cdir(name)}/last_seen").read())
    except (OSError, ValueError):
        return None


CLIENT_EXT = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n"


def add_client(name, passphrase, code=None, replace=False, minutes=15, expires=DEFAULT_EXPIRY):
    """Make the client's key and certificate, encrypt the passphrase to it, keep only the serial and the
    ciphertext. Returns (bundle, server_code). The bundle (certificate + key + CA) exists only in this return
    value and, with a plugin code, in the pending pickup: found by the plugin's code, locked with both codes,
    so only the Unraid server that made the code and whoever reads this server's code can open it."""
    check_name(name)
    pw = check_passphrase(passphrase)
    code = norm_code(code) if code else None
    scode = new_code() if code else None
    days = cert_days(name, expires)
    auto = (meta(name) or {}).get("auto_renew", True)   # a replaced server keeps its renewal setting
    if meta(name) and not replace:
        raise Fail(f"{name} already exists; use replace (new passphrase and certificate) or remove it first")
    key = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072")
    crt, serial = sign(key, name, CLIENT_EXT, days)
    enc = openssl("pkeyutl", "-encrypt", "-certin", "-inkey", "{0}", "-pkeyopt", "rsa_padding_mode:oaep",
                  "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256", stdin=pw, files=[crt])
    end = openssl("x509", "-in", "{0}", "-noout", "-enddate", files=[crt]).decode().strip().removeprefix("notAfter=")
    bundle = (f"# Remote Keyfile client bundle for: {name}\n# url: {public_url()}\n"
              "# Paste all of this into Settings > User Utilities > Remote Keyfile. Keep it secret.\n").encode() \
        + crt + key + ca_bundle().encode()
    if code:
        both = code + scode
        blob = openssl("enc", "-aes-256-cbc", "-pbkdf2", "-iter", str(PBKDF2_ITER), "-salt", "-pass", "env:RK_CODE",
                       stdin=bundle, env={"RK_CODE": both})
    with LOCK:
        if os.path.isdir(cdir(name)):
            shutil.rmtree(cdir(name))
        cancel_pending(name)
        os.makedirs(cdir(name), mode=0o700)
        write_private(f"{cdir(name)}/secret.enc", enc)
        write_private(f"{cdir(name)}/meta.json", json.dumps({"serial": serial, "created": time.time(), "expires": end,
                                                               "lifetime": days, "auto_renew": auto}))
        if code:
            write_private(f"{PENDING}/{mac(code, 'id')}.json", json.dumps(
                {"name": name, "blob": base64.b64encode(blob).decode(), "mac": mac(both, "resp\n", blob),
                 "expires": time.time() + minutes * 60}))
    log(f"{'replaced' if replace else 'added'} client {name} (serial {serial})"
        + (f"; pickup valid {minutes} min" if code else "; bundle only"))
    return bundle.decode(), scode


def remove_client(name):
    with LOCK:
        if not os.path.isdir(cdir(name)):
            raise Fail(f"no server named {name}")
        shutil.rmtree(cdir(name))
        cancel_pending(name)
    log(f"removed client {name}")


def pending_items():
    out = []
    for f in os.listdir(PENDING):
        if not f.endswith(".json"):
            continue
        try:
            p = json.load(open(f"{PENDING}/{f}"))
        except (OSError, ValueError):
            continue
        if p["expires"] < time.time():
            os.remove(f"{PENDING}/{f}")
            continue
        out.append((f[:-5], p))
    return out


def cancel_pending(name):
    n = 0
    for pid, p in pending_items():
        if p["name"] == name:
            os.remove(f"{PENDING}/{pid}.json")
            n += 1
    return n


# --- admin password ---------------------------------------------------------------------------------------------
def set_admin_password(pw, temporary=False):
    if len(pw) < 10:
        raise Fail("the admin password needs at least 10 characters")
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ITER)
    write_private(ADMIN, json.dumps({"salt": salt.hex(), "hash": h.hex(), "iter": PBKDF2_ITER, "temporary": temporary}))


def admin_stamp():
    """Changes whenever the password does: sessions made under another stamp are no longer valid."""
    try:
        return json.load(open(ADMIN))["hash"][:16]
    except (OSError, ValueError, KeyError):
        return ""


def temporary_password():
    return "-".join(new_code()[i:i + 4] for i in range(0, 16, 4)) + "-" + new_code()[:4]


def admin_password_temporary():
    """True until someone sets a password: then a new one is made at every start."""
    try:
        return json.load(open(ADMIN)).get("temporary", True)
    except (OSError, ValueError):
        return True


def check_admin_password(pw):
    try:
        a = json.load(open(ADMIN))
    except (OSError, ValueError):
        return False
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(a["salt"]), a["iter"])
    return hmac.compare_digest(h.hex(), a["hash"])


def ensure_admin_password():
    """Keep a password someone set. Otherwise make a new temporary one at every start and log it."""
    if not admin_password_temporary():
        return
    pw = None
    if os.environ.get("ADMIN_PASSWORD_FILE"):
        try:
            pw = open(os.environ["ADMIN_PASSWORD_FILE"]).read().rstrip("\r\n")
        except OSError as e:
            die(f"cannot read ADMIN_PASSWORD_FILE: {e}")
    if pw:
        set_admin_password(pw)
        log("web UI password set from ADMIN_PASSWORD_FILE")
    else:
        pw = temporary_password()
        set_admin_password(pw, temporary=True)
        log(f"web UI password for this start: {pw}  (temporary: a new one is made at every start until you set "
            "your own under Admin password, or with: keyserver set-admin-password)")


# --- shared server bits -----------------------------------------------------------------------------------------
class Limiter:
    def __init__(self, n, window=60):
        self.n, self.window, self.hits, self.lock = n, window, {}, threading.Lock()

    def check(self, key, add=True):
        now = time.monotonic()
        with self.lock:
            h = [t for t in self.hits.get(key, []) if now - t < self.window]
            ok = len(h) < self.n
            if ok and add:
                h.append(now)
            self.hits[key] = h
            return ok

    def add(self, key):
        with self.lock:
            self.hits.setdefault(key, []).append(time.monotonic())


class TLSServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, addr, handler, ctx, allowed, **kw):
        self.address_family = socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
        super().__init__(addr, handler)
        self.ctx, self.allowed = ctx, allowed
        for k, v in kw.items():
            setattr(self, k, v)

    def verify_request(self, request, client_address):   # before any TLS work
        ip = ipaddress.ip_address(client_address[0].removeprefix("::ffff:"))
        if self.allowed and not any(ip in n for n in self.allowed):
            log(f"REFUSED {ip}: not in ALLOWED_IPS")
            return False
        return True

    def handle_error(self, request, client_address):     # one log line, not a traceback
        e = sys.exc_info()[1]
        log(f"REFUSED {client_address[0]}: connection failed ({getattr(e, 'reason', None) or e})")

    def finish_request(self, request, client_address):   # TLS handshake in the connection's own thread
        request.settimeout(15)
        refresh_tls()
        try:
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as e:
            healthcheck = client_address[0] == "127.0.0.1" and "EOF" in str(getattr(e, "reason", "") or e)
            if not self.quiet_tls and not healthcheck:   # Docker's health check connects and hangs up
                log(f"REFUSED {client_address[0]}: TLS handshake failed ({getattr(e, 'reason', None) or e})")
            return
        try:
            super().finish_request(tls, client_address)
        finally:
            try:
                tls.close()
            except OSError:
                pass


class BaseHandler(BaseHTTPRequestHandler):
    server_version = "remote-keyfile"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def send(self, code, body=b"", ctype="text/plain; charset=utf-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def form(self, limit=65536):
        n = int(self.headers.get("Content-Length") or 0)
        if not 0 <= n <= limit:
            raise Fail("request too large")
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}


# --- key service (PORT): mutual TLS for /keyfile, /pair for pickups -------------------------------------------
class KeyHandler(BaseHandler):
    def client(self, method):
        """(name, serial) of the client certificate presented, or None after answering 403/429."""
        ip = self.client_address[0]
        cert = self.connection.getpeercert() or {}
        if not cert:
            log(f"REFUSED {ip} {method} {self.path[:64]}: no client certificate")
            self.send(403, "client certificate required\n")
            return None
        serial = cert.get("serialNumber", "")
        name = client_by_serial(serial)
        if name is None:
            cn = dict(x[0] for x in cert.get("subject", ())).get("commonName", "?")
            log(f"REFUSED {ip} CN={cn} serial={norm_serial(serial)}: certificate removed or not issued here")
            self.send(403, "forbidden\n")
            return None
        if not self.server.limiter.check(ip):
            log(f"RATE-LIMITED {ip} client={name}")
            self.send(429, "too many requests\n")
            return None
        used_serial(name, serial)
        cas = sorted(set(re.findall(r"[0-9a-f]{64}", (self.headers.get("X-Remote-Keyfile-CA") or "").lower())))[:8]
        if cas:
            note_cas(name, cas)
        return name, serial

    def do_GET(self):
        ip = self.client_address[0]
        c = self.client("GET")
        if not c:
            return
        name = c[0]
        path = self.path.split("?")[0]
        if path == "/v1/check":
            return self.check(name, ip)
        if path == "/v1/ca":
            return self.send(200, ca_bundle(), "application/x-pem-file")
        if path != "/v1/passphrase":
            return self.send(404, "not found\n")
        try:
            enc = open(f"{cdir(name)}/secret.enc", "rb").read()
        except OSError:
            return self.send(404, "no passphrase for this client\n")
        write_private(f"{cdir(name)}/last_seen", str(time.time()))
        log(f"served the encrypted passphrase to client={name} from {ip}")
        self.send(200, enc, "application/octet-stream")

    def check(self, name, ip):
        """GET /v1/check: the connection works both ways and a passphrase can be sent, without sending it.
        The handshake already proved the client holds the key of a certificate this server still knows; the stored
        ciphertext must be one RSA block of that certificate's key size (it was encrypted to that certificate)."""
        try:
            enc = open(f"{cdir(name)}/secret.enc", "rb").read()
        except OSError:
            log(f"check from client={name} ({ip}): no passphrase stored")
            return self.send(409, "no passphrase stored for this client\n")
        try:
            der = self.connection.getpeercert(binary_form=True)
            txt = openssl("x509", "-inform", "DER", "-in", "{0}", "-noout", "-text", files=[der]).decode()
            bits = int(re.search(r"Public-Key: \((\d+) bit\)", txt).group(1))
        except (Fail, AttributeError, ValueError):
            bits = 0
        if not bits or len(enc) * 8 != bits:
            log(f"check from client={name} ({ip}): stored passphrase does not match its certificate's key")
            return self.send(409, "the stored passphrase does not match this certificate's key\n")
        m = meta(name) or {}
        log(f"check OK for client={name} from {ip} (nothing sent)")
        self.send(200, json.dumps({"client": name, "passphrase": "ready", "bytes": len(enc),
                                   "certificate_expires": m.get("expires", ""), "renewal": renewal_waiting(m) or auto_renew_due(m),
                                   "auto_renew": m.get("auto_renew", True), "renew_window": renew_window(m),
                                   "cas": [ca_fp(p) for p in offered_cas()]}) + "\n",
                  "application/json")

    def do_POST(self):
        ip = self.client_address[0]
        if self.path == "/v1/renew":
            c = self.client("POST")
            if not c:
                return
            try:
                crt = renew_client(c[0], c[1], self.connection.getpeercert(binary_form=True))
            except (Fail, OSError) as e:
                log(f"renewal for {c[0]} failed: {e}")
                return self.send(500, "renewal failed\n")
            if crt == "approval":
                return self.send(404, "this server's renewals need approval: allow it on the key server (Renew)\n")
            if crt == "early":
                m = meta(c[0]) or {}
                return self.send(404, f"not due yet: it renews on its own in the last {renew_window(m)} days before it expires; "
                                 "to renew earlier, allow it on the key server (Renew)\n")
            return self.send(200, crt, "application/x-pem-file")
        if self.path != "/v1/pair":
            return self.send(405, "method not allowed\n")
        if not self.server.pair_limiter.check(ip):
            return self.send(429, "too many requests\n")
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        names = server_names()[0]
        if host not in names:
            return self.send(400, "connect using one of the names in this server's certificate: " + ", ".join(names) + "\n")
        try:
            pid = self.form(1024).get("id", "")
        except Fail:
            pid = ""
        if not re.fullmatch(r"[0-9a-f]{64}", pid):
            return self.send(400, "bad request\n")
        with LOCK:
            path = f"{PENDING}/{pid}.json"
            try:
                p = json.load(open(path))
                os.remove(path)                       # single use
            except (OSError, ValueError):
                return self.send(202, "waiting\n")    # no such code (yet), or already picked up
        if p["expires"] < time.time():
            return self.send(202, "waiting\n")
        log(f"PICKED UP pairing for client={p['name']} from {ip}")
        # Encrypted and signed with the pairing code: readable and checkable only by whoever holds it.
        self.send(200, base64.b64decode(p["blob"]), "application/octet-stream",
                  [("X-Pair-Mac", p["mac"]), ("X-Client-Name", p["name"])])

    def do_PUT(self):
        self.send(405, "method not allowed\n")

    do_DELETE = do_PATCH = do_PUT


# --- web UI (ADMIN_PORT) ----------------------------------------------------------------------------------------
SESSIONS = {}                     # token -> {"csrf", "expires", "end"}
SESSION_IDLE, SESSION_MAX = 30 * 60, 8 * 3600
LOGIN_FAILS = Limiter(5, 15 * 60)

# Looks like an Unraid settings page: black menu bar, a title strip, sections with a divider, a label column,
# underlined fields and Unraid's gradient-bordered uppercase buttons.
CSS = """
:root{color-scheme:light;--bg:#f2f2f2;--fg:#1c1b1b;--mute:#888;--line:rgba(128,128,128,.3);--in:#c8c8c8;--row:rgba(128,128,128,.07);
 --a:#e22828;--b:#ff8c2f;--ok:#3c3;--warn:#e0a000;--bad:#e05d44;--foot:#e4e4e4}
:root[data-theme=dark]{color-scheme:dark;--bg:#1c1b1b;--fg:#f2f2f2;--in:#555;--foot:#262626}
@media(prefers-color-scheme:dark){:root:not([data-theme]){color-scheme:dark;--bg:#1c1b1b;--fg:#f2f2f2;--in:#555;--foot:#262626}}
*{box-sizing:border-box}html,body{margin:0}
body{font:13px/1.6 clear-sans,"Clear Sans",Helvetica,Arial,sans-serif;background:var(--bg);color:var(--fg);min-height:100vh;display:flex;flex-direction:column}
a{color:var(--b)}
header{background:#000;color:#fff;display:flex;align-items:center;gap:2em;padding:0 20px;min-height:44px;flex-wrap:wrap}
header nav{display:flex;gap:1.8em;flex:1;flex-wrap:wrap}
header nav a,header button.link{color:#fff;text-decoration:none;text-transform:uppercase;letter-spacing:2px;font-size:12px;font-weight:bold;
 padding:13px 0 11px;border:0;border-bottom:2px solid transparent;background:none;cursor:pointer;font-family:inherit}
header nav a.on,header nav a:hover,header button.link:hover{border-bottom-color:#fff}
header .theme{display:flex;gap:.5em;align-items:center;color:#999;cursor:pointer}header .theme svg{flex:none}
header .theme select{color:#fff;background:transparent;border:0;border-bottom:1px solid #555;min-width:0;width:auto;padding:2px 4px;
 font-size:11px;font-weight:bold;letter-spacing:2px;text-transform:uppercase}
header .theme select option{background:#000;color:#fff}
header .brand{font-weight:bold;letter-spacing:2px;text-transform:uppercase;font-size:12px;color:var(--b)}
main{flex:1;padding:14px 20px 40px}
.title{display:flex;align-items:center;gap:.6em;font-size:1.25em;letter-spacing:1.5px;padding:.3em .6em;margin:0 0 .6em;
 background:var(--row);border:1px solid var(--line)}
.title i{font-style:normal;color:var(--mute)}
.section{margin-top:1.5em;padding-top:.5em;border-top:1px solid var(--line);font-weight:bold;display:flex;align-items:center;gap:.5em 2em;flex-wrap:wrap}
.title+.section,.title+.msg+.section,.title+form>input[type=hidden]:first-child+.section,.title+.msg+form>input[type=hidden]:first-child+.section{margin-top:.4em;border-top:0}
.section .grow{flex:1}.section .btn,.section button{font-weight:normal}
.intro{margin:.2em 0 .7em;color:var(--mute);font-size:.92em;max-width:60em}
dl{display:flex;align-items:baseline;gap:0 1em;margin:.6em 0}
dt{flex:0 0 16em}dd{flex:1;margin:0;min-width:0}
.help{display:block;color:var(--mute);font-size:.9em;margin-top:3px}
.row{display:inline-flex;flex-wrap:wrap;align-items:center;gap:8px}
.buttons{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
input[type=text],input[type=password],input[type=number],select{font:inherit;color:inherit;background:transparent;border:0;
 border-bottom:1px solid var(--in);padding:4px 6px;width:300px;max-width:100%;border-radius:0;outline:none}
input[type=number]{width:8em}select{width:auto;min-width:12em;cursor:pointer}select option{background:var(--bg);color:var(--fg)}
input:focus,select:focus{border-bottom-color:var(--b)}
input[type=checkbox]{accent-color:var(--b);width:15px;height:15px;margin:0;vertical-align:middle}
button,.btn{font:inherit;font-size:11.5px;font-weight:bold;text-transform:uppercase;letter-spacing:2px;color:var(--b);cursor:pointer;
 text-decoration:none;display:inline-block;text-align:center;min-width:8em;padding:8px 16px;margin:0;border:0;border-radius:0;
 background:linear-gradient(90deg,var(--a),var(--b)) 0 0/100% 1px no-repeat,linear-gradient(90deg,var(--a),var(--b)) 0 100%/100% 1px no-repeat,
 linear-gradient(var(--a),var(--a)) 0 0/1px 100% no-repeat,linear-gradient(var(--b),var(--b)) 100% 0/1px 100% no-repeat}
button:hover,.btn:hover{background:linear-gradient(90deg,var(--a),var(--b));color:#fff}
button.small,.btn.small{min-width:0;padding:4px 10px;font-size:10.5px}
form.inline{display:inline;margin:0}form.mode{margin-left:1em}.split{display:inline-flex;vertical-align:middle}.split .caret{margin-left:-1px;padding:4px 6px;letter-spacing:0}
.menu{position:relative;display:inline-block}.menu summary{list-style:none}.menu summary::-webkit-details-marker{display:none}
.menu[open] summary{background:linear-gradient(90deg,var(--a),var(--b));color:#fff}
.menu-list{position:absolute;right:0;top:calc(100% + 4px);z-index:10;min-width:10em;padding:4px 0;text-align:left;
 background:var(--bg);border:1px solid var(--line);box-shadow:0 4px 14px rgba(0,0,0,.25)}
.menu-list form{margin:0}.menu-head{padding:4px 12px;color:var(--mute);font-size:11px}
.menu-list button,.menu-list a{display:block;width:100%;min-width:0;padding:5px 12px;text-align:left;background:none;color:var(--fg);
 font-size:13px;font-weight:normal;text-transform:none;letter-spacing:0;text-decoration:none;border:0}
.menu-list button:hover,.menu-list a:hover{background:var(--row);color:var(--fg)}
.menu-list a{border-top:1px solid var(--line);margin-top:4px;padding-top:6px}
table{width:100%;border-collapse:collapse;margin:.4em 0 .6em}
th{text-align:left;font-weight:bold;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:6px 8px;vertical-align:middle}tbody tr:nth-child(even){background:var(--row)}
td.act{text-align:right;white-space:nowrap}td.act>*+*{margin-left:6px}
.mute{color:var(--mute)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.msg{display:flex;gap:.7em;align-items:flex-start;margin:.4em 0 .9em;padding:8px 12px;border-left:3px solid;line-height:1.45}
.msg i{font-style:normal;font-weight:bold}.msg.err{border-color:var(--bad);background:rgba(224,93,68,.1)}.msg.err i{color:var(--bad)}
.msg.ok{border-color:var(--ok);background:rgba(51,204,51,.1)}.msg.ok i{color:var(--ok)}
.msg.warn{border-color:var(--warn);background:rgba(224,160,0,.1)}.msg.warn i{color:var(--warn)}
.code{font:bold 2em/1.2 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.08em}
textarea{width:100%;max-width:640px;height:15rem;font:12px/1.35 ui-monospace,Menlo,Consolas,monospace;border:1px solid var(--line);
 background:transparent;color:var(--fg);padding:.6rem}
details summary{cursor:pointer;color:var(--b)}
.login{max-width:440px;margin:2em 0}.login dt{flex:0 0 9.5em}
footer{background:var(--foot);color:var(--mute);font-size:11px;padding:5px 20px;display:flex;justify-content:space-between;gap:1em;flex-wrap:wrap}
"""

ICONS = {"err": "&#10005;", "ok": "&#10003;", "warn": "!"}


def esc(s):
    return html.escape(str(s), quote=True)


def ago(t):
    if not t:
        return '<span class="mute">never</span>'
    d = int(time.time() - t)
    for n, u in ((86400, "d"), (3600, "h"), (60, "min")):
        if d >= n:
            return f"{d // n} {u} ago"
    return "just now"


def msg(kind, title, text=""):
    return (f'<div class="msg {kind}"><i>{ICONS[kind]}</i><div><b>{esc(title)}</b>'
            + (f'<br>{esc(text)}' if text else "") + '</div></div>')


def row(label, body, help_=""):
    return f'<dl><dt>{label}</dt><dd>{body}' + (f'<span class="help">{help_}</span>' if help_ else "") + '</dd></dl>'


class AdminHandler(BaseHandler):
    def session(self):
        m = re.search(r"(?:^|;\s*)rk_session=([A-Za-z0-9_-]{20,})", self.headers.get("Cookie", ""))
        s = SESSIONS.get(m.group(1)) if m else None
        now = time.time()
        if not s or s["expires"] < now or s["end"] < now or s["stamp"] != admin_stamp():
            if m:
                SESSIONS.pop(m.group(1), None)
            return None
        s["expires"] = now + SESSION_IDLE
        return s

    def theme(self):
        m = re.search(r"(?:^|;\s*)rk_theme=(light|dark)\b", self.headers.get("Cookie", ""))
        return m.group(1) if m else "auto"

    def page(self, title, body, s=None, code=200, headers=(), on=""):
        nonce = secrets.token_urlsafe(16)
        th = self.theme()
        nav = f'<span class="brand">{esc(APP_TITLE)}</span>'
        toggle = ('<label class="theme" for="theme" title="Theme"><svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">'
                  '<circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" stroke-width="1.5"/>'
                  '<path d="M8 1.5a6.5 6.5 0 0 1 0 13z" fill="currentColor"/></svg>'
                  '<select id="theme" aria-label="Theme">' + "".join(
            f'<option value="{v}"{" selected" if th == v else ""}>{v.capitalize()}</option>'
            for v in ("auto", "light", "dark")) + '</select></label>')
        if s:
            links = "".join(f'<a href="{h}"{" class=on" if on == h else ""}>{t}</a>'
                            for h, t in (("/", "Servers"), ("/settings", "Settings")))
            nav += (f'<nav>{links}</nav>{toggle}<form class="inline" method="post" action="/logout">{self.csrf_field(s)}'
                    '<button class="link">Log out</button></form>')
        else:
            nav += f'<span style="flex:1"></span>{toggle}'
        foot = (f'<footer><span>{esc(APP_TITLE)} key server &middot; {len(client_names())} server(s)</span>'
                f'<span>API port {esc(os.environ.get("PORT", "8443"))} &middot; web UI port {esc(os.environ.get("ADMIN_PORT", "8444"))}</span></footer>'
                if s else "")
        doc = (f'<!DOCTYPE html><html lang="en"{"" if th == "auto" else f" data-theme={th}"}><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
               f'<title>{esc(title)} | {esc(APP_TITLE)}</title><style>{CSS}</style></head><body>'
               f'<header>{nav}</header><main><div class="title"><i>&#9638;</i>{esc(title)}</div>{self.banner(s)}{body}</main>{foot}'
               f'<script nonce="{nonce}">document.querySelectorAll("[data-copy]").forEach(function(b){{b.addEventListener("click",function(){{'
               'var t=document.getElementById(b.dataset.copy);t.select();navigator.clipboard.writeText(t.value);b.textContent="Copied";})});'
               'document.querySelectorAll("form[data-confirm]").forEach(function(f){f.addEventListener("submit",function(e){'
               'if(!confirm(f.dataset.confirm))e.preventDefault();})});'
               # dropdown menus: one open at a time; a click elsewhere or Escape closes them
               'var ms=document.querySelectorAll("details.menu");ms.forEach(function(m){m.addEventListener("toggle",function(){'
               'if(m.open)ms.forEach(function(o){if(o!==m)o.open=false;});});});'
               'document.addEventListener("click",function(e){ms.forEach(function(m){if(!m.contains(e.target))m.open=false;});});'
               'document.addEventListener("keydown",function(e){if(e.key==="Escape")ms.forEach(function(m){m.open=false;});});'
               # theme: kept in a cookie by this browser; applied at once, and by the server on the next page
               'var ts=document.getElementById("theme");if(ts)ts.addEventListener("change",function(){'
               'var v=ts.value,r=document.documentElement;if(v==="auto")r.removeAttribute("data-theme");else r.setAttribute("data-theme",v);'
               'document.cookie=v==="auto"?"rk_theme=; Path=/; Max-Age=0; Secure; SameSite=Strict"'
               ':"rk_theme="+v+"; Path=/; Max-Age=31536000; Secure; SameSite=Strict";});'
               + EXPIRY_JS + '</script></body></html>')
        self.send(code, doc, "text/html; charset=utf-8", [
            ("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
                                        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
            ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
            *headers])

    def banner(self, s):
        if not s or not admin_password_temporary():
            return ""
        return msg("warn", "Temporary password", "A new one is made every time the container starts. "
                   "Set your own under Settings, Admin password, to keep it.")

    def redirect(self, to, headers=()):
        self.send_response(303)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()

    def csrf_field(self, s):
        return f'<input type="hidden" name="csrf" value="{s["csrf"]}">'

    # pages
    def login_page(self, err="", code=200):
        self.page("Log in", '<div class="login">' + (msg("err", err) if err else "")
                  + '<form method="post" action="/login">'
                  + row('<label for="pw">Admin password:</label>',
                        '<input type="password" id="pw" name="password" autofocus autocomplete="current-password">')
                  + row("&nbsp;", '<div class="buttons"><button>Log in</button></div>') + '</form></div>', code=code)

    def servers_page(self, s, err="", name="", code=""):
        rows = ""
        expired, due = [], []     # servers that need someone to act
        for cn in client_names():
            m = meta(cn)
            left = days_left(m)
            if left <= 0:
                expired.append(cn)
            elif left <= renew_window(m) and not m.get("auto_renew", True) and not renewal_waiting(m):
                due.append(cn)
            exp = esc(m.get("expires", ""))
            if left <= 0:
                exp += ' <span class="bad">expired: pair it again (New passphrase)</span>'
            elif auto_renew_due(m):
                exp += f' <span class="warn">renews on its own (in its last {renew_window(m)} days)</span>'
            elif left <= renew_window(m):
                exp += f' <span class="warn">{int(left)} days left: needs approval (Renew)</span>'
            if os.path.exists(CA_NEXT_CRT) and cn in ca_missing():
                exp += ' <span class="warn">has not collected the new CA yet</span>'
            if renewal_waiting(m):
                exp += (' <span class="warn">renewal waiting for the plugin</span> '
                        f'<form class="inline" method="post" action="/renew-cancel">{self.csrf_field(s)}'
                        f'<input type="hidden" name="name" value="{esc(cn)}"><button class="small">Cancel</button></form>')
            elif m.get("old_serial"):
                exp += ' <span class="mute">renewed, not used yet</span>'
            auto = m.get("auto_renew", True)
            mode = (f'{"Automatic" if auto else "Needs approval"} '
                    f'<form class="inline mode" method="post" action="/auto-renew">{self.csrf_field(s)}'
                    f'<input type="hidden" name="name" value="{esc(cn)}"><input type="hidden" name="on" value="{"0" if auto else "1"}">'
                    f'<button class="small" title="{"each renewal then needs Renew here" if auto else "the plugin then renews in the last days on its own"}">'
                    f'{"Require approval" if auto else "Make automatic"}</button></form>')
            rows += (f'<tr><td><b>{esc(cn)}</b></td><td>{ago(m.get("created"))}</td><td>{exp}</td><td>{mode}</td>'
                     f'<td>{ago(last_seen(cn))}</td><td class="act">'
                     f'<span class="split"><form class="inline" method="post" action="/renew">{self.csrf_field(s)}'
                     f'<input type="hidden" name="name" value="{esc(cn)}"><input type="hidden" name="expires" value="same">'
                     f'<button class="small" title="allow it to renew now, for {fmt_lifetime(lifetime(m))} like its current certificate">'
                     'Renew</button></form>'
                     f'<details class="menu"><summary class="btn small caret" title="renew with a different length" '
                     'aria-label="Renew with a different length">&#9662;</summary><div class="menu-list">'
                     f'<form method="post" action="/renew">{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(cn)}">'
                     '<div class="menu-head">Renew for</div>'
                     + "".join(f'<button name="expires" value="{v}">{t}</button>'
                               for v, t in sorted(EXPIRY_CHOICES, key=lambda c: expiry_days(c[0])))
                     + f'</form><a href="/renew?name={quote(cn)}">Custom&hellip;</a></div></details></span>'
                     f'<a class="btn small" href="/add?replace={quote(cn)}">New passphrase</a>'
                     f'<form class="inline" method="post" action="/remove" data-confirm="Remove {esc(cn)}? Its certificate is refused '
                     f'from its next connection, and it can no longer fetch its passphrase.">{self.csrf_field(s)}'
                     f'<input type="hidden" name="name" value="{esc(cn)}"><button class="small">Remove</button></form></td></tr>')
        table = ('<table><thead><tr><th>Server</th><th>Added</th><th>Certificate expires</th><th>Renewal</th><th>Last fetched</th><th></th></tr></thead>'
                 f'<tbody>{rows}</tbody></table>' if rows else '<p class="mute">No servers yet.</p>')
        pend = ""
        for _, p in sorted(pending_items(), key=lambda x: x[1]["name"]):
            pend += (f'<tr><td>{esc(p["name"])}</td><td>{int((p["expires"] - time.time()) / 60) + 1} min</td><td class="act">'
                     f'<form class="inline" method="post" action="/cancel">{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(p["name"])}">'
                     '<button class="small">Cancel</button></form></td></tr>')
        if pend:
            pend = ('<div class="section">Waiting for pickup</div><div class="intro">Codes the plugin has not collected yet.</div>'
                    f'<table><thead><tr><th>Server</th><th>Code expires in</th><th></th></tr></thead><tbody>{pend}</tbody></table>')
        self.page("Servers",
                  '<div class="section">Unraid servers</div>'
                  '<div class="intro">Each one fetches its passphrase with its own certificate. Only each certificate\'s serial and the '
                  'encrypted passphrase are kept here: no passphrase, key or certificate.</div>'
                  + ('<div class="intro">Certificates renew themselves near the end of their life (the last '
                     f'{RENEW_WINDOW} days, or a third of their lifetime if that\'s shorter), with the same key and passphrase. A '
                     'server set to Require approval renews only after Renew, which also allows a renewal early. An expired '
                     'certificate is refused: that server must pair again. A changed array passphrase needs New passphrase and '
                     'Re-pair.</div>' if table.startswith("<table") else "")
                  + (msg("err", f"Certificate expired: {', '.join(expired)}",
                         "The key server refuses an expired certificate. Pair again: New passphrase here, then Re-pair in the "
                         "plugin.") if expired else "")
                  + (msg("warn", f"Renewal needs your approval: {', '.join(due)}",
                         "Set to Require approval and in the last days before expiry. Press Renew to let it renew, or Make "
                         "automatic.") if due else "")
                  + f'{table}<p class="mute">{esc(ca_status())}</p>{pend}' + self.add_form(s, err, name, code=code), s, on="/")

    def add_form(self, s, err="", name="", replace="", code=""):
        """The Add an Unraid server form (on the Servers page), or New passphrase for an existing server (its own page)."""
        e = msg("err", "Not saved", err) if err else ""
        if replace:
            head = (f'<div class="section">New passphrase for {esc(replace)}</div>'
                    '<div class="intro">For a changed array passphrase. Only to renew the certificate, use Renew instead: no re-pairing.</div>'
                    + msg("warn", "Re-pair required",
                          f"The passphrase is encrypted to {replace}'s certificate, so this makes a new certificate and its current "
                          f"one stops working at once: {replace} can't fetch any passphrase until it has paired again. On {replace}: "
                          "Remote Keyfile, Re-pair, Generate pairing code, and enter that code below.")
                    + f'{e}'
                    f'<input type="hidden" name="name" value="{esc(replace)}"><input type="hidden" name="replace" value="1">')
        else:
            head = ('<div class="section" id="add">Add an Unraid server</div>'
                    '<div class="intro">The passphrase is encrypted to a new certificate for this server straight away, and is not kept in plain text.</div>'
                    + e + row('<label for="n">Name:</label>', f'<input type="text" id="n" name="name" value="{esc(name)}" placeholder="tower" '
                          'autocomplete="off">', "letters, digits, . _ and -"))
        return (f'<form method="post" action="/add">{self.csrf_field(s)}{head}'
                + row('<label for="p1">Array passphrase:</label>', '<input type="password" id="p1" name="p1" autocomplete="new-password">')
                + row('<label for="p2">Passphrase again:</label>', '<input type="password" id="p2" name="p2" autocomplete="new-password">')
                + row('<label for="c">Pairing code from the plugin:</label>',
                      f'<input type="text" id="c" name="code" value="{esc(code)}" placeholder="ABCD-EFGH-JKLM-NPQR" required '
                      'pattern="[A-Za-z0-9 \\-]{16,24}" autocomplete="off" class="mono">',
                      'On the Unraid server: Settings, Remote Keyfile, Generate pairing code (or Re-pair if it is already paired)')
                + row('<label for="x">Certificate expires after:</label>',
                      '<span class="row"><select id="x" name="expires">'
                      + "".join(f'<option value="{v}">{t}</option>' for v, t in EXPIRY_CHOICES)
                      + '<option value="custom">Custom (days)</option></select>'
                      '<span id="xc" style="display:none"><input type="number" id="xd" name="days" min="1" max="7305" step="1" '
                      'placeholder="days"> <span id="xh" class="mute"></span></span></span>',
                      'then this server can no longer fetch its passphrase until you give it a new one here')
                + row("&nbsp;", '<div class="buttons"><button>Save</button>' + ('<a class="btn" href="/">Cancel</a>' if replace else "") + '</div>')
                + '</form>')

    def add_page(self, s, err="", name="", replace="", code=""):
        if not replace:
            return self.servers_page(s, err, name, code)
        self.page("New passphrase", self.add_form(s, err, name, replace, code), s, on="/")

    def renew_page(self, s, name, err=""):
        m = meta(name) or {}
        self.page("Renew certificate",
                  f'<form method="post" action="/renew">{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(name)}">'
                  f'<div class="section">Renew {esc(name)}\'s certificate</div>'
                  f'<div class="intro">Allows {esc(name)} to renew now, however long its certificate has left: a new certificate for the key '
                  'it already has, so the same passphrase keeps working and it does not pair again. Its plugin collects it within 7 days: '
                  'on its own (daily), or with Renew certificate. The current certificate keeps working until the new one is used.</div>'
                  + (msg("err", "Not saved", err) if err else "")
                  + row("Current certificate expires:", esc(m.get("expires", "-")))
                  + row('<label for="x">New certificate expires after:</label>',
                        '<span class="row"><select id="x" name="expires">'
                        + f'<option value="same">Same as now ({fmt_lifetime(lifetime(m))})</option>'
                        + "".join(f'<option value="{v}">{t}</option>' for v, t in EXPIRY_CHOICES)
                        + '<option value="custom">Custom (days)</option></select>'
                        '<span id="xc" style="display:none"><input type="number" id="xd" name="days" min="1" max="7305" step="1" '
                        'placeholder="days"> <span id="xh" class="mute"></span></span></span>', "counted from when the plugin collects it")
                  + row("&nbsp;", '<div class="buttons"><button>Allow renewal</button><a class="btn" href="/">Cancel</a></div>')
                  + '</form>', s, on="/")

    def result_page(self, s, name, bundle, scode):
        self.page("Saved",
                  msg("ok", f"{name} saved")
                  + '<div class="section">Key server code</div>'
                  f'<div class="intro">The plugin on {esc(name)} collects its certificate within a few seconds, locked. To unlock it, '
                  'enter this code there (Remote Keyfile, Code shown by the key server).</div>'
                  + row("Code:", f'<span class="code">{esc(show_code(scode))}</span>',
                        'single use, valid 15 minutes. Both codes are needed: the plugin\'s identified that Unraid server to this key '
                        'server, this one identifies this key server to it')
                  + '<div class="section">Or copy and paste the certificate</div>'
                  '<div class="intro">Paste all of this into Remote Keyfile, Paste a bundle, on the Unraid server. It is shown only now and '
                  'is not kept here. It contains a private key: don\'t store it anywhere else.</div>'
                  f'<details><summary>Show the client bundle</summary><p><textarea id="bundle" readonly>{esc(bundle)}</textarea></p>'
                  '<div class="buttons"><button type="button" data-copy="bundle">Copy</button></div></details>'
                  + row("&nbsp;", '<div class="buttons"><a class="btn" href="/">Done</a></div>'), s)

    def settings_page(self, s, pw_msg="", ca_err=""):
        self.page("Settings",
                  f'<form method="post" action="/password" id="password">{self.csrf_field(s)}'
                  '<div class="section">Admin password</div><div class="intro">Changing it logs out every other session. '
                  'Forgotten: <span class="mono">keyserver reset-admin-password</span></div>'
                  f'{pw_msg}'
                  + row('<label for="o">Current password:</label>', '<input type="password" id="o" name="old" autocomplete="current-password">')
                  + row('<label for="a">New password:</label>', '<input type="password" id="a" name="new1" autocomplete="new-password">',
                        '10 or more characters')
                  + row('<label for="b">New password again:</label>', '<input type="password" id="b" name="new2" autocomplete="new-password">')
                  + row("&nbsp;", '<div class="buttons"><button>Change</button></div>')
                  + '</form>' + self.ca_section(s, ca_err), s, on="/settings")

    def ca_section(self, s, err=""):
        """CA status and the manual rollover controls (normally all automatic)."""
        rolling = os.path.exists(CA_NEXT_CRT)
        miss = ca_missing()
        if not rolling:
            act = (f'<form class="inline" method="post" action="/ca-rollover" data-confirm="Start a CA rollover now? A new CA is made '
                   'and each Unraid server collects it at its next daily check; nobody re-pairs.">'
                   f'{self.csrf_field(s)}<button>Start rollover now</button></form>')
            help_ = (f"Normally starts on its own {fmt_days(roll_start())} before the CA expires. Starting early is safe: "
                     "the new CA lasts the lifetime below")
        elif miss:
            act = (f'<form class="inline" method="post" action="/ca-switch" data-confirm="Switch to the new CA now? '
                   f'{esc(", ".join(miss))} {"has" if len(miss) == 1 else "have"} not collected it yet and will have to pair again.">'
                   f'{self.csrf_field(s)}<button>Switch now</button></form>')
            help_ = "Switches on its own once every server has the new CA (or a year before the old one expires)"
        else:
            act = (f'<form class="inline" method="post" action="/ca-switch">{self.csrf_field(s)}'
                   '<button>Switch now</button></form>')
            help_ = "Every server has the new CA: it switches at the next daily check, or now"
        return ('<div class="section">Certificate authority</div>'
                '<div class="intro">Signs the key server\'s and the Unraid servers\' certificates. It is replaced on its own '
                'before it expires (rollover): servers collect the new one at their daily check, nobody re-pairs, and the '
                'passphrases are untouched.</div>'
                + row("Status:", esc(ca_status()))
                + row("&nbsp;", f'<div class="buttons">{act}</div>', help_)
                + f'<form method="post" action="/ca-lifetime">{self.csrf_field(s)}'
                + (msg("err", "Not saved", err) if err else "")
                + row('<label for="cay">Lifetime of new CAs:</label>',
                      f'<input type="number" id="cay" name="years" min="{CA_YEARS_MIN}" max="{CA_YEARS_MAX}" value="{ca_years()}" '
                      'style="width:6em"> years <button>Save</button>',
                      f"{CA_YEARS_MIN} to {CA_YEARS_MAX} years. Used by the next CA; the current one keeps its date. To change it "
                      "now, save and then Start rollover now")
                + '</form>')

    # routing
    def do_GET(self):
        path, _, qs = self.path.partition("?")
        s = self.session()
        if path == "/login":
            return self.redirect("/") if s else self.login_page()
        if not s:
            return self.redirect("/login")
        q = {k: v[0] for k, v in parse_qs(qs).items()}
        if path == "/":
            return self.servers_page(s)
        if path == "/add":
            r = q.get("replace", "")
            return self.add_page(s, replace=r) if r in client_names() else self.redirect("/")
        if path == "/renew":
            n = q.get("name", "")
            return self.renew_page(s, n) if n in client_names() else self.redirect("/")
        if path in ("/settings", "/password"):
            return self.settings_page(s)
        self.send(404, "not found\n")

    def do_POST(self):
        ip = self.client_address[0]
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 <= n <= 65536:
                raise Fail("request too large")
            f = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True).items()}
        except (Fail, ValueError) as e:
            return self.send(413, str(e))
        if self.path == "/login":
            if not LOGIN_FAILS.check(ip, add=False):
                log(f"REFUSED web UI login from {ip}: too many failed attempts")
                return self.login_page("Too many failed attempts. Try again in 15 minutes.", 429)
            if not check_admin_password(f.get("password", "")):
                LOGIN_FAILS.add(ip)
                log(f"REFUSED web UI login from {ip}: wrong password")
                return self.login_page("Wrong password.", 403)
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = {"csrf": secrets.token_urlsafe(24), "expires": time.time() + SESSION_IDLE,
                               "end": time.time() + SESSION_MAX, "stamp": admin_stamp()}
            log(f"web UI login from {ip}")
            return self.redirect("/", [("Set-Cookie", f"rk_session={token}; Path=/; Secure; HttpOnly; SameSite=Strict")])
        s = self.session()
        if not s:
            return self.redirect("/login")
        if not hmac.compare_digest(f.get("csrf", ""), s["csrf"]):
            return self.send(403, "bad form token; reload the page\n")
        if self.path == "/logout":
            m = re.search(r"rk_session=([A-Za-z0-9_-]+)", self.headers.get("Cookie", ""))
            SESSIONS.pop(m.group(1) if m else "", None)
            return self.redirect("/login", [("Set-Cookie", "rk_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict")])
        if self.path == "/add":
            name, replace = f.get("name", "").strip(), f.get("replace") == "1"
            if f.get("p1", "") != f.get("p2", ""):
                return self.add_page(s, "The two passphrases differ.", name, name if replace else "", f.get("code", "").strip())
            try:
                if replace and name not in client_names():
                    raise Fail(f"no server named {name}")
                exp = f.get("expires", DEFAULT_EXPIRY)
                if exp == "custom":
                    if not re.fullmatch(r"\d{1,4}", f.get("days", "").strip()):
                        raise Fail("enter the number of days the certificate is valid (1 to 7305)")
                    exp = f.get("days").strip() + "d"
                elif exp not in dict(EXPIRY_CHOICES):
                    raise Fail("choose when the certificate expires")
                code = f.get("code", "").strip()
                if not code:
                    raise Fail("enter the pairing code shown by the plugin (Generate pairing code on the Unraid server)")
                bundle, code = add_client(name, f.get("p1", ""), code, replace, expires=exp)
            except Fail as e:
                return self.add_page(s, str(e), name, name if replace else "", f.get("code", "").strip())
            log(f"web UI: {'new passphrase for' if replace else 'added'} {name} (from {ip})")
            return self.result_page(s, name, bundle, code)
        if self.path == "/renew":
            n = f.get("name", "")
            if n not in client_names():
                return self.redirect("/")
            try:
                exp = f.get("expires", "same")
                if exp == "same":
                    exp = None
                elif exp == "custom":
                    if not re.fullmatch(r"\d{1,4}", f.get("days", "").strip()):
                        raise Fail("enter the number of days the certificate is valid (1 to 7305)")
                    exp = f.get("days").strip() + "d"
                elif exp not in dict(EXPIRY_CHOICES):
                    raise Fail("choose when the certificate expires")
                request_renewal(n, exp)
            except Fail as e:
                return self.renew_page(s, n, str(e))
            log(f"web UI: renewal of {n} allowed (from {ip})")
            return self.redirect("/")
        if self.path == "/ca-lifetime":
            try:
                set_ca_years(f.get("years", ""))
            except Fail as e:
                return self.settings_page(s, ca_err=str(e))
            return self.redirect("/settings")
        if self.path in ("/ca-rollover", "/ca-switch"):
            try:
                ca_rollover(stage=True, switch=self.path == "/ca-switch")
                log(f"web UI: CA {'switch' if self.path == '/ca-switch' else 'rollover'} requested (from {ip})")
            except (Fail, OSError) as e:
                log(f"web UI: CA rollover failed: {e}")
            return self.redirect("/settings")
        if self.path == "/auto-renew":
            try:
                set_auto_renew(f.get("name", ""), f.get("on") == "1")
            except Fail:
                pass
            return self.redirect("/")
        if self.path == "/renew-cancel":
            try:
                cancel_renewal(f.get("name", ""))
            except Fail:
                pass
            return self.redirect("/")
        if self.path == "/remove":
            try:
                remove_client(f.get("name", ""))
            except Fail:
                pass
            return self.redirect("/")
        if self.path == "/cancel":
            cancel_pending(f.get("name", ""))
            return self.redirect("/")
        if self.path == "/password":
            if not check_admin_password(f.get("old", "")):
                return self.settings_page(s, pw_msg=msg("err", "Not changed", "The current password is wrong."))
            if f.get("new1", "") != f.get("new2", ""):
                return self.settings_page(s, pw_msg=msg("err", "Not changed", "The new passwords differ."))
            try:
                set_admin_password(f.get("new1", ""))
            except Fail as e:
                return self.settings_page(s, pw_msg=msg("err", "Not changed", str(e)))
            s["stamp"] = admin_stamp()          # this session stays; every other one is logged out
            log(f"web UI: admin password changed (from {ip}); other sessions logged out")
            return self.settings_page(s, pw_msg=msg("ok", "Password changed", "Every other session is logged out."))
        self.send(404, "not found\n")


# --- startup ----------------------------------------------------------------------------------------------------
def drop_privileges():
    """Run as RUN_UID/RUN_GID - the server and every command run with docker exec - so files in /data
    always belong to the server's user."""
    uid, gid = int(os.environ.get("RUN_UID", "10001")), int(os.environ.get("RUN_GID", "10001"))
    if os.getuid() != 0 or uid == 0:
        return
    ensure_dirs()
    for root, dirs, files in os.walk(DATA):
        for p in [root] + [os.path.join(root, f) for f in files]:
            os.chown(p, uid, gid)
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)


SERVERS = []                  # (server, context factory): contexts are rebuilt when the certificates change
TLS_STATE = {"sig": None}
TLS_LOCK = threading.Lock()


def tls_sig():
    return tuple(os.stat(p).st_mtime_ns if os.path.exists(p) else 0 for p in (SRV_CRT, CA_CRT, CA_NEXT_CRT, CA_OLD_CRT))


def key_context():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.verify_mode = ssl.CERT_OPTIONAL      # a certificate, if sent, must be from our CA; without one only /pair answers
    for p in trusted_cas():
        c.load_verify_locations(p)
    c.load_cert_chain(SRV_CRT, SRV_KEY)
    return c


def admin_context():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2   # browsers
    c.load_cert_chain(SRV_CRT, SRV_KEY)
    return c


def refresh_tls():
    """Serve the current certificates and trust the current CAs: checked before each connection, so a change
    made by the daily job or by a command (docker exec) applies at once."""
    sig = tls_sig()
    if sig == TLS_STATE["sig"]:
        return
    with TLS_LOCK:
        if sig == TLS_STATE["sig"]:
            return
        try:
            for srv, make in SERVERS:
                srv.ctx = make()
            TLS_STATE["sig"] = sig
        except (ssl.SSLError, OSError) as e:
            log(f"could not load the new certificates ({e}); still serving the previous ones")


def renew_cert():
    """Daily: the CA rollover, and the server certificate before it expires."""
    ca_rollover()
    ensure_server_cert()
    refresh_tls()


def cmd_serve():
    allowed = [ipaddress.ip_network(n, strict=False) for n in re.split(r"[\s,]+", os.environ.get("ALLOWED_IPS", "")) if n]
    try:
        server_names()
    except Fail as e:
        die(str(e))
    ensure_ca()
    ensure_admin_password()
    drop_privileges()
    ca_rollover()
    ensure_server_cert()
    bind = os.environ.get("BIND", "0.0.0.0")

    TLS_STATE["sig"] = tls_sig()
    key_ctx, admin_ctx = key_context(), admin_context()

    port, aport = int(os.environ.get("PORT", "8443")), int(os.environ.get("ADMIN_PORT", "8444"))
    if aport == port:
        die("ADMIN_PORT (web UI) must differ from PORT (API): they are separate services")
    srv = TLSServer((bind, port), KeyHandler, key_ctx, allowed, quiet_tls=False,
                    limiter=Limiter(int(os.environ.get("RATE_LIMIT", "10"))), pair_limiter=Limiter(30))
    SERVERS.append((srv, key_context))
    if aport:
        admin = TLSServer((bind, aport), AdminHandler, admin_ctx, allowed, quiet_tls=True)
        SERVERS.append((admin, admin_context))
        threading.Thread(target=admin.serve_forever, daemon=True).start()

    def watch():   # daily: CA rollover, and the server certificate before it expires
        while True:
            time.sleep(86400)
            try:
                renew_cert()
            except (Fail, OSError) as e:
                log(f"server certificate renewal failed ({e}); will retry tomorrow")

    threading.Thread(target=watch, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: (log("stopping"), os._exit(0)))
    log(f"API on port {port} (TLS 1.3, client certificates); web UI on port {aport or 'off'} (password); "
        f"{len(client_names())} server(s); clients use {show_addr()}"
        + (f"; ALLOWED_IPS {', '.join(map(str, allowed))}" if allowed else ""))
    srv.serve_forever()


def read_secret(prompt, twice=True):
    if sys.stdin.isatty():
        a = getpass.getpass(prompt + ": ")
        if twice and getpass.getpass(prompt + " again: ") != a:
            die("the two entries differ")
        return a
    return sys.stdin.readline().rstrip("\r\n")


def parse_opts(args):
    opts, rest, it = {"replace": False, "bundle": False, "cancel": False, "switch": False, "minutes": 15, "code": None, "expires": None}, [], iter(args)
    for a in it:
        if a in ("--replace", "--bundle", "--cancel", "--switch"):
            opts[a[2:]] = True
        elif a in ("--minutes", "--code", "--expires"):
            try:
                v = next(it)
            except StopIteration:
                die(f"{a} needs a value")
            if a == "--code":
                opts["code"] = v
            elif a == "--expires":
                opts["expires"] = v
            else:
                try:
                    opts["minutes"] = max(1, min(1440, int(v)))
                except ValueError:
                    die("--minutes needs a number")
        elif a.startswith("--"):
            die(f"unknown option {a}")
        else:
            rest.append(a)
    return opts, rest


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "help"   # the container runs "serve" explicitly (Dockerfile CMD)
    opts, args = parse_opts(argv[2:])
    if cmd == "serve":
        return cmd_serve()
    secret = None   # asked before dropping privileges: the terminal belongs to root
    if cmd == "add" and len(args) == 1:
        if not opts["code"] and not opts["bundle"]:
            die("give the code the plugin shows: keyserver add NAME --code XXXX-XXXX-XXXX-XXXX (or --bundle to paste)")
        if opts["code"]:
            try:
                norm_code(opts["code"])
            except Fail as e:
                die(str(e))
        secret = read_secret(f"Array passphrase for {args[0]}")
    elif cmd == "set-admin-password" and not args:
        secret = read_secret("New web UI password")
    drop_privileges()
    ensure_ca()
    try:
        if cmd == "add" and len(args) == 1:
            bundle, scode = add_client(args[0], secret, opts["code"], opts["replace"], opts["minutes"], opts["expires"] or DEFAULT_EXPIRY)
            if scode:
                print(f"Key server code for {args[0]} (valid {opts['minutes']} min): {show_code(scode)}", file=sys.stderr)
                print("Enter it in the plugin on that Unraid server to finish pairing.", file=sys.stderr)
            if opts["bundle"]:
                sys.stdout.write(bundle)
        elif cmd == "list" and not args:
            print(ca_status(), file=sys.stderr)
            for name in client_names():
                m = meta(name)
                seen = last_seen(name)
                print(f"{name}\tcertificate expires {m.get('expires')}\tlast fetched "
                      + (time.strftime("%Y-%m-%d %H:%M", time.localtime(seen)) if seen else "never")
                      + ("\trenews automatically" if m.get("auto_renew", True) else "\trenewal needs approval")
                      + ("\trenewal allowed, waiting" if renewal_waiting(m) else ""))
        elif cmd == "renew" and len(args) == 1:
            if opts["cancel"]:
                cancel_renewal(args[0])
                print(f"keyserver: renewal of {args[0]} cancelled", file=sys.stderr)
            else:
                days = request_renewal(args[0], opts["expires"])
                print(f"keyserver: {args[0]} can collect a renewed certificate ({days} days) within 7 days: Renew certificate "
                      "in its plugin. Same key and passphrase, no re-pairing.", file=sys.stderr)
        elif cmd == "auto-renew" and len(args) == 2 and args[1] in ("on", "off"):
            set_auto_renew(args[0], args[1] == "on")
            print(f"keyserver: automatic renewal for {args[0]} {args[1]}", file=sys.stderr)
        elif cmd == "remove" and len(args) == 1:
            remove_client(args[0])
            print(f"keyserver: removed {args[0]}; its certificate is refused from its next connection", file=sys.stderr)
        elif cmd == "pending" and not args:
            for _, p in pending_items():
                print(f"{p['name']}\texpires in {int((p['expires'] - time.time()) / 60) + 1} min")
        elif cmd == "cancel" and len(args) == 1:
            print(f"keyserver: cancelled {cancel_pending(args[0])} pairing code(s) for {args[0]}", file=sys.stderr)
        elif cmd == "set-admin-password" and not args:
            set_admin_password(secret)
            log("admin password set from the command line; web UI sessions logged out")
            print("keyserver: web UI password set; it is kept from now on", file=sys.stderr)
        elif cmd == "reset-admin-password" and not args:
            pw = temporary_password()
            set_admin_password(pw, temporary=True)
            log("admin password reset from the command line; web UI sessions logged out")
            print(f"New temporary web UI password: {pw}")
            print("keyserver: everyone is logged out. Set your own under Admin password, or a new temporary one "
                  "is made at the next start.", file=sys.stderr)
        elif cmd == "ca" and not args:
            sys.stdout.write(ca_bundle())
        elif cmd == "ca-lifetime" and len(args) <= 1:
            if args:
                set_ca_years(args[0])
            print(f"new CAs last {ca_years()} years; the current CA expires {ca_end()}", file=sys.stderr)
        elif cmd == "ca-rollover" and not args:
            ca_rollover(stage=True, switch=opts["switch"])
            print(ca_status(), file=sys.stderr)
        else:
            print(__doc__.strip().split("\n\n", 1)[1], file=sys.stderr)
            sys.exit(1)
    except Fail as e:
        die(str(e))


if __name__ == "__main__":
    main(sys.argv)
