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
      [--expires 1y] [--allow 7]    no re-pairing; as long as its current certificate unless --expires. Its plugin
      [--cancel]                    collects it within --allow days (1 to 30; default: renew-allow), daily or with Renew
                                    certificate. Renewals that need approval still wait for Approve
  keyserver renew-allow [DAYS]    how long a plugin has to collect a renewal once allowed or approved (7, 1 to 30)
  keyserver auto-renew NAME on|off  on (default): the plugin renews on its own in the last 30 days; off: in those
                                    days its plugin asks, and waits (approval-wait) for Approve (web UI, Discord,
                                    keyserver approve NAME renewal) or keyserver renew / Renew
  keyserver expiring NAME on|off  mark NAME as expiring (for testing renewal): treated as in its last days until it
                                    renews; the certificate itself is unchanged
  keyserver approval NAME on|off  on: each passphrase request from NAME waits until it is approved (web UI, or
                                    keyserver approve); off (default): it is sent at once
  keyserver approvals             requests waiting for approval
  keyserver approval-wait [unlock|renewal] [MIN]   the default wait for approval, for servers without their own (30 for
                                    unlock, 240 for renewal, 1 to 2880, i.e. 48 hours); the plugin is told and waits as long
  keyserver poll-every [unlock|renewal] [EVERY]   how often a plugin waiting for approval asks again (10 s; 30, 30s,
                                    10m or 24h: passphrase requests up to 600 s, renewals up to 24 hours); told to it in
                                    every reply
  keyserver approval-wait NAME [unlock|renewal] MIN|default   the same for one server (default: the key server's)
  keyserver approve NAME [passphrase|renewal]   let NAME fetch its passphrase once, within 10 minutes, or collect
                                    its renewed certificate; which one only matters when both wait
  keyserver deny NAME [passphrase|renewal]      refuse NAME's waiting request (its plugin stops asking)
  keyserver discord-token [remove]   save the Discord bot's token (asked, or read from stdin), or remove it
  keyserver slack-token [remove]     save the Slack app's bot token (xoxb-) and app-level token (xapp-), asked in turn
                                       (or two lines on stdin), or remove them
  keyserver telegram-token [remove]  save the Telegram bot's token (asked, or read from stdin), or remove it
  keyserver approve-in NAME unlock|renewal PLACES   where NAME's requests of that kind are approved: a comma list of
                                       web, discord, slack, telegram
  keyserver chat NAME SERVICE CHANNEL [USER,...] [--renew]   post NAME's requests in that channel of SERVICE (discord,
                                       slack, telegram); only those users may approve, if given. CHANNEL "dm": send
                                       each of those users a direct message instead (the first answer counts).
                                       --renew: a channel (or dm USERS) for its renewal requests only. "off" stops it
  keyserver chat-test NAME SERVICE   post a test message in NAME's channel of SERVICE (or each approver's DMs)
  keyserver chat-keep NAME MINUTES [SERVICE]   delete the bots' messages for NAME that many minutes after they are
                                       answered (0: never; 1: right after the answer), in SERVICE's chat or in every chat
  keyserver chat-clear NAME [SERVICE]   delete the bots' messages for NAME now, in SERVICE's chat or in every chat
                                       (open requests stay)
  keyserver history NAME          NAME's history: requests, approvals (who asked, who decided), settings, pairing
  keyserver history-clear NAME    delete NAME's history
  keyserver history-keep [DAYS KB]   how long (0: no age limit) and how much (KB per server) history is kept
                                    (default 365 days, 1024 KB); older entries are purged daily
  keyserver pause NAME [DURATION]  refuse NAME's requests for a while: 5m, 30m, 1h, 12h, 2d (up to 365 days), or
                                    indefinitely (until resume). They are answered 503 "paused", and its plugin stops
                                    asking for that start or Fetch; other servers are unaffected. Without DURATION: is it paused
  keyserver resume NAME           answer NAME again now
  (key server passphrase: set, change, unlock, lock or remove it on the web UI, Global settings; add then also
                                    asks for it on the command line)
  keyserver remove NAME           remove a server: its certificate is refused from the next connection
  keyserver pending               open pairing codes            keyserver cancel NAME   drop them
  keyserver set-admin-password    set your own web UI password (asked, or read from stdin)
  keyserver reset-admin-password  forgot it? make a new temporary password, print it, log everyone out
  keyserver server-cert           the certificates this key server serves: its own on the API port (from its CA),
                                    and the web UI's
  keyserver server-cert renew     make a new key and certificate for the API port now (and for the web UI, unless it
                                    has your own). Normally renewed on its own 30 days before it expires, or when
                                    SERVER_NAMES changes. The Unraid servers trust the CA, so nothing changes for them
  keyserver web-cert FILE...      serve the web UI with your own certificate (from your CA, or a public one such as
                                    Let's Encrypt): PEM files holding the certificate, any intermediates, and its
                                    private key without a passphrase; "-" reads them from stdin. The API port keeps
                                    the key server's own. Never renewed on its own: give it a new one in time
  keyserver web-cert remove       serve the web UI with the key server's own certificate again
  keyserver ca                    print the CA certificates the Unraid servers trust (current, and next during a rollover)
  keyserver ca-lifetime [YEARS]   how long new CAs last (default 20, 2 to 50); the current one keeps its date
  keyserver ca-rollover           start a CA rollover now (normally automatic, before the CA expires);
      [--switch]                    --switch: move the server certificate to the new CA now, even if some
                                    Unraid servers have not collected it yet (those must pair again)

The passphrase is asked twice on a terminal (docker exec -it), or read from stdin (one line).
"""
import base64
import email.parser
import email.policy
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
import random
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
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
# Your own certificate for the web UI (else it uses SRV_CRT): the full chain and its private key, as fullchain.pem and
# privkey.pem. Uploaded ones are kept in WEB_DIR; WEB_CERT (and WEB_KEY, default privkey.pem beside it) name files kept
# up to date by something else, such as docker-certwarden-pull, and the web UI then only shows them.
WEB_DIR = f"{DATA}/web"
WEB_CRT = os.environ.get("WEB_CERT") or f"{WEB_DIR}/fullchain.pem"
WEB_KEY = os.environ.get("WEB_KEY") or os.path.join(os.path.dirname(WEB_CRT), "privkey.pem")
WEB_EXTERNAL = bool(os.environ.get("WEB_CERT"))
OLD_WEB_PEM = f"{DATA}/web.pem"   # before 2026.12.07: key and chain in one file (migrate_web_pem)
ADMIN = f"{DATA}/admin.json"
CLIENTS, PENDING = f"{DATA}/clients", f"{DATA}/pending"
APPROVAL_MIN, APPROVAL_MAX, APPROVAL_DEFAULT = 1, 2880, 30   # minutes an unanswered approval request waits
APPROVAL_GRANT = 10 * 60          # once approved, the Unraid server has this long to collect its passphrase (once)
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
    return int((ssl.cert_time_to_seconds(ca_end(path)) - time.time()) // 86400)


def ca_end(path=CA_CRT):
    return openssl("x509", "-in", path, "-noout", "-enddate").decode().strip().removeprefix("notAfter=")


def ca_when(path=CA_CRT):
    """When a CA expires, for people: 'December 4, 2046 (in 19 years, 11 months)'."""
    t = ssl.cert_time_to_seconds(ca_end(path))
    d = int((t - time.time()) // 86400)
    date = time.strftime("%B %d, %Y", time.gmtime(t)).replace(" 0", " ")
    return f"{date} ({'expired' if d < 0 else 'in ' + human_days(d)})"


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


# --- per-server history ------------------------------------------------------------------------------------------
# Each Unraid server keeps its own record of what happened to it, beside the container log: requests (passphrase,
# checks, renewals), approval requests with who asked (address) and who decided, settings changes, pairing. One JSON
# line per event in clients/<name>/history.log, written from the same lines the container log gets; those never carry
# a passphrase, key or token. Purged by age and size (Global settings, Server history).
HIST_LOCK = threading.Lock()
HIST_DAYS_DEFAULT, HIST_KB_DEFAULT = 365, 1024
HIST_DAYS_MAX, HIST_KB_MIN, HIST_KB_MAX = 3650, 16, 102400
HIST_SHOW = 1000                  # events shown on its page (Download has all)


def hist_file(name):
    return f"{CLIENTS}/{name}/history.log"


def slog(name, msg):
    """log(), and the same line in name's history."""
    log(msg)
    hist(name, msg)


def hist(name, msg):
    if not name or not os.path.isdir(f"{CLIENTS}/{name}"):
        return
    try:
        with HIST_LOCK:
            f = hist_file(name)
            with open(f, "a") as h:
                h.write(json.dumps({"t": round(time.time(), 3), "msg": msg}) + "\n")
            changed()
            if os.path.getsize(f) > history_keep()[1] * 1024:
                hist_trim(name)
    except OSError as e:
        log(f"history for {name}: could not write ({e})")


def history(name, limit=None):
    """name's events, oldest first: [(time, text)]."""
    out = []
    try:
        with open(hist_file(name)) as h:
            for line in h:
                try:
                    e = json.loads(line)
                    out.append((float(e["t"]), str(e["msg"])))
                except (ValueError, KeyError, TypeError):
                    continue
    except OSError:
        pass
    return out[-limit:] if limit else out


def hist_trim(name):
    """Drop entries older than the age limit, then the oldest until under the size limit (to 3/4 of it, so it isn't
    rewritten on every line). Called under HIST_LOCK."""
    days, kb = history_keep()
    f = hist_file(name)
    try:
        lines = open(f).readlines()
    except OSError:
        return 0
    keep = lines
    if days:
        cut = time.time() - days * 86400
        keep = [l for l in keep if (lambda e: e is None or e >= cut)(hist_time(l))]
    total, limit = sum(len(l.encode()) for l in keep), kb * 1024
    if total > limit:
        target, i = limit * 3 // 4, 0
        while i < len(keep) and total > target:
            total -= len(keep[i].encode())
            i += 1
        keep = keep[i:]
    if len(keep) != len(lines):
        write_private(f, "".join(keep))
    return len(lines) - len(keep)


def hist_time(line):
    try:
        return float(json.loads(line)["t"])
    except (ValueError, KeyError, TypeError):
        return None


def history_purge():
    """Every server's history to the limits (daily, and when the limits change)."""
    n = 0
    with HIST_LOCK:
        for name in client_names():
            n += hist_trim(name)
    if n:
        log(f"server history: purged {n} old entr{'y' if n == 1 else 'ies'}")
    return n


def history_keep():
    """(days, KB): how long, and how much per server, history is kept. Days 0: no age limit."""
    st = load_settings()
    try:
        days = int(st.get("history_days", HIST_DAYS_DEFAULT))
        kb = int(st.get("history_kb", HIST_KB_DEFAULT))
    except (TypeError, ValueError):
        return HIST_DAYS_DEFAULT, HIST_KB_DEFAULT
    return days, kb


def set_history_keep(days, kb):
    try:
        d, k = int(str(days).strip()), int(str(kb).strip())
    except ValueError:
        raise Fail("Server history: whole numbers of days and KB")
    if not 0 <= d <= HIST_DAYS_MAX:
        raise Fail(f"Server history: keep 0 (no age limit) to {HIST_DAYS_MAX} days")
    if not HIST_KB_MIN <= k <= HIST_KB_MAX:
        raise Fail(f"Server history: {HIST_KB_MIN} to {HIST_KB_MAX} KB per server")
    st = load_settings()
    st["history_days"], st["history_kb"] = d, k
    write_private(SETTINGS, json.dumps(st))
    log(f"server history: kept {f'{d} days' if d else 'with no age limit'}, at most {k} KB per server")
    history_purge()
    return d, k


def clear_history(name):
    with HIST_LOCK:
        try:
            os.remove(hist_file(name))
        except OSError:
            pass
    hist(name, "history cleared")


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
    changed()

# Key server passphrase (optional): each server's secret.enc (already RSA-encrypted to that server) is sealed again
# as secret.sealed, with keys derived from a passphrase only a person knows (scrypt; AES-256-CBC via openssl enc, the
# key passed through a pipe, then HMAC-SHA256 over the server's name and the ciphertext). vault.json holds only the
# scrypt salt and parameters and a check value. The derived key lives in this process's memory: after a restart the
# key server is locked, and answers every Unraid server "locked" (they keep waiting) until someone unlocks it on the web page.
VAULT = f"{DATA}/vault.json"
VAULT_KEY = {"k": None}           # 64 bytes while unlocked: 32 to encrypt, 32 to authenticate
VAULT_N, VAULT_R, VAULT_P = 2 ** 15, 8, 1   # scrypt: 32 MiB, about 0.1 s
VAULT_MAGIC = b"RKV1"
LOCKED_LOGGED = {}                # server name -> when a request it made while locked was last logged


def vault_on():
    return os.path.exists(VAULT)


def vault_locked():
    return vault_on() and VAULT_KEY["k"] is None


def vault_derive(pw, conf):
    k = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(conf["salt"]), n=conf["n"], r=conf["r"], p=conf["p"],
                       maxmem=128 * 1024 * 1024, dklen=64)
    return k, hmac.new(k[32:], b"remote-keyfile key server passphrase", hashlib.sha256).hexdigest()


def vault_key(pw):
    """The derived key if pw is the key server passphrase, else Fail."""
    try:
        conf = json.load(open(VAULT))
    except (OSError, ValueError):
        raise Fail("no key server passphrase is set")
    k, check = vault_derive(pw, conf)
    if not hmac.compare_digest(check, conf.get("check", "")):
        raise Fail("wrong key server passphrase")
    return k


def check_vault_passphrase(pw):
    if len(pw) < 12:
        raise Fail("the key server passphrase needs 12 or more characters")
    return pw


def seal(name, data, k):
    ct = openssl("enc", "-e", "-aes-256-cbc", "-pbkdf2", "-iter", "1", "-md", "sha256", "-pass", "file:{0}",
                 stdin=data, files=[k[:32].hex().encode() + b"\n"])
    return VAULT_MAGIC + hmac.new(k[32:], name.encode() + b"\0" + ct, hashlib.sha256).digest() + ct


def unseal(name, blob, k):
    tag, ct = blob[len(VAULT_MAGIC):len(VAULT_MAGIC) + 32], blob[len(VAULT_MAGIC) + 32:]
    if not blob.startswith(VAULT_MAGIC) or \
            not hmac.compare_digest(tag, hmac.new(k[32:], name.encode() + b"\0" + ct, hashlib.sha256).digest()):
        raise Fail(f"{name}'s sealed passphrase does not match the key server passphrase")
    return openssl("enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "1", "-md", "sha256", "-pass", "file:{0}",
                   stdin=ct, files=[k[:32].hex().encode() + b"\n"])


def has_secret(name):
    return any(os.path.exists(f"{cdir(name)}/{f}") for f in ("secret.enc", "secret.sealed"))


def load_secret(name):
    """The RSA ciphertext of name's passphrase (OSError: none stored; Fail: the key server is locked)."""
    try:
        return open(f"{cdir(name)}/secret.enc", "rb").read()
    except FileNotFoundError:
        pass
    blob = open(f"{cdir(name)}/secret.sealed", "rb").read()
    if VAULT_KEY["k"] is None:
        raise Fail("the key server is locked")
    return unseal(name, blob, VAULT_KEY["k"])


def store_secret(name, enc, k=None):
    """Keep name's RSA ciphertext: sealed while a key server passphrase is set (k, or the unlocked key)."""
    d = cdir(name)
    if vault_on():
        k = k or VAULT_KEY["k"]
        if k is None:
            raise Fail("the key server is locked: unlock it first (Unraid servers page)")
        write_private(f"{d}/secret.sealed", seal(name, enc, k))
        for f in ("secret.enc", "secret.sealed.new"):
            if os.path.exists(f"{d}/{f}"):
                os.remove(f"{d}/{f}")
    else:
        write_private(f"{d}/secret.enc", enc)
        if os.path.exists(f"{d}/secret.sealed"):
            os.remove(f"{d}/secret.sealed")


def vault_new_conf(pw):
    conf = {"v": 1, "salt": secrets.token_hex(16), "n": VAULT_N, "r": VAULT_R, "p": VAULT_P}
    k, conf["check"] = vault_derive(check_vault_passphrase(pw), conf)
    return k, conf


def vault_finish(k):
    """After a change that stopped half way: secret.sealed.new files sealed with k are kept, others dropped."""
    for name in client_names():
        new = f"{cdir(name)}/secret.sealed.new"
        if os.path.exists(new):
            try:
                unseal(name, open(new, "rb").read(), k)
                os.replace(new, f"{cdir(name)}/secret.sealed")
            except (Fail, OSError):
                os.remove(new)


def vault_unlock(pw, by):
    k = vault_key(pw)
    with LOCK:
        VAULT_KEY["k"] = k
        LOCKED_LOGGED.clear()
        vault_finish(k)
        bad = []
        for name in client_names():
            try:
                if has_secret(name):
                    load_secret(name)
            except (Fail, OSError):
                bad.append(name)
    log(f"UNLOCKED: the key server answers Unraid servers again ({by})"
        + (f"; these servers' passphrases could not be opened: {', '.join(bad)}" if bad else ""))
    changed()
    return bad


def vault_lock(by):
    VAULT_KEY["k"] = None
    log(f"LOCKED: the key server answers Unraid servers only once it is unlocked again ({by})")
    changed()


def vault_enable(pw, by):
    if vault_on():
        raise Fail("a key server passphrase is already set: change it instead")
    k, conf = vault_new_conf(pw)
    with LOCK:
        write_private(VAULT, json.dumps(conf))
        VAULT_KEY["k"] = k
        for name in client_names():
            try:
                enc = open(f"{cdir(name)}/secret.enc", "rb").read()
            except OSError:
                continue
            store_secret(name, enc, k)
    log(f"key server passphrase set: every server's passphrase is sealed with it; after a restart the key server "
        f"stays locked until it is unlocked ({by})")


def vault_change(old, new, by):
    k_old = vault_key(old)
    k, conf = vault_new_conf(new)
    with LOCK:
        names = [n for n in client_names() if os.path.exists(f"{cdir(n)}/secret.sealed")]
        for name in names:   # 1: new copies; 2: the new passphrase; 3: the copies in place (vault_finish if cut short)
            write_private(f"{cdir(name)}/secret.sealed.new", seal(name, unseal(name, open(f"{cdir(name)}/secret.sealed", "rb").read(), k_old), k))
        write_private(VAULT, json.dumps(conf))
        VAULT_KEY["k"] = k
        vault_finish(k)
    log(f"key server passphrase changed ({by})")


def vault_disable(pw, by):
    k = vault_key(pw)
    with LOCK:
        for name in client_names():
            try:
                blob = open(f"{cdir(name)}/secret.sealed", "rb").read()
            except OSError:
                continue
            write_private(f"{cdir(name)}/secret.enc", unseal(name, blob, k))
            os.remove(f"{cdir(name)}/secret.sealed")
        os.remove(VAULT)
        VAULT_KEY["k"] = None
    log(f"key server passphrase removed: passphrases are no longer sealed, and a restart no longer locks it ({by})")


# Live page: open pages hold GET /events (Server-Sent Events) and are told which servers changed. A change in this
# process wakes them at once (changed()); the command line is another process, so state_marks() also compares
# file times every LIVE_CHECK seconds.
LIVE = threading.Condition()
LIVE_CHECK, LIVE_PING = 2, 20
LIVE_FILES = ("meta.json", "approval.json", "renew-approval.json", "last_seen", "history.log", "chat.json")


def changed():
    with LIVE:
        LIVE.notify_all()


def state_marks():
    """{server name: a fingerprint of its state files, "*": the server list, pickups and settings}."""
    def mt(p):
        try:
            return os.stat(p).st_mtime_ns
        except OSError:
            return 0
    marks = {}
    try:
        names = sorted(n for n in os.listdir(CLIENTS) if os.path.isdir(f"{CLIENTS}/{n}"))
    except OSError:
        names = []
    for n in names:
        marks[n] = tuple(mt(f"{CLIENTS}/{n}/{f}") for f in LIVE_FILES) + (bool(pause_of(meta(n))),)   # a pause running out changes no file
    try:
        pend = tuple(sorted(os.listdir(PENDING)))
    except OSError:
        pend = ()
    marks["*"] = (tuple(names), pend, mt(SETTINGS))
    return marks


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


def check_approval_minutes(v):
    try:
        n = int(str(v).strip().lower().removesuffix("m").strip())
    except ValueError:
        raise Fail(f"Approval wait: a whole number of minutes, {APPROVAL_MIN} to {APPROVAL_MAX}")
    if not APPROVAL_MIN <= n <= APPROVAL_MAX:
        raise Fail(f"Approval wait: {APPROVAL_MIN} to {APPROVAL_MAX} minutes")
    return n


WAIT_DEFAULT = {"unlock": APPROVAL_DEFAULT, "renew": 240}   # minutes; renewals have days left, so they can wait longer
WAIT_SETTING = {"unlock": "approval_minutes", "renew": "renew_approval_minutes"}


def approval_minutes(name=None, kind="unlock"):
    """How long an approval request of this kind waits: the server's own setting, else the key server's (Global
    settings), else APPROVAL_MINUTES (unlock), else 30 (unlock) / 240 (renewal). The plugin is told in each reply."""
    if name:
        v = ((meta(name) or {}).get("waits") or {}).get(kind)
        if v:
            try:
                return check_approval_minutes(v)
            except Fail:
                pass
    for v in (load_settings().get(WAIT_SETTING[kind]), os.environ.get("APPROVAL_MINUTES") if kind == "unlock" else None):
        if v:
            try:
                return check_approval_minutes(v)
            except Fail as e:
                log(f"{e}; using {WAIT_DEFAULT[kind]}")
    return WAIT_DEFAULT[kind]


def set_approval_minutes(v, kind="unlock"):
    n = check_approval_minutes(v)
    st = load_settings()
    st[WAIT_SETTING[kind]] = n
    write_private(SETTINGS, json.dumps(st))
    log(f"{KIND_WORD[kind]} requests now wait {n} min by default (new requests; a waiting one keeps its time)")
    return n


# Pause, per Unraid server: the API answers that server's requests (passphrase, check, renewal) with 503 "paused: ..."
# and X-Remote-Keyfile-Paused, so its plugin stops asking for that boot or Fetch instead of retrying. Other servers
# and the web UI are unaffected. Kept in its meta.json as "pause": {"until": epoch, or 0 for until resumed, "since",
# "by"}, so it survives a restart; a timed pause ends on its own at "until".
PAUSE_CHOICES = ((5, "5 minutes"), (10, "10 minutes"), (30, "30 minutes"), (60, "1 hour"), (720, "12 hours"))
PAUSE_UNITS = {"m": 1, "min": 1, "minutes": 1, "h": 60, "hours": 60, "d": 1440, "days": 1440}
PAUSE_MAX = 365 * 1440            # minutes: a longer custom pause is refused (use until resumed)


def pause_of(m):
    """None while it is answered, else its pause ({"until": epoch or 0, "since", "by"})."""
    p = (m or {}).get("pause")
    if not isinstance(p, dict) or not isinstance(p.get("until"), (int, float)):
        return None
    return p if not p["until"] or p["until"] > time.time() else None


def check_pause(v):
    """Minutes from "30", "30m", "2h", "1d" (0: until resumed, also "indefinitely" or "forever")."""
    s = str(v).strip().lower().replace(" ", "")
    if s in ("0", "indefinitely", "indefinite", "forever", "until-resumed"):
        return 0
    m = re.fullmatch(r"(\d{1,6})([a-z]*)", s)
    if not m or (m.group(2) and m.group(2) not in PAUSE_UNITS):
        raise Fail("pause: a number of minutes, or with h or d (90m, 2h, 1d), or indefinitely")
    n = int(m.group(1)) * PAUSE_UNITS.get(m.group(2), 1)
    if not 1 <= n <= PAUSE_MAX:
        raise Fail(f"pause: 1 minute to {PAUSE_MAX // 1440} days, or indefinitely")
    return n


def fmt_left(sec):
    sec = max(0, int(sec))
    if sec < 60:
        return "less than a minute"
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    return " ".join(f"{n} {u}{'s' if n != 1 else ''}" for n, u in ((d, "day"), (h, "hour"), (m, "minute")) if n
                    and not (d and u == "minute"))


def pause_text(p):
    return "until resumed" if not p["until"] else f"until {stamp(p['until'])} ({fmt_left(p['until'] - time.time())} left)"


def set_pause(name, minutes, by):
    """Pause name for that many minutes (0: until resumed), or resume it (None). Returns its pause, or None."""
    with LOCK:
        m = need_meta(name)
        was = pause_of(m)
        if minutes is None:
            m.pop("pause", None)
        else:
            minutes = check_pause(minutes)
            m["pause"] = {"until": time.time() + minutes * 60 if minutes else 0, "since": time.time(), "by": by}
        write_meta(name, m)
    if minutes is None:
        slog(name, f"RESUMED: {name} is answered again ({by})" if was else f"{name} was not paused ({by})")
    else:
        slog(name, f"PAUSED: {name}'s requests are refused {pause_text(m['pause'])} ({by})")
    changed()
    return pause_of(m)


def pause_sweep():
    """Timed pauses that ran out: logged once and removed (they already stopped applying at their end)."""
    for name in client_names():
        with LOCK:
            m = meta(name) or {}
            p = m.get("pause")
            if not (isinstance(p, dict) and p.get("until") and p["until"] <= time.time()):
                continue
            m.pop("pause", None)
            write_meta(name, m)
        slog(name, f"RESUMED: {name}'s pause ended; it is answered again")
        changed()



def set_server_settings(name, unlock_approval, auto_renew, waits=None, where=None):
    """A server's own settings, saved together (its card's Server settings). waits: {kind: minutes, or "" for the
    default}; where: {kind: [places]} (None: unchanged)."""
    waits = {k: (check_approval_minutes(v) if str(v).strip() else None) for k, v in (waits or {}).items()}
    for kind, w in (where or {}).items():
        set_places(name, kind, w)
    with LOCK:
        m = need_meta(name)
        before = (bool(m.get("unlock_approval")), m.get("auto_renew", True), dict(m.get("waits") or {}))
        m["unlock_approval"], m["auto_renew"] = bool(unlock_approval), bool(auto_renew)
        for kind, v in waits.items():
            if v:
                m.setdefault("waits", {})[kind] = v
            else:
                (m.get("waits") or {}).pop(kind, None)
        write_meta(name, m)
        if not unlock_approval:
            try:
                os.remove(f"{cdir(name)}/approval.json")
            except OSError:
                pass
        if auto_renew:
            withdraw_renew_request(name, "renewal set to automatic")
    after = (bool(unlock_approval), bool(auto_renew), dict(m.get("waits") or {}))
    if after != before:
        slog(name, f"settings for {name}: unlock {'after approval' if unlock_approval else 'automatic'}"
             + (f" (waits {approval_minutes(name, 'unlock')} min)" if unlock_approval else "")
             + f", renewal {'after approval' if not auto_renew else 'automatic'}"
             + (f" (waits {approval_minutes(name, 'renew')} min)" if not auto_renew else ""))


def set_server_wait(name, wait, kind="unlock"):
    with LOCK:
        m = need_meta(name)
        if str(wait).strip().lower() in ("", "default"):
            (m.get("waits") or {}).pop(kind, None)
        else:
            m.setdefault("waits", {})[kind] = check_approval_minutes(wait)
        write_meta(name, m)
    slog(name, f"{KIND_WORD[kind]} requests from {name} wait {approval_minutes(name, kind)} min"
         + ("" if (m.get("waits") or {}).get(kind) else " (the default)"))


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
    t = f"CA expires {ca_when()}"
    if os.path.exists(CA_NEXT_CRT):
        miss = ca_missing()
        t += (f"; rollover in progress: the next CA (expires {ca_when(CA_NEXT_CRT)}) is waiting for "
              + (", ".join(miss) if miss else "no one: every server has it, it switches at the next daily check"))
    elif ca_days_left() > roll_start():
        t += f"; a rollover starts on its own {fmt_days(roll_start())} before"
    if os.path.exists(CA_OLD_CRT):
        t += f"; previous CA still accepted for client certificates until {ca_when(CA_OLD_CRT)}"
    return t


def fmt_days(d):
    return f"{d // 365} years" if d >= 730 else f"{d // 30} months" if d >= 60 else f"{d} days"


def human_days(d):
    """729 -> '1 year, 11 months'; 45 -> '1 month, 15 days'; 3 -> '3 days'."""
    pl = lambda n, w: f"{n} {w}{'' if n == 1 else 's'}"
    if d >= 365:
        y, m = d // 365, min((d % 365) // 30, 11)
        return pl(y, "year") + (f", {pl(m, 'month')}" if m else "")
    m, dd = d // 30, d % 30
    return ", ".join(([pl(m, "month")] if m else []) + ([pl(dd, "day")] if dd or not m else []))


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
            slog(name, f"certificate expiry for {name} shortened to the CA's remaining {left} days")
        days = max(1, left)
    return days


def new_serial():
    return secrets.token_hex(16).upper().lstrip("0") or "1"


def sign_pubkey(pub, cn, ext, days, ca=(CA_CRT, CA_KEY)):
    """A new certificate for an existing public key (renewal: the client keeps its key, so the passphrase
    encrypted to it stays valid). Returns (cert_pem, serial)."""
    serial = new_serial()
    crt = openssl("x509", "-new", "-force_pubkey", "{0}", "-subj", "/CN=" + cn, "-CA", ca[0], "-CAkey", ca[1],
                  "-set_serial", "0x" + serial, "-days", str(days), "-sha256", "-extfile", "{1}", files=[pub, ext.encode()])
    return crt, serial


def sign(key, cn, ext, days):
    """Certificate for key (PEM bytes), signed by the CA. Returns (cert_pem, serial)."""
    serial = new_serial()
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


def ensure_server_cert(force=False):
    """(Re)issue the server certificate when missing, expiring soon, or SERVER_NAMES changed, or now (force: keyserver
    server-cert renew). A new key each time; the Unraid servers trust the CA, not this certificate, so nothing changes
    for them. True if renewed."""
    names, san = server_names()
    if not force and server_cert_ok(san):
        return False
    log(f"issuing the server certificate for {san}" + (" (asked for)" if force else ""))
    key = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    crt, _ = sign(key, names[0], "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                  f"extendedKeyUsage=serverAuth\nsubjectAltName={san}\n", SERVER_DAYS)
    write_private(SRV_KEY, key)
    write_private(SRV_CRT, crt)
    return True


PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.S)


def cert_info(pem):
    """What a certificate says, for display: {subject, issuer, names (list), end (text), days (left, int)}."""
    out = openssl("x509", "-in", "{0}", "-noout", "-nameopt", "oneline", "-subject", "-issuer", "-enddate", "-ext",
                  "subjectAltName", files=[pem]).decode(errors="replace")
    get = lambda k: next((l.split("=", 1)[1].strip() for l in out.splitlines() if l.startswith(k + "=")), "")
    san = next((l for l in out.splitlines() if "DNS:" in l or "IP Address:" in l), "")
    end = get("notAfter")
    try:
        days = int((ssl.cert_time_to_seconds(end) - time.time()) // 86400)
    except ValueError:
        days = 0
    short = lambda dn: (re.search(r"\bCN = ([^,]+)", dn) or re.search(r"\bO = ([^,]+)", dn) or [dn, dn])[1].strip()
    return {"subject": short(get("subject")), "issuer": short(get("issuer")), "end": end, "days": days,
            "names": [x.strip().replace("IP Address:", "").replace("DNS:", "") for x in san.split(",") if x.strip()]}


def web_has():
    return os.path.exists(WEB_CRT) and os.path.exists(WEB_KEY)


def migrate_web_pem():
    """An uploaded certificate from before 2026.12.07 (web.pem: key and chain in one file) becomes web/fullchain.pem
    and web/privkey.pem."""
    if not os.path.exists(OLD_WEB_PEM):
        return
    with open(OLD_WEB_PEM, "rb") as f:
        blocks = [(m.group(1), m.group(0) + b"\n") for m in PEM_RE.finditer(f.read())]
    certs = [b for t, b in blocks if t == b"CERTIFICATE"]
    keys = [b for t, b in blocks if t.endswith(b"PRIVATE KEY")]
    if certs and len(keys) == 1 and not os.path.exists(f"{WEB_DIR}/fullchain.pem"):
        os.makedirs(WEB_DIR, mode=0o700, exist_ok=True)
        write_private(f"{WEB_DIR}/privkey.pem", keys[0])
        write_private(f"{WEB_DIR}/fullchain.pem", b"".join(certs), 0o644)
        log(f"web UI certificate: moved {OLD_WEB_PEM} to {WEB_DIR}/fullchain.pem and privkey.pem")
    os.remove(OLD_WEB_PEM)


def web_cert():
    """(own, info): whether the web UI uses your own certificate, and what the one it serves says."""
    own = web_has()
    with open(WEB_CRT if own else SRV_CRT, "rb") as f:
        pem = f.read()
    return own, cert_info(next(m.group(0) for m in PEM_RE.finditer(pem) if m.group(1) == b"CERTIFICATE"))


def name_covered(host, names):
    """Does a certificate naming names (DNS names, wildcards, IPs) cover host?"""
    host = host.strip("[]").rstrip(".").lower()
    for n in (x.lower() for x in names):
        if n == host or (n.startswith("*.") and "." in host and host.split(".", 1)[1] == n[2:]):
            return True
    return False


def set_web_cert(pem, who, key_pem=None):
    """Use your own certificate for the web UI: PEM with the certificate, any intermediates, and its private key
    (unencrypted), in any order; or (web UI) the certificate file in pem and the key file in key_pem. Checked (key
    matches, not expired, loads) before it replaces anything. Returns its info."""
    if WEB_EXTERNAL:
        raise Fail(f"the web UI certificate comes from WEB_CERT ({WEB_CRT}), kept up to date outside the key server: "
                   "change it there, or unset WEB_CERT")
    pem = pem.encode() if isinstance(pem, str) else pem
    if key_pem is not None:   # two files: say which one is wrong
        if not pem.strip() or not key_pem.strip():
            raise Fail("choose both files: the certificate and its private key")
        if b"-----BEGIN CERTIFICATE-----" not in pem:
            raise Fail("the certificate file holds no certificate (PEM, starting -----BEGIN CERTIFICATE-----)"
                       + ("; it looks like the private key: choose it under Private key" if b"PRIVATE KEY-----" in pem else ""))
        if b"PRIVATE KEY-----" not in key_pem:
            raise Fail("the private key file holds no private key (PEM, starting -----BEGIN PRIVATE KEY-----)"
                       + ("; it looks like a certificate: choose it under Certificate" if b"CERTIFICATE-----" in key_pem else ""))
        pem = pem.rstrip() + b"\n" + key_pem
    blocks = [(m.group(1).decode(), m.group(0) + b"\n") for m in PEM_RE.finditer(pem.replace(b"\r\n", b"\n"))]
    certs = [b for t, b in blocks if t == "CERTIFICATE"]
    keys = [(t, b) for t, b in blocks if t.endswith("PRIVATE KEY")]
    if not certs:
        raise Fail("no certificate found: give the PEM text, starting -----BEGIN CERTIFICATE-----")
    if len(keys) != 1:
        raise Fail(f"no private key: this has {len(certs)} certificate{'s' if len(certs) != 1 else ''} but not the key "
                   "that goes with them. Add it too (Let's Encrypt: privkey.pem, beside fullchain.pem)" if not keys else "more than one private key: give only the certificate's own")
    if keys[0][0] == "ENCRYPTED PRIVATE KEY" or b"ENCRYPTED" in keys[0][1]:
        raise Fail("the private key is protected by a passphrase: remove it first (openssl pkey -in key.pem -out plain.pem)")
    key = keys[0][1]
    try:
        same = (openssl("x509", "-in", "{0}", "-noout", "-pubkey", files=[certs[0]])
                == openssl("pkey", "-in", "{0}", "-pubout", files=[key]))
    except Fail as e:
        raise Fail(f"could not read the certificate or key ({e})")
    if not same:
        raise Fail("the private key doesn't belong to the certificate (the first certificate given must be the server's own)")
    info = cert_info(certs[0])
    if info["days"] < 0 or subprocess.run(["openssl", "x509", "-noout", "-checkend", "0"], input=certs[0],
                                          capture_output=True).returncode:
        raise Fail(f"the certificate has expired ({info['end']})")
    os.makedirs(WEB_DIR, mode=0o700, exist_ok=True)
    tk, tc = WEB_KEY + ".new", WEB_CRT + ".new"
    write_private(tk, key)
    write_private(tc, b"".join(certs), 0o644)
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(tc, tk)
    except (ssl.SSLError, OSError) as e:
        for t in (tk, tc):
            os.remove(t)
        raise Fail(f"the certificate and key don't load ({e})")
    os.replace(tk, WEB_KEY)   # between the two, the TLS refresh finds them mismatched and keeps serving the old pair
    os.replace(tc, WEB_CRT)
    changed()
    log(f"web UI certificate: now your own, for {', '.join(info['names']) or info['subject']}, issued by "
        f"{info['issuer']}, expires {info['end']} ({who})")
    return info


def clear_web_cert(who):
    """Back to the key server's own certificate for the web UI. False if it already used it."""
    if WEB_EXTERNAL:
        raise Fail(f"the web UI certificate comes from WEB_CERT ({WEB_CRT}): unset WEB_CERT to use the key server's own")
    if not (os.path.exists(WEB_CRT) or os.path.exists(WEB_KEY)):
        return False
    for p in (WEB_CRT, WEB_KEY):   # the certificate first: without it the key alone is never used
        if os.path.exists(p):
            os.remove(p)
    changed()
    log(f"web UI certificate: back to the key server's own ({who})")
    return True


def cert_line(info):
    """One line about a certificate, for the command line and the log."""
    left = "expired" if info["days"] < 0 else f"in {info['days']} days"
    return (f"{info['subject']}, issued by {info['issuer']}; names {', '.join(info['names']) or '(none)'}; "
            f"expires {info['end']} ({left})")


# --- clients ----------------------------------------------------------------------------------------------------
def cdir(name):
    return f"{CLIENTS}/{name}"


def client_names():
    return sorted(n for n in os.listdir(CLIENTS) if os.path.isfile(f"{cdir(n)}/meta.json"))


def meta(name):
    try:
        m = json.load(open(f"{cdir(name)}/meta.json"))
    except (OSError, ValueError):
        return None
    if migrate_meta(m):   # older settings, converted once
        write_meta(name, m)
    return m


def need_meta(name):
    """name's meta.json, or Fail if there is no such server."""
    m = meta(name)
    if not m:
        raise Fail(f"no server named {name}")
    return m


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


ALLOW_MIN, ALLOW_MAX, ALLOW_DEFAULT = 1, 30, 7   # days a plugin has to collect a renewal once allowed or approved
ALLOW_CHOICES = (1, 3, 7, 14, 30)


def renew_allow_days():
    try:
        n = int(load_settings().get("renew_allow_days", ALLOW_DEFAULT))
    except (TypeError, ValueError):
        return ALLOW_DEFAULT
    return n if ALLOW_MIN <= n <= ALLOW_MAX else ALLOW_DEFAULT


def check_allow_days(v):
    try:
        n = int(str(v).strip().removesuffix("d"))
    except ValueError:
        raise Fail(f"Allowed for: a whole number of days, {ALLOW_MIN} to {ALLOW_MAX}")
    if not ALLOW_MIN <= n <= ALLOW_MAX:
        raise Fail(f"Allowed for: {ALLOW_MIN} to {ALLOW_MAX} days")
    return n


def set_renew_allow_days(v):
    n = check_allow_days(v)
    st = load_settings()
    if st.get("renew_allow_days") != n:
        st["renew_allow_days"] = n
        write_private(SETTINGS, json.dumps(st))
        log(f"a renewal, once allowed or approved, can now be collected within {n} day{'s' if n != 1 else ''} by default")
    return n


def request_renewal(name, expires=None, by="Renew", approved=False, allow=None):
    """Allow name's plugin to collect a new certificate for its key within allow days (None: the default,
    renew_allow_days()). expires None: as long as its
    current certificate. When its renewals need approval, Renew (approved False) only makes it due: its plugin's
    request still waits for Approve. approved: its renewal request was approved (keeps the length Renew chose).
    Returns the certificate's days."""
    with LOCK:
        m = need_meta(name)
        if approved and renewal_waiting(m):   # approving what Renew allowed: keep its length, and its time to collect
            m["renew"].pop("approval", None)
            m["renew"]["until"] = max(m["renew"]["until"], time.time() + m["renew"].get("allow", renew_allow_days()) * 86400)
        else:
            allow = check_allow_days(allow) if allow else renew_allow_days()
            expires = expires or f"{lifetime(m)}d"
            m["renew"] = {"days": cert_days(name, expires, client_ca(m)[0]), "asked": expiry_days(expires),
                          "until": time.time() + allow * 86400, "allow": allow}
            if not approved and not m.get("auto_renew", True):
                m["renew"]["approval"] = True
        write_meta(name, m)
    if renewal_pending(m):
        slog(name, f"renewal of {name}'s certificate allowed after approval ({m['renew']['days']} days, {by}): its plugin "
                   "asks at its next daily check, and the request waits for Approve")
    else:
        slog(name, f"renewal of {name}'s certificate allowed ({m['renew']['days']} days); its plugin can collect it until "
                   f"{stamp(m['renew']['until'])}")
    return m["renew"]["days"]


def renewal_pending(m):
    """Renew was pressed, but its renewals need approval: due, and its request waits for Approve."""
    return renewal_waiting(m) and bool(m["renew"].get("approval")) and not m.get("auto_renew", True)


def renewal_open(m):
    """A renewal its plugin may collect now (Renew, or an approved request), until renew["until"]."""
    return renewal_waiting(m) and not renewal_pending(m)


def withdraw_renew_request(name, why):
    """A waiting renewal request is no longer needed (renewal set to automatic). Called under LOCK."""
    r = approval(name, "renew")
    if r and r.get("state") == "waiting":
        r.update(state="cancelled", by=why, ended=time.time())
        write_approval(name, r)
        slog(name, f"approval: {name}'s renewal request {req_label(r)} withdrawn ({why})")


def cancel_renewal(name):
    with LOCK:
        m = need_meta(name)
        if m.pop("renew", None):
            write_meta(name, m)
            slog(name, f"renewal of {name}'s certificate cancelled")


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
    return bool(m) and m.get("auto_renew", True) and in_window(m)


def in_window(m):
    """In its last days (renewal due), or marked as expiring on the key server (Mark as expiring)."""
    return bool(m) and (days_left(m) <= renew_window(m) or bool(m.get("force_due")))


def set_force_due(name, on):
    """Mark name as expiring: treated as in its last days (it renews, or asks for approval) until it renews."""
    with LOCK:
        m = need_meta(name)
        if on:
            m["force_due"] = time.time()
        else:
            m.pop("force_due", None)
        write_meta(name, m)
    slog(name, f"{name} {'marked as expiring: it renews (or asks for approval) at its next check' if on else 'no longer marked as expiring'}")


def approval_due(m):
    """In its last days, but its renewals need approval (and none was given yet): asking starts a request."""
    return bool(m) and not m.get("auto_renew", True) and (in_window(m) or renewal_pending(m)) and not renewal_open(m)


def set_auto_renew(name, on):
    with LOCK:
        m = need_meta(name)
        m["auto_renew"] = bool(on)
        write_meta(name, m)
        if on:
            withdraw_renew_request(name, "renewal set to automatic")
    slog(name, f"automatic renewal for {name} turned {'on' if on else 'off (each renewal needs approval)'}")


# --- unlock approval -----------------------------------------------------------------------------------------
# A server set to need approval gets its passphrase only after someone approves that request. One request per
# server, in clients/<name>/approval.json: waiting -> approved (one fetch within APPROVAL_GRANT) or denied, or
# expired after approval_minutes() (Settings), which each reply tells the plugin so it waits as long. Every way of approving goes through decide_approval(): the web UI and the command
# line today; a chat bot (Discord) or a one-time password check later, as more callers of the same function.
# APPROVAL_HOOKS are told about each new request (where a notifier would announce it); they must not block.
APPROVAL_HOOKS = []


def set_unlock_approval(name, on):
    with LOCK:
        m = need_meta(name)
        m["unlock_approval"] = bool(on)
        write_meta(name, m)
        if not on:
            try:
                os.remove(f"{cdir(name)}/approval.json")
            except OSError:
                pass
    slog(name, f"unlock approval for {name} turned {'on: each passphrase request waits for approval' if on else 'off'}")


KINDS = ("unlock", "renew")   # what a request asks for: the passphrase, or a renewed certificate
KIND_WORD = {"unlock": "passphrase", "renew": "renewal"}   # in sentences: "passphrase requests", "renewal requests"
KIND_TITLE = {"unlock": "Unlock", "renew": "Renewal"}      # its section on the page


def approval_file(name, kind="unlock"):
    return f"{cdir(name)}/{'renew-approval' if kind == 'renew' else 'approval'}.json"


def approval(name, kind="unlock"):
    """name's current approval request of that kind, with an expired waiting one marked expired; None if none."""
    try:
        r = json.load(open(approval_file(name, kind)))
    except (OSError, ValueError):
        return None
    r.setdefault("kind", kind)
    if r.get("state") == "waiting" and time.time() >= r.get("expires", 0):
        r["state"] = "expired"
    return r


def approval_by_id(name, rid):
    """name's request with that id, whichever kind; None if neither is it."""
    return next((r for r in (approval(name, k) for k in KINDS) if r and r.get("id") == rid), None)


def write_approval(name, r):
    write_private(approval_file(name, r.get("kind", "unlock")), json.dumps(r))


def approvals_waiting():
    return [r for r in (approval(n, k) for n in client_names() for k in KINDS) if r and r.get("state") == "waiting"]


def what_asked(r):
    """What a request asks for, in a sentence's words."""
    return "a renewed certificate" if r.get("kind") == "renew" else "its array passphrase"


def approved_text(r, who):
    """What an approval lets the server do (Discord, the command line)."""
    if r.get("kind") == "renew":
        days = max(1, round((r.get("grant_until", time.time()) - time.time()) / 86400))
        return f"Approved by {who}: {r['name']} collects its renewed certificate at its next try (within {days} day{'s' if days != 1 else ''})."
    return f"Approved by {who}: {r['name']} can fetch its passphrase once, within {APPROVAL_GRANT // 60} minutes."


def new_request(name, ip, kind, rid="", extra=None):
    """Write a new waiting request and tell APPROVAL_HOOKS. Called under LOCK."""
    now, mins = time.time(), approval_minutes(name, kind)
    new = {"id": secrets.token_hex(8), "kind": kind, "rid": rid, "name": name, "ip": ip, "created": now,
           "expires": now + mins * 60, "minutes": mins, "state": "waiting", **(extra or {})}
    write_approval(name, new)
    slog(name, f"approval needed: client={name} from {ip} asks for {what_asked(new)} (request {req_label(new)}, expires in {mins} min)")
    for hook in APPROVAL_HOOKS:
        try:
            hook(dict(new))
        except Exception as e:   # a notifier must never break serving
            log(f"approval hook failed: {e}")
    return new


def waiting_reply(r):
    return json.dumps({"approval": "waiting", "expires_in": max(1, int(r["expires"] - time.time())),
                       "request": req_label(r), "since": stamp(r["created"])}) + "\n"


def req_label(r):
    """The short name of a request, shown on both sides: from the plugin's request id (its first 8 hex digits), or
    for older plugins that send none, from the key server's own id."""
    h = r.get("rid", "") if re.fullmatch(r"[0-9a-f]{16,64}", r.get("rid", "")) else r.get("id", "")
    return f"{h[:4]}-{h[4:8]}"


def stamp(t):
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(t))


def passphrase_gate(name, ip, rid=""):
    """For a server that needs approval: ('serve', None) once approved, else (HTTP status, text) to answer with.
    rid identifies one fetch: the plugin sends a random one (X-Remote-Keyfile-Request) and keeps it while it polls;
    older plugins send none, and their address stands in. Each fetch is its own request: a new rid declines the open
    one, waiting or approved, and its requester is told so at its next poll. Called under LOCK."""
    rid = rid if re.fullmatch(r"[0-9a-f]{16,64}", rid or "") else f"ip:{ip}"
    sweep_one(name)   # one that ran out is logged as such before it is answered
    now, r = time.time(), approval(name)
    if r and rid in r.get("declined", []):
        slog(name, f"approval: told client={name} at {ip} that its request was declined (replaced by request {req_label(r)})")
        return 403, f"declined on the key server: a newer request for this server (request {req_label(r)}) replaced this one\n"
    st = r.get("state") if r else None
    if r and r.get("rid", f"ip:{r.get('ip')}") == rid:
        if st == "approved" and now < r.get("grant_until", 0):
            if ip != r.get("ip"):   # approved for the address shown on the Approve card, nobody else
                slog(name, f"REFUSED client={name} from {ip}: its approval was for {r.get('ip')}")
                return 403, f"denied on the key server: approved for another address, not {ip}\n"
            r.update(state="used", used=now)
            write_approval(name, r)
            slog(name, f"approval: client={name} collected its passphrase (request {req_label(r)})")
            return "serve", f"{req_label(r)}; approved {stamp(r.get('decided', now))} ({r.get('by', 'web UI')})"
        if st == "waiting":
            return 202, waiting_reply(r)
        if st in ("denied", "expired", "lapsed") and not r.get("told"):   # say it once; asking again starts a new request
            r["told"] = now
            write_approval(name, r)
            slog(name, f"approval: told client={name} at {ip} that request {req_label(r)} was {st}")
            if st == "lapsed":
                return 410, f"the approval for request {req_label(r)} ran out on the key server before it was collected\n"
            if st == "denied":
                return 403, f"denied on the key server (request {req_label(r)}, {r.get('by', 'web UI')}): the passphrase was not sent\n"
            return 410, f"the approval request expired on the key server (request {req_label(r)}): nobody approved it in time\n"
    extra = {"id": secrets.token_hex(8), "declined": (r or {}).get("declined", [])[-9:]}
    live = st == "waiting" or (st == "approved" and now < r.get("grant_until", 0))
    if live:   # the open request is declined: only the newest one can be approved
        extra["declined"].append(r.get("rid", f"ip:{r.get('ip')}"))
        extra["replaced"] = {"ip": r.get("ip"), "created": r.get("created"), "state": st}
        slog(name, f"approval: client={name}'s {st} request {req_label(r)} from {r.get('ip')} declined: replaced by a new request "
            f"{req_label({'rid': rid, 'id': extra['id']})} from {ip}")
    return 202, waiting_reply(new_request(name, ip, "unlock", rid, extra))


def renew_gate(name, ip):
    """For a server whose renewals need approval, once it is due: (HTTP status, text) while its request waits, was
    denied or ran out; None once approved (the renewal is then open, as after Renew). The plugin asks again every few
    seconds while it waits. One request per server: its certificate already proves who asks, so no request id.
    Called under LOCK."""
    sweep_one(name)
    r = approval(name, "renew")
    st = r.get("state") if r else None
    if st == "waiting":
        return 202, waiting_reply(r)
    if st in ("denied", "expired") and not r.get("told"):   # say it once; asking again (the next day) starts a new request
        r["told"] = time.time()
        write_approval(name, r)
        slog(name, f"approval: told client={name} at {ip} that its renewal request {req_label(r)} was {st}")
        if st == "denied":
            return 403, f"renewal denied on the key server (request {req_label(r)}, {r.get('by', 'web UI')})\n"
        return 410, f"the renewal request expired on the key server (request {req_label(r)}): nobody approved it in time\n"
    return 202, waiting_reply(new_request(name, ip, "renew"))


def sweep_approvals():
    """Log requests as they run out, when it happens (not only when someone next looks): a waiting request nobody
    approved in time, and an approval its server didn't collect in time. Runs every 30 s while serving."""
    with LOCK:
        for name in client_names():
            sweep_one(name)


def sweep_one(name):
    """sweep_approvals for one server. Called under LOCK (also by passphrase_gate, before it looks)."""
    now = time.time()
    for kind in KINDS:
        try:
            r = json.load(open(approval_file(name, kind)))
        except (OSError, ValueError):
            continue
        r.setdefault("kind", kind)
        if r.get("state") == "waiting" and now >= r.get("expires", 0):
            r.update(state="expired", ended=now)
            write_approval(name, r)
            slog(name, f"approval: client={name}'s {'renewal ' if kind == 'renew' else ''}request {req_label(r)} from {r.get('ip')} expired: "
                f"nobody approved it within {r.get('minutes') or int((r['expires'] - r['created']) / 60 + .5)} min")
        elif kind == "unlock":
            sweep_grant(name, r, now)


def sweep_grant(name, r, now):
    """An approved passphrase request its server didn't collect in time."""
    if r.get("state") == "approved" and now >= r.get("grant_until", 0):
        r.update(state="lapsed", ended=now)
        write_approval(name, r)
        if r.get("by") == "automatic":
            return
        slog(name, f"approval: client={name}'s request {req_label(r)} lapsed: approved but not collected within "
            f"{APPROVAL_GRANT // 60} min")


# A small websocket client (standard library only), for Discord's gateway and Slack's Socket Mode.
class WebSocket:
    GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def __init__(self, url, ua=None):
        u = urllib.parse.urlsplit(url)
        sock = socket.create_connection((u.hostname, u.port or (443 if u.scheme == "wss" else 80)), timeout=15)
        if u.scheme == "wss":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname)
        key = base64.b64encode(secrets.token_bytes(16))
        sock.sendall(f"GET {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1\r\nHost: {u.hostname}\r\n"
                     "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                     f"Sec-WebSocket-Key: {key.decode()}\r\nUser-Agent: {ua or UA}\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            c = sock.recv(4096)
            if not c:
                raise OSError("closed during the websocket handshake")
            buf += c
        head, self.buf = buf.split(b"\r\n\r\n", 1)
        want = base64.b64encode(hashlib.sha1(key + self.GUID).digest())
        if b" 101 " not in head.split(b"\r\n")[0] + b" " or want not in head:
            raise OSError("the websocket was refused: " + head.split(b"\r\n")[0].decode(errors="replace"))
        sock.settimeout(None)
        self.sock, self.wlock, self.close_code = sock, threading.Lock(), None

    def _read(self, n):
        while len(self.buf) < n:
            c = self.sock.recv(65536)
            if not c:
                raise OSError("connection closed")
            self.buf += c
        d, self.buf = self.buf[:n], self.buf[n:]
        return d

    def recv(self):
        """The next text message; None once the other side closes (its code in close_code)."""
        msg = b""
        while True:
            b1, b2 = self._read(2)
            op, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            mask = self._read(4) if b2 & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
            if op == 8:
                self.close_code = struct.unpack(">H", data[:2])[0] if len(data) >= 2 else None
                return None
            if op == 9:
                self.send(data, 10)
                continue
            if op == 10:
                continue
            msg += data
            if b1 & 0x80:
                return msg.decode()

    def send(self, data, op=1):
        data = data.encode() if isinstance(data, str) else data
        n, mask = len(data), secrets.token_bytes(4)
        head = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else bytes([0xFE]) + struct.pack(">H", n) if n < 65536
                                      else bytes([0xFF]) + struct.pack(">Q", n))
        with self.wlock:
            self.sock.sendall(head + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(data)))

    def close(self):
        try:
            self.send(struct.pack(">H", 1000), 8)
        except OSError:
            pass
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


# --- chat services: Discord, Slack, Telegram -------------------------------------------------------------------
# A request that needs approval is posted, with Approve and Deny buttons, in each chat service its server ticked
# for that kind of request (places(m, kind)): one bot per service, set under Global settings; per server, a channel
# and who may approve (chat[service], optionally another channel for renewals). A click reaches the key server over
# its own outbound connection (Discord's gateway, Slack's Socket Mode, Telegram's long polling: nothing comes in)
# and decides the request through decide_approval(), like Approve on the web page. When a request ends, however
# it was decided, every message posted for it is updated. Adding a service: one more ChatService subclass in
# SERVICES; the server settings, the posting, the closing and the cleaning are shared.
CHAT_LOCK = threading.Lock()
CHAT_POLL = float(os.environ.get("CHAT_POLL", "3"))   # seconds between closing ended requests' messages (tests: less)
CHAT_CLEAN_EVERY = 60
NOTE_MAX = 60
KEEP_CHOICES = (("0", "Never"), ("1", "1 minute"), ("60", "1 hour"), ("1440", "1 day"),
                ("10080", "7 days"), ("43200", "30 days"))   # minutes; any other number is a custom time
KEEP_MAX = 525600   # a year
UA = "RemoteKeyfile (https://github.com/maxandcheeses/unraid-remote-keyfile, 1)"
DISCORD_UA = "DiscordBot (https://github.com/maxandcheeses/unraid-remote-keyfile, 1)"


def http_json(label, method, url, body=None, headers=None, timeout=10, why=None):
    """One HTTPS call returning decoded JSON. Raises Fail with a readable reason, never the token or the URL."""
    data = json.dumps(body).encode() if body is not None else None
    for attempt in (1, 2):
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"User-Agent": UA, "Content-Type": "application/json; charset=utf-8", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            try:
                j = json.loads(e.read() or b"{}")
            except ValueError:
                j = {}
            if e.code == 429 and attempt == 1:
                time.sleep(min(float(j.get("retry_after") or (j.get("parameters") or {}).get("retry_after") or 1), 5))
                continue
            raise Fail(f"{label}: HTTP {e.code}: {(why or {}).get(e.code) or j.get('message') or j.get('description') or j.get('error') or ''}")
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise Fail(f"{label}: can't reach {urllib.parse.urlsplit(url).hostname}: {getattr(e, 'reason', e)} "
                       "(the key server needs outbound HTTPS)")
    raise Fail(f"{label}: rate limited")


class ChatService:
    key = label = ""
    user_re = target_re = r".+"
    user_hint = target_hint = ""
    picker = True   # can list who could approve
    dm_hint = ""

    def __init__(self):
        self.state = {}        # status ("ok"|"err", why), name: the listener's connection
        self.running = None    # the token the listener thread serves

    # credentials (Global settings)
    def token(self):
        return load_settings().get(f"{self.key}_token") or os.environ.get(f"{self.key.upper()}_TOKEN", "")

    def configured(self):
        return bool(self.token())

    def bot_name(self):
        return self.state.get("name") or load_settings().get(f"{self.key}_bot") or "the bot"

    def status(self):
        if not self.configured():
            return '<span class="mute">not set up</span>'
        st, name = self.state.get("status"), esc(self.bot_name())
        if not st:
            return f'<b>{name}</b>, connecting&hellip;'
        if st[0] == "ok":
            return f'<b>{name}</b>, <span class="ok">connected</span>'
        return f'<b>{name}</b>, <span class="bad">not connected: {esc(st[1])}</span>'

    def save(self, fields):
        """Save (or with empty fields remove) the credentials; returns the bot's name, checked with the service."""
        st = load_settings()
        if fields and not any(str(v).strip() for v in fields.values()):
            raise Fail(f"{self.label}: paste the token first")
        if not fields:   # remove
            for k in list(st):
                if k.startswith(self.key + "_"):
                    st.pop(k)
            write_private(SETTINGS, json.dumps(st))
            self.state.clear()
            log(f"{self.label}: bot removed")
            return ""
        clean = self.clean(fields)
        name = self.whoami(clean)
        st = load_settings()
        st.update(clean)
        st[f"{self.key}_bot"] = name
        write_private(SETTINGS, json.dumps(st))
        self.state.clear()
        log(f"{self.label}: bot saved ({name})")
        return name

    def clean(self, fields):
        tok = (fields.get(f"{self.key}_token") or "").strip()
        if not tok or len(tok) < 20 or re.search(r"\s", tok):
            raise Fail(f"{self.label}: that doesn't look like a bot token")
        return {f"{self.key}_token": tok}

    # per server
    def check_target(self, v):
        v = str(v).strip()
        if not re.fullmatch(self.target_re, v):
            raise Fail(f"{self.label} channel: {self.target_hint}")
        return v

    def check_user(self, v):
        v = str(v).strip().strip("<@!>")
        if not re.fullmatch(self.user_re, v):
            raise Fail(f"{self.label} user: {self.user_hint}")
        return v

    # formatting
    def bold(self, s):
        return f"**{s}**"

    def code(self, s):
        return f"`{s}`"

    def plain(self, s):
        return str(s)

    def mention(self, uid):
        return f"<@{uid}>"

    # what each service does: post (returns the message id), finish (buttons off, outcome added), delete, members
    def post(self, target, text, rid=None, users=()):
        raise NotImplementedError

    def finish(self, target, message, text):
        raise NotImplementedError

    def delete(self, target, message):
        raise NotImplementedError

    def members(self, target):
        raise Fail(f"{self.label} can't list who is in a chat: add user IDs")

    def dm_target(self, uid):
        """Where to post a direct message to uid (opened once, then remembered)."""
        dms = self.state.setdefault("dms", {})
        if uid not in dms:
            dms[uid] = self.open_dm(uid)
        return dms[uid]

    def open_dm(self, uid):
        return uid

    def dm_fail(self, uid, e):
        """A direct message to uid failed: a reason that says what to do."""
        return Fail(f"{self.label}: no direct message to {uid}: {str(e).removeprefix(self.label + ': ')}")

    def listen(self, tok):
        """Receive button clicks while tok is the saved token (reconnecting); runs in its own thread."""
        raise NotImplementedError

    def whoami(self, fields):
        raise NotImplementedError


def click_id(rid, yes):
    return f"rk:{'yes' if yes else 'no'}:{rid}"


def parse_click(s):
    """(approve, request id) from a button's id: rk:yes:ID (also the older rk:yes:NAME:ID); None otherwise."""
    m = re.fullmatch(r"rk:(yes|no):(?:[A-Za-z0-9._-]+:)?([0-9a-f]{16})", s or "")
    return (m.group(1) == "yes", m.group(2)) if m else None


# --- Discord ----------------------------------------------------------------------------------------------------
DISCORD_API = os.environ.get("DISCORD_API", "https://discord.com/api/v10").rstrip("/")   # overridden only by tests
DISCORD_GATEWAY = os.environ.get("DISCORD_GATEWAY", "wss://gateway.discord.gg/?v=10&encoding=json")


class Discord(ChatService):
    key, label = "discord", "Discord"
    user_re = target_re = r"\d{15,21}"
    user_hint = target_hint = "the number Discord shows with Copy ID (turn on Developer Mode under Advanced)"
    dm_hint = "each approver gets their own message from the bot, and must share a Discord server with it"

    def call(self, method, path, body=None, tok=None):
        tok = tok or self.token()
        if not tok:
            raise Fail("Discord: no bot token saved (Global settings, Discord)")
        return http_json("Discord", method, DISCORD_API + path, body, {"Authorization": f"Bot {tok}", "User-Agent": DISCORD_UA}, why={
            401: "the bot token was refused (reset it in the Developer Portal and save it again)",
            403: "the bot can't see or post in that channel (it needs View Channel, Send Messages and Read Message History)",
            404: "no such channel (check the channel ID), or the bot isn't in that Discord server"})

    def clean(self, fields):
        tok = (fields.get("discord_token") or "").strip()
        if tok.lower().startswith("bot "):
            tok = tok[4:].strip()
        if len(tok) < 30 or re.search(r"\s", tok):
            raise Fail("Discord: that doesn't look like a bot token (Developer Portal, your application, Bot, Reset Token)")
        return {"discord_token": tok}

    def whoami(self, fields):
        return self.call("GET", "/users/@me", tok=fields["discord_token"]).get("username", "")

    def open_dm(self, uid):
        try:
            return str(self.call("POST", "/users/@me/channels", {"recipient_id": uid}).get("id", ""))
        except Fail as e:
            if "HTTP 400" in str(e) or "HTTP 404" in str(e):
                raise Fail("Discord: no such user (check the user ID)")
            raise

    def dm_fail(self, uid, e):
        if "HTTP 403" in str(e):
            e = ("Discord doesn't let the bot message them (the bot and they must share a Discord server, and they must "
                 "allow direct messages from its members: that server's Privacy Settings)")
        return super().dm_fail(uid, e)

    def bot_id(self):
        if not self.state.get("id"):
            self.state["id"] = self.call("GET", "/users/@me").get("id", "")
        return self.state["id"]

    def post(self, target, text, rid=None, users=()):
        body = {"content": text[:1900], "allowed_mentions": {"parse": [], "users": list(users)[:20]}}
        if rid:
            body["components"] = [{"type": 1, "components": [
                {"type": 2, "style": 3, "label": "Approve", "custom_id": click_id(rid, True)},
                {"type": 2, "style": 4, "label": "Deny", "custom_id": click_id(rid, False)}]}]
        return str(self.call("POST", f"/channels/{target}/messages", body).get("id", ""))

    def finish(self, target, message, text):
        self.call("PATCH", f"/channels/{target}/messages/{message}",
                  {"content": text[:1990], "components": [], "allowed_mentions": {"parse": []}})

    def delete(self, target, message):
        try:
            self.call("DELETE", f"/channels/{target}/messages/{message}")
        except Fail as e:
            if "HTTP 404" not in str(e):
                raise

    def members(self, target):
        """The members of the channel's Discord server (needs Server Members Intent), else recent writers. No
        channel (direct messages): the members of every Discord server the bot is in."""
        guilds = [self.call("GET", f"/channels/{target}").get("guild_id")] if target else [
            g["id"] for g in self.call("GET", "/users/@me/guilds")]
        people, note = {}, ""
        try:
            for guild in guilds[:10]:
                after = "0"
                for _ in range(5):   # up to 5000 members
                    batch = self.call("GET", f"/guilds/{guild}/members?limit=1000&after={after}")
                    for mem in batch:
                        u = mem.get("user") or {}
                        if not u.get("bot"):
                            people.setdefault(u["id"], mem.get("nick") or u.get("global_name") or u.get("username") or u["id"])
                    if len(batch) < 1000:
                        break
                    after = batch[-1]["user"]["id"]
        except Fail as e:
            if "HTTP 403" not in str(e):
                raise
            if not target:   # not an error: the list is optional, and adding by ID works
                return people, ("To list people here, turn on Server Members Intent (Developer Portal, your "
                                "application, Bot); or Add a user ID.")
            note = ("Only people who wrote in this channel recently are listed. For everyone in the server, turn on "
                    "Server Members Intent (Developer Portal, your application, Bot) and load the list again.")
            for msg_ in self.call("GET", f"/channels/{target}/messages?limit=100"):
                u = msg_.get("author") or {}
                if not u.get("bot"):
                    people.setdefault(u["id"], u.get("global_name") or u.get("username") or u["id"])
        return people, note

    def clear_channel(self, target):
        """Delete Now: the bot's own messages in the channel (the last 1000), never an open request's message."""
        me, keep, before, seen, n = self.bot_id(), open_messages(), None, 0, 0
        while seen < 1000:
            msgs = self.call("GET", f"/channels/{target}/messages?limit=100" + (f"&before={before}" if before else ""))
            for m in msgs:
                seen, before = seen + 1, m["id"]
                if (m.get("author") or {}).get("id") == me and ("discord", str(m["id"])) not in keep:
                    self.delete(target, m["id"])
                    n += 1
                    time.sleep(0.3)   # gentle on Discord's rate limit
            if len(msgs) < 100:
                break
        return n

    def listen(self, tok):
        wait, down = 5, None
        while self.token() == tok:
            try:
                self.session(tok)
                wait = 5
            except Exception as e:
                if self.token() != tok:
                    return
                why = str(e) or type(e).__name__
                if "4004" in why:
                    why = "the bot token was refused"
                self.state["status"] = ("err", why)
                if why != down:
                    log(f"Discord: gateway disconnected ({why}); reconnecting")
                    down = why
                if "token was refused" in why:   # not retried until the token changes
                    while self.token() == tok:
                        time.sleep(5)
                    return
                time.sleep(wait)
                wait = min(wait * 2, 300)
                continue
            down = None

    def session(self, tok):
        ws = WebSocket(DISCORD_GATEWAY, DISCORD_UA)
        st = {"seq": None, "acked": True, "alive": True}
        try:
            hello = json.loads(ws.recv() or "{}")
            every = hello.get("d", {}).get("heartbeat_interval", 41250) / 1000

            def beat():
                time.sleep(every * random.random())
                while st["alive"]:
                    if not st["acked"] or self.token() != tok:   # no answer to the last heartbeat, or a new token
                        ws.close()
                        return
                    st["acked"] = False
                    try:
                        ws.send(json.dumps({"op": 1, "d": st["seq"]}))
                    except OSError:
                        return
                    time.sleep(every)

            ws.send(json.dumps({"op": 2, "d": {"token": tok, "intents": 0, "properties": {
                "os": "linux", "browser": "remote-keyfile", "device": "remote-keyfile"}}}))
            threading.Thread(target=beat, daemon=True).start()
            while True:
                raw = ws.recv()
                if raw is None:
                    raise OSError(f"closed by Discord ({ws.close_code})" if ws.close_code else "closed")
                m = json.loads(raw)
                if m.get("s") is not None:
                    st["seq"] = m["s"]
                op, t = m.get("op"), m.get("t")
                if op == 11:
                    st["acked"] = True
                elif op == 1:
                    ws.send(json.dumps({"op": 1, "d": st["seq"]}))
                elif op in (7, 9):
                    raise OSError("Discord asked for a new connection")
                elif op == 0 and t == "READY":
                    u = (m.get("d") or {}).get("user", {})
                    self.state.update(status=("ok", ""), name=u.get("username", "?"), id=u.get("id", ""))
                    log(f"Discord: connected as {self.state['name']}; buttons work")
                elif op == 0 and t == "INTERACTION_CREATE":
                    threading.Thread(target=self.interaction, args=(m.get("d") or {},), daemon=True).start()
        finally:
            st["alive"] = False
            ws.close()

    def interaction(self, d):
        """A click on Approve or Deny. Discord wants an answer within 3 seconds."""
        c = parse_click((d.get("data") or {}).get("custom_id", ""))
        if d.get("type") != 3 or not c:
            return
        user = (d.get("member") or {}).get("user") or d.get("user") or {}
        ok, text, e = chat_click(self, c[1], c[0], user.get("id", ""), user.get("global_name") or user.get("username") or "?",
                                 (d.get("message") or {}).get("id"))

        def answer(body):
            try:
                self.call("POST", f"/interactions/{d.get('id')}/{d.get('token')}/callback", body)
            except Fail as ex:
                log(f"Discord: could not answer a button click: {ex}")
        if not ok:
            return answer({"type": 4, "data": {"content": text, "flags": 64, "allowed_mentions": {"parse": []}}})
        base = (e or {}).get("text") or (d.get("message") or {}).get("content", "")
        answer({"type": 7, "data": {"content": (base + f"\n**{text}**")[:1990], "components": [], "allowed_mentions": {"parse": []}}})


# --- Slack: a bot token (xoxb-) to post, an app-level token (xapp-) for Socket Mode, where the clicks arrive ------
SLACK_API = os.environ.get("SLACK_API", "https://slack.com/api").rstrip("/")


class Slack(ChatService):
    key, label = "slack", "Slack"
    user_re, target_re = r"[UW][A-Z0-9]{6,15}", r"[CGD][A-Z0-9]{6,15}"
    user_hint = "a member ID like U012ABCDEF (their profile, the ⋮ menu, Copy member ID)"
    target_hint = "a channel ID like C012ABCDEF (the channel's name, About, at the bottom)"
    dm_hint = "each approver gets their own message from the app (it needs the im:write scope and its Messages Tab: Global settings, Slack)"

    def call(self, method, body=None, tok=None):
        tok = tok or self.token()
        if not tok:
            raise Fail("Slack: no bot token saved (Global settings, Slack)")
        j = http_json("Slack", "POST", f"{SLACK_API}/{method}", body or {}, {"Authorization": f"Bearer {tok}"})
        if not j.get("ok"):
            err = j.get("error", "?")
            why = {"invalid_auth": "the token was refused", "not_authed": "the token was refused",
                   "channel_not_found": "no such channel, or the bot can't see it (invite it: /invite @your-bot)",
                   "not_in_channel": "the bot isn't in that channel (invite it: /invite @your-bot)",
                   "user_not_found": "no such member (check the member ID)",
                   "cannot_dm_bot": "that member is a bot",
                   "user_disabled": "that member's account is deactivated",
                   "missing_scope": f"the app lacks a permission ({j.get('needed', '')}): add it under OAuth & Permissions and reinstall"}
            raise Fail(f"Slack: {why.get(err, err)}")
        return j

    def clean(self, fields):
        tok, app = (fields.get("slack_token") or "").strip(), (fields.get("slack_app_token") or "").strip()
        if not tok.startswith("xoxb-"):
            raise Fail("Slack: the Bot User OAuth Token starts with xoxb- (OAuth & Permissions)")
        if not app.startswith("xapp-"):
            raise Fail("Slack: the app-level token starts with xapp- (Basic Information, App-Level Tokens, with connections:write)")
        return {"slack_token": tok, "slack_app_token": app}

    def configured(self):
        st = load_settings()
        return bool(st.get("slack_token") and st.get("slack_app_token"))

    def whoami(self, fields):
        me = self.call("auth.test", tok=fields["slack_token"])
        http_json("Slack", "POST", f"{SLACK_API}/apps.connections.open", {}, {"Authorization": f"Bearer {fields['slack_app_token']}"})
        return me.get("user", "")

    def bold(self, s):
        return f"*{s}*"

    def blocks(self, text, rid=None):
        b = [{"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}]
        if rid:
            b.append({"type": "actions", "elements": [
                {"type": "button", "text": {"type": "plain_text", "text": "Approve"}, "style": "primary", "action_id": click_id(rid, True), "value": rid},
                {"type": "button", "text": {"type": "plain_text", "text": "Deny"}, "style": "danger", "action_id": click_id(rid, False), "value": rid}]})
        return b

    def post(self, target, text, rid=None, users=()):
        return self.call("chat.postMessage", {"channel": target, "text": text[:3000], "blocks": self.blocks(text, rid)}).get("ts", "")

    def finish(self, target, message, text):
        self.call("chat.update", {"channel": target, "ts": message, "text": text[:3000], "blocks": self.blocks(text)})

    def delete(self, target, message):
        try:
            self.call("chat.delete", {"channel": target, "ts": message})
        except Fail as e:
            if "message_not_found" not in str(e):
                raise

    def members(self, target):
        """The channel's people; no channel (direct messages): the workspace's."""
        if target:
            ids = self.call("conversations.members", {"channel": target, "limit": 200}).get("members", [])
            users = [self.call("users.info", {"user": uid}).get("user") or {} for uid in ids[:200]]
        else:
            users = self.call("users.list", {"limit": 500}).get("members", [])
        people = {}
        for u in users:
            uid = u.get("id", "")
            if uid and not u.get("is_bot") and not u.get("deleted") and uid != "USLACKBOT":
                people[uid] = (u.get("profile") or {}).get("display_name") or u.get("real_name") or u.get("name") or uid
        return people, ""

    def open_dm(self, uid):
        return self.call("conversations.open", {"users": uid}).get("channel", {}).get("id", "")

    def listen(self, tok):
        wait, down = 5, None
        while self.token() == tok:
            try:
                app = load_settings().get("slack_app_token", "")
                url = http_json("Slack", "POST", f"{SLACK_API}/apps.connections.open", {}, {"Authorization": f"Bearer {app}"})
                if not url.get("ok"):
                    raise Fail(f"Socket Mode refused: {url.get('error', '?')} (turn on Socket Mode; the app-level token needs connections:write)")
                self.session(tok, url["url"])
                wait = 5
                down = None
            except Exception as e:
                if self.token() != tok:
                    return
                why = str(e).removeprefix("Slack: ") or type(e).__name__
                self.state["status"] = ("err", why)
                if why != down:
                    log(f"Slack: Socket Mode disconnected ({why}); reconnecting")
                    down = why
                time.sleep(wait)
                wait = min(wait * 2, 300)

    def session(self, tok, url):
        ws = WebSocket(url, UA)
        try:
            while self.token() == tok:
                raw = ws.recv()
                if raw is None:
                    raise OSError(f"closed by Slack ({ws.close_code})" if ws.close_code else "closed")
                m = json.loads(raw)
                if m.get("envelope_id"):
                    ws.send(json.dumps({"envelope_id": m["envelope_id"]}))   # acknowledge within 3 seconds
                if m.get("type") == "hello":
                    if self.state.get("status") != ("ok", ""):
                        self.state.update(status=("ok", ""))
                        log(f"Slack: connected as {self.bot_name()}; buttons work")
                elif m.get("type") == "disconnect":
                    return   # Slack asks for a new connection
                elif m.get("type") == "interactive" and (m.get("payload") or {}).get("type") == "block_actions":
                    threading.Thread(target=self.interaction, args=(m["payload"],), daemon=True).start()
        finally:
            ws.close()

    def interaction(self, p):
        a = (p.get("actions") or [{}])[0]
        c = parse_click(a.get("action_id", ""))
        if not c:
            return
        u, ch, ts = p.get("user") or {}, (p.get("channel") or {}).get("id", ""), (p.get("message") or (p.get("container") or {})).get("ts", "")
        ok, text, e = chat_click(self, c[1], c[0], u.get("id", ""), u.get("name") or u.get("username") or "?", ts)
        try:
            if not ok:
                self.call("chat.postEphemeral", {"channel": ch, "user": u.get("id", ""), "text": text})
            else:
                self.finish(ch, ts, ((e or {}).get("text", "") + f"\n*{text}*").strip())
        except Fail as ex:
            log(f"Slack: could not answer a button click: {ex}")


# --- Telegram: a bot token; clicks arrive by long polling (getUpdates) ----------------------------------------------
TELEGRAM_API = os.environ.get("TELEGRAM_API", "https://api.telegram.org").rstrip("/")


class Telegram(ChatService):
    key, label = "telegram", "Telegram"
    user_re, target_re = r"\d{3,15}", r"-?\d{3,20}"
    user_hint = "User IDs are numbers (the key server's log shows the ID of anyone who presses a button)"
    target_hint = "a numeric chat ID, like -1001234567890 for a group (see How to set it up)"
    dm_hint = "each approver gets their own message from the bot, after opening it in Telegram and pressing Start once"
    picker = False

    def call(self, method, body=None, tok=None, timeout=10):
        tok = tok or self.token()
        if not tok:
            raise Fail("Telegram: no bot token saved (Global settings, Telegram)")
        j = http_json("Telegram", "POST", f"{TELEGRAM_API}/bot{tok}/{method}", body or {}, timeout=timeout, why={
            401: "the bot token was refused (BotFather, /token)", 404: "the bot token was refused (BotFather, /token)",
            409: "another program reads this bot's updates (a webhook, or a second key server): only one can",
            400: None, 403: "the bot can't post there (add it to the group, or start a chat with it)"})
        if not j.get("ok"):
            raise Fail(f"Telegram: {j.get('description', '?')}")
        return j.get("result")

    def clean(self, fields):
        tok = (fields.get("telegram_token") or "").strip()
        if not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{30,}", tok):
            raise Fail("Telegram: the token BotFather gives looks like 123456789:AAE...")
        return {"telegram_token": tok}

    def whoami(self, fields):
        return (self.call("getMe", tok=fields["telegram_token"]) or {}).get("username", "")

    def bold(self, s):
        return f"<b>{s}</b>"

    def code(self, s):
        return f"<code>{s}</code>"

    def plain(self, s):
        return html.escape(str(s), quote=False)

    def mention(self, uid):
        return f'<a href="tg://user?id={uid}">{uid}</a>'

    def dm_fail(self, uid, e):
        if "HTTP 403" in str(e) or "HTTP 400" in str(e):
            e = f"they must open @{self.bot_name()} in Telegram and press Start first (a bot can't write to someone first)"
        return super().dm_fail(uid, e)

    def post(self, target, text, rid=None, users=()):
        body = {"chat_id": target, "text": text[:4000], "parse_mode": "HTML", "disable_web_page_preview": True}
        if rid:
            body["reply_markup"] = {"inline_keyboard": [[{"text": "Approve", "callback_data": click_id(rid, True)},
                                                         {"text": "Deny", "callback_data": click_id(rid, False)}]]}
        return str((self.call("sendMessage", body) or {}).get("message_id", ""))

    def finish(self, target, message, text):
        try:
            self.call("editMessageText", {"chat_id": target, "message_id": int(message), "text": text[:4000], "parse_mode": "HTML"})
        except Fail as e:
            if "not modified" not in str(e):
                raise

    def delete(self, target, message):
        try:
            self.call("deleteMessage", {"chat_id": target, "message_id": int(message)})
        except Fail as e:
            if "not found" not in str(e) and "can't be deleted" not in str(e):
                raise

    def listen(self, tok):
        offset, wait, down = 0, 5, None
        while self.token() == tok:
            try:
                first = self.state.get("status") != ("ok", "")   # a quick first call says at once whether it works
                ups = self.call("getUpdates", {"offset": offset, "timeout": 0 if first else 50, "allowed_updates": ["callback_query"]},
                                tok, timeout=65) or []
                if self.state.get("status") != ("ok", ""):
                    self.state["status"] = ("ok", "")
                    log(f"Telegram: connected as {self.bot_name()}; buttons work")
                down, wait = None, 5
                for u in ups:
                    offset = max(offset, u.get("update_id", 0) + 1)
                    if u.get("callback_query"):
                        threading.Thread(target=self.interaction, args=(u["callback_query"],), daemon=True).start()
            except Exception as e:
                if self.token() != tok:
                    return
                why = str(e).removeprefix("Telegram: ") or type(e).__name__
                self.state["status"] = ("err", why)
                if why != down:
                    log(f"Telegram: updates failed ({why}); retrying")
                    down = why
                time.sleep(wait)
                wait = min(wait * 2, 300)

    def interaction(self, q):
        c = parse_click(q.get("data", ""))
        if not c:
            return
        u, msg_ = q.get("from") or {}, q.get("message") or {}
        uname = u.get("username") or " ".join(x for x in (u.get("first_name"), u.get("last_name")) if x) or "?"
        ok, text, e = chat_click(self, c[1], c[0], str(u.get("id", "")), uname, msg_.get("message_id"))
        try:
            self.call("answerCallbackQuery", {"callback_query_id": q.get("id"), "text": text[:190], "show_alert": not ok})
            if ok:
                self.finish((msg_.get("chat") or {}).get("id"), msg_.get("message_id"),
                            ((e or {}).get("text", "") + f"\n<b>{html.escape(text, quote=False)}</b>").strip())
        except Fail as ex:
            log(f"Telegram: could not answer a button click: {ex}")


SERVICES = {s.key: s for s in (Discord(), Slack(), Telegram())}


def _list(xs, word):
    """'A', 'A word B', 'A, B word C'."""
    xs = list(xs)
    return xs[0] if len(xs) == 1 else f"{', '.join(xs[:-1])} {word} {xs[-1]}"


and_list = lambda xs: _list(xs, "and")

PLACES = ("web",) + tuple(SERVICES)
PLACE_LABEL = {"web": "this web page", **{k: s.label for k, s in SERVICES.items()}}


_members_cache = {}


def chat_members(svc, target):
    """({id: name}, note) of who could approve in target (the approver picker); cached a minute."""
    hit = _members_cache.get((svc.key, target))
    if hit and time.time() - hit[0] < 60:
        return hit[1], hit[2]
    people, note = svc.members(target)
    _members_cache[(svc.key, target)] = (time.time(), people, note)
    return people, note


def chat_listeners():
    """One listener per configured service, (re)started when its token changes; the old one ends by itself."""
    while True:
        for svc in SERVICES.values():
            tok = svc.token() if svc.configured() else ""
            if tok and svc.running != tok:
                svc.running = tok
                svc.state.pop("status", None)
                threading.Thread(target=svc.listen, args=(tok,), daemon=True).start()
            elif not tok:
                svc.running = None
        time.sleep(5)


# --- per server: where requests are approved, the chats, and the messages posted -----------------------------------
def places(m, kind):
    """Where name's requests of this kind can be approved: "web" and services. The command line always can."""
    p = ((m or {}).get("places") or {}).get(kind)
    return list(p) if p is not None else ["web"]


def chat_cfg(m, svc, kind=None):
    """name's chat for svc: {"channel", "users", "notes"}; for kind "renew", its own channel if it has one."""
    c = ((m or {}).get("chat") or {}).get(svc) or {}
    if kind == "renew" and c.get("renew"):
        return c["renew"]
    return c


DM = "@dm"   # chat_target's target when each approver gets the request in a direct message


def chat_target(m, svc, kind):
    """(channel, or DM, who may approve)."""
    c = chat_cfg(m, svc, kind)
    return (DM if c.get("dm") else c.get("channel", "")), c.get("users", [])


def target_text(target):
    return "direct messages" if target == DM else target


def keep_minutes(m, svc=None):
    """A server's Delete the bots' messages after, in minutes (0 = never), per chat service (meta keep[svc]; the older
    single keep_minutes counts for a service without its own)."""
    own = ((m or {}).get("keep") or {}).get(svc) if svc else None
    return int(own if own is not None else (m or {}).get("keep_minutes") or 0)


def check_keep_minutes(v):
    try:
        n = int(str(v).strip())
    except ValueError:
        raise Fail(f"Delete the bots' messages after: a whole number of minutes, 1 to {KEEP_MAX}")
    if not 0 <= n <= KEEP_MAX:
        raise Fail(f"Delete the bots' messages after: 1 to {KEEP_MAX} minutes")
    return n


def fmt_minutes(k):
    k = int(k)
    if k == 1:
        return "1 minute"
    for n, w in ((10080, "week"), (1440, "day"), (60, "hour")):
        if k % n == 0:
            return f"{k // n} {w}{'s' if k // n != 1 else ''}"
    return f"{k} minutes"


def chat_state(name):
    """Open request messages and messages posted (to delete later): clients/<name>/chat.json."""
    try:
        st = json.load(open(f"{cdir(name)}/chat.json"))
    except (OSError, ValueError):
        st = {"open": [], "posted": []}
        try:   # from before chat.json: Discord only
            old = json.load(open(f"{cdir(name)}/discord.json"))
            st["open"] = [dict(e, service="discord", target=e.get("channel"), kind=e.get("kind", "unlock")) for e in old.get("open", [])]
        except (OSError, ValueError):
            pass
    st.setdefault("open", []), st.setdefault("posted", [])
    return st


def write_chat_state(name, st):
    if os.path.isdir(cdir(name)):
        st["posted"] = st["posted"][-500:]
        write_private(f"{cdir(name)}/chat.json", json.dumps(st))
        try:
            os.remove(f"{cdir(name)}/discord.json")
        except OSError:
            pass


def open_messages():
    with CHAT_LOCK:
        return {(e.get("service"), str(e.get("message"))) for n in client_names() for e in chat_state(n)["open"]}


def who_approves(svc, users, dm=False):
    if dm:
        return ("Sent to " + and_list([svc.mention(u) for u in users]) + " in direct messages: the first answer counts."
                if len(users) > 1 else "Sent to you only.")
    return ("Only " + ", ".join(svc.mention(u) for u in users) + " can approve.") if users else "Anyone in this chat can approve."


def request_text(svc, r):
    m = meta(r["name"]) or {}
    rep_ = r.get("replaced") or {}
    warn = (f"\n⚠️ It replaced a request from {svc.plain(rep_.get('ip'))}: two places hold this server's certificate. "
            "Deny it unless you know why." if rep_ and rep_.get("ip") != r.get("ip") else "")
    target, users = chat_target(m, svc.key, r.get("kind", "unlock"))
    head = ("\U0001f4dc " if r.get("kind") == "renew" else "\U0001f510 ") + svc.bold(svc.plain(r["name"])) + f" asks for {what_asked(r)}"
    if r.get("kind") == "renew":
        head += f" (its certificate expires in {max(0, int(days_left(m)))} days)"
    return (f"{head}\nRequest {svc.code(req_label(r))} from {svc.plain(r.get('ip'))}, {stamp(r['created'])}.{warn}\n"
            f"It expires in {r.get('minutes', approval_minutes(r['name'], r.get('kind', 'unlock')))} min. "
            + who_approves(svc, users, target == DM))


def chat_announce(r):
    """APPROVAL_HOOKS entry: post a new request in each chat ticked for its kind (in threads: hooks must not block)."""
    m = meta(r["name"]) or {}
    for key in places(m, r.get("kind", "unlock")):
        svc = SERVICES.get(key)
        target, users = chat_target(m, key, r.get("kind", "unlock"))
        if svc and svc.configured() and target:
            threading.Thread(target=chat_post_request, args=(svc, dict(r), target, users), daemon=True).start()


APPROVAL_HOOKS.append(chat_announce)


def chat_send(svc, target, text, rid, users):
    """Post text in target, or with DM in each approver's direct messages: [(where, message id)] of those posted
    and [reasons] for those that failed."""
    if target != DM:
        return [(target, svc.post(target, text, rid, users))], []
    done, bad = [], []
    for u in users:
        try:
            where = svc.dm_target(u)
            done.append((where, svc.post(where, text, rid, ())))
        except Fail as e:
            bad.append(str(svc.dm_fail(u, e)))
    return done, bad


def chat_post_request(svc, r, target, users):
    text = request_text(svc, r)
    try:
        done, bad = chat_send(svc, target, text, r["id"], users)
    except Fail as e:
        done, bad = [], [str(e)]
    for why in bad:
        slog(r["name"], f"{svc.label}: could not post {r['name']}'s request {req_label(r)}: {why}")
    if not done:
        return
    with CHAT_LOCK:
        st = chat_state(r["name"])
        here = {w for w, _ in done}
        st["open"] = [e for e in st["open"] if not (e.get("id") == r["id"] and e.get("service") == svc.key and e.get("target") in here)] + [
            {"service": svc.key, "id": r["id"], "kind": r.get("kind", "unlock"), "label": req_label(r), "target": w,
             "message": mid, "users": list(users), "text": text} for w, mid in done]
        st["posted"] += [{"service": svc.key, "target": w, "message": mid, "t": time.time(), "open": True} for w, mid in done]
        write_chat_state(r["name"], st)
    slog(r["name"], f"{svc.label}: {r['name']}'s request {req_label(r)} posted to "
         + (f"{len(done)} direct message{'s' if len(done) != 1 else ''}" if target == DM else target))


def mark_answered(st, svc, message):
    """A posted message's request ended: its age for deleting counts from now."""
    for p in st["posted"]:
        if p.get("service") == svc and str(p.get("message")) == str(message):
            p.update(t=time.time(), open=False)


def chat_click(svc, rid, approve, uid, uname, message=None):
    """A press of Approve or Deny on message in svc: (counted, text to show, the open entry). The text is the outcome,
    or why it didn't count (said only to the person who pressed). The request's other messages (in other chats, or
    other approvers' direct messages) are closed by chat_poll."""
    name = next((n for n in client_names() if approval_by_id(n, rid)), None)
    if not name:
        return False, "Not counted: that request is no longer on the key server.", None
    mine = lambda x: x.get("id") == rid and x.get("service") == svc.key and (message is None or str(x.get("message")) == str(message))
    with CHAT_LOCK:
        e = next((x for x in chat_state(name)["open"] if mine(x)), None)
    users = e.get("users", []) if e else chat_target(meta(name), svc.key, (approval_by_id(name, rid) or {}).get("kind", "unlock"))[1]
    if users and uid not in users:
        slog(name, f"{svc.label}: {uname} (ID {uid}) pressed {'Approve' if approve else 'Deny'} on {name}'s request but may not decide it")
        return False, f"Not counted: only {', '.join(users)} can approve (your ID is {uid}).", e
    try:
        r = decide_approval(name, approve, f"{svc.label}, {uname}", rid, place=svc.key)
    except Fail as ex:
        return False, f"Not counted: {ex}.", e
    with CHAT_LOCK:
        st = chat_state(name)
        st["open"] = [x for x in st["open"] if not mine(x)]
        if e:
            mark_answered(st, svc.key, e.get("message"))
        write_chat_state(name, st)
    return True, (f"✅ {approved_text(r, uname)}" if approve else f"❌ Denied by {uname}."), e


def close_text(e, r):
    if r and r.get("id") == e["id"]:
        st, by = r.get("state"), r.get("by", "web UI")
        return {"approved": f"✅ Approved ({by}).", "used": f"✅ Approved ({by}), and collected.",
                "denied": f"❌ Denied ({by}).", "expired": "⌛ Expired: nobody approved it in time.",
                "lapsed": "⌛ Approved, but not collected in time.",
                "replaced": "↪️ Revoked: replaced by a newer request.",
                "cancelled": f"↪️ Withdrawn ({by})."}.get(st, f"Ended ({st}).")
    return "↪️ Revoked: replaced by a newer request."


def chat_poll():
    """Every few seconds: close the messages of requests that ended (however they were decided)."""
    with CHAT_LOCK:
        states = {n: chat_state(n) for n in client_names()}
    for name, st in states.items():
        if not st["open"]:
            continue
        keep, changed = [], False
        for e in st["open"]:
            r = approval(name, e.get("kind", "unlock"))
            svc = SERVICES.get(e.get("service"))
            if r and r.get("id") == e["id"] and r.get("state") == "waiting" or not svc:
                keep.append(e)
                continue
            try:
                svc.finish(e["target"], e["message"], e.get("text", "") + "\n" + svc.bold(close_text(e, r)))
            except Fail as ex:
                slog(name, f"{svc.label}: {name}'s request {e.get('label')}: {ex}")
                if "HTTP 5" in str(ex) or "can't reach" in str(ex):
                    keep.append(e)   # try again later
                    continue
            changed = True
            with CHAT_LOCK:
                cur = chat_state(name)
                mark_answered(cur, e["service"], e["message"])
                write_chat_state(name, cur)
        if changed:
            with CHAT_LOCK:
                cur = chat_state(name)
                key_ = lambda x: (x.get("service"), x.get("id"), str(x.get("message")))
                ids = {key_(x) for x in st["open"]} - {key_(x) for x in keep}
                cur["open"] = [x for x in cur["open"] if key_(x) not in ids]
                write_chat_state(name, cur)


def chat_clean_due():
    """Every minute: delete each server's bot messages answered (or posted) longer ago than that chat's keep minutes."""
    for name in client_names():
        m = meta(name)
        if not any(keep_minutes(m, k) for k in SERVICES):
            continue
        with CHAT_LOCK:
            st = chat_state(name)
        gone = []
        for p in st["posted"]:
            k = keep_minutes(m, p.get("service"))
            if not k or p.get("open") or time.time() - p.get("t", 0) < k * 60:
                continue
            svc = SERVICES.get(p.get("service"))
            try:
                if svc and svc.configured():
                    svc.delete(p["target"], p["message"])
                gone.append(p)
            except Fail as e:
                log(f"{svc.label}: could not delete an old message for {name}: {e}")
        if gone:
            with CHAT_LOCK:
                cur = chat_state(name)
                cur["posted"] = [p for p in cur["posted"] if p not in gone]
                write_chat_state(name, cur)
            log(f"chat: deleted {len(gone)} old bot message(s) for {name} ("
                + ", ".join(sorted({f"{SERVICES[p['service']].label} after {fmt_minutes(keep_minutes(m, p['service']))}" for p in gone
                                    if p.get("service") in SERVICES})) + ")")


def chat_clean_now(name, wait=False, svc=None):
    """Delete Now: every bot message posted for name (not an open request's) in svc's chat, or in every chat, in the
    background. Discord's channel is also scanned, for messages from before they were recorded."""
    m = meta(name) or {}
    mine = lambda p: not p.get("open") and (svc is None or p.get("service") == svc)

    def run():
        n = 0
        with CHAT_LOCK:
            st = chat_state(name)
        for p in [p for p in st["posted"] if mine(p)]:
            chat = SERVICES.get(p.get("service"))
            try:
                if chat and chat.configured():
                    chat.delete(p["target"], p["message"])
                    n += 1
            except Fail as e:
                log(f"{chat.label}: could not delete a message for {name}: {e}")
        with CHAT_LOCK:
            cur = chat_state(name)
            cur["posted"] = [p for p in cur["posted"] if not mine(p)]
            write_chat_state(name, cur)
        for kind in (KINDS if svc in (None, "discord") else ()):
            ch = chat_target(m, "discord", kind)[0]
            if ch and ch != DM and SERVICES["discord"].configured():
                try:
                    n += SERVICES["discord"].clear_channel(ch)
                except Fail as e:
                    log(f"Discord: could not clear channel {ch}: {e}")
        slog(name, f"chat: deleted {n} of the bots' messages for {name}" + (f" in {SERVICES[svc].label}" if svc else "") + " (Delete now)")
        return n
    if wait:
        return run()
    threading.Thread(target=run, daemon=True).start()


def chat_test(name, svc, target, users):
    """Post a test message in svc's chat, or each approver's direct messages (the form's values, before saving).
    Returns (all posted, what happened); raises Fail if nothing was posted."""
    if not svc.configured():
        raise Fail(f"{svc.label}: no bot set up yet (Global settings, {svc.label})")
    if not target:
        raise Fail(f"{svc.label}: enter the channel first")
    if target == DM and not users:
        raise Fail(f"{svc.label}: direct messages go to the approvers: add at least one")
    dm = target == DM
    done, bad = chat_send(svc, target, f"Test from the Remote Keyfile key server: approval requests from {svc.bold(svc.plain(name))} "
                                       f"are {'sent to you here' if dm else 'posted here'}. {who_approves(svc, users, dm)}", None, users)
    if done:
        with CHAT_LOCK:
            st = chat_state(name)
            st["posted"] += [{"service": svc.key, "target": w, "message": mid, "t": time.time(), "open": False} for w, mid in done]
            write_chat_state(name, st)
        slog(name, f"{svc.label}: test message for {name} posted to " + (f"{len(done)} direct message(s)" if dm else target))
    if bad and not done:
        raise Fail(" ".join(bad))
    if bad:
        return False, f"Sent to {len(done)} of {len(users)}. " + " ".join(bad)
    return True, f"A test message was sent to {and_list(users)}." if dm else "A test message was posted."


def clean_people(svc, users, notes):
    """Approvers checked, each once: an ID listed twice is refused."""
    users = [svc.check_user(u) for u in users if str(u).strip()]
    dup = next((u for i, u in enumerate(users) if u in users[:i]), None)
    if dup:
        raise Fail(f"{svc.label}: {dup} is listed twice: remove one")
    notes = {u: " ".join(str((notes or {}).get(u, "")).split())[:NOTE_MAX] for u in users}
    return users, {u: t for u, t in notes.items() if t}


def set_server_chat(name, key, channel, users=(), notes=None, renew=None):
    """name's chat in service key: channel ("" turns it off), who may approve ([] = anyone), notes {id: comment};
    renew: None (renewals use the same channel) or (channel, users, notes) for a channel of their own."""
    svc = SERVICES[key]
    if notes is None:   # keep the comments of the IDs that stay (the command line has none)
        notes = chat_cfg(meta(name), key).get("notes", {})

    def where(ch, users, renewals=False):
        if ch != DM:
            return {"channel": svc.check_target(ch)}
        if not [u for u in users if str(u).strip()]:
            raise Fail(f"{svc.label}: direct messages go to the approvers: add at least one"
                       + (" for renewals" if renewals else ""))
        return {"dm": True}
    c = {}
    if str(channel).strip():
        c = where(channel, users)
        c["users"], c["notes"] = clean_people(svc, users, notes)
        if renew and str(renew[0]).strip():
            ru, rn = clean_people(svc, renew[1], renew[2])
            c["renew"] = dict(where(renew[0], ru, True), users=ru, notes=rn)
    with LOCK:
        m = need_meta(name)
        before = (m.get("chat") or {}).get(key) or {}
        m.setdefault("chat", {})
        if c:
            m["chat"][key] = c
        else:
            m["chat"].pop(key, None)
        write_meta(name, m)

    def desc(x):
        if x.get("dm"):
            return "direct messages to " + ", ".join(u + (f" ({x['notes'][u]})" if x.get("notes", {}).get(u) else "") for u in x["users"])
        return (f"{x['channel']}, " + ("only " + ", ".join(u + (f" ({x['notes'][u]})" if x.get("notes", {}).get(u) else "") for u in x["users"])
                                        if x.get("users") else "anyone in it") + " can approve")
    if c != before:
        slog(name, f"{svc.label} for {name}: " + (desc(c) + (f"; renewals in {desc(c['renew'])}" if c.get("renew") else "") if c else "off"))


def set_keep_minutes(name, keep, svc=None):
    """Delete the bots' messages after keep minutes (0: never), in svc's chat, or in every chat."""
    keep = check_keep_minutes(keep)
    with LOCK:
        m = need_meta(name)
        svcs = [svc] if svc else list(SERVICES)
        if any(keep != keep_minutes(m, k) for k in svcs):
            slog(name, f"{name}: the bots' messages" + (f" in {SERVICES[svc].label}" if svc else "") + " are "
                 + (f"deleted {fmt_minutes(keep)} after they're answered" if keep else "kept"))
        for k in svcs:
            m.setdefault("keep", {})[k] = keep
        write_meta(name, m)


def keep_field(f, key):
    """A chat's Delete the bots' messages after, from the settings form ({key}_keep, or {key}_keepmin when Custom)."""
    v = f.get(f"{key}_keep", "0")
    if v == "custom":
        v = f.get(f"{key}_keepmin", "")
        if not str(v).strip().lstrip("0"):
            raise Fail(f"{SERVICES[key].label}, delete the bot's messages after, Custom: 1 to {KEEP_MAX} minutes")
    return v


def set_places(name, kind, where):
    where = [w for w in PLACES if w in set(where)]
    for w in where:
        if w in SERVICES and not SERVICES[w].configured():
            raise Fail(f"{SERVICES[w].label}: no bot set up yet (Global settings, {SERVICES[w].label})")
    if not where:
        raise Fail(f"{KIND_TITLE[kind]}, approve in: tick at least one place")
    with LOCK:
        m = need_meta(name)
        before = places(m, kind)
        m.setdefault("places", {})[kind] = where
        write_meta(name, m)
    if before != where:
        slog(name, f"{name}: {KIND_WORD[kind]} requests are approved in "
             + ", ".join(PLACE_LABEL[w] for w in where))


def migrate_meta(m):
    """Settings from before places, per-kind waits and chat (Discord only): converted once. True if changed."""
    if not any(k in m for k in ("approve_web", "approve_discord", "approval_minutes", "discord_channel",
                                "discord_keep_minutes", "discord_keep_hours", "discord_bot")):
        return False
    web, disc = m.pop("approve_web", True), m.pop("approve_discord", True)
    ch, users, notes = m.pop("discord_channel", ""), m.pop("discord_users", []), m.pop("discord_user_notes", {})
    if ch:
        m.setdefault("chat", {})["discord"] = {"channel": ch, "users": users, "notes": notes}
    p = (["web"] if web else []) + (["discord"] if ch and disc else [])
    m.setdefault("places", {"unlock": p or ["web"], "renew": list(p or ["web"])})
    mins = m.pop("approval_minutes", None)
    if mins:
        m.setdefault("waits", {"unlock": mins, "renew": mins})
    k = m.pop("discord_keep_minutes", None)
    h = m.pop("discord_keep_hours", None)
    if k is not None or h:
        m.setdefault("keep_minutes", int(k if k is not None else int(h) * 60))
    m.pop("discord_bot", None)
    return True


def migrate_tokens():
    """Servers' own Discord bots are gone: one bot per service. Adopt the first as the global bot if there is none."""
    st = load_settings()
    for name in client_names():
        f = f"{cdir(name)}/discord-token"
        if not os.path.exists(f):
            continue
        tok = open(f).read().strip()
        if tok and not st.get("discord_token"):
            st["discord_token"] = tok
            write_private(SETTINGS, json.dumps(st))
            log(f"Discord: {name}'s own bot is now the key server's only bot (one bot per service)")
        else:
            log(f"Discord: {name}'s own bot removed: it uses the key server's bot (one bot per service)")
        os.remove(f)


def decide_approval(name, approve, by="web UI", request_id=None, kind=None, place=None):
    """Approve or deny name's waiting request (for its passphrase or a renewal). The one place approvals are
    decided, whatever asked for it. request_id (the id shown with the request) makes sure it is still the one that
    was shown: a newer request replaces it, and approving the old one must not approve the new one. Without one,
    kind says which; without either, the only one waiting. Returns the request."""
    with LOCK:
        if request_id:
            r = approval_by_id(name, request_id)
            if not r:
                raise Fail(f"that request from {name} was replaced by a newer one: check it before approving")
        else:
            waiting = [x for x in (approval(name, k) for k in ((kind,) if kind else KINDS)) if x and x.get("state") == "waiting"]
            if len(waiting) > 1:
                raise Fail(f"{name} has two requests waiting: say which (passphrase or renewal)")
            r = waiting[0] if waiting else None
        if not r or r.get("state") != "waiting":
            raise Fail(f"{name} has no request waiting for approval")
        where = places(meta(name), r["kind"])
        if place and place not in where:
            raise Fail(f"{name}'s {KIND_WORD[r['kind']]} requests are approved in "
                       + ", ".join(PLACE_LABEL[w] for w in where) + f", not in {PLACE_LABEL.get(place, place)}")
        now = time.time()
        r.update(state="approved" if approve else "denied", by=by, decided=now)
        if approve:   # a passphrase is collected within minutes; a renewal within the days Renew (or the setting) allows
            ren = (meta(name) or {}).get("renew") or {}
            r["grant_until"] = now + (APPROVAL_GRANT if r["kind"] == "unlock" else ren.get("allow", renew_allow_days()) * 86400)
        write_approval(name, r)
    slog(name, f"approval: {name}'s request {req_label(r)} for {what_asked(r)} from {r.get('ip')} "
        f"{'approved' if approve else 'denied'} ({by})")
    if approve and r["kind"] == "renew":   # open for its plugin to collect
        request_renewal(name, by=by, approved=True)
    elif r["kind"] == "renew" and renewal_pending(meta(name) or {}):   # denied: what Renew allowed is withdrawn
        cancel_renewal(name)
    return r


def renewal_days(name, m, serial, approved=False):
    """How long a renewed certificate for name may last now, or None if it may not renew now (not due, or it needs
    approval first). approved: its renewal request was approved. Called under LOCK."""
    ca = client_ca(m)
    if renewal_open(m) or (approved and renewal_waiting(m)):   # approved, or Renew: early, or any time
        return cert_days(name, f'{m["renew"].get("asked") or m["renew"]["days"]}d', ca[0])
    if norm_serial(serial) == norm_serial(m.get("old_serial", "")):   # its previous answer never arrived
        return m.get("renew_days") or cert_days(name, f"{lifetime(m)}d", ca[0])
    if auto_renew_due(m) or approved:                # on its own, in the last days only
        return cert_days(name, f"{lifetime(m)}d", ca[0])
    return None


def renew_client(name, serial, der, ip=""):
    """Legacy POST /v1/renew: issue the renewed certificate for the key in the presented one, or ask for approval."""
    with LOCK:
        m = meta(name)
        days = renewal_days(name, m, serial)
        if days is None:
            return renew_gate(name, ip) if approval_due(m) else "early"
        return issue_renewal(name, m, serial, der, days)


def issue_renewal(name, m, serial, der, days):
    """Sign the renewed certificate. The presented certificate keeps working until the new one is first used, so a
    lost answer can be collected again with it. Called under LOCK."""
    again = norm_serial(serial) == norm_serial(m.get("old_serial", ""))
    ca = client_ca(m)
    pub = openssl("x509", "-inform", "DER", "-in", "{0}", "-noout", "-pubkey", files=[der])
    crt, new = sign_pubkey(pub, name, CLIENT_EXT, days, ca)
    end = openssl("x509", "-in", "{0}", "-noout", "-enddate", files=[crt]).decode().strip().removeprefix("notAfter=")
    if not again:
        m["old_serial"] = m["serial"]
    m.update(serial=new, expires=end, renewed=time.time(), renew_days=days, lifetime=days)
    m.pop("force_due", None)
    m.pop("renew", None)
    write_meta(name, m)
    r = approval(name, "renew")
    if r and r.get("state") == "approved":
        r.update(state="used", used=time.time())
        write_approval(name, r)
    slog(name, f"renewed {name}'s certificate (serial {new}, expires {end})")
    return crt


# --- the request API: POST /v1/requests makes a request and names the address to ask (GET /v1/requests/<token>) -
# One open request per server and kind. A new one revokes the previous (waiting or approved): asking it again
# answers 410 "replaced". The token is the key server's own (unguessable); the certificate must still be the same
# server's, and an unlock request is collected only from the address that made it.
POLL_MIN = 1   # seconds a plugin waits between asks while its request waits (retry_after)
POLL_MAX = {"unlock": 600, "renew": 86400}   # a booting server asks often; a renewal has days left, so up to a day
POLL_DEFAULT = {"unlock": 10, "renew": 10}   # plugins before 2026.12.06 accept only 1 to 600 (else their own 10 s)
POLL_UNITS = (("hours", 3600), ("minutes", 60), ("seconds", 1))
POLL_SETTING = {"unlock": "poll_unlock_seconds", "renew": "poll_renew_seconds"}


def poll_seconds(kind="unlock"):
    try:
        n = int(load_settings().get(POLL_SETTING[kind], POLL_DEFAULT[kind]))
    except (TypeError, ValueError):
        n = POLL_DEFAULT[kind]
    return n if POLL_MIN <= n <= POLL_MAX[kind] else POLL_DEFAULT[kind]


def poll_limit(kind):
    """'1 to 600 seconds', '1 second to 24 hours'."""
    return f"{POLL_MIN} to {POLL_MAX[kind]} seconds" if POLL_MAX[kind] < 3600 else f"1 second to {fmt_every(POLL_MAX[kind])}"


def fmt_every(n):
    """Seconds as the largest whole unit: '10 s'-style words: '24 hours', '90 minutes', '45 seconds'."""
    for unit, size in POLL_UNITS:
        if n % size == 0 and n >= size:
            k = n // size
            return f"{k} {unit if k != 1 else unit[:-1]}"
    return f"{n} seconds"


def check_poll_seconds(v, kind="unlock", unit=1):
    """Seconds from a whole number (times unit), or from the command line's '30', '30s', '10m', '24h'."""
    t = str(v).strip().lower()
    m = re.fullmatch(r"(\d{1,6})\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hours?)?", t)
    if not m:
        raise Fail(f"Ask again every: a whole number, {poll_limit(kind)}")
    n = int(m.group(1)) * ({"s": 1, "m": 60, "h": 3600}[m.group(2)[0]] if m.group(2) else unit)
    if not POLL_MIN <= n <= POLL_MAX[kind]:
        raise Fail(f"Ask again every ({KIND_WORD[kind]} requests): {poll_limit(kind)}")
    return n


def set_poll_seconds(v, kind="unlock", unit=1):
    n = check_poll_seconds(v, kind, unit)
    st = load_settings()
    if st.get(POLL_SETTING[kind]) == n:
        return n
    st[POLL_SETTING[kind]] = n
    write_private(SETTINGS, json.dumps(st))
    log(f"plugins waiting for approval of a {KIND_WORD[kind]} request now ask every {fmt_every(n)}")
    return n


def create_request(name, kind, ip, serial=""):
    """(HTTP status, JSON or text) for POST /v1/requests. Called under LOCK."""
    m = meta(name)
    sweep_one(name)
    now, old = time.time(), approval(name, kind)
    if kind == "unlock":
        needs = bool(m.get("unlock_approval"))
    else:
        if renewal_days(name, m, serial) is not None:
            needs = False
        elif approval_due(m):
            needs = True
        else:
            return 404, (f"not due yet: it renews in the last {renew_window(m)} days before it expires; "
                         "to renew earlier, allow it on the key server (Renew)\n")
    gone = (old or {}).get("revoked", [])[-9:]
    extra = {"token": secrets.token_urlsafe(24), "revoked": gone}
    if old and old.get("token") and old.get("state") in ("waiting", "approved"):
        gone.append(hashlib.sha256(old["token"].encode()).hexdigest())
        old.update(state="replaced", ended=now)
        write_approval(name, old)   # the chat messages close as replaced; the new one is announced below
        extra["replaced"] = {"ip": old.get("ip"), "created": old.get("created"), "state": "waiting"}
        slog(name, f"approval: client={name}'s {'renewal ' if kind == 'renew' else ''}request {req_label(old)} from "
             f"{old.get('ip')} revoked: replaced by a new request from {ip}")
    if needs:
        r = new_request(name, ip, kind, extra=extra)
    else:   # nothing to approve: ready to collect at once
        r = {"id": secrets.token_hex(8), "kind": kind, "rid": "", "name": name, "ip": ip, "created": now, "expires": now,
             "minutes": 0, "state": "approved", "by": "automatic", "decided": now,
             "grant_until": now + (APPROVAL_GRANT if kind == "unlock" else renew_allow_days() * 86400), **extra}
        write_approval(name, r)
    return 201, json.dumps({"poll": f"/v1/requests/{r['token']}", "request": req_label(r), "state": r["state"],
                            "expires_in": max(0, int(r["expires"] - now)), "since": stamp(r["created"]),
                            "retry_after": poll_seconds(kind)}) + "\n"


def find_request(name, token):
    """(request, None), or (None, why) for a token that isn't name's current request of either kind."""
    h = hashlib.sha256(token.encode()).hexdigest()
    for kind in KINDS:
        r = approval(name, kind)
        if r and r.get("token") and hmac.compare_digest(r["token"], token):
            return r, None
        if r and h in r.get("revoked", []):
            return None, "replaced"
    return None, "unknown"


def poll_request(name, token, ip):
    """For GET /v1/requests/<token>: ("serve", request) when it may be collected now, else (HTTP status, text).
    Called under LOCK."""
    sweep_one(name)
    r, why = find_request(name, token)
    if not r:
        if why == "replaced":
            return 410, "replaced by a newer request on the key server: this request was revoked\n"
        return 404, "no such request (for this server)\n"
    st, label = r.get("state"), req_label(r)
    if r["kind"] == "unlock" and ip != r.get("ip"):
        slog(name, f"REFUSED client={name} from {ip}: request {label} was made from {r.get('ip')}")
        return 403, f"denied on the key server: request {label} was made from another address, not {ip}\n"
    if st == "waiting":
        return 202, json.dumps({"state": "waiting", "approval": "waiting", "expires_in": max(1, int(r["expires"] - time.time())),
                                "request": label, "since": stamp(r["created"]), "retry_after": poll_seconds(r["kind"])}) + "\n"
    if st == "approved" and time.time() < r.get("grant_until", 0):
        return "serve", r
    if st == "denied":
        return 403, f"{'renewal ' if r['kind'] == 'renew' else ''}denied on the key server (request {label}, {r.get('by', 'web UI')})\n"
    if st == "replaced":
        return 410, "replaced by a newer request on the key server: this request was revoked\n"
    if st == "used":
        return 410, f"request {label} was already collected: make a new request\n"
    if st in ("lapsed", "approved"):
        return 410, f"the approval for request {label} ran out on the key server before it was collected\n"
    if st == "cancelled":
        return 410, f"request {label} was withdrawn on the key server ({r.get('by', '')})\n"
    return 410, f"the approval request expired on the key server (request {label}): nobody approved it in time\n"


def collected(name, r):
    """Mark a request collected. Called under LOCK."""
    r.update(state="used", used=time.time())
    write_approval(name, r)


def used_serial(name, serial):
    """The renewed certificate is in use: the previous one stops working."""
    with LOCK:
        m = meta(name)
        if m and m.get("old_serial") and norm_serial(serial) == norm_serial(m["serial"]):
            m.pop("old_serial")
            write_meta(name, m)
            slog(name, f"{name} uses its renewed certificate; the previous one is refused from now on")


def last_seen(name):
    try:
        return float(open(f"{cdir(name)}/last_seen").read())
    except (OSError, ValueError):
        return None


CLIENT_EXT = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n"


def add_client(name, passphrase, code=None, replace=False, minutes=15, expires=DEFAULT_EXPIRY, vkey=None):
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
    if vault_on() and not (vkey or VAULT_KEY["k"]):
        raise Fail("the key server is locked: unlock it first (Unraid servers page)")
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
        kept = None
        if os.path.isdir(cdir(name)):
            try:
                kept = open(hist_file(name)).read()   # a replaced server keeps its history
            except OSError:
                pass
            shutil.rmtree(cdir(name))
        cancel_pending(name)
        os.makedirs(cdir(name), mode=0o700)
        store_secret(name, enc, vkey)
        if kept:
            write_private(hist_file(name), kept)
        write_private(f"{cdir(name)}/meta.json", json.dumps({"serial": serial, "created": time.time(), "expires": end,
                                                               "lifetime": days, "auto_renew": auto}))
        if code:
            write_private(f"{PENDING}/{mac(code, 'id')}.json", json.dumps(
                {"name": name, "blob": base64.b64encode(blob).decode(), "mac": mac(both, "resp\n", blob),
                 "expires": time.time() + minutes * 60}))
    slog(name, f"{'replaced' if replace else 'added'} client {name} (serial {serial})"
        + (f"; pickup valid {minutes} min" if code else "; bundle only"))
    return bundle.decode(), scode


def remove_client(name):
    with LOCK:
        if not os.path.isdir(cdir(name)):
            raise Fail(f"no server named {name}")
        shutil.rmtree(cdir(name))
        cancel_pending(name)
    changed()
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
    if n:
        changed()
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
        raw = self.rfile.read(n)
        self.files = {}   # uploads (multipart/form-data): field name -> bytes
        ctype = self.headers.get("Content-Type") or ""
        if ctype.lower().startswith("multipart/form-data"):
            msg_ = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
                b"Content-Type: " + ctype.encode("latin-1") + b"\r\n\r\n" + raw)
            if not msg_.is_multipart():
                raise Fail("malformed upload")
            self.multi = {}
            for part in msg_.iter_parts():
                name = part.get_param("name", header="content-disposition")
                data = part.get_payload(decode=True) or b""
                if name and part.get_filename() is not None:
                    self.files[name] = data
                elif name:
                    self.multi.setdefault(name, []).append(data.decode("utf-8", "replace"))
        else:
            self.multi = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)   # repeated fields (rows), in order
        return {k: v[0] for k, v in self.multi.items()}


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
        if self.locked(name):   # before the rate limit: it waits and asks again
            return None
        if self.paused(name):   # before the rate limit: it stops asking once told
            return None
        if not (method == "GET" and self.path.split("?")[0] == "/v1/passphrase" and self.polling(name, ip)) \
                and not (method == "POST" and self.path == "/v1/renew" and (approval(name, "renew") or {}).get("state") == "waiting") \
                and not (method == "GET" and self.path.startswith("/v1/requests/") and self.live_token(name)) \
                and not self.server.limiter.check(ip):
            slog(name, f"RATE-LIMITED {ip} client={name}")
            self.send(429, "too many requests\n")
            return None
        used_serial(name, serial)
        cas = sorted(set(re.findall(r"[0-9a-f]{64}", (self.headers.get("X-Remote-Keyfile-CA") or "").lower())))[:8]
        if cas:
            note_cas(name, cas)
        return name, serial

    def locked(self, name):
        """The key server is locked (passphrase set, restarted, not unlocked yet): answer 503 with "locked": true (True).
        The plugin keeps asking every retry_after seconds for up to expires_in, waiting for someone to unlock it."""
        if not vault_locked():
            return False
        if time.time() - LOCKED_LOGGED.get(name, 0) >= 600:   # it asks every few seconds: logged every 10 minutes
            LOCKED_LOGGED[name] = time.time()
            slog(name, f"LOCKED: {self.command} {self.path.split('?')[0][:64]} from client={name} ({self.client_address[0]}) "
                       "waits: the key server is locked until someone unlocks it")
        wait, every = approval_minutes(name, "unlock") * 60, poll_seconds("unlock")
        self.send(503, json.dumps({"locked": True, "message": "the key server is locked: waiting for someone to unlock it "
                                   "on its web page", "expires_in": wait, "retry_after": every}) + "\n",
                  "application/json", [("X-Remote-Keyfile-Locked", "1"), ("Retry-After", str(every))])
        return True

    def paused(self, name):
        """name is paused: answer 503 "paused: ..." (True). Its plugin then gives up this boot's or Fetch's request
        instead of retrying, and says why; X-Remote-Keyfile-Paused is when it ends (epoch seconds, 0: until resumed)."""
        p = pause_of(meta(name))
        if not p:
            return False
        slog(name, f"PAUSED: refused {self.command} {self.path.split('?')[0][:64]} from client={name} "
                   f"({self.client_address[0]}): paused {pause_text(p)}")
        hd = [("X-Remote-Keyfile-Paused", str(int(p["until"])))]
        if p["until"]:
            hd.append(("Retry-After", str(max(1, int(p["until"] - time.time())))))
        self.send(503, f"paused: the key server is not answering this server's requests {pause_text(p)}; "
                       "ask again once it resumes\n", headers=hd)
        return True

    def live_token(self, name):
        """Asking about one of its own open requests (POST /v1/requests gave the address): not rate limited."""
        r, _ = find_request(name, self.path.split("?")[0].removeprefix("/v1/requests/"))
        return bool(r) and r.get("state") in ("waiting", "approved")

    def polling(self, name, ip):
        """Asking again about the request that is waiting for approval (same request id, same address): not counted
        by the rate limit, since the plugin and its page poll it every few seconds."""
        rid = self.headers.get("X-Remote-Keyfile-Request", "")
        if not re.fullmatch(r"[0-9a-f]{16,64}", rid):
            return False
        r = approval(name) or {}
        return r.get("state") in ("waiting", "approved") and r.get("rid") == rid and r.get("ip") == ip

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
        if path.startswith("/v1/requests/"):
            return self.poll(name, c[1], path.removeprefix("/v1/requests/"), ip)
        if path != "/v1/passphrase":
            return self.send(404, "not found\n")
        try:
            enc = load_secret(name)
        except (OSError, Fail):
            return self.send(404, "no passphrase for this client\n")
        approved = ""
        if (meta(name) or {}).get("unlock_approval"):
            with LOCK:
                code, text = passphrase_gate(name, ip, self.headers.get("X-Remote-Keyfile-Request", ""))
            if code != "serve":
                return self.send(code, text, "application/json" if code == 202 else "text/plain; charset=utf-8")
            approved = text
        write_private(f"{cdir(name)}/last_seen", str(time.time()))
        slog(name, f"served the encrypted passphrase to client={name} from {ip}")
        self.send(200, enc, "application/octet-stream", [("X-Remote-Keyfile-Approved", approved)] if approved else [])

    def poll(self, name, serial, token, ip):
        """GET /v1/requests/<token>: wait (202), the passphrase or the renewed certificate (200), or why not."""
        if not re.fullmatch(r"[A-Za-z0-9_-]{20,64}", token):
            return self.send(404, "no such request\n")
        with LOCK:
            code, r = poll_request(name, token, ip)
            if code == "serve" and r["kind"] == "renew":
                m = meta(name)
                try:
                    crt = issue_renewal(name, m, serial, self.connection.getpeercert(binary_form=True),
                                        renewal_days(name, m, serial, approved=True))
                except (Fail, OSError) as e:
                    slog(name, f"renewal for {name} failed: {e}")
                    return self.send(500, "renewal failed\n")
                return self.send(200, crt, "application/x-pem-file")
            if code == "serve":
                try:
                    enc = load_secret(name)
                except (OSError, Fail):
                    return self.send(404, "no passphrase for this client\n")
                collected(name, r)
                approved = (f"{req_label(r)}; approved {stamp(r.get('decided', time.time()))} ({r.get('by', 'web UI')})"
                            if r.get("by") != "automatic" else "")
        if code != "serve":
            return self.send(code, r, "application/json" if code == 202 else "text/plain; charset=utf-8")
        write_private(f"{cdir(name)}/last_seen", str(time.time()))
        slog(name, f"served the encrypted passphrase to client={name} from {ip} (request {req_label(r)})")
        self.send(200, enc, "application/octet-stream", [("X-Remote-Keyfile-Approved", approved)] if approved else [])

    def check(self, name, ip):
        """GET /v1/check: the connection works both ways and a passphrase can be sent, without sending it.
        The handshake already proved the client holds the key of a certificate this server still knows; the stored
        ciphertext must be one RSA block of that certificate's key size (it was encrypted to that certificate)."""
        try:
            enc = load_secret(name)
        except (OSError, Fail):
            slog(name, f"check from client={name} ({ip}): no passphrase stored")
            return self.send(409, "no passphrase stored for this client\n")
        try:
            der = self.connection.getpeercert(binary_form=True)
            txt = openssl("x509", "-inform", "DER", "-in", "{0}", "-noout", "-text", files=[der]).decode()
            bits = int(re.search(r"Public-Key: \((\d+) bit\)", txt).group(1))
        except (Fail, AttributeError, ValueError):
            bits = 0
        if not bits or len(enc) * 8 != bits:
            slog(name, f"check from client={name} ({ip}): stored passphrase does not match its certificate's key")
            return self.send(409, "the stored passphrase does not match this certificate's key\n")
        m = meta(name) or {}
        slog(name, f"check OK for client={name} from {ip} (nothing sent)")
        self.send(200, json.dumps({"client": name, "passphrase": "ready", "bytes": len(enc),
                                   "certificate_expires": m.get("expires", ""), "renewal": renewal_waiting(m) or auto_renew_due(m) or approval_due(m),
                                   "renewal_needs_approval": approval_due(m),
                                   "auto_renew": m.get("auto_renew", True), "renew_window": renew_window(m),
                                   "unlock_approval": bool(m.get("unlock_approval")), "requests": 1,
                                   "cas": [ca_fp(p) for p in offered_cas()]}) + "\n",
                  "application/json")

    def do_POST(self):
        ip = self.client_address[0]
        if self.path == "/v1/requests":
            c = self.client("POST")
            if not c:
                return
            try:
                kind = {"unlock": "unlock", "renew": "renew"}.get(self.form(1024).get("kind", ""))
            except Fail:
                kind = None
            if not kind:
                return self.send(400, "kind: unlock or renew\n")
            if kind == "unlock" and not has_secret(c[0]):
                return self.send(404, "no passphrase for this client\n")
            with LOCK:
                code, body = create_request(c[0], kind, ip, c[1])
            return self.send(code, body, "application/json" if code == 201 else "text/plain; charset=utf-8")
        if self.path == "/v1/renew":
            c = self.client("POST")
            if not c:
                return
            try:
                crt = renew_client(c[0], c[1], self.connection.getpeercert(binary_form=True), ip)
            except (Fail, OSError) as e:
                slog(c[0], f"renewal for {c[0]} failed: {e}")
                return self.send(500, "renewal failed\n")
            if isinstance(crt, tuple):   # waiting for approval (202), denied (403), or expired (410)
                return self.send(crt[0], crt[1], "application/json" if crt[0] == 202 else "text/plain; charset=utf-8")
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
        slog(p['name'], f"PICKED UP pairing for client={p['name']} from {ip}")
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
VAULT_FAILS = Limiter(5, 15 * 60)   # wrong key server passphrases

# Styled after the Unraid plugin style guide (github.com/maxandcheeses/unraid-style-guide): Unraid's black menu bar
# and outlined uppercase buttons; sections with a line above; labels right-aligned beside their fields; one card per
# Unraid server; neutral greys as rgba(128,128,128,a) so light and dark both work; accents only with a meaning.
CSS = """
:root{color-scheme:light;--bg:#f2f2f2;--fg:#1c1b1b;--in:#c8c8c8;--foot:#e4e4e4;--a:#e22828;--b:#ff8c2f}
:root[data-theme=dark]{color-scheme:dark;--bg:#1c1b1b;--fg:#f2f2f2;--in:#555;--foot:#262626}
@media(prefers-color-scheme:dark){:root:not([data-theme]){color-scheme:dark;--bg:#1c1b1b;--fg:#f2f2f2;--in:#555;--foot:#262626}}
*{box-sizing:border-box}html,body{margin:0}
body{font:13px/1.6 clear-sans,"Clear Sans",Helvetica,Arial,sans-serif;background:var(--bg);color:var(--fg);min-height:100vh;display:flex;flex-direction:column}
a{color:#3c8dbc}
header{background:#000;color:#fff;display:flex;align-items:center;gap:2em;padding:0 20px;min-height:44px;flex-wrap:wrap}
header .grow{flex:1}
header button.link{color:#fff;text-decoration:none;text-transform:uppercase;letter-spacing:2px;font-size:12px;font-weight:bold;min-width:0;
 padding:13px 0 11px;border:0;border-bottom:2px solid transparent;background:none;cursor:pointer;font-family:inherit}
header button.link:hover{border-bottom-color:#fff;background:none}
header .theme{display:flex;gap:.5em;align-items:center;color:#999;cursor:pointer}header .theme svg{flex:none}
header .theme select{color:#fff;background:transparent;border:0;border-bottom:1px solid #555;min-width:0;width:auto;padding:2px 22px 2px 4px;
 font-size:11px;font-weight:bold;letter-spacing:2px;text-transform:uppercase}
header .theme select option{background:#000;color:#fff}
header .brand{font-weight:bold;letter-spacing:2px;text-transform:uppercase;font-size:12px;color:var(--b)}
main{flex:1;width:100%;max-width:1500px;margin:0 auto;padding:14px 20px 40px}
.title{display:flex;align-items:center;gap:.6em;font-size:1.25em;letter-spacing:1.5px;padding:.3em .6em;margin:0 0 .6em;
 background:rgba(128,128,128,.06);border:1px solid rgba(128,128,128,.3)}
.title i{font-style:normal;color:#888}
.section{margin-top:1.5em;padding-top:.5em;border-top:1px solid rgba(128,128,128,.3);font-weight:bold}
.section.first,.setbody>.section:first-child{margin-top:.4em;border-top:0}
.head{display:flex;flex-wrap:wrap;align-items:center;gap:.5em 2em}.head .grow{flex:1}
.coll{cursor:pointer;user-select:none}.coll:focus-visible{outline:1px dotted #888}
.chev{display:inline-block;width:1em;font-size:.85em;transition:transform .15s}.coll[aria-expanded=true] .chev{transform:rotate(90deg)}
.intro{margin:.4em 0 .8em;color:#888;font-size:.9em;font-weight:normal;max-width:60em}
.sub,.mute{color:#888}.sub{font-size:.9em}
dl{display:flex;align-items:baseline;gap:0 1em;margin:.4em 0}
dt{flex:0 0 35%;max-width:35%;text-align:right}dd{flex:1;margin:0;min-width:0}
.help{display:block;color:#888;font-size:.9em;margin-top:3px}
.row{display:inline-flex;flex-wrap:wrap;align-items:center;gap:8px}
.buttons{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
input[type=text],input[type=password],input[type=number],select{font:inherit;color:inherit;background:transparent;border:0;
 border-bottom:1px solid var(--in);padding:4px 6px;width:340px;max-width:100%;border-radius:0;outline:none}
input[type=number]{width:7em}select{width:auto;min-width:0;padding-right:22px;cursor:pointer}select option{background:var(--bg);color:var(--fg)}
input:focus,select:focus{border-bottom-color:var(--b)}
/* buttons: a real 1px border painted with the brand gradient (border-box) over the colour behind the button
   (padding-box, --fill: tinted where the button sits on a tinted box), so every edge is the same crisp width */
:root{--fill:var(--bg)}
.card-head,.login{--fill:color-mix(in srgb,var(--bg) 94%,#808080)}
.msg.err{--fill:color-mix(in srgb,var(--bg) 90%,#e05d44)}.msg.warn{--fill:color-mix(in srgb,var(--bg) 90%,#e0a000)}
.msg.ok{--fill:color-mix(in srgb,var(--bg) 90%,#3c3)}
button,.btn{font:inherit;font-size:11px;line-height:16px;font-weight:bold;text-transform:uppercase;letter-spacing:1.5px;color:var(--b);cursor:pointer;
 text-decoration:none;display:inline-block;text-align:center;min-width:6em;padding:4px 11px;margin:0;border:1px solid transparent;border-radius:6px;
 background:linear-gradient(var(--fill),var(--fill)) padding-box,linear-gradient(90deg,var(--a),var(--b)) border-box}
button:hover,.btn:hover,.menu[open]>summary.btn{background:linear-gradient(90deg,var(--a),var(--b)) border-box;color:#fff}
button:disabled{opacity:.4;cursor:default}
button:disabled:hover{background:linear-gradient(var(--fill),var(--fill)) padding-box,linear-gradient(90deg,var(--a),var(--b)) border-box;color:var(--b)}
button.small,.btn.small{min-width:0;padding:2px 9px;font-size:10px;line-height:14px}
form.inline{display:inline;margin:0}
/* a button with a dropdown (Renew ▾, Resume ▾): one control, joined; the borders overlap into one thin divider */
.split{display:inline-flex;vertical-align:middle;align-items:stretch}.split>form,.split>.menu{display:flex}
.split>form>button{border-top-right-radius:0;border-bottom-right-radius:0}
.split .caret{margin-left:-1px;padding:2px 6px;letter-spacing:0;border-top-left-radius:0;border-bottom-left-radius:0;height:100%;
 background:linear-gradient(var(--fill),var(--fill)) padding-box,linear-gradient(var(--b),var(--b)) border-box}
.split .caret:hover,.split .menu[open]>.caret{background:var(--b);color:#fff}
.ok{color:#3c3}.warn{color:#e0a000}.bad{color:#e05d44}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.code{font:bold 2em/1.2 ui-monospace,Menlo,Consolas,monospace;letter-spacing:.08em}
input[type=file]{font:inherit;font-size:.9em;color:#888}
input[type=file]::file-selector-button{font:inherit;font-size:10px;line-height:14px;font-weight:bold;text-transform:uppercase;letter-spacing:1.5px;
 color:var(--b);cursor:pointer;padding:2px 9px;margin-right:10px;border:1px solid transparent;border-radius:6px;
 background:linear-gradient(var(--fill),var(--fill)) padding-box,linear-gradient(90deg,var(--a),var(--b)) border-box}
input[type=file]::file-selector-button:hover{background:linear-gradient(90deg,var(--a),var(--b)) border-box;color:#fff}
textarea{width:100%;max-width:640px;height:15rem;font:12px/1.35 ui-monospace,Menlo,Consolas,monospace;border:1px solid rgba(128,128,128,.3);
 background:transparent;color:var(--fg);padding:.6rem}
details>summary{cursor:pointer}
/* one card per Unraid server */
.card{border:1px solid rgba(128,128,128,.3);border-radius:6px;margin:0 0 12px}
.card-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:8px 12px;border-bottom:1px solid rgba(128,128,128,.2);
 background:rgba(128,128,128,.06);border-radius:6px 6px 0 0}
.card-title{flex:1;min-width:10em;display:flex;align-items:center;gap:8px;font-size:1.05em}
.actions{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr))}
.cell{padding:8px 12px;min-width:0;overflow-wrap:anywhere}.cell+.cell{border-left:1px solid rgba(128,128,128,.15)}
.label{font-size:.8em;text-transform:uppercase;letter-spacing:.04em;color:#888;margin-bottom:4px}
.problem{padding:6px 12px;border-top:1px solid rgba(128,128,128,.15)}
.srvset{border-top:1px solid rgba(128,128,128,.15)}
.srvset>summary{padding:8px 12px;font-size:.92em;font-weight:bold;color:var(--b);cursor:pointer;list-style:none;display:flex;align-items:center;gap:.45em}
.srvset>summary::-webkit-details-marker{display:none}
.srvset>summary::before{content:"⚙";font-size:1.15em;font-weight:normal}
.srvset>summary::after{content:"▸";font-size:.8em;transition:transform .15s}.srvset[open]>summary::after{transform:rotate(90deg)}
.srvset>summary:hover{text-decoration:underline}.srvset>summary:focus-visible{outline:1px dotted currentColor}
.srvset[open]>summary{border-bottom:1px solid rgba(128,128,128,.15)}
.subsec{margin:1.2em 0 0;padding-top:.7em;border-top:1px dashed rgba(128,128,128,.3);font-weight:bold}
.subsec.first{margin-top:.4em;border-top:0;padding-top:0}.subsec.savebar{margin-top:.6em;padding-top:0}
.howto{margin:0 0 .8em;font-size:.92em;max-width:60em}.howto>summary{color:#888}.howto[open]>summary{margin-bottom:.3em}
.howto ol{margin:.2em 0 .4em;padding-left:1.6em}.howto li{margin:.25em 0;line-height:1.45}
.places label{margin-right:1em;white-space:nowrap}.places .mute{opacity:.6}
.dpick{display:flex;flex-wrap:wrap;gap:.3em 1.2em;margin:.5em 0 .2em;max-width:44em;max-height:14em;overflow:auto}
.dpick label{white-space:nowrap;cursor:pointer}
[hidden]{display:none!important}
.dusers{display:flex;flex-direction:column;align-items:flex-start;gap:.35em;margin:.5em 0 .2em}
.duser{display:flex;gap:.6em;align-items:center}.duser .uid{width:13em}.duser .note{width:18em}
.duser .x{all:unset;cursor:pointer;opacity:.6;font-size:1.3em;line-height:1;padding:0 .3em}
.duser .uid.dup{border-color:#e05d44;outline:1px solid #e05d44}
.duser .x:hover,.duser .x:focus-visible{opacity:1;outline:1px solid currentColor;outline-offset:1px}.dpick .help,.dpick .bad{flex-basis:100%}.srvset>form{padding:4px 12px 10px}.problem form{margin-left:.6em}
.tabs{display:flex;gap:.2em;margin:0 0 1em;border-bottom:1px solid rgba(128,128,128,.3)}
.tabs a{padding:.5em 1em;color:inherit;text-decoration:none;border-bottom:2px solid transparent;margin-bottom:-1px;opacity:.7}
.tabs a:hover{opacity:1}.tabs a.on{opacity:1;border-bottom-color:var(--b);font-weight:bold}
.tabs a:focus-visible{outline:1px dotted #888}
.pill{font-size:.75em;padding:1px 8px;border-radius:10px;border:1px solid currentColor;font-weight:normal;white-space:nowrap}
.empty{color:#888;margin:.4em 0 1em}
/* menus: a details element, so they work without script; the script closes others and on Escape */
.menu{position:relative;display:inline-block}.menu>summary{list-style:none}.menu>summary::-webkit-details-marker{display:none}
.kebab{cursor:pointer;padding:2px 8px;border-radius:4px;font-size:1.2em;line-height:1.2;color:inherit}
.kebab:hover,.menu[open]>.kebab{background:rgba(128,128,128,.18)}
.menu-list{position:absolute;right:0;top:calc(100% + 4px);z-index:9004;min-width:190px;padding:4px 0;text-align:left;border-radius:5px;
 background:var(--bg);border:1px solid rgba(128,128,128,.35);box-shadow:0 6px 24px rgba(0,0,0,.35)}
.menu-list form{margin:0}.menu-head{padding:4px 14px 6px;color:#888;font-size:.85em}
.menu-list hr{margin:4px 0;border:0;border-top:1px solid rgba(128,128,128,.25)}
.menu-list button,.menu-list a{display:block;width:100%;min-width:0;padding:6px 14px;text-align:left;background:none;color:var(--fg);
 font-size:13px;font-weight:normal;text-transform:none;letter-spacing:0;text-decoration:none;border:0;white-space:nowrap}
.menu-list button:hover,.menu-list a:hover,.menu-list button:focus,.menu-list a:focus{background:rgba(128,128,128,.18);color:var(--fg);outline:none}
.menu-list .danger:hover,.menu-list .danger:focus{color:#e05d44}
/* compact table (codes waiting for pickup) */
table.list{border-collapse:collapse;margin:.4em 0}
table.list th,table.list td{padding:3px 14px 3px 0;text-align:left;font-weight:normal;vertical-align:middle}table.list th{color:#888;font-size:.9em}a.hsort{color:inherit;text-decoration:none}a.hsort:hover{color:var(--b)}
/* result and warning boxes */
.msg{display:flex;gap:.7em;align-items:flex-start;margin:.4em 0 .9em;padding:8px 12px;border-left:3px solid;line-height:1.45;max-width:60em}
.msg i{font-style:normal;font-weight:bold}.msg.err{border-color:#e05d44;background:rgba(224,93,68,.1)}.msg.err i{color:#e05d44}
.msg.ok i{color:#3c3}
.msg.warn{border-color:#e0a000;background:rgba(224,160,0,.1)}.msg.warn i{color:#e0a000}
.msg.ok{background:rgba(51,204,51,.1);display:inline-flex;align-items:center;gap:.55em;padding:5px 8px 5px 12px;border-left:0;border-radius:4px;box-shadow:0 1px 3px rgba(0,0,0,.15);transition:opacity .5s,transform .5s}
.msg.ok .grow{flex:0 1 auto}.msg.ok b{font-weight:600;margin-right:.35em}.msg.ok.fade{opacity:0;transform:translateY(-4px)}
.buttons .saved{color:#3c3;font-weight:600;align-self:center;margin-left:.4em;opacity:0;transition:opacity .4s}.buttons .saved.on{opacity:1}
.savemsg,.ajaxmsg{min-height:0}.savemsg .msg,.ajaxmsg .msg{margin:.5em 0 0}
.msg .grow{flex:1}.msg .dismiss{all:unset;cursor:pointer;opacity:.6;font-size:1.25em;line-height:1;padding:0 .2em}
.msg .dismiss:hover,.msg .dismiss:focus-visible{opacity:1;outline:1px solid currentColor;outline-offset:2px}
/* yes / no dialog */
.modal{position:fixed;inset:0;z-index:9000;background:rgba(0,0,0,.55);display:none;align-items:center;justify-content:center}
.modal.open{display:flex}
#hist{z-index:8900}
.dialog.wide{width:min(980px,96vw);max-height:88vh;display:flex;flex-direction:column}
.dialog.wide h3{display:flex;align-items:center;justify-content:space-between;gap:12px}
.dialog .x{all:unset;cursor:pointer;opacity:.7;font-size:1.4em;line-height:1;padding:0 4px;margin-right:-4px}
.dialog .x:hover,.dialog .x:focus-visible{opacity:1}.dialog .x:focus-visible{outline:1px solid currentColor;outline-offset:1px}
.hbody{overflow:auto;padding:4px 16px 16px}
.dialog{width:min(520px,94vw);border-radius:6px;background:var(--bg);border:1px solid rgba(128,128,128,.35);box-shadow:0 10px 40px rgba(0,0,0,.5)}
.dialog h3{margin:0;font-size:1.15em;padding:12px 16px;border-bottom:1px solid rgba(128,128,128,.3)}
.dialog p{margin:0;padding:12px 16px;line-height:1.5}
.dlg-foot{padding:10px 16px;border-top:1px solid rgba(128,128,128,.3);display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end}
main:has(.login)>.title{display:none}
.login{max-width:380px;margin:14vh auto 0;padding:24px 28px 20px;border:1px solid rgba(128,128,128,.35);border-radius:6px;background:rgba(128,128,128,.06)}
.login h2{margin:0 0 4px;font-size:1.25em;text-align:center}.login .sub{text-align:center;margin:0 0 18px;opacity:.7;font-size:.92em}
.login dl{display:block;margin:0 0 14px}.login dt{max-width:none;text-align:left;margin:0 0 6px;padding:0}.login dd{margin:0}
.login input[type=password]{width:100%;box-sizing:border-box}.login .buttons{justify-content:center;display:flex}.login .buttons button{width:100%}
footer{background:var(--foot);color:#888;font-size:11px;padding:5px 20px;display:flex;justify-content:space-between;gap:1em;flex-wrap:wrap}
@media(max-width:1100px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.cell:nth-child(odd){border-left:0}
 .cell:nth-child(n+3){border-top:1px solid rgba(128,128,128,.15)}}
@media(max-width:640px){.grid{grid-template-columns:minmax(0,1fr)}.cell+.cell{border-left:0;border-top:1px solid rgba(128,128,128,.15)}
 dl{flex-direction:column}dt,.login dt{flex:none;max-width:none;text-align:left}}
"""

ICONS = {"err": "&#10005;", "ok": "&#10003;", "warn": "!"}


def where_text(m, kind):
    return " or ".join(PLACE_LABEL[w] for w in places(m, kind))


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
    """A message box. ok: one compact line that fades after a few seconds; the others stay until dismissed."""
    return (f'<div class="msg {kind}" role="{"alert" if kind == "err" else "status"}"><i>{ICONS[kind]}</i><div class="grow"><b>{esc(title)}</b>'
            + ((f' {esc(text)}' if kind == "ok" else f'<br>{esc(text)}') if text else "")
            + '</div><button type="button" class="dismiss" title="Dismiss" aria-label="Dismiss">&times;</button></div>')


def sel(on):
    return " selected" if on else ""


def setform(action, s, defaults=None):
    """A settings section's form: its Save, Cancel and Reset (setbar) work in the page's script; defaults are what Reset fills in."""
    return (f'<form method="post" action="{action}" class="setform"'
            + (f' data-defaults="{esc(json.dumps(defaults))}"' if defaults is not None else "") + f'>{s}')


def setbar(reset=True, save="Save"):
    """Save (only after a change), Cancel (back to what is saved) and Reset (fill in the defaults; Save keeps them)."""
    return row("&nbsp;", f'<div class="buttons"><button class="save">{save}</button><button type="button" class="cancel">Cancel</button>'
               + ('<button type="button" class="reset" title="Fill in the defaults (not saved until you press Save)">Reset to defaults</button>'
                  if reset else "") + '</div>')


def form_expiry(f, default):
    """The expiry chosen in a form: one of EXPIRY_CHOICES, or Custom with its days; "same" stays None (Renew)."""
    exp = f.get("expires", default)
    if exp == "same":
        return None
    if exp == "custom":
        days = f.get("days", "").strip()
        if not re.fullmatch(r"\d{1,4}", days):
            raise Fail("enter the number of days the certificate is valid (1 to 7305)")
        return days + "d"
    if exp not in dict(EXPIRY_CHOICES):
        raise Fail("choose when the certificate expires")
    return exp


def row(label, body, help_=""):
    return f'<dl><dt>{label}</dt><dd>{body}' + (f'<span class="help">{help_}</span>' if help_ else "") + '</dd></dl>'


class AdminHandler(BaseHandler):
    def session(self, touch=True):
        """The logged-in session, or None. touch=False (background polling) leaves the idle timer alone, so an
        open page doesn't keep the login alive by itself."""
        m = re.search(r"(?:^|;\s*)rk_session=([A-Za-z0-9_-]{20,})", self.headers.get("Cookie", ""))
        s = SESSIONS.get(m.group(1)) if m else None
        now = time.time()
        if not s or s["expires"] < now or s["end"] < now or s["stamp"] != admin_stamp():
            if m:
                SESSIONS.pop(m.group(1), None)
            return None
        if touch:
            s["expires"] = now + SESSION_IDLE
        return s

    def events(self):
        """Held open by the page: "data: {"names": [...]}" when servers change ("*": the list, pickups or settings),
        a comment line every LIVE_PING s to keep it open. Ends when the login does (the page then reloads)."""
        if not self.session(touch=False):
            return self.send(401, "not logged in\n")
        self.close_connection = True
        self.send_response(200)
        for k, v in (("Content-Type", "text/event-stream"), ("Cache-Control", "no-store"), ("X-Accel-Buffering", "no"),
                     ("X-Content-Type-Options", "nosniff")):
            self.send_header(k, v)
        self.end_headers()
        try:
            self.connection.settimeout(LIVE_PING + 15)
            self.wfile.write(b"retry: 3000\n\n")
            self.wfile.flush()
            marks, quiet = state_marks(), time.time()
            while self.session(touch=False):
                with LIVE:
                    LIVE.wait(LIVE_CHECK)
                time.sleep(0.15)   # let a burst of writes finish
                now = state_marks()
                names = sorted(k for k in set(now) | set(marks) if now.get(k) != marks.get(k))
                marks = now
                if names:
                    self.wfile.write(f"data: {json.dumps({'names': names})}\n\n".encode())
                    self.wfile.flush()
                    quiet = time.time()
                elif time.time() - quiet >= LIVE_PING:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    quiet = time.time()
            self.wfile.write(b"event: logout\ndata: {}\n\n")
            self.wfile.flush()
        except (OSError, ssl.SSLError):
            pass   # the page went away

    def theme(self):
        m = re.search(r"(?:^|;\s*)rk_theme=(light|dark)\b", self.headers.get("Cookie", ""))
        return m.group(1) if m else "auto"

    def page(self, title, body, s=None, code=200, headers=()):
        nonce = secrets.token_urlsafe(16)
        th = self.theme()
        nav = f'<span class="brand">{esc(APP_TITLE)}</span>'
        toggle = ('<label class="theme" for="theme" title="Theme"><svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">'
                  '<circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" stroke-width="1.5"/>'
                  '<path d="M8 1.5a6.5 6.5 0 0 1 0 13z" fill="currentColor"/></svg>'
                  '<select id="theme" aria-label="Theme">' + "".join(
            f'<option value="{v}"{" selected" if th == v else ""}>{v.capitalize()}</option>'
            for v in ("auto", "light", "dark")) + '</select></label>')
        nav += f'<span class="grow"></span>{toggle}'
        if s:
            nav += (f'<form class="inline" method="post" action="/logout">{self.csrf_field(s)}'
                    '<button class="link">Log out</button></form>')
        foot = (f'<footer><span>{esc(APP_TITLE)} key server &middot; {len(client_names())} server{'' if len(client_names()) == 1 else 's'}</span>'
                f'<span>API port {esc(os.environ.get("PORT", "8443"))} &middot; web UI port {esc(os.environ.get("ADMIN_PORT", "8444"))}</span></footer>'
                if s else "")
        doc = (f'<!DOCTYPE html><html lang="en"{"" if th == "auto" else f" data-theme={th}"}><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
               f'<title>{esc(title)} | {esc(APP_TITLE)}</title><style>{CSS}</style></head><body>'
               f'<header>{nav}</header><main><div class="title"><i>&#9638;</i>{esc(title)}</div>{self.banner(s)}{body}</main>{foot}'
               '<div class="modal" id="dlg" role="dialog" aria-modal="true" aria-labelledby="dlg-t"><div class="dialog"><h3 id="dlg-t"></h3>'
               '<p id="dlg-p"></p><div class="dlg-foot"><button type="button" id="dlg-y"></button>'
               '<button type="button" id="dlg-n">Cancel</button></div></div></div>'
               '<div class="modal" id="hist" role="dialog" aria-modal="true" aria-labelledby="hist-t"><div class="dialog wide">'
               '<h3><span id="hist-t">History</span><button type="button" class="x" id="hist-x" title="Close (Esc)" aria-label="Close">&times;</button></h3>'
               '<div class="hbody" id="hist-b"></div></div></div>'
               # Copy (a code or the bundle): navigator.clipboard needs https, else copy from a selection; "Select it" if neither works
               f'<script nonce="{nonce}">function rksel(t){{if(t.select){{t.select();return;}}var r=document.createRange();r.selectNodeContents(t);'
               'var w=getSelection();w.removeAllRanges();w.addRange(r);}'
               'document.addEventListener("click",function(e){var b=e.target.closest("[data-copy]");if(!b)return;'
               'var t=document.getElementById(b.dataset.copy),v=("value" in t?t.value:t.textContent).trim();'
               'function ok(){b.textContent="Copied";clearTimeout(b.rkt);b.rkt=setTimeout(function(){b.textContent="Copy";},1500);}'
               'function fb(){var ta=document.createElement("textarea");ta.value=v;ta.style.cssText="position:fixed;top:-1000px";'
               'document.body.appendChild(ta);ta.select();var done=false;try{done=document.execCommand("copy");}catch(x){}ta.remove();'
               'if(done)ok();else{rksel(t);b.textContent="Select it";}}'
               'if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(v).then(ok,fb);else fb();});'
               # yes / no before what can't be undone: the button says the verb ("Remove"); Escape cancels; focus starts on Cancel
               'var dlg=document.getElementById("dlg"),dy=document.getElementById("dlg-y"),dn=document.getElementById("dlg-n"),pend=null;'
               'function dclose(go){dlg.classList.remove("open");var f=pend;pend=null;if(go&&f)f.submit();}'
               'dy.addEventListener("click",function(){dclose(true);});dn.addEventListener("click",function(){dclose(false);});'
               'document.addEventListener("keydown",function(e){if(pend&&e.key==="Escape"){e.preventDefault();dclose(false);}},true);'
               'document.addEventListener("submit",function(e){var f=e.target;if(!f.matches||!f.matches("form[data-confirm]"))return;'
               'e.preventDefault();pend=f;document.getElementById("dlg-t").textContent=f.dataset.title||"Are you sure?";'
               'document.getElementById("dlg-p").textContent=f.dataset.confirm;dy.textContent=f.dataset.verb||"Yes";'
               'dlg.classList.add("open");dn.focus();});'
               # a server's history in a popup (the link still opens a page without script); Escape, x or a click outside closes it
               'var hd=document.getElementById("hist"),hb=document.getElementById("hist-b"),hlast=null;'
               'function hload(n,q,o){fetch("/history?part=1&name="+encodeURIComponent(n)+"&q="+encodeURIComponent(q||"")+"&order="+(o||"new"),{credentials:"same-origin",cache:"no-store"})'
               '.then(function(r){if(!r.ok)throw r;return r.text();}).then(function(t){hb.innerHTML=t;'
               'var f=hb.querySelector(".hsearch");if(f)f.addEventListener("submit",function(e){e.preventDefault();hload(n,f.querySelector("[name=q]").value,o);});'
               'var so=hb.querySelector(".hsort");if(so)so.addEventListener("click",function(e){e.preventDefault();hload(n,q,so.dataset.order);});'
               'var i=hb.querySelector("[name=q]");if(i&&q)i.focus();}).catch(function(){hb.innerHTML="<div class=empty>Could not load the history.</div>";});}'
               'function hopen(n){hlast=document.activeElement;document.getElementById("hist-t").textContent="History of "+n;hb.innerHTML="<div class=mute>Loading&hellip;</div>";'
               'hd.classList.add("open");document.querySelectorAll("details.menu[open],.menu details[open]").forEach(function(d){d.open=false;});hload(n,"");document.getElementById("hist-x").focus();}'
               'function hclose(){hd.classList.remove("open");if(location.hash.indexOf("#history=")===0)history.replaceState(null,"",location.pathname);if(hlast&&hlast.focus)hlast.focus();}'
               'document.addEventListener("click",function(e){var a=e.target.closest&&e.target.closest("[data-hist]");if(!a)return;e.preventDefault();var d=a.closest("details");if(d)d.open=false;hopen(a.dataset.hist);});'
               'document.getElementById("hist-x").addEventListener("click",hclose);'
               'hd.addEventListener("click",function(e){if(e.target===hd)hclose();});'
               'document.addEventListener("keydown",function(e){if(e.key==="Escape"&&!e.defaultPrevented&&!pend){'
               'if(hd.classList.contains("open")){e.preventDefault();hclose();}else if(document.querySelector(".histpage"))location.href="/";}});'
               'if(location.hash.indexOf("#history=")===0)hopen(decodeURIComponent(location.hash.slice(9)));'
               # two tabs: Unraid servers and Global settings (#settings, or an error in a settings form, opens it)
               'var sp=document.getElementById("panel-servers"),sb=document.getElementById("panel-settings");'
               'if(sp&&sb){if(sb.dataset.open==="1"&&location.hash!=="#settings")history.replaceState(null,"","/#settings");'
               'var tab=function(){var st=location.hash==="#settings";sb.hidden=!st;sp.hidden=st;'
               '[["tab-servers",!st],["tab-settings",st]].forEach(function(t){var a=document.getElementById(t[0]);'
               'a.setAttribute("aria-selected",t[1]?"true":"false");a.classList.toggle("on",t[1]);});'
               'if(location.hash==="#servers"||location.hash==="#settings")window.scrollTo(0,0);};'
               'window.addEventListener("hashchange",tab);tab();}'
               # dropdown menus: one open at a time; a click elsewhere or Escape closes them
               # approver lists (Only these users): rows of ID + comment; where the service can, a list of people to tick
               'function el(t,a){var e=document.createElement(t);for(var k in a)e.setAttribute(k,a[k]);return e;}'
               'function approvers(w){var f=w.closest("form"),p=w.dataset.p,sel=w.querySelector("select"),box=w.querySelector(".dusers"),pk=w.querySelector(".dpick"),d=w.closest("details");'
               'function ch(){return f.querySelector("[name="+w.dataset.chan+"]");}'
               'function dm(){var t=f.querySelector("[name="+w.dataset.svc+"_to]");return !!t&&t.value==="dm";}'
               'function cv(){return dm()?"":ch().value.trim();}'
               'function rows(){return [].slice.call(box.querySelectorAll(".duser"));}'
               'function norm(v){return v.trim().replace(/^<@!?/,"").replace(/>$/,"");}'
               'function idof(r){return norm(r.querySelector(".uid").value);}'
               # an ID listed twice: marked, and the form can't be saved until one goes
               'function dups(){var seen={};rows().forEach(function(r){var i=r.querySelector(".uid"),id=idof(r),dup=!!id&&!!seen[id];'
               'i.setCustomValidity(dup?"Already listed above: remove one of them":"");i.classList.toggle("dup",dup);i.title=dup?"Already listed above":"";if(id)seen[id]=1;});}'
               'function has(id){return rows().some(function(r){return idof(r)===id;});}'
               'function tick(){dups();if(pk)pk.querySelectorAll("input[type=checkbox]").forEach(function(c){c.checked=has(c.value);});}'
               'function add(id,note){var r=el("div",{"class":"duser"}),i=el("input",{type:"text",name:p+"uid","class":"mono uid",placeholder:"user ID","aria-label":"User ID",autocomplete:"off"}),'
               'n=el("input",{type:"text",name:p+"note","class":"note",maxlength:"60",placeholder:"comment (who it is)","aria-label":"Comment",autocomplete:"off"}),x=el("button",{type:"button","class":"x",title:"Remove","aria-label":"Remove"});'
               'i.value=id||"";n.value=note||"";x.innerHTML="&times;";r.appendChild(i);r.appendChild(n);r.appendChild(x);box.insertBefore(r,box.querySelector(".dadd"));return r;}'
               'function blank(){return rows().filter(function(r){return !idof(r)&&!r.querySelector(".note").value.trim();})[0];}'
               'box.addEventListener("click",function(e){var t=e.target;if(t.classList.contains("x")){t.closest(".duser").remove();tick();}'
               'else if(t.classList.contains("dadd")){(blank()||add("","")).querySelector("input").focus();}});'
               'box.addEventListener("input",tick);'
               'function show(){var on=sel.value==="users";box.hidden=!on;if(pk)pk.hidden=!on;if(on&&!rows().length)add("","");if(on&&pk&&(!d||d.open)&&!w.closest("[hidden]")&&pk.dataset.ch!==(dm()?"@dm":cv()))load();}'
               'function load(){var c=cv();pk.dataset.ch=dm()?"@dm":c;if(!c&&!dm()){pk.innerHTML="<span class=help>Enter the channel first, then the list of its people loads.</span>";return;}'
               'pk.innerHTML="<span class=help>Loading the list of people&hellip;</span>";'
               'fetch("/chat-members?svc="+w.dataset.svc+"&channel="+encodeURIComponent(c)+"&name="+encodeURIComponent(w.dataset.for),{credentials:"same-origin",cache:"no-store"}).then(function(r){return r.json();}).then(function(j){'
               'pk.innerHTML="";if(j.error){pk.innerHTML="<span class=bad></span>";pk.firstChild.textContent=j.error;return;}'
               'if(j.members.length){var h=el("span",{"class":"help"});h.textContent="People (tick to add):";pk.appendChild(h);}'
               'j.members.forEach(function(m){var l=el("label",{}),c=el("input",{type:"checkbox",value:m.id});'
               'c.checked=has(m.id);c.onchange=function(){if(c.checked){if(!has(m.id)){var b=blank();if(b){b.querySelector(".uid").value=m.id;b.querySelector(".note").value=m.name;}else add(m.id,m.name);}}'
               'else rows().forEach(function(r){if(idof(r)===m.id)r.remove();});dups();};'
               'l.appendChild(c);l.appendChild(document.createTextNode(" "+m.name));pk.appendChild(l);});'
               'if(!j.members.length&&!j.note)pk.innerHTML="<span class=help>Nobody found to list: Add a user ID instead.</span>";'
               'if(j.note){var n=el("span",{"class":"help warn"});n.textContent=j.note;pk.appendChild(n);}'
               '}).catch(function(){pk.innerHTML="<span class=bad>Could not load the list of people.</span>";});}'
               'sel.addEventListener("change",show);f.addEventListener("change",function(e){if(e.target===ch()&&!dm()&&sel.value==="users"&&pk)load();});'
               'w.addEventListener("rk-show",show);if(d)d.addEventListener("toggle",function(){if(d.open)show();});show();}'
               'document.querySelectorAll(".approvers").forEach(approvers);'
               # a chat's Send requests to: direct messages need no channel, and go to listed people only
               'document.querySelectorAll("select.chatto").forEach(function(s){var sec=s.closest(".ifsvc");function t(){var on=s.value==="dm";'
               'sec.querySelectorAll(".ifchan").forEach(function(e){e.hidden=on;});'
               'sec.querySelectorAll(".approvers").forEach(function(a){var w=a.querySelector(".who");w.hidden=on;'
               'if(on){var x=w.querySelector("select");if(x.value!=="users")x.value="users";}a.dispatchEvent(new Event("rk-show"));});}'
               's.addEventListener("change",t);t();});'
               # a server's fold: per kind, Approve in and Wait only after approval; a chat's section only while a kind that asks ticks it
               'document.querySelectorAll(".srvset form").forEach(function(f){var u=f.querySelector("[name=approval]"),r=f.querySelector("[name=auto]");'
               'function t(){var on={unlock:u.value==="1",renew:r.value==="0"},used={},any=false;'
               '["unlock","renew"].forEach(function(k){f.querySelectorAll(".if-"+k).forEach(function(e){e.hidden=!on[k];});'
               'if(on[k])f.querySelectorAll("[name=p_"+k+"]:checked").forEach(function(c){used[c.value]=1;});});'
               'f.querySelectorAll(".ifsvc").forEach(function(e){var s=!!used[e.dataset.svc],was=e.hidden;if(s)any=true;e.hidden=!s;'
               'if(was&&s)e.querySelectorAll(".approvers").forEach(function(a){a.dispatchEvent(new Event("rk-show"));});});'
               '}'
               'f.addEventListener("change",t);t();});'
               # selects with a Custom choice show their extra field only then
               'document.querySelectorAll("select[data-custom]").forEach(function(s){var x=document.getElementById(s.dataset.custom);'
               'function t(){x.hidden=s.value!==(s.dataset.when||"custom");}s.addEventListener("change",t);t();});'
               # Add an Unraid server: hidden until Add server (#add), or when there are none yet, or after a failed add
               'var ab=document.getElementById("addbox");if(ab){var ash=function(){var on=location.hash==="#add"||ab.dataset.open==="1";ab.hidden=!on;'
               'if(location.hash==="#add"){ab.scrollIntoView({block:"start"});var n=document.getElementById("n");if(n)n.focus({preventScroll:true});}};'
               'window.addEventListener("hashchange",ash);ash();'
               'var ac=document.getElementById("addcancel");if(ac)ac.addEventListener("click",function(e){e.preventDefault();delete ab.dataset.open;'
               'history.replaceState(null,"","/#servers");ab.hidden=true;window.scrollTo(0,0);});}'
               'function rkmsg(box,k,t,hd){box.innerHTML="";var m=document.createElement("div"),i=document.createElement("i"),d=document.createElement("div"),h=document.createElement("b"),x=document.createElement("button");'
               'm.className="msg "+k;m.setAttribute("role",k==="err"?"alert":"status");i.innerHTML=k==="err"?"&#10005;":"&#10003;";d.className="grow";h.textContent=hd||(k==="err"?"Not saved":"Done");'
               'if(k==="ok")d.appendChild(document.createTextNode(t||h.textContent));'
               'else{d.appendChild(h);d.appendChild(document.createElement("br"));d.appendChild(document.createTextNode(t));}x.type="button";x.className="dismiss";x.title="Dismiss";x.setAttribute("aria-label","Dismiss");x.innerHTML="&times;";'
               'm.appendChild(i);m.appendChild(d);m.appendChild(x);box.appendChild(m);if(k==="ok")rkfade(m);}'
               # successes fade after a few seconds (hovering keeps them); errors stay until dismissed
               'function rkfade(m){var t,go=function(){t=setTimeout(function(){m.classList.add("fade");setTimeout(function(){m.remove();},500);},4000);};'
               'm.addEventListener("mouseenter",function(){clearTimeout(t);m.classList.remove("fade");});m.addEventListener("mouseleave",go);go();}'
               'document.querySelectorAll(".msg.ok").forEach(rkfade);'
               # settings forms (class setform): what they hold, and Reset filling in data-defaults ({name: value or [checked values]})
               'function rkser(f){var p=new URLSearchParams(new FormData(f));p.delete("csrf");return p.toString();}'
               'function rkis(e,v){return e.type==="checkbox"||e.type==="radio"?e.checked===(Array.isArray(v)?v.indexOf(e.value)>=0:e.value===v):e.value===v;}'
               'function rkfields(f,k){return [].slice.call(f.querySelectorAll("[name=\\""+k+"\\"]"));}'
               'function rkisdef(f,d){return Object.keys(d).every(function(k){return rkfields(f,k).every(function(e){return rkis(e,d[k]);});});}'
               'function rkapply(f,d){Object.keys(d).forEach(function(k){rkfields(f,k).forEach(function(e){if(rkis(e,d[k]))return;'
               'if(e.type==="checkbox"||e.type==="radio")e.checked=!e.checked;else e.value=d[k];e.dispatchEvent(new Event("change",{bubbles:true}));});});}'
               # Global settings sections: Save and Cancel only after a change; Reset only when not at the defaults already
               'document.querySelectorAll("form.setform").forEach(function(f){if(f.closest(".srvset"))return;'
               'var d=JSON.parse(f.dataset.defaults||"{}"),sv=f.querySelector("button.save"),cc=f.querySelector("button.cancel"),rs=f.querySelector("button.reset"),base=rkser(f);'
               'if(!sv)return;function upd(){var ch=rkser(f)!==base;sv.disabled=!ch;cc.disabled=!ch;if(rs)rs.disabled=rkisdef(f,d);}'
               'f.addEventListener("input",upd);f.addEventListener("change",upd);'
               'cc.addEventListener("click",function(){f.reset();upd();});if(rs)rs.addEventListener("click",function(){rkapply(f,d);upd();});upd();});'
               # a server's settings, in sections (Unlock, Renewal, each chat): each has its own Save (only its own
               # fields are sent and saved, in the background; the card's summary updates), Cancel (back to what is saved) and Reset
               'document.querySelectorAll(".srvset form").forEach(function(f){var d=f.closest("details"),dd=JSON.parse(f.dataset.defaults||"{}");'
               'function regrid(){fetch("/",{credentials:"same-origin",cache:"no-store"}).then(function(r){return r.text();}).then(function(t){'
               'var n=new DOMParser().parseFromString(t,"text/html").getElementById(d.id);if(!n)return;'
               'var g=n.closest(".card").querySelector(".grid"),o=d.closest(".card").querySelector(".grid");if(g&&o)o.replaceWith(document.importNode(g,true));});}'
               'f.addEventListener("submit",function(e){e.preventDefault();});'
               'var secs=[].slice.call(f.querySelectorAll(".setsec")).map(function(sec){'
               'var sv=sec.querySelector("button.save"),cc=sec.querySelector("button.cancel"),rs=sec.querySelector("button.reset"),out=sec.querySelector(".savemsg"),'
               'sd=sec.querySelector(".saved"),sdt=null,boxes=[].slice.call(sec.querySelectorAll(".dusers")),rows0=boxes.map(function(b){return b.innerHTML;});'
               'function mine(){var n={};sec.querySelectorAll("[name]").forEach(function(e){n[e.name]=1;});return n;}'
               'function defs(){var n=mine(),o={};Object.keys(dd).forEach(function(k){if(n[k])o[k]=dd[k];});return o;}'
               'function ser(){var n=mine(),p=new URLSearchParams();new FormData(f).forEach(function(v,k){if(n[k])p.append(k,v);});return p.toString();}'
               'var base=ser();function upd(){var ch=ser()!==base;sv.disabled=!ch;cc.disabled=!ch;if(rs)rs.disabled=rkisdef(f,defs());}'
               'function saved(t){sd.textContent=(t||"Saved.").replace(/\\.$/,"");sd.classList.add("on");clearTimeout(sdt);sdt=setTimeout(function(){sd.classList.remove("on");},2000);}'
               'function commit(){sec.querySelectorAll("input").forEach(function(i){if(i.type==="checkbox"||i.type==="radio")i.defaultChecked=i.checked;'
               'else if(i.type!=="hidden")i.defaultValue=i.value;});sec.querySelectorAll("option").forEach(function(o){o.defaultSelected=o.selected;});'
               'rows0=boxes.map(function(b){return b.innerHTML;});base=ser();upd();}'
               'sv.addEventListener("click",function(){var bad=[].filter.call(sec.querySelectorAll("input,select"),function(e){return !e.checkValidity();})[0];'
               'if(bad){if(bad.closest("[hidden]"))rkmsg(out,"err",bad.validationMessage);else bad.reportValidity();return;}'
               'sv.disabled=true;var n=mine(),p=new URLSearchParams();new FormData(f).forEach(function(v,k){if(n[k]||k==="csrf"||k==="name")p.append(k,v);});'
               'p.set("section",sec.dataset.sec);p.set("ajax","1");'
               'fetch(f.action,{method:"POST",body:p,credentials:"same-origin"}).then(function(r){return r.json();}).then(function(j){'
               'if(j.kind==="err"){rkmsg(out,"err",j.text);upd();return;}if(j.kind==="ok"){out.innerHTML="";saved(j.text);}else rkmsg(out,j.kind,j.text,"Saved");'
               'commit();regrid();}).catch(function(){rkmsg(out,"err","No answer from the key server.");upd();});});'
               'cc.addEventListener("click",function(){sec.querySelectorAll("input").forEach(function(i){if(i.type==="checkbox"||i.type==="radio")i.checked=i.defaultChecked;'
               'else if(i.type!=="hidden")i.value=i.defaultValue;});sec.querySelectorAll("option").forEach(function(o){o.selected=o.defaultSelected;});'
               'boxes.forEach(function(b,i){b.innerHTML=rows0[i];});sec.querySelectorAll("select").forEach(function(e){e.dispatchEvent(new Event("change",{bubbles:true}));});'
               'out.innerHTML="";sec.querySelectorAll(".ajaxmsg").forEach(function(x){x.innerHTML="";});upd();});'
               'if(rs)rs.addEventListener("click",function(){rkapply(f,defs());upd();});return upd;});'
               'function all(){secs.forEach(function(u){u();});}'
               'f.addEventListener("input",all);f.addEventListener("change",all);f.addEventListener("click",function(){setTimeout(all,0);});all();});'
               # buttons with data-ajax: post their form in the background (nothing typed is lost), show the answer below
               'document.addEventListener("click",function(e){var b=e.target.closest&&e.target.closest("button[data-ajax]");if(!b)return;e.preventDefault();'
               'var f=b.form,box=b.closest("dd").querySelector(".ajaxmsg"),p=new URLSearchParams(new FormData(f));if(b.name)p.set(b.name,b.value);p.set("ajax","1");b.disabled=true;'
               'var show=function(k,t){rkmsg(box,k,t,k==="err"?"Failed":"Done");};'
               'fetch(b.formAction,{method:"POST",body:p,credentials:"same-origin"}).then(function(r){return r.json();})'
               '.then(function(j){show(j.kind,j.text);}).catch(function(){show("err","No answer from the key server.");})'
               '.then(function(){b.disabled=false;});});'
               # message boxes: the x dismisses them
               'document.addEventListener("click",function(e){var b=e.target.closest&&e.target.closest(".msg .dismiss");'
               'if(b)b.closest(".msg").remove();});'
               # a server's Settings fold: opened by #set-NAME (its menu item links there)
               'function openSet(){var d=location.hash&&document.getElementById(decodeURIComponent(location.hash.slice(1)));'
               'if(d&&d.classList.contains("srvset")){d.open=true;d.scrollIntoView({block:"center"});'
               'document.querySelectorAll("details.menu[open]").forEach(function(m){m.open=false;});}}'
               'window.addEventListener("hashchange",openSet);openSet();'
               'function ms(){return document.querySelectorAll("details.menu");}'
               'document.addEventListener("toggle",function(e){var m=e.target;if(m.matches&&m.matches("details.menu")&&m.open)ms().forEach(function(o){if(o!==m)o.open=false;});},true);'
               'document.addEventListener("click",function(e){ms().forEach(function(m){if(!m.contains(e.target))m.open=false;});});'
               'document.addEventListener("keydown",function(e){if(e.key==="Escape")ms().forEach(function(m){m.open=false;});});'
               # live page: the key server says (GET /events) when something changed; the page fetches itself and swaps
               # the parts that differ ([data-live]: a card's head and body, approvals, banners, pickups). A part with a
               # menu open or a field in use waits; a server added or removed reloads the page when nothing is in use
               'var lv=document.getElementById("panel-servers"),ltm=null;'
               'function inuse(n){var a=document.activeElement;return !!(n.querySelector("details[open]")||(a&&n.contains(a)&&/^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)));}'
               'function idle(){var busy=false;document.querySelectorAll("#panel-servers input:not([type=hidden]),#panel-servers textarea").forEach(function(i){if(i.value&&i.type!=="number"&&!i.closest(".srvset"))busy=true;});'
               'return !busy&&!document.querySelector("details[open]")&&!document.querySelector(".modal.open");}'
               'function cards(d){return [].map.call(d.querySelectorAll("[data-card]"),function(c){return c.dataset.card;}).join(",");}'
               'function live(){ltm=null;fetch("/",{credentials:"same-origin",cache:"no-store"}).then(function(r){'
               'if(!r.ok||/\\/login/.test(r.url))throw "login";return r.text();}).then(function(t){'
               'var nd=new DOMParser().parseFromString(t,"text/html"),later=false;'
               'if(cards(nd)!==cards(document)||!!nd.querySelector(".empty[data-none]")!==!!document.querySelector(".empty[data-none]")){if(idle())location.reload();else later=true;}'
               'else nd.querySelectorAll("[data-live]").forEach(function(n){var o=document.querySelector("[data-live=\\""+n.dataset.live+"\\"]");'
               'if(!o||o.innerHTML===n.innerHTML)return;if(inuse(o)){later=true;return;}o.replaceWith(document.importNode(n,true));});'
               'if(later)soon(3000);}).catch(function(e){if(e==="login")location.reload();});}'
               'function soon(ms_){if(!ltm)ltm=setTimeout(live,ms_);}'
               'if(lv&&window.EventSource){var es=new EventSource("/events");es.onmessage=function(){soon(200);};'
               'es.addEventListener("logout",function(){es.close();location.reload();});'
               'es.onerror=function(){if(es.readyState===2)setTimeout(function(){location.reload();},15000);};'
               'setInterval(function(){if(!document.hidden)soon(0);},60000);'   # "3 min ago" and the like
               'document.addEventListener("visibilitychange",function(){if(!document.hidden)soon(0);});}'
               # theme: kept in a cookie by this browser; applied at once, and by the server on the next page
               'var ts=document.getElementById("theme");if(ts)ts.addEventListener("change",function(){'
               'var v=ts.value,r=document.documentElement;if(v==="auto")r.removeAttribute("data-theme");else r.setAttribute("data-theme",v);'
               'document.cookie=v==="auto"?"rk_theme=; Path=/; Max-Age=0; Secure; SameSite=Strict"'
               ':"rk_theme="+v+"; Path=/; Max-Age=31536000; Secure; SameSite=Strict";});'
               + EXPIRY_JS + '</script></body></html>')
        self.send(code, doc, "text/html; charset=utf-8", [
            ("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; connect-src 'self'; "
                                        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
            ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
            *headers])

    def banner(self, s):
        return self.lock_banner(s, getattr(self, "lock_err", "")) + self.temp_banner(s)

    def lock_banner(self, s, err=""):
        """Locked (key server passphrase set, restarted): the Unlock form, on every page."""
        if not s or not vault_locked():
            return ""
        return (f'<form method="post" action="/vault-unlock" class="msg err" role="alert">{self.csrf_field(s)}'
                f'{self.pm_user("key server passphrase")}<i>&#10005;</i>'
                '<div class="grow"><b>Locked: Unraid servers get no passphrase until you unlock the key server</b><br>'
                'It has a key server passphrase and was restarted, so it can\'t open the stored passphrases. Unraid servers '
                'that ask meanwhile are told it is locked and keep asking (up to their unlock wait).'
                + (f'<br><b>{esc(err)}</b>' if err else '')
                + '<span class="row" style="margin-top:6px"><input type="password" name="pw" aria-label="Key server passphrase" '
                'placeholder="key server passphrase" autocomplete="current-password" required autofocus> <button class="small">Unlock</button></span>'
                '</div></form>')

    def temp_banner(self, s):
        if not s or not admin_password_temporary():
            return ""
        return ('<div class="msg warn"><i>!</i><div><b>Temporary password</b><br>A new one is made every time the container '
                'starts. Set your own under <a href="#settings">Global settings</a>, Admin password, to keep it.</div></div>')

    def redirect(self, to, headers=()):
        self.send_response(303)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()

    @staticmethod
    def pm_user(name):
        """A username for password managers, which file a password under the username in its form: without one, the
        admin password and the key server passphrase would be one blank-username entry, autofilled into each other's
        fields. Not shown, never read by the server."""
        return f'<input type="text" name="username" value="{esc(name)}" autocomplete="username" style="display:none" tabindex="-1" aria-hidden="true">'

    def csrf_field(self, s):
        return f'<input type="hidden" name="csrf" value="{s["csrf"]}">'

    # pages
    def login_page(self, err="", code=200):
        self.page("Log in", '<div class="login"><h2>Key server</h2><div class="sub">Log in to manage it</div>' + (msg("err", err) if err else "")
                  + '<form method="post" action="/login">' + self.pm_user("admin")
                  + row('<label for="pw">Admin password:</label>',
                        '<input type="password" id="pw" name="password" autofocus autocomplete="current-password">')
                  + '<div class="buttons"><button>Log in</button></div></form></div>', code=code)

    def server_settings(self, s, cn, m, note=None):
        """A server's own settings, folded into its card (opened by Server settings… in its menu, or #set-NAME), in
        sections: Unlock, Renewal (each: automatic or after approval, where, how long), one per chat service ticked
        by either (with its own Delete after). note: (text, kind) after a save or a test: kind err (not saved), ok, info."""
        gate, auto = bool(m.get("unlock_approval")), m.get("auto_renew", True)
        text, kind = (note + ("err",))[:2] if note else ("", "")
        head = {"err": "Not saved", "ok": "Done", "info": "Saved"}.get(kind, "")
        c = esc(cn)

        def kind_rows(k, label, on_name, opts, intro):
            here = places(m, k)
            boxes = "".join(
                f'<label{"" if w == "web" or SERVICES[w].configured() else " class=mute"}><input type="checkbox" name="p_{k}" value="{w}"'
                f'{" checked" if w in here else ""}{"" if w == "web" or SERVICES[w].configured() or w in here else " disabled"}> '
                f'{"This web page" if w == "web" else SERVICES[w].label}</label> ' for w in PLACES)
            unset = [SERVICES[w].label for w in SERVICES if not SERVICES[w].configured()]
            return (f'<div class="setsec" data-sec="{k}"><div class="subsec{" first" if k == "unlock" else ""}">{label}</div><div class="intro">{intro}</div>'
                    + row(f'<label for="{k}-{c}">{label}:</label>',
                          f'<select id="{k}-{c}" name="{on_name}" data-kind="{k}">{opts}</select>')
                    + f'<div class="if-{k}">'
                    + row("Approve in:", f'<span class="row places">{boxes}</span>',
                          "at least one; the key server's command line can always approve or deny too"
                          + (f". {and_list(unset)} {'needs its bot' if len(unset) == 1 else 'need their bots'} set up under "
                             f'<a href="#settings">Global settings</a> first' if unset else ""))
                    + row(f'<label for="w{k}-{c}">Wait for approval:</label>',
                          f'<span class="row"><input type="number" id="w{k}-{c}" name="wait_{k}" min="{APPROVAL_MIN}" max="{APPROVAL_MAX}" '
                          f'value="{approval_minutes(cn, k)}" required> minutes</span>',
                          f"{APPROVAL_MIN} to {APPROVAL_MAX}. Its plugin keeps asking that long, then the request expires"
                          + (" and the array waits for its passphrase as usual" if k == "unlock" else "; it asks again at its next daily check"))
                    + '</div>' + self.secbar() + '</div>')

        out = (f'<details class="srvset" id="set-{esc(quote(cn))}"{" open" if note else ""}><summary>Server settings</summary>'
               + setform("/server-settings", self.csrf_field(s), {
                   "approval": "0", "auto": "1", "p_unlock": ["web"], "p_renew": ["web"],
                   "wait_unlock": str(approval_minutes(None, "unlock")), "wait_renew": str(approval_minutes(None, "renew")),
                   **{f"{k}_{x}": v for k in SERVICES for x, v in (("to", "channel"), ("chan", ""), ("who", "any"), ("rsame", "same"),
                                                                    ("rchan", ""), ("r_who", "any"), ("keep", "0"))}})
               + f'<input type="hidden" name="name" value="{c}">'
               + (msg(kind, head, text) if note else "")
               + kind_rows("unlock", "Unlock", "approval",
                           f'<option value="0"{sel(not gate)}>Automatically</option><option value="1"{sel(gate)}>Only after approval</option>',
                           "When this server asks for its passphrase: at boot, or Verify passphrase / Fetch and unlock now in its plugin.")
               + kind_rows("renew", "Renewal", "auto",
                           f'<option value="1"{sel(auto)}>Automatically, in its last days</option><option value="0"{sel(not auto)}>Only after approval</option>',
                           f"Its certificate renews in its last {renew_window(m)} days, with the same key and passphrase and no re-pairing. "
                           "Only after approval: its plugin asks and waits for Approve. Renew on its card allows a renewal any time."))
        for key, svc in SERVICES.items():
            cfg = chat_cfg(m, key)
            r = cfg.get("renew") or {}
            dm, hid = bool(cfg.get("dm")), (" hidden" if cfg.get("dm") else "")
            out += (f'<div class="ifsvc setsec" data-svc="{key}" data-sec="{key}"><div class="subsec">{svc.label}</div><div class="intro">With {svc.label} '
                    f'ticked under Approve in, requests are posted here with Approve and Deny buttons. Bot: {svc.status()}.</div>'
                    + self.chat_howto(key)
                    + row(f'<label for="{key}t-{c}">Send requests to:</label>',
                          f'<select id="{key}t-{c}" name="{key}_to" class="chatto"><option value="channel"{sel(not dm)}>A channel</option>'
                          f'<option value="dm"{sel(dm)}>Each approver, in a direct message</option></select>',
                          "Direct message: " + svc.dm_hint + ". The first answer counts; the other messages then show the outcome")
                    + f'<div class="ifchan"{hid}>'
                    + row(f'<label for="{key}c-{c}">Channel:</label>',
                          f'<input type="text" id="{key}c-{c}" name="{key}_chan" value="{esc(cfg.get("channel", ""))}" class="mono" autocomplete="off" '
                          f'placeholder="{"chat ID" if key == "telegram" else "channel ID"}">', svc.target_hint) + '</div>'
                    + self.approvers(cn, key, f"{key}_", cfg)
                    + row(f'<label for="{key}r-{c}">Renewal requests:</label>',
                          f'<select id="{key}r-{c}" name="{key}_rsame" data-custom="{key}rx-{c}" data-when="other">'
                          f'<option value="same"{sel(not r)}>Like the passphrase requests</option><option value="other"{sel(r)}>Elsewhere</option></select>',
                          "Elsewhere: a different channel, or different approvers")
                    + f'<div id="{key}rx-{c}"{"" if r else " hidden"}>'
                    + f'<div class="ifchan"{hid}>'
                    + row(f'<label for="{key}rc-{c}">Renewals\' channel:</label>',
                          f'<input type="text" id="{key}rc-{c}" name="{key}_rchan" value="{esc(r.get("channel", ""))}" class="mono" autocomplete="off">') + '</div>'
                    + self.approvers(cn, key, f"{key}_r_", r, renew=True) + '</div>'
                    + row("&nbsp;", f'<div class="buttons"><button formaction="/chat-test" name="svc" value="{key}" data-ajax>Send a test message</button></div>'
                          '<div class="ajaxmsg"></div>', "uses the settings above as they are now, without saving them")
                    + self.keep_rows(c, key, keep_minutes(m, key))
                    + self.secbar() + '</div>')
        out += '</form></details>'

        return out

    @staticmethod
    def keep_rows(c, key, km):
        """A chat's Delete the bot's messages after (fields {key}_keep, {key}_keepmin) and its Delete now."""
        custom = str(km) not in dict(KEEP_CHOICES)
        return (row(f'<label for="{key}k-{c}">Delete the bot\'s messages after:</label>',
                    f'<span class="row"><select id="{key}k-{c}" name="{key}_keep" data-custom="{key}km-{c}">'
                    + "".join(f'<option value="{v}"{sel(str(km) == v)}>{t}</option>' for v, t in KEEP_CHOICES)
                    + f'<option value="custom"{sel(custom)}>Custom&hellip;</option></select> '
                    f'<span id="{key}km-{c}" class="row"{"" if custom else " hidden"}>'
                    f'<input type="number" name="{key}_keepmin" min="1" max="{KEEP_MAX}" value="{km if km else 30}" aria-label="Minutes"> minutes</span></span>',
                    "this server's requests, tests and confirmations: each goes that long after it's answered or ends; "
                    "a request still open always stays")
                + row("&nbsp;", f'<div class="buttons"><button formaction="/chat-clear" name="svc" value="{key}" data-ajax>Delete the bot\'s '
                      'messages now</button></div><div class="ajaxmsg"></div>'))

    def save_section(self, n, sec, f, people):
        """Save one section of a server's settings: unlock or renew (automatic or after approval, where, how long),
        or a chat (discord, slack, telegram). Returns (kind, text) for the page."""
        m = meta(n)
        asks = lambda m_: {k for k, on in (("unlock", m_.get("unlock_approval")), ("renew", not m_.get("auto_renew", True))) if on}
        if sec in KINDS:
            label = KIND_TITLE[sec]
            gate = f.get("approval") == "1" if sec == "unlock" else bool(m.get("unlock_approval"))
            auto = f.get("auto") != "0" if sec == "renew" else m.get("auto_renew", True)
            on = gate if sec == "unlock" else not auto
            where = self.multi.get(f"p_{sec}", [])
            if on and not where:
                raise Fail(f"{label}, approve in: tick at least one place")
            set_server_settings(n, gate, auto, {sec: f.get(f"wait_{sec}", "")} if on else {}, {sec: where} if on else None)
            unset = [SERVICES[w].label for w in (where if on else []) if w in SERVICES and not chat_target(meta(n), w, sec)[0]]
            if unset:
                return "info", (f"Now set {and_list(unset)} below (its channel, or direct messages) and Save it there: "
                                "until then nothing is posted there.")
            return "ok", "Saved."
        if sec in SERVICES:
            key, svc = sec, SERVICES[sec]
            dm = f.get(f"{key}_to") == "dm"
            chan = DM if dm else f.get(f"{key}_chan", "").strip()
            keep = keep_field(f, key)
            if not chan:
                if any(key in places(m, k) for k in asks(m)):
                    raise Fail(f"{svc.label}: enter the channel (or untick {svc.label} under Approve in, and Save that first)")
                set_server_chat(n, key, "")
                set_keep_minutes(n, keep, key)
                return "ok", "Saved: off."
            renew = None
            if f.get(f"{key}_rsame") == "other":
                if not dm and not f.get(f"{key}_rchan", "").strip():
                    raise Fail(f"{svc.label}: enter the renewals' channel (or choose Like the passphrase requests)")
                renew = (DM if dm else f[f"{key}_rchan"],) + people(f"{key}_r_", dm)
            set_server_chat(n, key, chan, *people(f"{key}_", dm), renew=renew)
            set_keep_minutes(n, keep, key)
            return "ok", "Saved."
        raise Fail(f"no such section: {sec}")

    @staticmethod
    def secbar(reset=True):
        """A section's own Save (only after a change), Cancel (back to what is saved) and Reset (fill in the defaults)."""
        return (row("&nbsp;", '<div class="buttons"><button type="button" class="save">Save</button><button type="button" class="cancel">Cancel</button>'
                    + ('<button type="button" class="reset" title="Fill in the defaults (not saved until you press Save)">Reset to defaults</button>'
                       if reset else "")
                    + '<span class="saved" role="status" aria-live="polite"></span></div><div class="savemsg"></div>'))

    def approvers(self, cn, key, p, cfg, renew=False):
        """Who can approve in one chat: anyone, or rows of user ID + comment (with a member list where the service has
        one). Field names start with p ({p}who, {p}uid, {p}note)."""
        svc, users, notes = SERVICES[key], cfg.get("users", []), cfg.get("notes", {})
        return row(f'<label for="{p}w-{esc(cn)}">{"Who can approve renewals" if renew else "Who can approve"}:</label>',
                   f'<div class="approvers" data-p="{p}" data-svc="{key}" data-for="{esc(cn)}" data-chan="{p.removesuffix("r_") + ("r" if renew else "")}chan">'
                   f'<span class="row who"{" hidden" if cfg.get("dm") else ""}><select id="{p}w-{esc(cn)}" name="{p}who"><option value="any"{sel(not users)}>Anyone in the channel</option>'
                   f'<option value="users"{sel(users)}>Only these users</option></select></span>'
                   f'<div class="dusers"{"" if users else " hidden"}>'
                   + "".join(self.duser_row(p, u, notes.get(u, "")) for u in users)
                   + '<button type="button" class="small dadd">Add a user ID</button></div>'
                   + ('<div class="dpick" hidden></div>' if svc.picker else "") + '</div>',
                   ("Only these users: one per row, with a comment to tell them apart; &times; removes one. "
                    + ("Tick people in the list, or Add a user ID: " if svc.picker else "")
                    + f"{svc.user_hint}. Anyone else who presses a button is told it doesn't count"))

    @staticmethod
    def duser_row(p, uid="", note=""):
        """One approver: user ID, comment, remove (the page's script makes new ones the same way)."""
        return (f'<div class="duser"><input type="text" name="{p}uid" class="mono uid" placeholder="user ID" '
                f'aria-label="User ID" autocomplete="off" value="{esc(uid)}">'
                f'<input type="text" name="{p}note" class="note" maxlength="{NOTE_MAX}" placeholder="comment (who it is)" '
                f'aria-label="Comment" autocomplete="off" value="{esc(note)}">'
                '<button type="button" class="x" title="Remove" aria-label="Remove">&times;</button></div>')

    @staticmethod
    def chat_howto(key):
        steps = {
            "discord": ['Set up the bot once, under <a href="#settings">Global settings</a>, Discord.',
                        'In Discord: User Settings (the gear), Advanced, turn on <b>Developer Mode</b>. That adds Copy ID to menus.',
                        'Right-click the channel for this server\'s requests, <b>Copy Channel ID</b>, paste it under Channel. A private '
                        'channel: give the bot access first (channel settings, Permissions: View Channel, Send Messages, Read Message History).',
                        'Who can approve: anyone in the channel, or only the people you tick in the list (right-click someone, '
                        '<b>Copy User ID</b>, for anyone not listed).',
                        'Or, under Send requests to, <b>Each approver, in a direct message</b>: no channel; the bot writes to each '
                        'listed person. They must share a Discord server with the bot and allow direct messages from its members.'],
            "slack": ['Set up the app once, under <a href="#settings">Global settings</a>, Slack.',
                      'In the channel for this server\'s requests, invite the app: <span class="mono">/invite @your-app</span>.',
                      'The channel\'s ID: click its name, <b>About</b>; it\'s at the bottom (C012ABCDEF). Paste it under Channel.',
                      'Who can approve: anyone in the channel, or only the people you tick (their profile, ⋮, <b>Copy member ID</b> for anyone not listed).',
                      'Or, under Send requests to, <b>Each approver, in a direct message</b>: no channel; the app writes to each listed '
                      'person in its own Messages tab. It needs the <b>im:write</b> scope and the Messages Tab (Global settings, Slack).'],
            "telegram": ['Set up the bot once, under <a href="#settings">Global settings</a>, Telegram.',
                         'Add the bot to a group for this server\'s requests (or start a private chat with it: open it and press Start).',
                         'The chat ID: send a message in the group, then open <span class="mono">https://api.telegram.org/bot&lt;token&gt;/getUpdates</span> '
                         'before the key server picks it up, or add <b>@RawDataBot</b> to the group for a moment: it shows the chat ID '
                         '(a group\'s starts with -100).',
                         'Who can approve: anyone in the chat, or only these user IDs. When someone not listed presses a button, '
                         'the key server tells them their ID and logs it: add it here.',
                         'Or, under Send requests to, <b>Each approver, in a direct message</b>: no chat ID; the bot writes to each listed '
                         'user ID. Each must first open the bot and press <b>Start</b> (a bot can\'t write to someone first). A user\'s ID: '
                         '<b>@userinfobot</b> tells you yours.',
                         'Telegram lets a bot delete its messages in a group only within 48 hours.']}[key]
        return ('<details class="howto"><summary>How to set it up</summary><ol>' + "".join(f"<li>{x}</li>" for x in steps)
                + '<li>Press <b>Send a test message</b>, then Save.</li></ol></details>')

    def servers_page(self, s, err="", name="", code="", pw_msg="", ca_err="", settings_open=False, appr_err="", set_err=None, disc_msg=None,
                     hist_err="", vault_msg="", web_msg=""):
        """The one page: a card per Unraid server, codes waiting for pickup, Add an Unraid server (one tab), and Global settings (another)."""
        cards, expired, due = "", [], []     # servers that need someone to act
        for cn in client_names():
            m = meta(cn)
            left, win, auto = days_left(m), renew_window(m), m.get("auto_renew", True)
            arg = f'{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(cn)}">'
            problems = []
            pz = pause_of(m)
            if left <= 0:
                expired.append(cn)
                pill = '<span class="pill bad">expired</span>'
                problems.append('<span class="bad">The certificate has expired, so it is refused. Pair it again: New passphrase '
                                '(in the menu), then Re-pair on that server.</span>')
            elif pz:
                pill = '<span class="pill bad">paused</span>'
            elif (approval(cn, "renew") or {}).get("state") == "waiting":
                pill = '<span class="pill warn">renewal waiting for approval</span>'
            elif in_window(m) and not auto and not renewal_waiting(m):
                due.append(cn)
                pill = '<span class="pill warn">needs approval</span>'
                problems.append(f'<span class="warn">{"Marked as expiring" if m.get("force_due") and left > win else f"{int(left)} days left"} and its renewals need approval: it asks at its next daily '
                                'check (or Renew certificate in its plugin), and the request waits for Approve.</span>')
            elif renewal_pending(m):
                pill = '<span class="pill warn">renewal needs approval</span>'
            elif renewal_waiting(m):
                pill = '<span class="pill warn">renewal waiting</span>'
            elif (approval(cn) or {}).get("state") == "waiting":
                pill = '<span class="pill warn">waiting for approval</span>'
            elif m.get("force_due"):
                pill = '<span class="pill warn">marked as expiring</span>'
            else:
                pill = '<span class="pill ok">active</span>'
            if pz:
                problems.append(f'<span class="warn">Paused {esc(pause_text(pz))}, since {esc(stamp(pz.get("since", 0)))} '
                                f'({esc(pz.get("by", "?"))}). Its requests (passphrase, check, renewal) are refused as paused, and its '
                                'plugin stops asking until its next start; after resuming, use Fetch and unlock now there.'
                                + (' It resumes on its own when the time is up.' if pz["until"] else '') + '</span>'
                                f'<form class="inline" method="post" action="/pause">{arg}<input type="hidden" name="minutes" value="resume">'
                                '<button class="small">Resume now</button></form>')
            if renewal_pending(m):
                problems.append('<span class="warn">Renewal allowed, after approval (its renewals need it): its plugin asks at its next '
                                'daily check (or Renew certificate in its plugin), and the request waits for Approve.</span>'
                                f'<form class="inline" method="post" action="/renew-cancel">{arg}<button class="small">Cancel</button></form>')
            elif renewal_waiting(m):
                problems.append(f'<span class="warn">Renewal allowed: waiting for its plugin to collect it (until {esc(stamp(m["renew"]["until"]))}).</span>'
                                f'<form class="inline" method="post" action="/renew-cancel">{arg}<button class="small">Cancel</button></form>')
            if os.path.exists(CA_NEXT_CRT) and cn in ca_missing():
                problems.append('<span class="warn">Has not collected the new CA yet: it does at its next daily check.</span>')
            when = 'expired' if left <= 0 else 'in ' + human_days(int(left))
            gate = bool(m.get("unlock_approval"))
            renew_note = ('renewed, not used yet' if m.get("old_serial") and not renewal_waiting(m)
                          else f'renews on its own in its last {win} days' if auto
                          else f'asks in its last {win} days, then waits up to {approval_minutes(cn, "renew")} min for Approve')
            cards += (
                f'<div class="card" data-card="{esc(cn)}"><div class="card-head" data-live="head-{esc(cn)}"><div class="card-title"><b>{esc(cn)}</b>{pill}</div><div class="actions">'
                + self.pause_menu(s, cn, pz) +
                f'<span class="split"><form class="inline" method="post" action="/renew">{arg}<input type="hidden" name="expires" value="same">'
                f'<button class="small" title="Allow it to renew now, for {fmt_lifetime(lifetime(m))} like its current certificate'
                f'{"; its renewals need approval, so its request then waits for Approve" if not auto else ""}">Renew</button></form>'
                '<details class="menu"><summary class="btn small caret" title="Renew with a different length" '
                'aria-label="Renew with a different length">&#9662;</summary><div class="menu-list">'
                f'<form method="post" action="/renew">{arg}<div class="menu-head">Renew for</div>'
                + "".join(f'<button name="expires" value="{v}">{t}</button>'
                          for v, t in sorted(EXPIRY_CHOICES, key=lambda c: expiry_days(c[0])))
                + f'</form><hr><a href="/renew?name={quote(cn)}">Custom&hellip;</a></div></details></span>'
                '<details class="menu"><summary class="kebab" title="More" aria-label="More" aria-haspopup="menu">&#8942;</summary>'
                '<div class="menu-list" role="menu">'
                f'<a role="menuitem" href="#set-{quote(cn)}">Server settings&hellip;</a>'
                f'<a role="menuitem" href="/history?name={quote(cn)}" data-hist="{esc(cn)}">History</a>'
                f'<form method="post" action="/expiring">{arg}<input type="hidden" name="on" value="{"0" if m.get("force_due") else "1"}">'
                f'<button role="menuitem" title="Treat its certificate as in its last days: it renews, or asks for approval, at its '
                f'next daily check (or Renew certificate in its plugin). The certificate itself is unchanged.">'
                f'{"Clear expiring mark" if m.get("force_due") else "Mark as expiring"}</button></form>'
                f'<a role="menuitem" href="/add?replace={quote(cn)}">New passphrase&hellip;</a><hr>'
                f'<form method="post" action="/remove" data-title="Remove {esc(cn)}?" data-verb="Remove" data-confirm="Its certificate is '
                f'refused from its next connection, and it can no longer fetch its passphrase. To add it back, pair it again.">{arg}'
                '<button class="danger" role="menuitem">Remove&hellip;</button></form></div></details></div></div>'
                f'<div data-live="body-{esc(cn)}"><div class="grid">'
                f'<div class="cell"><div class="label">Certificate expires</div><div>{esc(m.get("expires", ""))}</div>'
                f'<div class="sub {"bad" if left <= 0 else "warn" if left <= win else ""}">{when}</div></div>'
                f'<div class="cell"><div class="label">Renewal</div><div>{"Automatic" if auto else "After approval"}</div>'
                f'<div class="sub">{renew_note}{"" if auto else ", in " + where_text(m, "renew")}</div></div>'
                f'<div class="cell"><div class="label">Unlock</div><div>{"After approval" if gate else "Automatic"}</div>'
                f'<div class="sub">{f"each request waits up to {approval_minutes(cn, 'unlock')} min for Approve in " + where_text(m, "unlock") if gate else "sent at boot without asking"}</div></div>'
                f'<div class="cell"><div class="label">Last fetched</div><div>{ago(last_seen(cn))}</div></div>'
                f'<div class="cell"><div class="label">Added</div><div>{ago(m.get("created"))}</div></div></div>'
                + "".join(f'<div class="problem">{x}</div>' for x in problems) + '</div>'
                + self.server_settings(s, cn, m, set_err[1:] if set_err and set_err[0] == cn else None) + '</div>')
        pend = ""
        for _, p in sorted(pending_items(), key=lambda x: x[1]["name"]):
            pend += (f'<tr><td>{esc(p["name"])}</td><td>{int((p["expires"] - time.time()) / 60) + 1} min</td><td>'
                     f'<form class="inline" method="post" action="/cancel">{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(p["name"])}">'
                     '<button class="small">Cancel</button></form></td></tr>')
        if pend:
            pend = ('<div class="section">Waiting for pickup</div><div class="intro">Codes the plugin has not collected yet.</div>'
                    f'<table class="list"><thead><tr><th>Server</th><th>Code expires in</th><th></th></tr></thead><tbody>{pend}</tbody></table>')
        appr = ""
        waiting = sorted(approvals_waiting(), key=lambda r: r["created"])
        for r in waiting:
            arg = (f'{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(r["name"])}">'
                   f'<input type="hidden" name="id" value="{esc(r["id"])}">')
            rm, ip, renew = meta(r["name"]) or {}, esc(r.get("ip", "?")), r["kind"] == "renew"
            rep_ = r.get("replaced") or {}
            buttons = (f'<form class="inline" method="post" action="/approve">{arg}<button class="small">Approve</button></form>'
                       f'<form class="inline" method="post" action="/deny">{arg}<button class="small">Deny</button></form>'
                       if "web" in places(rm, r["kind"]) else f'<span class="mute">approve or deny it in {where_text(rm, r["kind"])}</span>')
            if renew:
                what = (f'Asks for a renewed certificate (same key and passphrase): request <b class="mono">{req_label(r)}</b>, '
                        f'{stamp(r["created"])} ({ago(r["created"])}) from {ip}. Its certificate expires in '
                        f'{human_days(max(0, int(days_left(rm))))}. ')
                then = f'Approve lets it collect a certificate for {fmt_lifetime(lifetime(rm))}.'
            else:
                what = (f'Request <b class="mono">{req_label(r)}</b>, asked {stamp(r["created"])} ({ago(r["created"])}) from {ip}. '
                        + ((f'<b>It replaced a request from {esc(rep_.get("ip", "?"))} ({ago(rep_.get("created"))}), which was '
                            'declined: two places hold this certificate. Deny unless you know why.</b> ')
                           if rep_ and rep_.get("ip") != r.get("ip") else
                           ('It replaced an earlier request from the same address, which was revoked. ' if rep_ else '')))
                then = f'Approve lets {ip} fetch it once, within {APPROVAL_GRANT // 60} minutes.'
            appr += (f'<div class="card"><div class="card-head"><div class="card-title"><b>{esc(r["name"])}</b>'
                     f'<span class="pill warn">{"renewal " if renew else ""}waiting for approval</span></div>'
                     f'<div class="actions">{buttons}</div></div>'
                     f'<div class="problem">{what}<span class="sub">Expires in {int((r["expires"] - time.time()) / 60) + 1} min. '
                     f'{then}</span></div></div>')
        if appr:
            appr = ('<div class="section head first"><span class="grow">Waiting for approval</span></div>'
                    '<div class="intro">These servers need approval before they get their passphrase or a renewed certificate. '
                    'Approve only a start you expect: a stolen flash drive asks the same way.</div>' + appr)
        n_wait = len(waiting)
        n_paused = sum(1 for cn in client_names() if pause_of(meta(cn)))
        tabs = ('<nav class="tabs" role="tablist" aria-label="Sections">'
                '<a role="tab" id="tab-servers" href="#servers" aria-controls="panel-servers">Unraid servers'
                + ' <span data-live="nwait">' + (f'<span class="pill bad">{n_paused} paused</span> ' if n_paused else "")
                + (f'<span class="pill warn">{n_wait} waiting</span>' if n_wait else "") + '</span></a>'
                '<a role="tab" id="tab-settings" href="#settings" aria-controls="panel-settings">Global settings</a></nav>')
        self.page("Key server", tabs
                  + '<div id="panel-servers" role="tabpanel" aria-labelledby="tab-servers">'
                  + '<div data-live="appr">' + appr + '</div>' +
                  f'<div class="section head{"" if appr else " first"}"><span class="grow">Unraid servers</span>'
                  '<a class="btn small" href="#add">Add server</a></div>'
                  '<div class="intro">Each server fetches its passphrase with its own certificate; only the certificate\'s serial and '
                  f'the encrypted passphrase are kept here. Certificates renew in their last {RENEW_WINDOW} days (or last third '
                  'of their life), with the same key and passphrase.</div>'
                  + '<div data-live="banners">' + (msg("err", f"Certificate expired: {', '.join(expired)}",
                         "The key server refuses an expired certificate. Pair again: New passphrase here, then Re-pair in the "
                         "plugin.") if expired else "")
                  + (msg("warn", f"Renewal needs your approval: {', '.join(due)}",
                         "It is in its last days and its renewals need approval: it asks at its next daily check, and the request "
                         "shows here and in its chats.") if due else "") + '</div>'
                  + (cards or '<div class="empty" data-none>No servers yet. Add one below with a pairing code from its plugin.</div>')
                  + f'<div data-live="pend">{pend}</div>'
                  + f'<div id="addbox"{"" if (err or not cards) else " hidden"}{" data-open=1" if (err or not cards) else ""}>'
                  + self.add_form(s, err, name, code=code) + '</div></div>' + self.settings_block(s, pw_msg, ca_err, settings_open, appr_err, disc_msg, hist_err, vault_msg, web_msg), s)

    def pause_menu(self, s, name, p):
        """On a card: Pause for a while, until resumed, or a custom time; while paused, Resume (and change the time)."""
        arg = f'{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(name)}">'
        items = (f'<form method="post" action="/pause">{arg}<div class="menu-head">{"Pause instead for" if p else "Refuse its requests for"}</div>'
                 + "".join(f'<button role="menuitem" name="minutes" value="{n}">{t}</button>' for n, t in PAUSE_CHOICES)
                 + f'</form><a role="menuitem" href="/pause?name={quote(name)}">Custom&hellip;</a><hr>'
                 f'<form method="post" action="/pause" data-title="Pause {esc(name)} until resumed?" data-verb="Pause" data-confirm="'
                 f'{esc(name)} gets no passphrase, check or renewal until you press Resume here (or keyserver resume {esc(name)}). '
                 f'If it starts meanwhile, its array stays locked until you resume it and use Fetch and unlock now on it.">{arg}'
                 '<input type="hidden" name="minutes" value="0"><button role="menuitem">Until resumed&hellip;</button></form>')
        if p:
            return (f'<span class="split"><form class="inline" method="post" action="/pause">{arg}<input type="hidden" name="minutes" value="resume">'
                    f'<button class="small" title="Answer {esc(name)} again now">Resume</button></form>'
                    '<details class="menu"><summary class="btn small caret" title="Change how long" aria-label="Change how long">&#9662;</summary>'
                    f'<div class="menu-list" role="menu">{items}</div></details></span>')
        return (f'<details class="menu"><summary class="btn small" title="Refuse {esc(name)}\'s requests for a while" aria-haspopup="menu">'
                f'Pause &#9662;</summary><div class="menu-list" role="menu">{items}</div></details>')

    def pause_page(self, s, name, err="", amount="", unit="m"):
        p = pause_of(meta(name))
        self.page(f"Pause {name}",
                  f'<form method="post" action="/pause">{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(name)}">'
                  '<input type="hidden" name="minutes" value="custom">'
                  f'<div class="section">Pause {esc(name)} for a custom time</div>'
                  f'<div class="intro">While paused, {esc(name)}\'s requests (passphrase, check, renewal) are refused as paused, and '
                  'its plugin stops asking until its next start. It resumes on its own when the time is up. Other servers are '
                  'not affected.</div>'
                  + (msg("err", "Not paused", err) if err else "")
                  + (row("Now:", f'paused {esc(pause_text(p))}') if p else "")
                  + row('<label for="pa">Pause for:</label>',
                        f'<span class="row"><input type="number" id="pa" name="amount" min="1" max="{PAUSE_MAX}" step="1" required '
                        f'value="{esc(amount)}"> <select id="pu" name="unit" aria-label="Unit">'
                        + "".join(f'<option value="{v}"{" selected" if v == unit else ""}>{t}</option>'
                                  for v, t in (("m", "minutes"), ("h", "hours"), ("d", "days")))
                        + '</select></span>', f"up to {PAUSE_MAX // 1440} days; for longer, use Until resumed")
                  + row("&nbsp;", '<div class="buttons"><button>Pause</button><a class="btn" href="/">Cancel</a></div>')
                  + '</form>', s)

    def add_form(self, s, err="", name="", replace="", code=""):
        """The Add an Unraid server form (on the Servers page), or New passphrase for an existing server (its own page)."""
        e = msg("err", "Not saved", err) if err else ""
        if replace:
            head = (f'<div class="section">New passphrase for {esc(replace)}</div>'
                    '<div class="intro">For a changed array passphrase. To renew only the certificate, use Renew instead: no re-pairing.</div>'
                    + msg("warn", "Re-pair required",
                          f"The passphrase is encrypted to {replace}'s certificate, so this makes a new certificate and its current "
                          f"one stops working at once: {replace} can't fetch any passphrase until it has paired again. On {replace}: "
                          "Remote Keyfile, Re-pair, Generate pairing code, and enter that code below.")
                    + f'{e}'
                    f'<input type="hidden" name="name" value="{esc(replace)}"><input type="hidden" name="replace" value="1">')
        else:
            head = ('<div class="section" id="add">Add an Unraid server</div>'
                    '<div class="intro">The passphrase is encrypted to this server\'s new certificate at once, and never kept in plain text.</div>'
                    + e + row('<label for="n">Name:</label>', f'<input type="text" id="n" name="name" value="{esc(name)}" placeholder="tower" '
                          'autocomplete="off">', "letters, digits, . _ and -"))
        return (f'<form method="post" action="/add">{self.csrf_field(s)}{head}'
                + row('<label for="p1">Array passphrase:</label>', '<input type="password" id="p1" name="p1" autocomplete="new-password">')
                + row('<label for="p2">Passphrase again:</label>', '<input type="password" id="p2" name="p2" autocomplete="new-password">')
                + row('<label for="c">Pairing code from the plugin:</label>',
                      f'<input type="text" id="c" name="code" value="{esc(code)}" placeholder="ABCD-EFGH-JKLM-NPQR" required '
                      'pattern="[A-Za-z0-9 \\-]{16,24}" autocomplete="off" class="mono">',
                      'on the Unraid server: Settings, Remote Keyfile, Generate pairing code (Re-pair first if it is already paired)')
                + ("" if replace else row('<label for="u">Unlock:</label>',
                      '<select id="u" name="approval"><option value="0">Automatically at boot</option>'
                      '<option value="1">Only after approval here</option></select>',
                      "only after approval: each passphrase request waits for Approve on this page"))
                + row('<label for="x">Certificate expires after:</label>',
                      '<span class="row"><select id="x" name="expires">'
                      + "".join(f'<option value="{v}">{t}</option>' for v, t in EXPIRY_CHOICES)
                      + '<option value="custom">Custom (days)</option></select>'
                      '<span id="xc" style="display:none"><input type="number" id="xd" name="days" min="1" max="7305" step="1" '
                      'placeholder="days"> <span id="xh" class="mute"></span></span></span>',
                      f'how long each certificate lasts; it renews in its last {RENEW_WINDOW} days (or last third) for the same length')
                + row("&nbsp;", '<div class="buttons"><button>Save</button>' + ('<a class="btn" href="/">Cancel</a>' if replace else '<a class="btn" id="addcancel" href="/#servers">Cancel</a>') + '</div>')
                + '</form>')

    def add_page(self, s, err="", name="", replace="", code=""):
        if not replace:
            return self.servers_page(s, err, name, code)
        self.page("New passphrase", self.add_form(s, err, name, replace, code), s)

    def renew_page(self, s, name, err=""):
        m = meta(name) or {}
        self.page("Renew certificate",
                  f'<form method="post" action="/renew">{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(name)}">'
                  f'<div class="section">Renew {esc(name)}\'s certificate</div>'
                  f'<div class="intro">Allows {esc(name)} to renew now, however long its certificate has left: a new certificate for the key '
                  'it already has, so the same passphrase keeps working and it does not pair again. Its plugin collects it within the time '
                  'below: on its own (daily), or with Renew certificate. The current certificate keeps working until the new one is used.'
                  + (' Its renewals need approval: its request then waits for Approve.' if not m.get("auto_renew", True) else '') + '</div>'
                  + (msg("err", "Not saved", err) if err else "")
                  + row("Current certificate expires:", esc(m.get("expires", "-")))
                  + row('<label for="x">New certificate expires after:</label>',
                        '<span class="row"><select id="x" name="expires">'
                        + f'<option value="same">Same as now ({fmt_lifetime(lifetime(m))})</option>'
                        + "".join(f'<option value="{v}">{t}</option>' for v, t in EXPIRY_CHOICES)
                        + '<option value="custom">Custom (days)</option></select>'
                        '<span id="xc" style="display:none"><input type="number" id="xd" name="days" min="1" max="7305" step="1" '
                        'placeholder="days"> <span id="xh" class="mute"></span></span></span>', "counted from when the plugin collects it")
                  + row('<label for="al">Allowed for:</label>',
                        '<select id="al" name="allow">' + "".join(
                            f'<option value="{d}"{" selected" if d == renew_allow_days() else ""}>{d} day{"s" if d != 1 else ""}</option>'
                            for d in sorted(set(ALLOW_CHOICES) | {renew_allow_days()})) + '</select>',
                        "how long its plugin has to collect it (it checks daily); then the allowance lapses")
                  + row("&nbsp;", '<div class="buttons"><button>Allow renewal</button><a class="btn" href="/">Cancel</a></div>')
                  + '</form>', s)

    def history_body(self, s, name, q="", popup=False, old=False):
        """A server's history: newest first, or oldest first (old); the When header switches between them."""
        ev = history(name)
        days, kb = history_keep()
        size = os.path.getsize(hist_file(name)) if os.path.exists(hist_file(name)) else 0
        shown = [e for e in ev if q.lower() in e[1].lower()] if q else ev
        rows = "".join(f'<tr><td class="mono" style="white-space:nowrap">{esc(stamp(t))}</td><td>{esc(t_)}</td></tr>'
                       for t, t_ in (shown[:HIST_SHOW] if old else reversed(shown[-HIST_SHOW:])))
        flip = "new" if old else "old"
        sort = (f'<a class="hsort" href="/history?name={quote(name)}&amp;q={quote(q)}&amp;order={flip}" data-order="{flip}" '
                f'title="Show {"newest" if old else "oldest"} first">When {"&#9650;" if old else "&#9660;"}</a>')
        arg = f'{self.csrf_field(s)}<input type="hidden" name="name" value="{esc(name)}">'
        return (f'<div class="section head first"><span class="grow">{"" if popup else f"History of {esc(name)}"}</span>'
                f'<a class="btn small" href="/history.txt?name={quote(name)}">Download</a>'
                f'<form class="inline" method="post" action="/history-clear" data-title="Clear {esc(name)}\'s history?" data-verb="Clear" '
                f'data-confirm="Its events so far are deleted from the key server. The container log keeps its own copy.">{arg}'
                '<button class="small">Clear&hellip;</button></form>' + ("" if popup else '<a class="btn small" href="/">Back</a>') + '</div>'
                f'<div class="intro">Its requests (passphrase, checks, renewals), approval requests with the address that asked and '
                f'who approved or denied them, settings changes and pairing. No passphrases, keys or tokens. '
                f'{len(ev)} event{"s" if len(ev) != 1 else ""}, {max(1, size // 1024) if size else 0} KB; kept '
                f'{f"{days} days" if days else "with no age limit"}, at most {kb} KB (Global settings, Server history).</div>'
                f'<form method="get" action="/history" class="hsearch"><input type="hidden" name="name" value="{esc(name)}">'
                f'<input type="hidden" name="order" value="{"old" if old else "new"}">'
                + row('<label for="hq">Search:</label>', f'<span class="row"><input type="text" id="hq" name="q" value="{esc(q)}" '
                      'placeholder="approval, Discord, renew, an address..."> <button class="small">Search</button></span>')
                + '</form>'
                + (f'<div class="mute">Showing the {"oldest" if old else "newest"} {HIST_SHOW} of {len(shown)}: Download has them all.</div>' if len(shown) > HIST_SHOW else "")
                + (f'<table class="list"><thead><tr><th aria-sort="{"ascending" if old else "descending"}">{sort}</th><th>What</th></tr></thead><tbody>{rows}</tbody></table>'
                   if rows else '<div class="empty">Nothing recorded' + (' matches.' if q else ' yet.') + '</div>'))

    def history_page(self, s, name, q="", part=False, old=False):
        if part:   # the popup's contents
            return self.send(200, self.history_body(s, name, q, True, old), "text/html; charset=utf-8", [("Cache-Control", "no-store")])
        self.page(f"History: {name}", f'<div class="histpage">{self.history_body(s, name, q, old=old)}</div>', s)

    def result_page(self, s, name, bundle, scode):
        self.page("Saved",
                  msg("ok", f"{name} saved")
                  + '<div class="section">Key server code</div>'
                  f'<div class="intro">The plugin on {esc(name)} collects its certificate within a few seconds, locked. To unlock it, '
                  'enter this code there (Remote Keyfile, Code shown by the key server).</div>'
                  + row("Code:", f'<span class="code" id="scode">{esc(show_code(scode))}</span> '
                        '<button type="button" class="small" data-copy="scode">Copy</button>',
                        'single use, valid 15 minutes. Both codes are needed: the plugin\'s identified that Unraid server to this key '
                        'server, this one identifies this key server to it')
                  + '<div class="section">Or copy and paste the certificate</div>'
                  '<div class="intro">Paste all of this into Remote Keyfile, Paste a bundle, on the Unraid server. It is shown only now and '
                  'is not kept here. It contains a private key: don\'t store it anywhere else.</div>'
                  f'<details><summary>Show the client bundle</summary><p><textarea id="bundle" readonly>{esc(bundle)}</textarea></p>'
                  '<div class="buttons"><button type="button" data-copy="bundle">Copy</button></div></details>'
                  + row("&nbsp;", '<div class="buttons"><a class="btn" href="/">Done</a></div>'), s)

    def settings_block(self, s, pw_msg="", ca_err="", open_=False, appr_err="", disc_msg=None, hist_err="", vault_msg="", web_msg=""):
        """Global settings, its own tab: the admin password, approval waits, the chat bots, history and the certificate authority."""
        return (f'<div id="panel-settings" class="setbody" role="tabpanel" aria-labelledby="tab-settings" hidden{" data-open=1" if open_ else ""}>'
                f'<form method="post" action="/password" id="password">{self.csrf_field(s)}{self.pm_user("admin")}'
                '<div class="section">Admin password</div><div class="intro">Changing it logs out every other session. '
                'If forgotten, run <span class="mono">keyserver reset-admin-password</span>.</div>'
                f'{pw_msg}'
                + row('<label for="o">Current password:</label>', '<input type="password" id="o" name="old" autocomplete="current-password">')
                + row('<label for="a">New password:</label>', '<input type="password" id="a" name="new1" autocomplete="new-password">',
                      '10 or more characters')
                + row('<label for="b">New password again:</label>', '<input type="password" id="b" name="new2" autocomplete="new-password">')
                + row("&nbsp;", '<div class="buttons"><button>Change</button></div>')
                + '</form>'
                + self.vault_section(s, vault_msg) + self.waits_section(s, appr_err) + "".join(self.chat_section(s, k, disc_msg) for k in SERVICES)
                + self.history_section(s, hist_err) + self.webcert_section(s, web_msg) + self.ca_section(s, ca_err) + '</div>')

    def vault_section(self, s, vmsg=""):
        """Global settings: the optional key server passphrase (set, change, lock, remove)."""
        c = self.csrf_field(s) + self.pm_user("key server passphrase")
        head = ('<div class="section" id="vault">Key server passphrase</div><div class="intro">Optional. Seals every stored '
                'passphrase again with one only you know, kept nowhere on the key server, so a copy of its data opens nothing. '
                'After every restart the key server is locked, and Unraid servers get nothing until you unlock it on this '
                'page. If you forget it, every server needs New passphrase and re-pairing.</div>' + (vmsg or ""))
        pw = lambda i, n, label, ac="new-password", help_="": row(f'<label for="{i}">{label}</label>',
                                                                 f'<input type="password" id="{i}" name="{n}" autocomplete="{ac}">', help_)
        if not vault_on():
            return (head + f'<form method="post" action="/vault-set">{c}'
                    + row("Now:", "off: a restart needs nothing from you")
                    + pw("v1", "new1", "Key server passphrase:", help_="12 or more characters")
                    + pw("v2", "new2", "Passphrase again:")
                    + row("&nbsp;", '<div class="buttons"><button>Turn on</button></div>') + '</form>')
        state = "on, locked: unlock it at the top of the page" if vault_locked() else "on, unlocked"
        return (head + row("Now:", state)
                + ("" if vault_locked() else
                   f'<form method="post" action="/vault-lock" data-title="Lock the key server?" data-verb="Lock" data-confirm="'
                   'No Unraid server gets its passphrase until someone unlocks it with the key server passphrase.">'
                   f'{c}' + row("&nbsp;", '<div class="buttons"><button>Lock now</button></div>') + '</form>')
                + f'<form method="post" action="/vault-change">{c}<div class="subsec">Change it</div>'
                + pw("vo", "old", "Current passphrase:", "current-password")
                + pw("vn1", "new1", "New passphrase:", help_="12 or more characters")
                + pw("vn2", "new2", "New passphrase again:")
                + row("&nbsp;", '<div class="buttons"><button>Change</button></div>') + '</form>'
                + f'<form method="post" action="/vault-remove" data-title="Remove the key server passphrase?" data-verb="Remove" '
                'data-confirm="The stored passphrases are no longer sealed with it, and a restart no longer locks the key server.">'
                f'{c}<div class="subsec">Turn it off</div>'
                + pw("vr", "pw", "Current passphrase:", "current-password")
                + row("&nbsp;", '<div class="buttons"><button>Turn off</button></div>') + '</form>')

    def history_section(self, s, err=""):
        days, kb = history_keep()
        return (setform("/history-keep", self.csrf_field(s), {"days": str(HIST_DAYS_DEFAULT), "kb": str(HIST_KB_DEFAULT)})
                + '<div class="section">Server history</div><div class="intro">Each Unraid server\'s requests, approvals (who asked, '
                'who decided), settings changes and pairing, under History in its menu. Nothing secret is recorded. Entries '
                'past the age limit are purged daily, and the oldest go once a history is over the size limit.</div>'
                + (msg("err", "Not saved", err) if err else "")
                + row('<label for="hd">Keep for:</label>',
                      f'<span class="row"><input type="number" id="hd" name="days" min="0" max="{HIST_DAYS_MAX}" value="{days}"> days</span>',
                      f"0 to {HIST_DAYS_MAX}; 0 means no age limit, only the size below")
                + row('<label for="hk">At most:</label>',
                      f'<span class="row"><input type="number" id="hk" name="kb" min="{HIST_KB_MIN}" max="{HIST_KB_MAX}" value="{kb}"> KB per server</span>',
                      f"{HIST_KB_MIN} to {HIST_KB_MAX} (1024 KB holds several thousand events). Saving purges at once")
                + setbar() + '</form>')

    GLOBAL_HOWTO = {
        "discord": [
            'Open <b>discord.com/developers/applications</b> (log in), press <b>New Application</b>, name it (for example '
            '<i>Remote Keyfile</i>) and Create.',
            '<b>Bot</b> (left menu): press <b>Reset Token</b>, confirm, and <b>Copy</b> it. Paste it below and Save: it should say '
            'the bot\'s name. Treat it like a password; if it leaks, Reset Token again and save the new one.',
            'Still under Bot: turn off <b>Public Bot</b>. Turn on <b>Server Members Intent</b> to pick approvers from a list of '
            'your Discord server\'s members. Message Content Intent stays off: answers are buttons only.',
            '<b>General Information</b>: leave <b>Interactions Endpoint URL</b> empty (the clicks reach this key server over its own connection).',
            '<b>OAuth2</b>, <b>URL Generator</b>: Scopes <b>bot</b>; Bot Permissions <b>View Channels</b>, <b>Send Messages</b>, '
            '<b>Read Message History</b>. Open the Generated URL, pick your Discord server, Authorize.',
            'Network: this key server needs HTTPS (443) to <b>discord.com</b> and <b>gateway.discord.gg</b>, and DNS. Nothing comes in.'],
        "slack": [
            'Open <b>api.slack.com/apps</b>, <b>Create New App</b>, <b>From scratch</b>, name it (for example <i>Remote Keyfile</i>) '
            'and pick your workspace.',
            '<b>Socket Mode</b> (left menu): turn it on. It asks for an app-level token: name it, keep the scope '
            '<b>connections:write</b>, Generate, and copy it (xapp-...) into <i>App-level token</i> below.',
            '<b>Interactivity &amp; Shortcuts</b>: turn it on (with Socket Mode no URL is needed).',
            '<b>OAuth &amp; Permissions</b>, Bot Token Scopes: add <b>chat:write</b>; for the list of people to pick approvers from, also '
            '<b>users:read</b>, <b>channels:read</b> and <b>groups:read</b>; for direct messages, <b>im:write</b>. Then '
            '<b>Install to Workspace</b> (after adding a scope later: <b>Reinstall</b>) and copy the '
            '<b>Bot User OAuth Token</b> (xoxb-...) into <i>Bot token</i> below. Save: it should say the bot\'s name.',
            'For direct messages: <b>App Home</b>, Show Tabs, turn on <b>Messages Tab</b>, so the app\'s messages show up for each person.',
            'Invite the app to each channel it posts in: <span class="mono">/invite @your-app</span>.',
            'Network: this key server needs HTTPS (443) to <b>slack.com</b> and <b>wss-primary.slack.com</b> (Socket Mode), and DNS. Nothing comes in.'],
        "telegram": [
            'In Telegram, open <b>@BotFather</b>, send <span class="mono">/newbot</span>, pick a name and a username ending in <i>bot</i>.',
            'BotFather replies with the token (123456789:AAE...). Paste it below and Save: it should say the bot\'s name.',
            'For a group: add the bot to it. Bots don\'t need to read the group\'s messages: the buttons work with privacy mode on.',
            'Nothing else may read this bot\'s updates (no webhook, no second key server with the same token).',
            'Network: this key server needs HTTPS (443) to <b>api.telegram.org</b>, and DNS. Nothing comes in.']}

    def chat_section(self, s, key, note=None):
        svc = SERVICES[key]
        have = svc.configured()
        fields = ([("slack_token", "Bot token", "xoxb-..."), ("slack_app_token", "App-level token", "xapp-...")] if key == "slack"
                  else [(f"{key}_token", "Bot token", "paste the bot token")])
        intro = {"discord": "posts approval requests in Discord channels or direct messages, with Approve and Deny buttons.",
                 "slack": "posts approval requests in Slack channels or direct messages, with Approve and Deny buttons.",
                 "telegram": "posts approval requests in Telegram groups or private chats, with Approve and Deny buttons."}[key]
        return (setform("/chat-token", self.csrf_field(s)) + f'<input type="hidden" name="svc" value="{key}">'
                f'<div class="section">{svc.label}</div><div class="intro">One bot for every Unraid server: it {intro} '
                f'Each server picks its channel and who can approve, under its Server settings. Status: {svc.status()}</div>'
                '<details class="howto"><summary>How to set it up</summary><ol>'
                + "".join(f"<li>{x}</li>" for x in self.GLOBAL_HOWTO[key])
                + '<li>Then per Unraid server: Server settings (its ⋮ menu): tick ' + svc.label + ' under Approve in, and set its channel.</li>'
                '</ol></details>'
                + (msg(note[1], svc.label if note[1] == "ok" else "Not saved", note[2]) if note and note[0] == key else "")
                + "".join(row(f'<label for="{k}">{label}:</label>',
                              f'<span class="row">{"Saved " if have else ""}<input type="password" id="{k}" name="{k}" autocomplete="off" '
                              f'placeholder="{"paste to replace" if have else ph}"></span>',
                              "kept only on this key server (its data folder), never shown again" if i == len(fields) - 1 else "")
                          for i, (k, label, ph) in enumerate(fields))
                + setbar(reset=False) + '</form>'
                + (f'<form method="post" action="/chat-token" data-title="Remove the {svc.label} bot?" data-verb="Remove" '
                   f'data-confirm="Approval requests are no longer posted in {svc.label}. To use it again, set it up again.">'
                   f'{self.csrf_field(s)}<input type="hidden" name="svc" value="{key}"><input type="hidden" name="remove" value="1">'
                   + row("&nbsp;", f'<button class="small">Remove the {svc.label} bot</button>') + '</form>' if have else ""))

    def waits_section(self, s, err=""):
        pr = poll_seconds("renew")
        pr_u, pr_size = next((u, z) for u, z in POLL_UNITS if pr % z == 0)
        pr_n = pr // pr_size
        return (setform("/approval-wait", self.csrf_field(s), {
                    "minutes": str(WAIT_DEFAULT["unlock"]), "renew_minutes": str(WAIT_DEFAULT["renew"]),
                    "poll_unlock": str(POLL_DEFAULT["unlock"]), "poll_renew": str(POLL_DEFAULT["renew"]), "poll_renew_unit": "seconds",
                    "renew_allow": str(ALLOW_DEFAULT)})
                + '<div class="section">Approval</div><div class="intro">How long a request waits for Approve (unless a server sets '
                'its own under Server settings), and how often a waiting plugin asks again.</div>'
                + (msg("err", "Not saved", err) if err else "")
                + row('<label for="wu">Passphrase requests wait:</label>',
                      f'<span class="row"><input type="number" id="wu" name="minutes" min="{APPROVAL_MIN}" max="{APPROVAL_MAX}" '
                      f'value="{approval_minutes(None, "unlock")}"> minutes</span>')
                + row('<label for="wr">Renewal requests wait:</label>',
                      f'<span class="row"><input type="number" id="wr" name="renew_minutes" min="{APPROVAL_MIN}" max="{APPROVAL_MAX}" '
                      f'value="{approval_minutes(None, "renew")}"> minutes</span>',
                      f"{APPROVAL_MIN} to {APPROVAL_MAX}; a renewal has days left, so it can wait longer")
                + row('<label for="pu">Passphrase requests: ask again every:</label>',
                      f'<span class="row"><input type="number" id="pu" name="poll_unlock" min="{POLL_MIN}" max="{POLL_MAX["unlock"]}" '
                      f'value="{poll_seconds("unlock")}"> seconds</span>', poll_limit("unlock"))
                + row('<label for="pr">Renewal requests: ask again every:</label>',
                      f'<span class="row"><input type="number" id="pr" name="poll_renew" min="1" max="{POLL_MAX["renew"]}" '
                      f'value="{pr_n}"> <select name="poll_renew_unit" aria-label="Unit">'
                      + "".join(f'<option value="{u}"{" selected" if u == pr_u else ""}>{u}</option>' for u, _ in reversed(POLL_UNITS))
                      + '</select></span>',
                      f"{poll_limit('renew')}. An approved renewal stays ready to collect, so a longer gap only delays it")
                + row('<label for="ra">A renewal can be collected within:</label>',
                      f'<span class="row"><input type="number" id="ra" name="renew_allow" min="{ALLOW_MIN}" max="{ALLOW_MAX}" '
                      f'value="{renew_allow_days()}"> days</span>',
                      f"{ALLOW_MIN} to {ALLOW_MAX}, from Renew or approval; Renew can set its own")
                + setbar() + '</form>')

    def settings_page(self, s, pw_msg="", ca_err="", appr_err="", disc_msg=None, hist_err="", vault_msg="", web_msg=""):
        """A Settings form's result: the page again, with Settings open."""
        self.servers_page(s, pw_msg=pw_msg, ca_err=ca_err, settings_open=True, appr_err=appr_err, disc_msg=disc_msg, hist_err=hist_err,
                          vault_msg=vault_msg, web_msg=web_msg)

    def webcert_section(self, s, wmsg=""):
        """Global settings: the certificate the web UI is served with (the key server's own, or one you upload)."""
        c = self.csrf_field(s)
        try:
            own, info = web_cert()
            left = info["days"]
            now = (f'{"your own" if own else "the key server&#39;s own"}: {esc(info["subject"])}, issued by {esc(info["issuer"])}'
                   f'<span class="help">names: {esc(", ".join(info["names"]) or "(none)")}</span>'
                   f'<span class="help{" bad" if left < 0 else " warn" if own and left <= 30 else ""}">expires {esc(info["end"])} '
                   f'({"expired" if left < 0 else "in " + human_days(left)}){"" if own else ", renewed on its own"}</span>')
        except (Fail, OSError, StopIteration) as e:
            own, now = web_has(), f'<span class="bad">can\'t read it: {esc(str(e))}</span>'
        head = ('<div class="section" id="webcert">Web UI certificate</div><div class="intro">The certificate this page is '
                'served with. By default it is the key server\'s own, from its CA, which browsers don\'t know, so they warn. '
                'Use your own (from your CA, or a public one such as Let\'s Encrypt) for the address you open this page by; '
                'it is never renewed on its own. The Unraid servers are unaffected: the API port keeps the key server\'s own '
                '(a new one now: <span class="mono">keyserver server-cert renew</span>).</div>' + (wmsg or ""))
        if WEB_EXTERNAL:   # kept up to date by something else: show it, nothing to change here
            return (head + row("From:", f'<span class="mono">{esc(WEB_CRT)}</span> (WEB_CERT)<span class="help">key: '
                                        f'<span class="mono">{esc(WEB_KEY)}</span> (WEB_KEY)</span>',
                               "kept up to date outside the key server (such as by docker-certwarden-pull); used from the "
                               "next connection whenever the file changes")
                    + row("Now:", now if own else "not there yet: the key server's own is served until it is"))
        return (head
                + row("Now:", now)
                + f'<form method="post" action="/web-cert" enctype="multipart/form-data">{c}'
                + row('<label for="wcc">Certificate:</label>',
                      '<input type="file" id="wcc" name="cert" accept=".pem,.crt,.cer" required>',
                      "the certificate with its intermediates, as PEM (Let's Encrypt: fullchain.pem)")
                + row('<label for="wck">Private key:</label>',
                      '<input type="file" id="wck" name="key" accept=".pem,.key" required>',
                      "its private key, as PEM without a passphrase (Let's Encrypt: privkey.pem). Kept only on this key server")
                + row("&nbsp;", '<div class="buttons"><button>Use this certificate</button></div>') + '</form>'
                + (f'<form method="post" action="/web-cert" data-title="Use the key server\'s own certificate?" data-verb="Use it" '
                   'data-confirm="This page is served with the key server\'s own certificate again; browsers that don\'t know '
                   f'its CA warn.">{c}<input type="hidden" name="remove" value="1">'
                   + row("&nbsp;", '<button class="small">Use the key server&#39;s own</button>') + '</form>' if own else ""))

    def ca_section(self, s, err=""):
        """CA status and the manual rollover controls (normally all automatic)."""
        rolling = os.path.exists(CA_NEXT_CRT)
        miss = ca_missing()
        if not rolling:
            act = (f'<form class="inline" method="post" action="/ca-rollover" data-title="Start a CA rollover?" data-verb="Start" '
                   'data-confirm="A new CA is made, and each Unraid server collects it at its next daily check. Nobody re-pairs.">'
                   f'{self.csrf_field(s)}<button>Start rollover now</button></form>')
            help_ = "starting early is safe: the new CA lasts the lifetime below"
        elif miss:
            act = (f'<form class="inline" method="post" action="/ca-switch" data-title="Switch to the new CA?" data-verb="Switch" '
                   f'data-confirm="{esc(", ".join(miss))} {"has" if len(miss) == 1 else "have"} not collected it yet and will have to pair again.">'
                   f'{self.csrf_field(s)}<button>Switch now</button></form>')
            help_ = "switches on its own once every server has the new CA (or a year before the old one expires)"
        else:
            act = (f'<form class="inline" method="post" action="/ca-switch">{self.csrf_field(s)}'
                   '<button>Switch now</button></form>')
            help_ = "every server has the new CA: it switches at the next daily check, or now"
        return ('<div class="section">Certificate authority</div>'
                '<div class="intro">Signs the key server\'s and the Unraid servers\' certificates. It is replaced on its own '
                'before it expires: servers collect the new one at their daily check, and nobody re-pairs.</div>'
                + row("Status:", esc(ca_status()))
                + row("&nbsp;", f'<div class="buttons">{act}</div>', help_)
                + setform("/ca-lifetime", self.csrf_field(s), {"years": str(CA_YEARS_DEFAULT)})
                + (msg("err", "Not saved", err) if err else "")
                + row('<label for="cay">Lifetime of new CAs:</label>',
                      f'<span class="row"><input type="number" id="cay" name="years" min="{CA_YEARS_MIN}" max="{CA_YEARS_MAX}" value="{ca_years()}">'
                      ' years</span>',
                      f"{CA_YEARS_MIN} to {CA_YEARS_MAX}. Applies to the next CA; the current one keeps its date (to switch now, save, "
                      "then Start rollover now)")
                + setbar() + '</form>')

    # routing
    def do_GET(self):
        path, _, qs = self.path.partition("?")
        if path == "/events":   # the live page: which servers changed (Server-Sent Events)
            return self.events()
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
        if path == "/pause":
            n = q.get("name", "")
            return self.pause_page(s, n) if n in client_names() else self.redirect("/")
        if path in ("/history", "/history.txt"):
            n = q.get("name", "")
            if n not in client_names():
                return self.redirect("/")
            if path == "/history":
                return self.history_page(s, n, q.get("q", ""), q.get("part") == "1", q.get("order") == "old")
            body = "".join(f"{stamp(t)}  {t_}\n" for t, t_ in history(n))
            return self.send(200, body, headers=[("Content-Disposition", f'attachment; filename="{n}-history.txt"'),
                                                 ("Cache-Control", "no-store")])
        if path == "/chat-members":   # for the Only these users picker
            try:
                svc = SERVICES.get(q.get("svc", ""))
                if not svc or not svc.picker:
                    raise Fail("no member list for that service")
                if not svc.configured():
                    raise Fail(f"{svc.label}: no bot set up yet (Global settings)")
                ch = q.get("channel", "").strip()
                people, note = chat_members(svc, svc.check_target(ch) if ch else "")
                body = {"members": sorted(({"id": k, "name": v} for k, v in people.items()), key=lambda x: x["name"].lower()), "note": note}
            except Fail as e:
                body = {"error": str(e)}
            return self.send(200, json.dumps(body) + "\n", "application/json", [("Cache-Control", "no-store")])
        if path in ("/settings", "/password"):        # Settings is part of the one page now
            return self.redirect("/#settings")
        self.send(404, "not found\n")

    def do_POST(self):
        ip = self.client_address[0]
        try:
            f = self.form()   # self.multi: repeated fields (rows), in order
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
                exp = form_expiry(f, DEFAULT_EXPIRY)
                code = f.get("code", "").strip()
                if not code:
                    raise Fail("enter the pairing code shown by the plugin (Generate pairing code on the Unraid server)")
                bundle, code = add_client(name, f.get("p1", ""), code, replace, expires=exp)
                if not replace and f.get("approval") == "1":
                    set_unlock_approval(name, True)
            except Fail as e:
                return self.add_page(s, str(e), name, name if replace else "", f.get("code", "").strip())
            slog(name, f"web UI: {'new passphrase for' if replace else 'added'} {name} (from {ip})")
            return self.result_page(s, name, bundle, code)
        if self.path == "/renew":
            n = f.get("name", "")
            if n not in client_names():
                return self.redirect("/")
            try:
                exp = form_expiry(f, "same")
                request_renewal(n, exp, f"Renew on the web page, from {ip}", allow=f.get("allow") or None)
            except Fail as e:
                return self.renew_page(s, n, str(e))
            slog(n, f"web UI: renewal of {n} allowed (from {ip})")
            return self.redirect("/")
        if self.path in ("/server-settings", "/chat-test", "/chat-clear"):
            n = f.get("name", "")

            def people(p, dm=False):   # one row per user: an ID and a comment (direct messages: always a list)
                users, notes = [], {}
                if not dm and f.get(f"{p}who") != "users":
                    return users, notes
                for uid, note in zip(self.multi.get(f"{p}uid", []), self.multi.get(f"{p}note", []) + [""] * 999):
                    uid, note = uid.strip().strip("<@!>"), " ".join(note.split())
                    if not uid and note:
                        raise Fail(f"Only these users: \"{note[:30]}\" has no user ID")
                    if uid in users:
                        raise Fail(f"{'Direct messages' if dm else 'Only these users'}: {uid} is listed twice: remove one")
                    if uid:
                        users.append(uid)
                        notes[uid] = note[:NOTE_MAX]
                if not users:
                    raise Fail("Direct messages go to the approvers: tick or enter at least one" if dm
                               else "Only these users: tick or enter at least one, or choose Anyone in the channel")
                return users, notes

            def reply(kind, text):
                if f.get("ajax") == "1":
                    return self.send(200, json.dumps({"kind": kind, "text": text}) + "\n", "application/json", [("Cache-Control", "no-store")])
                if kind == "ok" and self.path == "/server-settings":
                    return self.redirect("/")
                return self.servers_page(s, set_err=(n, text, kind))
            try:
                if n not in client_names():
                    raise Fail(f"no server named {n}")
                if self.path == "/chat-test":   # what the form says, nothing saved
                    svc = SERVICES.get(f.get("svc", ""))
                    if not svc:
                        raise Fail("no such chat service")
                    dm = f.get(f"{svc.key}_to") == "dm"
                    users, _ = people(f"{svc.key}_", dm)
                    target = DM if dm else svc.check_target(f.get(f"{svc.key}_chan", "")) if f.get(f"{svc.key}_chan", "").strip() else ""
                    ok, said = chat_test(n, svc, target, [svc.check_user(u) for u in users])
                    return reply("ok" if ok else "err", said)
                if self.path == "/chat-clear":
                    svc = SERVICES.get(f.get("svc", ""))
                    chat_clean_now(n, svc=svc.key if svc else None)
                    return reply("ok", f"The {svc.label + ' ' if svc else ''}bot's messages are being deleted in the background "
                                       "(an open request's message stays); the log says how many.")
                sec = f.get("section", "")
                if sec:   # one section of the fold (its own Save): only its fields are sent, and only it is saved
                    return reply(*self.save_section(n, sec, f, people))
                gate, auto = f.get("approval") == "1", f.get("auto") != "0"
                where = {k: self.multi.get(f"p_{k}", []) for k in KINDS}
                asks = {k for k, on in (("unlock", gate), ("renew", not auto)) if on}
                for k in KINDS:
                    if k in asks and not where[k]:
                        raise Fail(f"{KIND_TITLE[k]}, approve in: tick at least one place")
                    if f.get(f"wait_{k}", "").strip():
                        check_approval_minutes(f[f"wait_{k}"])
                used = {w for k in asks for w in where[k]}
                for key, svc in SERVICES.items():   # a chat's fields count while a kind that asks ticks it; otherwise kept as they were
                    if key not in used:
                        continue
                    dm = f.get(f"{key}_to") == "dm"
                    if not dm and not f.get(f"{key}_chan", "").strip():
                        raise Fail(f"{svc.label}: enter the channel (or untick {svc.label} under Approve in)")
                    renew = None
                    if f.get(f"{key}_rsame") == "other":
                        if not dm and not f.get(f"{key}_rchan", "").strip():
                            raise Fail(f"{svc.label}: enter the renewals' channel (or choose Like the passphrase requests)")
                        renew = (DM if dm else f[f"{key}_rchan"],) + people(f"{key}_r_", dm)
                    set_server_chat(n, key, DM if dm else f[f"{key}_chan"], *people(f"{key}_", dm), renew=renew)
                    if f"{key}_keep" in f:
                        set_keep_minutes(n, keep_field(f, key), key)
                set_server_settings(n, gate, auto, {k: f.get(f"wait_{k}", "") for k in asks},
                                    {k: where[k] for k in asks})
            except Fail as e:
                return reply("err", str(e))
            return reply("ok", "Saved.")
        if self.path in ("/chat-token", "/discord-token"):
            svc = SERVICES.get(f.get("svc", "discord"))
            try:
                if not svc:
                    raise Fail("no such chat service")
                fields = {k: v for k, v in f.items() if k.startswith(svc.key + "_")}
                if self.path == "/discord-token" and "token" in f:   # the older form
                    fields = {"discord_token": f["token"]}
                bot = svc.save({} if f.get("remove") else fields)
            except Fail as e:
                return self.settings_page(s, disc_msg=(svc.key if svc else "", "err", str(e)))
            return self.settings_page(s, disc_msg=(svc.key, "ok", f"Saved: the bot is {bot}." if bot else "Removed."))
        if self.path == "/approval-wait":
            try:
                if f.get("renew_minutes", "").strip():
                    check_approval_minutes(f["renew_minutes"])
                sizes, units = dict(POLL_UNITS), {}
                for k in KINDS:
                    u = f.get(f"poll_{k}_unit", "seconds")
                    if u not in sizes:
                        raise Fail("Ask again every: seconds, minutes or hours")
                    units[k] = sizes[u]
                for k in KINDS:
                    if f.get(f"poll_{k}", "").strip():
                        check_poll_seconds(f[f"poll_{k}"], k, units[k])
                if f.get("renew_allow", "").strip():
                    check_allow_days(f["renew_allow"])
                set_approval_minutes(f.get("minutes", ""))
                if f.get("renew_minutes", "").strip():
                    set_approval_minutes(f["renew_minutes"], "renew")
                for k in KINDS:
                    if f.get(f"poll_{k}", "").strip():
                        set_poll_seconds(f[f"poll_{k}"], k, units[k])
                if f.get("renew_allow", "").strip():
                    set_renew_allow_days(f["renew_allow"])
            except Fail as e:
                return self.settings_page(s, appr_err=str(e))
            return self.redirect("/#settings")
        if self.path == "/ca-lifetime":
            try:
                set_ca_years(f.get("years", ""))
            except Fail as e:
                return self.settings_page(s, ca_err=str(e))
            return self.redirect("/#settings")
        if self.path in ("/ca-rollover", "/ca-switch"):
            try:
                ca_rollover(stage=True, switch=self.path == "/ca-switch")
                log(f"web UI: CA {'switch' if self.path == '/ca-switch' else 'rollover'} requested (from {ip})")
            except (Fail, OSError) as e:
                log(f"web UI: CA rollover failed: {e}")
            return self.redirect("/#settings")
        if self.path == "/auto-renew":
            try:
                set_auto_renew(f.get("name", ""), f.get("on") == "1")
            except Fail:
                pass
            return self.redirect("/")
        if self.path in ("/approve", "/deny"):
            try:
                decide_approval(f.get("name", ""), self.path == "/approve", f"web UI, from {ip}", f.get("id") or None, place="web")
            except Fail as e:
                log(f"web UI: {e}")
            return self.redirect("/")
        if self.path == "/unlock-approval":
            try:
                set_unlock_approval(f.get("name", ""), f.get("on") == "1")
            except Fail:
                pass
            return self.redirect("/")
        if self.path == "/history-clear":
            n = f.get("name", "")
            if n in client_names():
                clear_history(n)
                log(f"web UI: history of {n} cleared (from {ip})")
            return self.redirect(f"/#history={quote(n)}")
        if self.path == "/web-cert":
            who = f"web UI, from {ip}"
            try:
                if f.get("remove"):
                    clear_web_cert(who)
                    note = msg("ok", "Back to the key server's own certificate",
                               "It is in use from the next connection on; browsers that don't know its CA warn again.")
                else:
                    info = set_web_cert(self.files.get("cert", b""), who, key_pem=self.files.get("key", b""))
                    host = self.headers.get("Host") or ""
                    host = host[1:host.find("]")] if host.startswith("[") else host.rsplit(":", 1)[0]
                    off = host and not name_covered(host, info["names"])
                    note = msg("warn" if off else "ok", "This page is now served with your certificate",
                               f"It doesn't name {host}, the address this page was opened with, so browsers will warn "
                               "here: open it by a name the certificate has, or upload one that names it." if off else
                               "It is in use from the next connection on: no restart needed.")
            except (Fail, OSError) as e:
                note = msg("err", "Not changed", str(e))
            return self.settings_page(s, web_msg=note)
        if self.path == "/history-keep":
            try:
                set_history_keep(f.get("days", ""), f.get("kb", ""))
            except Fail as e:
                return self.settings_page(s, hist_err=str(e))
            return self.redirect("/#settings")
        if self.path == "/vault-unlock":
            if not VAULT_FAILS.check(ip, add=False):
                self.lock_err = "Too many wrong passphrases: try again in 15 minutes."
                log(f"REFUSED key server unlock from {ip}: too many wrong passphrases")
                return self.servers_page(s)
            try:
                bad = vault_unlock(f.get("pw", ""), f"web UI, from {ip}")
            except Fail as e:
                VAULT_FAILS.add(ip)
                log(f"REFUSED key server unlock from {ip}: {e}")
                self.lock_err = str(e).capitalize() + "."
                return self.servers_page(s)
            if bad:
                return self.settings_page(s, vault_msg=msg("warn", "Unlocked, but some passphrases don't open",
                                          f"{', '.join(bad)}: give them a new passphrase (New passphrase) and re-pair."))
            return self.redirect("/")
        if self.path in ("/vault-set", "/vault-change", "/vault-remove", "/vault-lock"):
            who = f"web UI, from {ip}"
            try:
                if self.path == "/vault-lock":
                    vault_lock(who)
                    return self.redirect("/")
                if self.path != "/vault-remove" and f.get("new1", "") != f.get("new2", ""):
                    raise Fail("the two new passphrases differ")
                if self.path == "/vault-set":
                    vault_enable(f.get("new1", ""), who)
                    done = ("Key server passphrase set", "Every stored passphrase is sealed with it. After a restart, unlock the key "
                            "server here before Unraid servers can get theirs.")
                elif self.path == "/vault-change":
                    vault_change(f.get("old", ""), f.get("new1", ""), who)
                    done = ("Key server passphrase changed", "")
                else:
                    vault_disable(f.get("pw", ""), who)
                    done = ("Key server passphrase removed", "A restart no longer locks the key server.")
            except (Fail, OSError) as e:
                return self.settings_page(s, vault_msg=msg("err", "Not changed", str(e)))
            return self.settings_page(s, vault_msg=msg("ok", *done))
        if self.path == "/pause":
            v, n = f.get("minutes", ""), f.get("name", "")
            if n not in client_names():
                return self.redirect("/")
            try:
                if v == "resume":
                    set_pause(n, None, f"web UI, from {ip}")
                else:
                    if v == "custom":
                        if f.get("unit") not in ("m", "h", "d") or not re.fullmatch(r"\d{1,6}", f.get("amount", "").strip()):
                            raise Fail("enter how long: a whole number of minutes, hours or days")
                        v = f.get("amount").strip() + f["unit"]
                    elif v != "0" and int(v or -1) not in dict(PAUSE_CHOICES):
                        raise Fail("choose how long to pause")
                    set_pause(n, v, f"web UI, from {ip}")
            except (Fail, ValueError) as e:
                return self.pause_page(s, n, str(e) if isinstance(e, Fail) else "choose how long to pause",
                                       f.get("amount", ""), f.get("unit", "m"))
            return self.redirect("/")
        if self.path == "/expiring":
            try:
                set_force_due(f.get("name", ""), f.get("on") == "1")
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
    return tuple(os.stat(p).st_mtime_ns if os.path.exists(p) else 0 for p in (SRV_CRT, WEB_CRT, WEB_KEY, CA_CRT, CA_NEXT_CRT, CA_OLD_CRT))


def key_context():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.verify_mode = ssl.CERT_OPTIONAL      # a certificate, if sent, must be from our CA; without one only /pair answers
    for p in trusted_cas():
        c.load_verify_locations(p)
    c.load_cert_chain(SRV_CRT, SRV_KEY)
    return c


def admin_context(fallback=True):
    """The web UI's TLS context: your own certificate if both files are there, else the key server's own. At start
    (fallback) a pair that won't load is logged and the key server's own used; on a later change it raises, so
    refresh_tls keeps serving the previous pair (also while a new pair is half written: new key, old certificate)."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2   # browsers
    if web_has():   # your own certificate (Global settings, Web UI certificate, or WEB_CERT)
        try:
            c.load_cert_chain(WEB_CRT, WEB_KEY)
            return c
        except (ssl.SSLError, OSError) as e:
            if not fallback:
                raise
            log(f"WARNING: could not load the web UI certificate {WEB_CRT} with {WEB_KEY} "
                f"({getattr(e, 'reason', None) or e}); serving the key server's own until it is fixed")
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
        except (ssl.SSLError, OSError) as e:   # tried again once the files change (no log line per connection)
            log(f"could not load the new certificates ({getattr(e, 'reason', None) or e}); still serving the previous ones")
        TLS_STATE["sig"] = sig


def renew_cert():
    """Daily: the CA rollover, and the server certificate before it expires; a warning while your own web UI
    certificate is about to expire (it is never replaced on its own)."""
    ca_rollover()
    ensure_server_cert()
    refresh_tls()
    try:
        own, info = web_cert()
        if own and info["days"] <= 14:
            log(f"WARNING: your web UI certificate {'has expired' if info['days'] < 0 else 'expires in %d days' % info['days']}"
                f" ({info['end']}): upload a new one (Global settings, Web UI certificate) or keyserver web-cert remove")
    except (Fail, OSError, StopIteration):
        pass


def cmd_serve():
    allowed = [ipaddress.ip_network(n, strict=False) for n in re.split(r"[\s,]+", os.environ.get("ALLOWED_IPS", "")) if n]
    try:
        server_names()
    except Fail as e:
        die(str(e))
    ensure_ca()
    ensure_admin_password()
    drop_privileges()
    migrate_web_pem()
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
        SERVERS.append((admin, lambda: admin_context(fallback=False)))
        threading.Thread(target=admin.serve_forever, daemon=True).start()

    def sweep():   # approval requests that run out are logged when they do
        while True:
            time.sleep(30)
            try:
                sweep_approvals()
            except Exception as e:
                log(f"approval sweep failed: {e}")
            try:
                pause_sweep()
            except Exception as e:
                log(f"pause check failed: {e}")

    threading.Thread(target=sweep, daemon=True).start()

    def chat():   # close the messages of requests that ended; every minute, old messages to delete
        last_clean = time.time()
        while True:
            time.sleep(CHAT_POLL)
            try:
                chat_poll()
            except Exception as e:
                log(f"chat: polling failed: {e}")
            if time.time() - last_clean >= CHAT_CLEAN_EVERY:
                last_clean = time.time()
                threading.Thread(target=chat_clean_due, daemon=True).start()

    migrate_tokens()
    threading.Thread(target=chat, daemon=True).start()
    threading.Thread(target=chat_listeners, daemon=True).start()

    def watch():   # daily: CA rollover, the server certificate before it expires, and old history
        history_purge()
        while True:
            time.sleep(86400)
            try:
                history_purge()
            except OSError as e:
                log(f"server history purge failed: {e}")
            try:
                renew_cert()
            except (Fail, OSError) as e:
                log(f"server certificate renewal failed ({e}); will retry tomorrow")

    threading.Thread(target=watch, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: (log("stopping"), os._exit(0)))
    log(f"API on port {port} (TLS 1.3, client certificates); web UI on port {aport or 'off'} (password); "
        f"{len(client_names())} server(s); clients use {show_addr()}"
        + (f"; ALLOWED_IPS {', '.join(map(str, allowed))}" if allowed else ""))
    if aport and (WEB_EXTERNAL or web_has()):
        try:
            own, info = web_cert()
            which = cert_line(info) if own else "the key server's own"
            log(f"web UI certificate: {which}"
                + (f" (from WEB_CERT {WEB_CRT}{'' if own else ', not there yet'})" if WEB_EXTERNAL else " (your own)"))
        except (Fail, OSError, StopIteration) as e:
            log(f"web UI certificate: can't read {WEB_CRT} ({e})")
    if vault_on():
        log("LOCKED: a key server passphrase is set, so Unraid servers get nothing until it is unlocked on the web UI")
    srv.serve_forever()


def read_secret(prompt, twice=True):
    if sys.stdin.isatty():
        a = getpass.getpass(prompt + ": ")
        if twice and getpass.getpass(prompt + " again: ") != a:
            die("the two entries differ")
        return a
    return sys.stdin.readline().rstrip("\r\n")


def parse_opts(args):
    opts, rest, it = {"replace": False, "bundle": False, "cancel": False, "switch": False, "renew": False, "allow": None, "minutes": 15, "code": None, "expires": None}, [], iter(args)
    for a in it:
        if a in ("--replace", "--bundle", "--cancel", "--switch", "--renew"):
            opts[a[2:]] = True
        elif a in ("--minutes", "--code", "--expires", "--allow"):
            try:
                v = next(it)
            except StopIteration:
                die(f"{a} needs a value")
            if a == "--code":
                opts["code"] = v
            elif a == "--expires":
                opts["expires"] = v
            elif a == "--allow":
                opts["allow"] = v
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
    secret = vpw = None   # asked before dropping privileges: the terminal belongs to root
    if cmd == "add" and len(args) == 1:
        if not opts["code"] and not opts["bundle"]:
            die("give the code the plugin shows: keyserver add NAME --code XXXX-XXXX-XXXX-XXXX (or --bundle to paste)")
        if opts["code"]:
            try:
                norm_code(opts["code"])
            except Fail as e:
                die(str(e))
        secret = read_secret(f"Array passphrase for {args[0]}")
        if vault_on():   # this process can't use the web UI's unlocked key: derive it here
            vpw = read_secret("Key server passphrase", twice=False)
    elif cmd == "set-admin-password" and not args:
        secret = read_secret("New web UI password")
    elif cmd in ("discord-token", "telegram-token") and not args:
        secret = read_secret(f"{cmd.split('-')[0].title()} bot token", twice=False)
    elif cmd == "web-cert" and args and args != ["remove"]:
        try:
            secret = b"".join(sys.stdin.buffer.read() if a == "-" else open(a, "rb").read() for a in args)
        except OSError as e:
            die(f"can't read {e.filename}: {e.strerror}")
    elif cmd == "slack-token" and not args:
        secret = (read_secret("Slack bot token (xoxb-)", twice=False), read_secret("Slack app-level token (xapp-)", twice=False))
    drop_privileges()
    migrate_web_pem()
    ensure_ca()
    try:
        if cmd == "add" and len(args) == 1:
            bundle, scode = add_client(args[0], secret, opts["code"], opts["replace"], opts["minutes"], opts["expires"] or DEFAULT_EXPIRY,
                                       vkey=vault_key(vpw) if vpw is not None else None)
            if scode:
                print(f"Key server code for {args[0]} (valid {opts['minutes']} min): {show_code(scode)}", file=sys.stderr)
                print("Enter it in the plugin on that Unraid server to finish pairing.", file=sys.stderr)
            if opts["bundle"]:
                sys.stdout.write(bundle)
        elif cmd == "pause" and len(args) in (1, 2):
            if args[0] not in client_names():
                raise Fail(f"no server named {args[0]}")
            p = set_pause(args[0], args[1], "command line") if len(args) == 2 else pause_of(meta(args[0]))
            print(f"keyserver: {args[0]} " + (f"paused: its requests are refused {pause_text(p)}" if p else "is not paused"), file=sys.stderr)
        elif cmd == "resume" and len(args) == 1:
            set_pause(args[0], None, "command line")
            print(f"keyserver: {args[0]} is answered again", file=sys.stderr)
        elif cmd == "list" and not args:
            print(ca_status(), file=sys.stderr)
            if vault_on():
                print("key server passphrase set: after a restart it is locked until unlocked on the web UI", file=sys.stderr)
            for name in client_names():
                m = meta(name)
                seen = last_seen(name)
                print(f"{name}\tcertificate expires {m.get('expires')}\tlast fetched "
                      + (time.strftime("%Y-%m-%d %H:%M", time.localtime(seen)) if seen else "never")
                      + ("\trenews automatically" if m.get("auto_renew", True) else "\trenewal needs approval")
                      + ("\trenewal allowed, after approval" if renewal_pending(m) else "\trenewal allowed, waiting" if renewal_waiting(m) else "")
                      + ("\tunlock needs approval" if m.get("unlock_approval") else "")
                      + (f"\tPAUSED {pause_text(pause_of(m))}" if pause_of(m) else ""))
        elif cmd == "renew" and len(args) == 1:
            if opts["cancel"]:
                cancel_renewal(args[0])
                print(f"keyserver: renewal of {args[0]} cancelled", file=sys.stderr)
            else:
                days = request_renewal(args[0], opts["expires"], "Renew, command line", allow=opts["allow"])
                if renewal_pending(meta(args[0])):
                    print(f"keyserver: {args[0]} may renew ({days} days) after approval: its renewals need it. Its plugin asks at "
                          "its next daily check (or Renew certificate), and the request waits for Approve.", file=sys.stderr)
                else:
                    print(f"keyserver: {args[0]} can collect a renewed certificate ({days} days) until "
                          f"{stamp(meta(args[0])['renew']['until'])}: Renew certificate "
                          "in its plugin. Same key and passphrase, no re-pairing.", file=sys.stderr)
        elif cmd == "auto-renew" and len(args) == 2 and args[1] in ("on", "off"):
            set_auto_renew(args[0], args[1] == "on")
            print(f"keyserver: automatic renewal for {args[0]} {args[1]}", file=sys.stderr)
        elif cmd == "approval" and len(args) == 2 and args[1] in ("on", "off"):
            set_unlock_approval(args[0], args[1] == "on")
            print(f"keyserver: unlock approval for {args[0]} {args[1]}", file=sys.stderr)
        elif cmd == "approval-wait":
            kinds = {"unlock": "unlock", "renewal": "renew"}
            kind = next((kinds[a] for a in args if a in kinds), None)
            rest = [a for a in args if a not in kinds]
            if len(rest) == 2:   # NAME MIN|default
                set_server_wait(rest[0], rest[1], kind or "unlock")
                print(f"{KIND_WORD[kind or 'unlock']} requests from {rest[0]} wait "
                      f"{approval_minutes(rest[0], kind or 'unlock')} min", file=sys.stderr)
            elif len(rest) <= 1:
                if rest:
                    set_approval_minutes(rest[0], kind or "unlock")
                for k in ((kind,) if kind else KINDS):
                    print(f"{'renewal' if k == 'renew' else 'passphrase'} requests wait {approval_minutes(None, k)} min by default", file=sys.stderr)
            else:
                raise Fail("usage: keyserver approval-wait [NAME] [unlock|renewal] [MIN|default]")
        elif cmd == "renew-allow" and len(args) <= 1:
            if args:
                set_renew_allow_days(args[0])
            print(f"a renewal, once allowed or approved, can be collected within {renew_allow_days()} days", file=sys.stderr)
        elif cmd == "poll-every" and len(args) <= 2:
            kinds = {"unlock": "unlock", "renewal": "renew"}
            kind = next((kinds[a] for a in args if a in kinds), None)
            rest = [a for a in args if a not in kinds]
            if len(rest) > 1:
                raise Fail("usage: keyserver poll-every [unlock|renewal] [SECONDS]")
            if rest:
                set_poll_seconds(rest[0], kind or "unlock")
            for k in ((kind,) if kind else KINDS):
                print(f"plugins waiting for approval of a {KIND_WORD[k]} request ask every {fmt_every(poll_seconds(k))}",
                      file=sys.stderr)
        elif cmd == "approvals" and not args:
            for r in approvals_waiting():
                print(f"{r['name']}\t{KIND_WORD[r['kind']]}\tfrom {r.get('ip', '?')}\twaiting {int((time.time() - r['created']) / 60)} min"
                      f"\texpires in {int((r['expires'] - time.time()) / 60) + 1} min")
        elif cmd in ("approve", "deny") and (len(args) == 1 or (len(args) == 2 and args[1] in ("passphrase", "renewal"))):
            kind = {"passphrase": "unlock", "renewal": "renew"}.get(args[1]) if len(args) == 2 else None
            r = decide_approval(args[0], cmd == "approve", "command line", kind=kind)
            print(f"keyserver: {approved_text(r, 'command line') if cmd == 'approve' else args[0] + chr(39) + 's request denied'}",
                  file=sys.stderr)
        elif cmd in ("discord-token", "slack-token", "telegram-token") and args in ([], ["remove"]):
            svc = SERVICES[cmd.split("-")[0]]
            if args:
                fields = {}
            elif svc.key == "slack":
                fields = {"slack_token": secret[0], "slack_app_token": secret[1]}
            else:
                fields = {f"{svc.key}_token": secret}
            bot = svc.save(fields)
            print(f"keyserver: {svc.label} bot {'saved; it is ' + bot if bot else 'removed'}", file=sys.stderr)
        elif cmd == "approve-in" and len(args) == 3 and args[1] in ("unlock", "renewal"):
            kind = "renew" if args[1] == "renewal" else "unlock"
            bad = [w for w in args[2].split(",") if w not in PLACES]
            if bad:
                raise Fail(f"approve-in: unknown place {bad[0]} (web, {', '.join(SERVICES)})")
            set_places(args[0], kind, args[2].split(","))
            print(f"keyserver: {args[0]}'s {args[1]} requests are approved in {where_text(meta(args[0]), kind)}", file=sys.stderr)
        elif cmd == "chat" and len(args) >= 3 and args[1] in SERVICES:
            renew = opts["renew"]
            if len(args) not in (3, 4):
                raise Fail("usage: keyserver chat NAME SERVICE CHANNEL [USER,...] [--renew]")
            name, key, ch = args[0], args[1], {"off": "", "dm": DM}.get(args[2], args[2])
            users = args[3].split(",") if len(args) == 4 else []
            cur = chat_cfg(meta(name), key)
            here = lambda c: DM if c.get("dm") else c.get("channel", "")
            if renew:
                set_server_chat(name, key, here(cur), cur.get("users", []), cur.get("notes", {}),
                                renew=(ch, users, {}) if ch else None)
            else:
                old_r = cur.get("renew")
                set_server_chat(name, key, ch, users, None,
                                renew=(here(old_r), old_r["users"], old_r.get("notes", {})) if old_r else None)
            print(f"keyserver: {SERVICES[key].label} for {name}" + (" renewals" if renew else "") + (f": {target_text(ch)}" if ch else " off"), file=sys.stderr)
        elif cmd == "discord" and len(args) in (2, 3):   # older form of chat NAME discord ...
            set_server_chat(args[0], "discord", "" if args[1] == "off" else args[1], args[2].split(",") if len(args) == 3 else [])
            print(f"keyserver: Discord for {args[0]} " + ("off" if args[1] == "off" else f"in channel {args[1]}"), file=sys.stderr)
        elif cmd == "chat-keep" and len(args) in (2, 3) and (len(args) == 2 or args[2] in SERVICES):
            svc = args[2] if len(args) == 3 else None
            set_keep_minutes(args[0], args[1], svc)
            print(f"keyserver: the bots' messages for {args[0]}" + (f" in {SERVICES[svc].label}" if svc else "") + " are "
                  + (f"deleted {fmt_minutes(args[1])} after" if args[1] != "0" else "kept"), file=sys.stderr)
        elif cmd == "chat-clear" and len(args) in (1, 2) and (len(args) == 1 or args[1] in SERVICES):
            if args[0] not in client_names():
                raise Fail(f"no server named {args[0]}")
            svc = args[1] if len(args) == 2 else None
            print(f"keyserver: deleted {chat_clean_now(args[0], wait=True, svc=svc)} of the bots' messages for {args[0]}"
                  + (f" in {SERVICES[svc].label}" if svc else ""), file=sys.stderr)
        elif cmd == "chat-test" and len(args) == 2 and args[1] in SERVICES:
            target, users = chat_target(meta(args[0]), args[1], "unlock")
            ok, said = chat_test(args[0], SERVICES[args[1]], target, users)
            print(f"keyserver: {SERVICES[args[1]].label}: {said}", file=sys.stderr)
            if not ok:
                sys.exit(1)
        elif cmd == "remove" and len(args) == 1:
            remove_client(args[0])
            print(f"keyserver: removed {args[0]}; its certificate is refused from its next connection", file=sys.stderr)
        elif cmd == "expiring" and len(args) == 2 and args[1] in ("on", "off"):
            set_force_due(args[0], args[1] == "on")
            print(f"keyserver: {args[0]} {'marked as expiring' if args[1] == 'on' else 'no longer marked as expiring'}", file=sys.stderr)
        elif cmd == "history" and len(args) == 1:
            if args[0] not in client_names():
                raise Fail(f"no server named {args[0]}")
            for t, t_ in history(args[0]):
                print(f"{stamp(t)}  {t_}")
        elif cmd == "history-clear" and len(args) == 1:
            if args[0] not in client_names():
                raise Fail(f"no server named {args[0]}")
            clear_history(args[0])
            print(f"keyserver: history of {args[0]} cleared", file=sys.stderr)
        elif cmd == "history-keep" and len(args) in (0, 2):
            d, k = set_history_keep(*args) if args else history_keep()
            print(f"server history kept {f'{d} days' if d else 'with no age limit'}, at most {k} KB per server", file=sys.stderr)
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
        elif cmd == "server-cert" and args in ([], ["renew"]):
            if args:
                ensure_server_cert(force=True)
                print("keyserver: new server certificate made; the running key server serves it from its next "
                      "connection", file=sys.stderr)
            with open(SRV_CRT, "rb") as f:
                print(f"API port: the key server's own: {cert_line(cert_info(f.read()))}")
            own, info = web_cert()
            print(f"web UI: {'your own: ' + cert_line(info) if own else 'the same as the API port'}")
        elif cmd == "web-cert" and args == ["remove"]:
            print("keyserver: " + ("the web UI serves the key server's own certificate again" if clear_web_cert("command line")
                                   else "the web UI already serves the key server's own certificate"), file=sys.stderr)
        elif cmd == "web-cert" and args:
            info = set_web_cert(secret, "command line")
            print(f"keyserver: the web UI now serves your certificate: {cert_line(info)}", file=sys.stderr)
            missing = [n for n in configured_names() if not name_covered(n, info["names"])]
            if missing:
                print(f"keyserver: note: it doesn't name {', '.join(missing)} (SERVER_NAMES): a browser opening the web UI "
                      "by that name will warn", file=sys.stderr)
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
