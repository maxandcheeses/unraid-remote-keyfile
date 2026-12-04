# Remote Keyfile key server

A Docker image that holds each Unraid server's array passphrase and hands it out at boot, for the
[Remote Keyfile](../README.md) plugin. It speaks only [protocol v1](../PROTOCOL.md). Python standard
library and the `openssl` CLI only.

![Servers: each Unraid server, its certificate and renewal, and adding one](../docs/screenshots/keyserver-servers.png)

<details><summary>More screenshots</summary>

![Renew with a different length](../docs/screenshots/keyserver-renew.png)
![Settings: admin password and the certificate authority](../docs/screenshots/keyserver-settings.png)

</details>

## Security

- **The server can't read the passphrases.** Each Unraid server gets its own key pair. Its passphrase
  is encrypted to that certificate when you enter it. The server keeps only the ciphertext and the
  certificate's serial: no plaintext, no private key, no certificate.
  - So changing a passphrase makes a new certificate, which you install on that Unraid server.
  - So stealing `/data` gives no passphrases.
- **Mutual TLS 1.3** on the key port. Only certificates this server issued, and still holds the serial of,
  get an answer. Unraid checks the server against the same CA.
- **Pairing** takes two one-time codes, one made by each side (80 bits each). The waiting bundle is stored and sent encrypted (PBKDF2, 600,000
  rounds) and signed with the code. Codes are single-use and expire after 15 minutes.
- **Web UI** (port 8444, HTTPS):
  - admin password, stored as PBKDF2-SHA256
  - lockout after 5 failed logins in 15 minutes
  - session cookie: Secure, HttpOnly, SameSite=Strict; 30 minutes idle, 8 hours at most
  - CSRF token on every form
  - strict Content-Security-Policy, no framing
- **Least privilege:** runs as uid 10001, also for `docker exec` commands. `ALLOWED_IPS` drops other
  addresses before TLS. Rate limits apply.
- Every request is logged with client name and IP, refusals included. Passphrases, keys and pairing codes
  are never logged.
- **Accepted risk: the temporary web UI password is printed in the container log** until you set your own,
  so a first-time user can find it with Unraid's Docker log button. Anyone who can read that log can usually
  run `docker exec` too, which gives the same access. But if the log is collected elsewhere (a log server, a
  support dump, a screenshot), set your own password right away: from then on nothing is printed. Or start
  with `ADMIN_PASSWORD_FILE`, which never prints one.

Keep in mind: whoever has an Unraid flash drive holds that server's client certificate, so they could ask
for its encrypted passphrase and decrypt it. The plugin only asks while the array is locked, but the key
server can't check that. If a drive is lost, remove that server on the key server.

## Run it

Run it on a **different machine** from the Unraid servers it unlocks: their Docker and appdata live on their
arrays, which are still locked at boot. Another Unraid server, a NAS, a Raspberry Pi (arm64) or any Docker
host will do. The image is `ghcr.io/maxandcheeses/remote-keyfile-keyserver` (amd64 and arm64).

**On another Unraid server:** Community Applications, **remote-keyfile-keyserver**. Set *Server names* to that
server's address (what the Unraid servers to unlock will use to reach it).

**With Docker Compose:** [`compose.example.yml`](compose.example.yml). **With `docker run`:**

```bash
docker run -d --name remote-keyfile-keyserver --restart unless-stopped -p 8443:8443 -p 8444:8444 \
  -e SERVER_NAMES=192.168.1.50 -v /srv/remote-keyfile-keyserver:/data ghcr.io/maxandcheeses/remote-keyfile-keyserver:latest
```

Notes:
- `SERVER_NAMES` is required: the host names and/or IPs the Unraid servers use, comma-separated. They go into
  the server certificate, which the plugin checks.
- On a macvlan network (Unraid's `br0`), the Docker host itself can't reach the container unless
  "Host access to custom networks" is on.

Until you set your own web UI password, a new temporary one is made at **every start** and printed to the
log (`docker logs remote-keyfile-keyserver`, or the log in Unraid's Docker tab). Set your own under
*Settings*, or with `docker exec -it remote-keyfile-keyserver keyserver set-admin-password`. From then on it
is kept, and nothing is printed. The certificate is from the key server's own CA, so the browser warns about
it once.

## Add an Unraid server

1. On the Unraid server: *Settings → User Utilities → Remote Keyfile*, enter the key server and API port,
   press **Generate pairing code** (or **Re-pair** if it's already connected).
   - Then in the web UI, under **Add an Unraid server**: a name, the array passphrase (twice), that code
     (required) and when the certificate expires. The default is 1 year (it renews itself); Custom takes a
     number of days. It can't outlive the key server's CA.
   - The key server then shows its own code. Enter it in the plugin (**Code shown by the key server**)
     to finish. Both codes are needed, one from each side.
   - The result page also shows the bundle to paste, as a fallback.
2. Or on the command line:

```bash
docker exec -it remote-keyfile-keyserver keyserver add tower --code XXXX-XXXX-XXXX-XXXX   # the plugin's code; prints the key server's code
docker exec -it remote-keyfile-keyserver keyserver add tower --bundle > tower.bundle      # bundle to paste
docker exec -it remote-keyfile-keyserver keyserver add tower --code XXXX-XXXX-XXXX-XXXX --replace   # new passphrase (pair again)
docker exec remote-keyfile-keyserver keyserver renew tower                 # allow a renewal now, same length (no re-pairing)
docker exec remote-keyfile-keyserver keyserver auto-renew tower off       # renewals need approval (on: automatic)
docker exec remote-keyfile-keyserver keyserver ca-rollover                # start a CA rollover now (normally automatic)
docker exec -it remote-keyfile-keyserver keyserver add tower --expires 2y # certificate expiry: 1y (default), 2y, 18m, 90d...
```

**Certificates expire** (1 year by default) and an expired one gets nothing, so they renew themselves: each
plugin checks daily and renews in the last 30 days, with the key it already has (same passphrase, no
re-pairing; the old certificate works until the new one is used). The Servers table shows each one's state.
- *Renew* (or `keyserver renew tower`) allows a renewal now, as long as its current certificate: earlier than
  that, or for a server whose renewals need approval. The ▾ beside it (or `--expires 2y`) picks a different
  length. Its plugin collects it within 7 days (daily, or *Renew certificate*).
- *Require approval* / *Make automatic* (or `keyserver auto-renew tower off|on`) chooses between the two.
- Once a certificate has expired, that server has to pair again (*New passphrase*, then *Re-pair*).

**The CA rolls over on its own.** The CA lasts 20 years (Settings, *Lifetime of new CAs*, 2 to 50; or
`keyserver ca-lifetime 10`). That applies to the next CA: to change the current one's date, save it and press
*Start rollover now*. Three years before it expires (a quarter of its lifetime, for short ones) the key server
makes the next one; each plugin collects it at its daily check and says so. Once every server has it (or a year before the
old CA expires) the key server switches to it. Nobody re-pairs, and the passphrases are untouched: they are
encrypted to each server's own key, not to the CA. The Servers page shows the state and who hasn't collected
it yet; a server that stays offline for the whole rollover has to pair again. To roll over earlier, use
*Start rollover now* under Settings (or `keyserver ca-rollover`): it runs the same way, and the new CA lasts
the configured lifetime. *Switch now* (`--switch`) doesn't wait for the servers that haven't collected it.

**Changed the array passphrase?** The passphrase is encrypted to the Unraid server's key, so a new one needs a
new key and certificate: use *New passphrase* (or `--replace`) and pair that server again (*Re-pair* in the
plugin). Its old certificate stops working at once.

Other commands: `list`, `remove NAME`, `pending`, `cancel NAME`, `ca`, and for the web UI password:

```bash
docker exec -it remote-keyfile-keyserver keyserver set-admin-password     # choose your own (kept)
docker exec remote-keyfile-keyserver keyserver reset-admin-password       # forgot it: prints a new temporary one
```

Any password change logs out every other web UI session.

## Settings (environment)

| Variable | Default | |
|---|---|---|
| `SERVER_NAMES` | required | names and/or IPs the Unraid servers use to reach this server (they go into its certificate). With Docker port mapping, the Docker host's address |
| `PUBLIC_URL` | `https://<first name>:<PORT>` | the address shown to users and put in bundles, if a port is mapped differently |
| `PORT` / `ADMIN_PORT` | 8443 / 8444 | API port (what the plugin calls *API port*) and web UI port. They must differ: separate listeners, and neither serves the other's paths. `ADMIN_PORT=0` turns the web UI off (the command line still works) |
| `ALLOWED_IPS` | any | comma-separated addresses or CIDRs allowed to connect (both ports) |
| `ADMIN_PASSWORD_FILE` | | initial web UI password from a file, instead of a generated one |
| `RATE_LIMIT` | 10 | passphrase requests per minute per IP |
| `CA_YEARS` | 20 | lifetime of the first CA (2 to 50 years); later ones follow *Lifetime of new CAs* under Settings |
| `RUN_UID` / `RUN_GID` | 10001 | |

`/data` holds the CA (with its private key), the server certificate, the admin password hash, each client's
serial and encrypted passphrase, and waiting pickups. Back it up: without the CA, every Unraid server must
be added again.
