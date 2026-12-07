# Remote Keyfile key server

A Docker image that holds each Unraid server's array passphrase and hands it out at boot, for the
[Remote Keyfile](../README.md) plugin. It speaks only [protocol v1](../PROTOCOL.md). Python standard
library and the `openssl` CLI only.

![Servers: each Unraid server, its certificate and renewal, and adding one](../docs/screenshots/keyserver-servers.png)

<details><summary>More screenshots</summary>

![Renew with a different length](../docs/screenshots/keyserver-renew.png)
![Settings, folded open at the bottom of the page: admin password and the certificate authority](../docs/screenshots/keyserver-settings.png)

</details>

## Security

- **The server can't read the passphrases.** Each Unraid server gets its own key pair. Its passphrase
  is encrypted to that certificate when you enter it. The server keeps only the ciphertext and the
  certificate's serial: no plaintext, no private key, no certificate.
  - So changing a passphrase makes a new certificate, which you install on that Unraid server.
  - So stealing `/data` gives no passphrases.
- **Optional key server passphrase** (Global settings): the stored ciphertext is sealed once more with a key
  derived from a passphrase you choose (scrypt, then AES-256 and HMAC-SHA256; only its salt and a check value are
  stored). The key is held in memory only, so after every restart the key server is **locked** until you unlock
  it on the web page; meanwhile Unraid servers are told it is locked and keep waiting (up to their unlock wait).
  A copy of `/data` plus a stolen flash drive then still opens nothing. Forget it, and every server needs New
  passphrase and re-pairing. `keyserver add` asks for it too.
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
  - the key server's own certificate, or yours (Global settings, *Web UI certificate*; see *Certificates*)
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
server can't check that. If a drive is lost, remove that server on the key server. Or turn on **unlock
approval** for it (below): then nothing is sent until you approve that request.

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
it once; to avoid that, give the web UI your own certificate (see *Certificates* below).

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
docker exec remote-keyfile-keyserver keyserver approval tower on          # each unlock needs approval (off: automatic)
docker exec remote-keyfile-keyserver keyserver approval-wait unlock 60    # how long passphrase requests wait (default 30 min)
docker exec remote-keyfile-keyserver keyserver approval-wait renewal 600  # how long renewal requests wait (default 240 min)
docker exec remote-keyfile-keyserver keyserver approval-wait tower unlock 120   # one server's own wait (default: the above)
docker exec remote-keyfile-keyserver keyserver poll-every renewal 1h     # how often a waiting plugin asks again (default 10 s;
                                                                         # unlock up to 600 s, renewal up to 24h)
docker exec remote-keyfile-keyserver keyserver approvals                  # requests waiting; then approve NAME / deny NAME
docker exec remote-keyfile-keyserver keyserver ca-rollover                # start a CA rollover now (normally automatic)
docker exec -it remote-keyfile-keyserver keyserver add tower --expires 2y # certificate expiry: 1y (default), 2y, 18m, 90d...
```

**Certificates expire** (1 year by default) and an expired one gets nothing, so they renew themselves: each
plugin checks daily and renews in the last 30 days, with the key it already has (same passphrase, no
re-pairing; the old certificate works until the new one is used). The Servers table shows each one's state.
- *Renew* (or `keyserver renew tower`) allows a renewal now, earlier than its last days, as long as its current
  certificate. The ▾ beside it (or `--expires 2y`) picks a different length. Its plugin collects it within the time
  allowed (daily, or *Renew certificate*): *Custom…* in that menu (or `--allow 3`) sets it per renewal, Global
  settings, *Approval* (or `keyserver renew-allow 14`) the default, 7 days to start with, 1 to 30. An approved
  renewal request gets the same time. For a server whose renewals need approval, Renew only makes it due: its plugin's
  request still waits for Approve (in the places set for renewals), the approved certificate has the length Renew
  chose, and Deny withdraws the renewal.
- *Renewal* in the server's settings (or `keyserver auto-renew tower off|on`): *Automatically*, or *Only after
  approval*: then in its last days the plugin asks, the request waits under *Waiting for approval* (and in
  Discord, Slack or Telegram, if ticked, with Approve and Deny buttons) for the renewal's *Wait for approval*, and the plugin
  keeps asking until it is approved (or `keyserver approve tower renewal`). Not approved in time: it asks
  again the next day.
- Once a certificate has expired, that server has to pair again (*New passphrase*, then *Re-pair*).

**Each server's settings** are under *Server settings…* in its ⋮ menu, which opens a fold on its card, in
sections:
- *Unlock* and *Renewal*: each automatically, or only after approval. When after approval, each has its own
  *Approve in* (this web page, Discord, Slack, Telegram: any of them, at least one) and its own *Wait for approval*
  (unlock 30 minutes and renewal 240 to start with; the defaults are under Global settings, *Approval*).
- One section per chat ticked by either: its channel, who can approve, and optionally *Renewal requests* in a
  different channel (with its own approvers), and when to delete that bot's messages (or delete them now).

Settings for the whole key server are in the *Global settings* tab, next to *Unraid servers* at the top of the page.

**History:** each server keeps its own record on the key server: passphrase requests and checks, renewals,
approval requests with the address that asked and who approved or denied them (web page, chat user, command
line), settings changes and pairing. *History* in its ⋮ menu shows it (search, Download, Clear), or
`keyserver history tower`. Nothing secret is recorded. *Global settings*, *Server history* sets how long it is
kept (365 days by default; 0: no age limit) and how much per server (1024 KB by default); older entries are
purged daily, the oldest as soon as a server's history is over its size (`keyserver history-keep 90 512`).
Replacing a server (*New passphrase*) keeps its history; removing it deletes it.

**Unlock approval** (off by default): set per server in its settings, when adding it (*Unlock*), or
`keyserver approval tower on`. Each request for its passphrase then waits under
*Waiting for approval* at the top of the page (it appears within 5 seconds, no reload needed) until you press
*Approve* (or `keyserver approve tower`). The plugin asks again every 10 seconds and then gets it, once,
within 10 minutes, and only from the address shown (the card warns if another address asks too). *Deny* (`keyserver deny tower`) refuses it. A request nobody answers expires after the
wait: the server's *Wait for approval* (1 to 2880 minutes, i.e. 48 hours, 30 to start with; `keyserver approval-wait unlock MIN` sets
the default for servers that never set theirs). Each reply
tells the plugin how long that is, and it keeps asking exactly that long. Each press of Verify or Test, and each boot, is a new request. Each request has a short name (like `a1b2-c3d4`) and the time it was made, shown on its card and in the
plugin's output, so you can tell you're approving the one you started. The log records who decided, and from
where, and when a request expires, lapses uncollected or is replaced.
Each fetch is its own request: if a new one comes in from the same server, the open one is revoked (even if
already approved), and its plugin is told so. The card then says it replaced an earlier request, in bold when
that came from another address, and pressing Approve on a page that still showed the old one does nothing. Approve only a start you expect: a
stolen flash drive asks the same way.

**Approve in Discord, Slack or Telegram** (optional): each request of a kind that ticks a chat under *Approve in*
is posted in that server's channel by one bot per service, with **Approve** and **Deny** buttons (buttons only:
typed answers do nothing). Approved, denied, expired or replaced, wherever it was decided: every message for it
then says so and loses its buttons. Untick *This web page* to approve in the chats only (the page then shows the
request without buttons; `keyserver approve` still works). Someone who isn't allowed gets a private "not counted"
note with their user ID, and the history records it, so you can copy the ID.

Set each bot up once under Global settings (Discord, Slack, Telegram: each has a fold-out *How to set it up*).
The tokens are kept only in `/data`, never shown again or logged. Every connection goes out from the key server
(HTTPS, port 443); nothing comes in, so no port forwarding or public URL is needed.
- **Discord:** a bot in the Developer Portal (*New Application*, *Bot*, *Reset Token*). Turn on *Server Members
  Intent* to pick approvers from a list. Invite it with *OAuth2*, *URL Generator*: scope *bot*, permissions *View
  Channels*, *Send Messages*, *Read Message History*. Needs `discord.com` and `gateway.discord.gg`.
- **Slack:** an app at api.slack.com/apps with *Socket Mode* on (an app-level token `xapp-` with
  `connections:write`), *Interactivity* on, and the bot scope `chat:write` (plus `users:read`, `channels:read`,
  `groups:read` for the list of people). Install it and paste both the bot token (`xoxb-`) and the app-level token.
  Invite it to the channel (`/invite @your-app`). Needs `slack.com` and `wss-primary.slack.com`.
- **Telegram:** a bot from @BotFather (`/newbot`), added to the group. Only one program may read a bot's updates:
  no webhook, and not the same bot on two key servers. Group members can't be listed, so approvers are user IDs
  (pressing a button once shows yours). Telegram doesn't let a bot delete messages older than 48 hours in a group.
  Needs `api.telegram.org`.

Then in each server's settings, the chat's *Channel* (Discord: the channel's ID, with Developer Mode on,
right-click, *Copy Channel ID*; Slack: the channel's ID, under its name, *About*; Telegram: the chat's ID, like
`-1001234567890`) and *Who can approve*: anyone in it, or only the people you list (a user ID and a comment per
row; for Discord and Slack, ticking people in the list of the channel's members adds them). *Send a test message*
checks the channel and people as typed, without saving them.

**Direct messages** instead of a channel: set *Send requests to* to *Each approver, in a direct message* and list
the approvers. Each gets the request in a private message from the bot, with its own buttons; the first answer
counts, and everyone else's copy then shows the outcome without buttons. A test message, or a request, that can't
reach someone is logged with the reason (and *Send a test message* names who didn't get it). What each service needs:
- **Discord:** the person shares a Discord server with the bot, and allows direct messages from that server's members.
- **Slack:** the bot scope `im:write` (reinstall the app after adding it), and *App Home*, *Messages Tab* on. With
  no channel, the list of people to tick is the workspace's (`users:read`).
- **Telegram:** each person first opens the bot and presses *Start* (a bot can't write to someone first); the
  chat ID of a private chat is their user ID.

To keep channels tidy, each chat's *Delete the bot's messages after* (never, 1 minute after it's answered, 1 hour, 1 day,
7 or 30 days, or a custom number of minutes; checked every minute) removes the bots' own messages, counted from
when a request was answered or ended, and its *Delete the bot's messages now* clears them at once. An open request's
message always stays, and so do people's messages.

```bash
docker exec -i remote-keyfile-keyserver keyserver discord-token        # paste the bot token (slack-token asks for both; telegram-token)
docker exec remote-keyfile-keyserver keyserver chat tower discord 1234567890123456789              # anyone in the channel
docker exec remote-keyfile-keyserver keyserver chat tower discord 1234567890123456789 111...,222...  # only these users
docker exec remote-keyfile-keyserver keyserver chat tower telegram -1001234567890 --renew          # renewals in another chat
docker exec remote-keyfile-keyserver keyserver chat tower slack dm U012ALICE,U034BOB               # a direct message to each
docker exec remote-keyfile-keyserver keyserver approve-in tower unlock web,discord                 # where each kind is approved
docker exec remote-keyfile-keyserver keyserver approve-in tower renewal telegram
docker exec remote-keyfile-keyserver keyserver chat-test tower discord     # ... chat tower discord off: stop
docker exec remote-keyfile-keyserver keyserver chat-keep tower 60 slack    # chat-clear tower slack: delete now (no chat: every chat)
```

**The CA rolls over on its own.** The CA lasts 20 years (Global settings, *Lifetime of new CAs*, 2 to 50; or
`keyserver ca-lifetime 10`). That applies to the next CA: to change the current one's date, save it and press
*Start rollover now*. Three years before it expires (a quarter of its lifetime, for short ones) the key server
makes the next one; each plugin collects it at its daily check and says so. Once every server has it (or a year before the
old CA expires) the key server switches to it. Nobody re-pairs, and the passphrases are untouched: they are
encrypted to each server's own key, not to the CA. The Servers page shows the state and who hasn't collected
it yet; a server that stays offline for the whole rollover has to pair again. To roll over earlier, use
*Start rollover now* under Global settings (or `keyserver ca-rollover`): it runs the same way, and the new CA lasts
the configured lifetime. *Switch now* (`--switch`) doesn't wait for the servers that haven't collected it.

**Key server passphrase.** Global settings, *Key server passphrase*: *Turn on* seals every stored passphrase
with it; *Change it*, *Lock now* and *Turn it off* are there too. After a restart a red banner on every page asks
for it (*Unlock*); 5 wrong tries lock out that address for 15 minutes. Until then each Unraid server that asks
logs and notifies *Key server locked* and keeps asking, so one that booted at the same time (a power cut) gets
its passphrase as soon as you unlock. A server that waits longer than its unlock wait gives up (*Fetch* later).

**Pause a server.** *Pause* on a server's card refuses that Unraid server's requests for 5, 10 or 30 minutes, 1 or
12 hours, a custom time (up to 365 days), or until resumed; other servers are unaffected. Its requests (passphrase,
check, renewal) are answered "paused", and its plugin stops asking for that start instead of retrying: it logs and
notifies *Key server paused*, and asks again on Fetch or its next start. The card shows until when, with *Resume
now*; a timed pause ends on its own and survives a restart. From the command line: `keyserver pause tower 30m`
(`2h`, `1d`, `indefinitely`), `keyserver pause tower` (show), `keyserver resume tower`.

**Certificates.** The key server serves two ports, each with a certificate:

- **API port** (8443, the Unraid servers): always the key server's own, signed by its CA, for the names in
  `SERVER_NAMES`. It renews on its own 30 days before it expires (825 days), and whenever `SERVER_NAMES`
  changes. The Unraid servers trust the CA, not this certificate, so a new one changes nothing for them. To
  make a new key and certificate now (say, after a copy of `/data` leaked):

  ```bash
  docker exec remote-keyfile-keyserver keyserver server-cert          # show both certificates
  docker exec remote-keyfile-keyserver keyserver server-cert renew    # new key and certificate for the API port, now
  ```

- **Web UI** (8444, your browser): the same certificate by default, which browsers don't know, so they warn.
  To serve your own (from your own CA, or a public one such as Let's Encrypt) for the name you open it by:
  Global settings, **Web UI certificate**: choose the *Certificate* file (with its intermediates; Let's Encrypt:
  `fullchain.pem`) and the *Private key* file (without a passphrase; `privkey.pem`), and *Use this certificate*.
  Or from the command line:

  ```bash
  docker cp fullchain.pem remote-keyfile-keyserver:/tmp/ && docker cp privkey.pem remote-keyfile-keyserver:/tmp/
  docker exec remote-keyfile-keyserver keyserver web-cert /tmp/fullchain.pem /tmp/privkey.pem
  cat fullchain.pem privkey.pem | docker exec -i remote-keyfile-keyserver keyserver web-cert -   # or from stdin
  docker exec remote-keyfile-keyserver keyserver web-cert remove      # back to the key server's own
  ```

  It is checked first (the key must match, it must not have expired, and it must load) and kept as
  `/data/web/fullchain.pem` and `/data/web/privkey.pem` (mode 600). The running key server serves it from the
  next connection: no restart. It warns
  when the certificate doesn't name the address you use. Your certificate is never renewed by the key
  server: upload the new one in time (the log warns daily in its last 14 days; the page shows the date). The
  API port is unaffected, so the Unraid servers never see it.

- **Kept up to date for you:** set `WEB_CERT` to a certificate another container writes, such as
  [docker-certwarden-pull](https://github.com/maxandcheeses/docker-certwarden-pull), which pulls it from Cert
  Warden on a schedule as `fullchain.pem` and `privkey.pem`:

  ```yaml
      environment:
        WEB_CERT: /web-cert/fullchain.pem   # its key: WEB_KEY, by default privkey.pem beside it
      volumes:
        - ./web-cert:/web-cert:ro    # the folder that container writes (the folder, not the files)
  ```

  Each new pair is served from the next connection; while one file is new and the other not yet, the previous
  pair stays in use. While they are missing or can't be loaded at start, the key server serves its own and logs why. The page then shows the certificate and where it comes from, without the upload, and
  `keyserver web-cert` refuses: change it where it comes from.

**Changed the array passphrase?** The passphrase is encrypted to the Unraid server's key, so a new one needs a
new key and certificate: use *New passphrase* (or `--replace`) and pair that server again (*Re-pair* in the
plugin). Its old certificate stops working at once.

Other commands: `list`, `approvals`, `approve NAME`, `deny NAME`, `remove NAME`, `pending`, `cancel NAME`, `ca`, and for the web UI password:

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
| `APPROVAL_MINUTES` | 30 | how long a request for unlock approval waits, for servers that haven't set their own *Wait for approval* |
| `WEB_CERT`, `WEB_KEY` | | the web UI's own certificate (the full chain, PEM) and its private key (default: `privkey.pem` beside `WEB_CERT`), kept up to date by something else, such as [docker-certwarden-pull](https://github.com/maxandcheeses/docker-certwarden-pull). Mount their folder read-only; the key server serves each new pair from its next connection, uses its own certificate while they are missing, and its page only shows them (no upload). Unset: uploads, kept in `/data/web/` |
| `ALLOWED_IPS` | any | comma-separated addresses or CIDRs allowed to connect (both ports) |
| `ADMIN_PASSWORD_FILE` | | initial web UI password from a file, instead of a generated one |
| `RATE_LIMIT` | 10 | passphrase requests per minute per IP |
| `CA_YEARS` | 20 | lifetime of the first CA (2 to 50 years); later ones follow *Lifetime of new CAs* under Global settings |
| `RUN_UID` / `RUN_GID` | 10001 | |

`/data` holds the CA (with its private key), the server certificate, the admin password hash, each client's
serial and encrypted passphrase, and waiting pickups. Back it up: without the CA, every Unraid server must
be added again.
