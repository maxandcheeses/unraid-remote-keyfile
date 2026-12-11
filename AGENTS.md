# AGENTS.md

Guidance for AI coding agents working in this repo: **Remote Keyfile**, an Unraid plugin (`remote-keyfile`)
plus its key server (a Docker image). The plugin fetches the array passphrase at boot from the key server over
mutual TLS. See `README.md` for what it does for users and `PROTOCOL.md` for the wire protocol.

## Layout

```
remote-keyfile.plg        plugin manifest: version, pkgURL, pkgMD5, CHANGES, install/remove scripts (daily cron)
build.sh                  packages source/remote-keyfile/ into remote-keyfile-<version>-noarch.txz
source/remote-keyfile/    files installed onto Unraid, mirroring their target paths
  usr/local/emhttp/plugins/remote-keyfile/
    RemoteKeyfile.page    Settings -> User Utilities page; URL /Settings/RemoteKeyfile
    css/, js/             the Unraid plugin style guide's kit (unraid-plugin.css/.js), renamed to rk-
    include/exec.php      JSON backend for the page
    scripts/remote-keyfile  the worker and CLI (bash); linked to /usr/local/sbin/remote-keyfile
    README.md             description shown on Unraid's Plugins page
keyserver/                the key server: keyserver.py (Python stdlib + openssl CLI), Dockerfile, compose example
PROTOCOL.md               protocol v1: endpoints, pairing, renewal, CA rollover
tests/smoke/              end-to-end test: the plugin script against the real key server image (Docker)
plugins/, templates/, ca_profile.xml, icon.svg   Community Applications listing (plugin and container)
```

Plugin runtime files (not in the repo):

| Path | What |
|---|---|
| `/boot/config/plugins/remote-keyfile/remote-keyfile.cfg` | settings |
| `/boot/config/plugins/remote-keyfile/client.pem`, `ca.pem` | certificate + private key; trusted CA(s) |
| `/boot/config/plugins/remote-keyfile/renew_window` | renewal window in days, as the key server last said |
| `/boot/config/plugins/remote-keyfile/remote-keyfile.cron` | daily `auto-renew` at a random time, merged by `update_cron` |
| `/boot/config/plugins/remote-keyfile/.gitignore` | keeps `client.pem` (and `*.new`) out of Unraid Connect's flash backup; written by the .plg and `keep_out_of_backup` before every key write |
| `/var/log/remote-keyfile.log` | the plugin's log (RAM); also syslog tag `remote-keyfile` |
| `/root/keyfile` | the passphrase, only while the array is being started |

Key server data (`/data` in the container): `ca.pem`/`ca.key` (and `ca-next.*`, `ca-old.pem` during a
rollover), `server.pem`/`server.key`, `admin.json`, `settings.json`, `clients/<name>/meta.json` +
`secret.enc` (+ `approval.json`: the server's current unlock-approval request), `pending/`.

## Rules

### Boot must never wait
The `.plg` install script only starts the worker detached (`setsid`, all output closed) and returns. Nothing
in the install path may block on the network or on the array.

### The passphrase
- Requested only while the array is locked (`array_locked`), never once it is unlocked. The one exception is
  `verify` (the page's Verify passphrase, behind a confirmation): fetched to a RAM temp dir, tested with
  `cryptsetup --test-passphrase`, deleted at once, and logged. Nothing automatic may use `fetch_key ... any`.
- Checked with `cryptsetup --test-passphrase` before use; the keyfile is deleted once the array has started
  (`fsState=Started`) or after `KEYFILE_MINUTES`.
- The key server never stores plaintext, the client's private key or its certificate: only the serial and the
  RSA-OAEP ciphertext. Never log a passphrase, a key or a pairing code.
- The private key must never reach Unraid Connect's flash backup: any new file holding it goes in the folder's
  `.gitignore` (both the .plg's copy and `keep_out_of_backup`).

### Unlock approval
- Per server (`unlock_approval` in meta.json); renewal approval is `auto_renew` off. Both kinds (`KINDS`:
  `unlock`, `renew`) use the request API (PROTOCOL.md): `POST /v1/requests` (`create_request`: revokes the
  client's open requests of that kind, state `replaced`, token hashes kept in `revoked`) answers 201 with a poll
  address; `GET /v1/requests/<token>` (`poll_request`) answers 202 / 200 / 403 / 410 / 404. The client is the
  certificate's serial (`client_by_serial`, also `old_serial` during a renewal); no id comes from the plugin.
  Legacy `GET /v1/passphrase` and `POST /v1/renew` are create + poll inside, keyed by the IP (kept for older plugins).
- Plugin: `ask_request KIND REQFILE OUT HEADERS` keeps the poll address in RAM (`REQ_FILE`, `REQ_FILE_RENEW`),
  follows `expires_in` (how long) and `retry_after` (how often: saved by `waiting_msg` in `RETRY_FILE`, read by
  `poll_every`, 1 to 86400 s, else `APPROVAL_POLL`; the key server's value is `poll_seconds(kind)` (`POLL_MAX` per kind:
  unlock 600 s, renew 86400 s, a unit picker on the page), Global settings,
  Approval, or `keyserver poll-every`), drops it on a final answer, and falls back to the legacy calls on 404/405.
  `fetch_key` returns 4 while waiting; the worker polls (`APPROVAL_POLL`) until `expires_in` runs out (capped by
  `APPROVAL_WAIT_MAX`, 48 h, matching the key server's `APPROVAL_MAX` of 2880 min; a saved poll address is kept as long); `renew --background` polls in the background (`RENEW_WAIT_PID`). Test/Verify refuse
  while the worker runs, so they never replace its request. Polls of a live token skip the rate limit.
- Waits per kind: `approval_minutes(name, kind)` = meta `waits[kind]`, else settings.json (`WAIT_SETTING`), else
  `WAIT_DEFAULT` (unlock 30, renew 240).
- Requests are named by `req_label()` (`a1b2-c3d4`) on the card, in the 201/202 replies, in
  `X-Remote-Keyfile-Approved` and in every log line. `sweep_approvals()` (every 30 s, and `sweep_one()` before each
  answer) logs requests that expire or whose approval lapses uncollected.
- An unlock approval serves only the IP that made the request. Approve/Deny carry the request's `id`, so a
  request replaced after the page was shown can't be approved by mistake (`decide_approval(..., request_id)`).
- Every way of approving calls `decide_approval(name, approve, by, request_id, kind, place)`; nothing else changes a
  request's state. `place` (`web`, a service key; None for the command line, which always can) must be in
  `places(meta, kind)` (meta `places`: `{"unlock": [...], "renew": [...]}`). New requests go to `APPROVAL_HOOKS`
  (hooks must not block: start a thread).
- Live page: the page holds `GET /events` (Server-Sent Events, `AdminHandler.events`, `session(touch=False)` so it
  never keeps a login alive). `write_private`, `hist` and removals call `changed()` (wakes the stream at once);
  `state_marks()` (file times per server, every `LIVE_CHECK` s) catches the command line, another process. On an
  event the page fetches `/` and swaps the `[data-live]` parts that differ (a card's `head-NAME` and `body-NAME`,
  `appr`, `banners`, `pend`, `nwait`), leaving one with an open menu or a field in use for later; a server added or
  removed reloads the page when nothing is in use. Handlers inside swapped parts must be delegated (document-level:
  confirm forms, menus, `[data-hist]`). The settings fold sits outside the live parts; its Save shows "Saved" by
  Cancel for 2 s (errors stay as a message box).
- Chats (stdlib only): one `ChatService` subclass per service in `SERVICES` (`Discord`, `Slack`, `Telegram`), one
  bot each, credentials in settings.json (`<key>_token`, never logged; `http_json` keeps tokens and URLs out of
  errors). A service implements `clean`/`whoami` (check credentials on save), `post` (with Approve/Deny,
  `click_id(rid, yes)` = `rk:yes|no:<id16>`; `parse_click` still reads the older `rk:yes:NAME:ID`), `finish`,
  `delete`, optionally `members` (`picker`), and `listen(tok)`, a thread for clicks: Discord's gateway (intents 0,
  `INTERACTION_CREATE`), Slack Socket Mode (`apps.connections.open`, ack each envelope), Telegram `getUpdates` long
  polling. Clicks go to `chat_click(svc, rid, approve, uid, uname, message)`, which checks the approvers, closes only
  the clicked message's open entry and returns the text to show. Direct messages: `open_dm(uid)` (Discord
  `POST /users/@me/channels`, Slack `conversations.open`, Telegram the user ID itself), cached by `dm_target`;
  `dm_fail` turns a refusal into what to do. Buttons only: no typed answers. To add a service: a subclass, an entry in `SERVICES` (it then shows in
  `PLACES`, the settings fold, Global settings via `chat_section` + `GLOBAL_HOWTO`, and the CLI), and fake endpoints in
  `tests/smoke/fakediscord.py`.
- Shared: `chat_announce` (the hook) posts to each ticked, configured service with a target (`chat_target(m, svc,
  kind)`: meta `chat[svc]`, or its `renew` override for renewals; `{"dm": true}` instead of `channel` gives `DM`,
  and `chat_send` then posts one message per approver, each its own open entry keyed by service, id and message); `chat_poll` (every `CHAT_POLL` s) closes the
  messages of requests that ended, however they were decided; `chat_clean_due` (every minute) deletes recorded
  messages after that chat's keep (meta `keep[svc]`, falling back to the older `keep_minutes`; `keep_minutes(m, svc)`),
  and `chat_clean_now(name, svc=...)` on demand, for one chat or all (Discord's channel is also scanned). Open and
  posted messages per server in `clients/<name>/chat.json` (`discord.json` migrated). `migrate_meta` (in `meta()`)
  turns the older approve_* / discord_* / approval_minutes keys into places / chat / waits / keep_minutes;
  `migrate_tokens` adopts an older per-server Discord token as the global one at startup.
- UI: the fold's `.if-unlock` / `.if-renew` show with approval on; `.ifsvc[data-svc]` while a kind that asks ticks
  it; `.approvers` blocks (`data-p` field prefix, `data-svc`, `data-chan`) fill rows (`{p}uid` / `{p}note`, read in
  order from `self.multi`) and the picker from GET `/chat-members?svc=&channel=` (cached 60 s). *Send a test
  message* (`/chat-test`) and *Delete now* (`/chat-clear`) run in the background (`data-ajax`, `ajax=1` gives JSON).
  Tests: `tests/smoke/fakediscord.py` (Discord REST + gateway, Slack Web API + Socket Mode, Telegram Bot API), via
  `DISCORD_API` / `DISCORD_GATEWAY` / `SLACK_API` / `TELEGRAM_API`.
- Settings sections: `setform(action, csrf, defaults)` + `setbar()` give Save / Cancel / Reset to defaults (the page's
  script: `rkser`, `rkisdef`, `rkapply`; Reset only fills the form, Save keeps it). A server's settings fold is split the same way:
  each `.setsec[data-sec]` (unlock, renew, each chat, with its own Delete after / Delete now) has its own `secbar()`, posts only its own fields with
  `section=`, and `save_section()` saves just that part (a chat ticked before its channel is set answers "info").
  Without `section`, /server-settings still saves the whole form (tests, older pages). Approver IDs must be unique: the
  page marks a repeated one (setCustomValidity), and `people()` / `clean_people()` refuse it.
- Smoke test: wait with `until_ok` / `soon` / `has`, never `cmd | grep -q X && break` (pipefail makes it run to its
  timeout) and never a fixed sleep for something the test can watch; the key server runs with `CHAT_POLL=0.3` and
  plugins are told to ask every second.

### Key server passphrase (vault)
Optional: `vault.json` (scrypt salt, parameters, a check value) turns it on. `store_secret` writes
`secret.sealed` (`seal`: AES-256-CBC through `openssl enc`, its key passed through a pipe, never argv; HMAC-SHA256
over name + ciphertext) instead of `secret.enc`; `load_secret` reads either. Always read and write the ciphertext
through those two (and `has_secret`). The derived key lives only in `VAULT_KEY` (memory): after a restart
`vault_locked()`, and `KeyHandler.locked()` answers 503 `{"locked": true, expires_in, retry_after}`; the plugin
(`locked_says`, fetch_key 7) keeps waiting. Set / change / lock / unlock / remove are web UI only (the key must be
in the serving process); the command line's `add` derives it itself. `vault_change` writes `secret.sealed.new`
for all, then `vault.json`, then renames (`vault_finish`, also at unlock, keeps only copies that verify).
Never log or store the passphrase or the derived key.

### Pause
Per Unraid server: `set_pause(name, minutes, by)` / `pause_of(m)` (meta.json `pause`: `until` epoch or 0 = until
resumed, `since`, `by`). While paused, `KeyHandler.client()` calls `paused(name)` right after recognising the
certificate (before the rate limit): 503 `paused: ...` with `X-Remote-Keyfile-Paused`, logged with `slog`. Pairing
pickups are never paused. A timed pause stops applying at `until` on its own (`pause_sweep` only logs and removes
it; `state_marks` includes it so the page updates). The plugin's `paused_says` reads it: `fetch_key` returns 6 and the worker gives up at
once (no retries, notify `NOT_RECEIVED` titled *Key server paused*); `check_server`, `renew_try` and pairing stop too.

### Certificates and the CA
- Renewal signs a new certificate for the **same public key** (`-force_pubkey`), so the stored ciphertext stays
  valid. A changed passphrase needs a new key pair, so it needs re-pairing.
- The key server enforces when a plugin may renew (window, approval). Keep that logic server-side.
- Approval requests have a kind: `unlock` (`clients/NAME/approval.json`, `passphrase_gate`) or `renew`
  (`renew-approval.json`, `renew_gate`); both go through `new_request` (hooks, chats), `decide_approval` and
  `sweep_one`. Renew calls `request_renewal`; with renewals needing approval it
  only marks `renew.approval` (`renewal_pending`: due, `approval_due`), and `renewal_days` serves it only when open
  (`renewal_open`) or approved. Approving calls `request_renewal(approved=True)` (keeps Renew's length); denying a
  pending one cancels it. Renew never approves a waiting request.
- Per-server history: `slog(name, msg)` logs and appends to `clients/NAME/history.log` (JSON lines), purged by
  `history_keep()` (age daily, size on write). Use `slog` for anything about one server; never put secrets in it.
- CA rollover: the plugin sends `X-Remote-Keyfile-CA` (fingerprints of its CAs) on every mTLS request and
  follows the `cas` list in `/v1/check`. Pairing bundles list the current CA first, so older plugins that
  read only one still work. Each CA gets a unique name (`ca_name()`): two are trusted at once.
- The key server's TLS contexts are rebuilt when the certificate files change (`refresh_tls`), so commands run
  with `docker exec` apply without a restart.

### Nothing site-specific is hardcoded
No real host names, IPs, server names or passphrases in code, examples, tests or CHANGES. Examples use
`192.168.1.50`, `keyserver.lan`, `tower`; tests use `.test` names.

### Adding a plugin setting means touching all of these
1. `KEYS` and the defaults in `scripts/remote-keyfile`.
2. `DEFAULTS` in `include/exec.php`, plus validation in the `save` action.
3. A field in `RemoteKeyfile.page`, listed in its section's `ui.section({fields})`.
4. `README.md` if users need to know.

### Config file format
`KEY="value"`, one per line, **parsed** (never sourced or eval'd) by both the script and PHP, accepting only
known keys.

### webGUI / PHP
The page follows the Unraid plugin style guide (github.com/maxandcheeses/unraid-style-guide, or a local copy):
read its principles and the component docs before changing the page, and finish with its checklist.
- `css/unraid-plugin.css` and `js/unraid-plugin.js` are the guide's kit, copied unchanged except for the renamed
  placeholders (`#remote-keyfile`, `rk-`, `RemoteKeyfileUI`). Don't edit them here: fix the guide and copy again.
  Styles the guide has no component for (result boxes, the pairing code, the Notifications group rows, the rounded
  buttons) go in the page's own `<style>`.
- Unraid's own `dl` grid (labels right-aligned), help text under the field, one intro sentence per section.
- Every settings section has its own Apply and Reset (`ui.section`), off until something differs from what is
  saved; a status refresh (every 30 s) never refills a section with unsaved changes.
- Confirmations go through `ui.confirmBox` without its fifth argument: buttons "Delete" and "Cancel", no Y / N
  keys (those are for items in a browse list, and this page has none). Everything put in `innerHTML` goes through `esc()`.

Any request that changes something is a POST carrying `csrf_token`. Keep CSS scoped under `#remote-keyfile`
and JS inside the page's script. The page has `Markdown="false"`.

### Key server web UI
Every POST needs a session and the CSRF token (checked in `AdminHandler.do_POST`). Strict CSP: inline scripts
only with the page nonce, no inline event handlers.

One page (`servers_page`): a card per Unraid server (only Renew on the card, everything else in its ⋮ menu;
its own settings in a `details.srvset` fold, `#set-NAME`, opened by *Server settings…*, in sections (`.subsec`: Unlock,
Renewal, one per chat), each saved on its own by `/server-settings` with `section=`; *Global settings* is its own tab),
message boxes (`msg()`) have a dismiss button,
Add an Unraid server in the *Unraid servers* tab (`#panel-servers`); *Global settings* in its own tab (`settings_block`,
`#panel-settings`, shown for the hash `#settings`; `/settings` redirects to `/#settings`). The Servers tab shows how many requests wait.
It follows the style guide's tokens and patterns, in its own `CSS` (it has no Unraid theme to sit on). Menus are
`details` elements; anything that can't be undone asks first with the page's dialog (`data-confirm`, `data-title`,
`data-verb` on the form): the button says the verb, Escape cancels, no Y / N keys (those are for browse lists).

Certificates: the API port always serves `SRV_CRT` (from the CA, for `SERVER_NAMES`; `ensure_server_cert`, `force`
for `keyserver server-cert renew`); the plugin pins the CA, so never let anything else serve there. The web UI serves
`WEB_CRT` + `WEB_KEY` (your own, `fullchain.pem` + `privkey.pem`: uploads in `WEB_DIR`, checked by `set_web_cert`, which
replaces the key first) when both exist (`web_has`), else `SRV_CRT`. All are in `tls_sig`, so `refresh_tls` picks up a
change on the next connection; `admin_context(fallback=False)` there raises on a pair that won't load (a half-written
pair: new key, old certificate), so the previous context stays until the files change again. At start it falls back
to `SRV_CRT` (logged), so a bad pair never stops the web UI. `WEB_CERT` (and `WEB_KEY`) name files kept up to date
outside (docker-certwarden-pull, `WEB_EXTERNAL`): upload and remove then refuse, the page only shows them. An older
combined `/data/web.pem` is split by `migrate_web_pem` at start.

The temporary admin password printed in the container log (`ensure_admin_password`) is a deliberate,
documented trade-off for an easy first login: keep it, and keep it the only secret ever logged. Its README
note is under Security in `keyserver/README.md`.

### The .plg must stay valid XML
`build.sh` checks it. Never write a literal `<` or `&` in CHANGES; in inline scripts write `&amp;`.

## Checks before finishing

```bash
shellcheck build.sh tests/smoke/run.sh source/remote-keyfile/usr/local/emhttp/plugins/remote-keyfile/scripts/remote-keyfile
python3 -m py_compile keyserver/keyserver.py
tests/smoke/run.sh               # Docker, about 40 s; must end "smoke test passed"
./build.sh                       # also validates the .plg XML
```

CI also runs `php -l` and pyflakes. Use the older shellcheck CI uses: it flags `A && B || C` (SC2015).

## Testing on a real Unraid server

`plugin install <file.plg>` uses a `.txz` already in `/boot/config/plugins/remote-keyfile/` if its MD5 matches,
so you can test without a release: copy the `.txz` there, set `pkgMD5`, copy the `.plg` to `/tmp` and run
`plugin install /tmp/remote-keyfile.plg`. Installing the same version again is refused: bump the version or
`rm /var/log/plugins/remote-keyfile.plg` first.

For tests that shouldn't touch the real pairing, point the script elsewhere with `REMOTE_KEYFILE_DIR` and
`REMOTE_KEYFILE_LOG`, and run a throwaway key server container with its own data directory. Never test against
a real server's pairing or its key server's CA. `fetch` and `boot` start the array: ask first.

## Git and releases

Dated versions (`YYYY.MM.DD`, then `.1`, `.2` for more releases the same day), the same for the plugin and the
key server image. Keep `version` in the `.plg` and `VERSION` in `build.sh` in step (`.github/scripts/check-version.sh`).
Every version needs a CHANGES entry. Never force-push or rewrite tags.

GitHub Actions (`.github/workflows/`):
- `ci.yml` (push to main, pull requests): shellcheck, `php -l`, py_compile + pyflakes, XML checks, version
  check, build, and the smoke test.
- `release.yml` (tag `v*`): checks the tag matches both versions and runs the smoke test, then
  - builds the plugin with GNU tar, sets `pkgMD5` on `main` if it differs, publishes the GitHub Release
    with the `.txz` and `.plg`;
  - builds and pushes `ghcr.io/<owner>/remote-keyfile-keyserver:<version>` and `:latest` (amd64, arm64).

  A manual run is a dry run. The release `.txz` must come from the workflow (reproducible only with GNU tar):
  don't hand-set `pkgMD5` for a release or upload a local `.txz`.

Plugin notifications: one setting per notification, `NOTIFY_<EVENT>` (list `NOTIFY_EVENTS` in the script,
`NOTIFY_EVENTS` in exec.php, `NOTIFICATIONS` in the page: keep the three in step). One not in the settings file
yet follows its kind (`NOTIFY_FAIL` / `WARN` / `OK`); its importance is `NOTIFY_<EVENT>_LEVEL` (alert, warning,
normal; default from its kind). Call `notify EVENT subject text`. `fetch_key` returns 5 when the key server
denied, declined or expired the request (Not approved), 2 for other refusals (Passphrase not received).
The worker writes its current step to `/tmp/remote-keyfile-step` (`step`, shown on the page); `remote-keyfile
cancel` (the page's Cancel fetch) stops it while the array is still stopped and leaves no keyfile or request.
Clocks: `check_server` reads the key server's time from the `Date` header (`header_time`; after a TLS failure,
`server_time` asks without certificates) and `clock_msg` warns past `CLOCK_SKEW_MAX` (300 s); warn only, never
refuse. `expired_msg` doesn't call a certificate expired that the key server's clock says is still valid. The daily
check sends *Clocks differ* with `notify_unraid warning` (Unraid's default channels for warnings; not one of
`NOTIFY_EVENTS`, so no row under Notifications). `cmd_auto_renew` also runs `trim_log` (`LOG_CLEAR_DAYS`: 1, 5, 10, 30). Use `now_s` (not `date +%s`) for certificate dates: the smoke test fakes it with `REMOTE_KEYFILE_NOW`.
Starting the array: `emcmd "cmdStart=Start&startState=<mdState>"`, as Unraid's Start button; without startState
emhttpd refuses with "stale configuration".
