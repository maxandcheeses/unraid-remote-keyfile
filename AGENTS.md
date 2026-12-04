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
| `/var/log/remote-keyfile.log` | the plugin's log (RAM); also syslog tag `remote-keyfile` |
| `/root/keyfile` | the passphrase, only while the array is being started |

Key server data (`/data` in the container): `ca.pem`/`ca.key` (and `ca-next.*`, `ca-old.pem` during a
rollover), `server.pem`/`server.key`, `admin.json`, `settings.json`, `clients/<name>/meta.json` +
`secret.enc`, `pending/`.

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

### Certificates and the CA
- Renewal signs a new certificate for the **same public key** (`-force_pubkey`), so the stored ciphertext stays
  valid. A changed passphrase needs a new key pair, so it needs re-pairing.
- The key server enforces when a plugin may renew (window, approval). Keep that logic server-side.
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
3. A field in `RemoteKeyfile.page`.
4. `README.md` if users need to know.

### Config file format
`KEY="value"`, one per line, **parsed** (never sourced or eval'd) by both the script and PHP, accepting only
known keys.

### webGUI / PHP
Any request that changes something is a POST carrying `csrf_token`. Keep CSS scoped under `#remote-keyfile`
and JS inside the page's script. The page has `Markdown="false"`.

### Key server web UI
Every POST needs a session and the CSRF token (checked in `AdminHandler.do_POST`). Strict CSP: inline scripts
only with the page nonce, no inline event handlers.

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
