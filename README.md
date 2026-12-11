# Remote Keyfile

Unlocks an encrypted Unraid array at boot, so it starts without anyone typing the passphrase. Two parts,
both in this repository:

- **The plugin** (on each Unraid server to unlock) fetches that server's passphrase at boot over mutual
  TLS 1.3, checks it, lets the array start, and deletes it again.
- **The key server** ([`keyserver/`](keyserver/README.md), a Docker container) holds the passphrases, each
  one encrypted to its Unraid server's own key, so the key server itself can't read them. It has a web UI
  and a command line.

They speak one fixed protocol: [PROTOCOL.md](PROTOCOL.md).

> **Run the key server on a different machine** from the Unraid servers it unlocks: another Unraid server,
> a NAS, a Raspberry Pi, any Docker host. A server's own Docker lives on its array, which is still locked at
> boot.

![Status: key server, pairing, certificate expiry, array state, Test](docs/screenshots/status.png)

<details><summary>More screenshots</summary>

![Key server and pairing](docs/screenshots/pairing.png)
![At boot settings](docs/screenshots/boot.png)
![Recent log](docs/screenshots/log.png)

</details>

## How it works

### The big picture

Your Unraid server's disks are encrypted. Normally someone has to type the passphrase after every boot.
With Remote Keyfile, a second machine (the **key server**) hands it over automatically, but only to your
Unraid server, and only while the disks are still locked.

```mermaid
flowchart TB
    subgraph S["🗄️ Key server (another machine)"]
        E["📦 The passphrase,<br/>locked to the server's key"]
    end
    subgraph U["🖥️ Your Unraid server"]
        P["Remote Keyfile plugin"]
        K["🔑 Its private key<br/>(flash drive)"]
        D[("🔒 Encrypted array")]
    end
    E -- "2. sends it, still locked" --> P
    P -- "1. asks, proving who it is" --> E
    K -. "3. unlocks it" .-> P
    P -- "4. opens the disks" --> D
```

- The key server **can't read** the passphrase: it is locked with the Unraid server's private key, and only
  the Unraid server has that key.
- The Unraid server **doesn't store** the passphrase: it fetches it at boot and deletes it as soon as the
  disks are open.
- So neither machine alone gives the passphrase away. You need both.

### Once: pairing the two

Pairing gives the Unraid server its key and certificate (its "ID card"), and stores the locked passphrase
on the key server. Each side shows a code that you type into the other, so each knows it is talking to the
right machine.

```mermaid
sequenceDiagram
    actor You
    participant P as Plugin (Unraid)
    participant S as Key server
    You->>P: Enter the key server's address,<br/>press Generate pairing code
    P-->>You: shows code A
    You->>S: Add an Unraid server:<br/>name, array passphrase, code A
    Note over S: makes a key and certificate for that server,<br/>locks the passphrase to it,<br/>keeps only the locked passphrase
    S-->>You: shows code B
    S->>P: the certificate and key, sealed with codes A + B
    You->>P: Enter code B, press Finish pairing
    Note over P: unseals and installs them:<br/>paired ✅
```

### Every boot

The plugin never makes the boot wait: it starts a background helper and Unraid carries on booting.

```mermaid
flowchart TD
    A([⚡ Unraid boots]) --> B["Plugin starts a helper<br/>in the background"]
    B --> C{"Are the disks<br/>still locked?"}
    C -- "No" --> Z1([Nothing to do])
    C -- "Yes" --> F["Ask the key server<br/>for the passphrase"]
    F --> G{"Answer?"}
    G -- "Not reachable yet" --> R["Wait a few seconds,<br/>try again"] --> F
    G -- "Gave up / refused" --> X
    G -- "Got it" --> H["Unlock it with this<br/>server's private key"]
    H --> I{"Does it open<br/>an encrypted disk?"}
    I -- "No" --> X
    I -- "Yes" --> J["Put it in memory<br/>as the keyfile"]
    J --> K["The array starts<br/>(Unraid's autostart, or the plugin)"]
    K --> L["🗑️ Delete the keyfile"]
    L --> M([✅ Array running])
    X["🔔 Notification:<br/>type the passphrase as usual"]
```

### The certificate's life

The certificate expires (after 1 year by default), so the plugin renews it by itself: same key, same
passphrase, nothing to pair again. Each server's *Renewal setting* is chosen on the key server.

```mermaid
flowchart TD
    A(["✅ Paired"]) --> B["Daily check<br/>(at a random time)"]
    B --> C{"Last<br/>days?"}
    C -- "Not yet" --> B
    C -- "Yes" --> D{"Renewal<br/>setting?"}
    D -- "Automatic" --> E["🔄 Renewed:<br/>same key and passphrase"]
    D -- "After approval" --> F["Asks, and waits for Approve<br/>(key server page or a chat)"]
    F --> E
    E --> B
    C -- "Missed: expired" --> G(["❌ Refused: pair again"])
```

"Last days" means its last 30 days, or the last third of its lifetime if that's shorter. With *After approval*,
the plugin keeps asking for as long as the server's *Wait for approval* (30 minutes by default); if nobody
approves, it asks again at the next daily check. *Renew* on the key server allows a renewal at any time. If renewing
keeps failing, Unraid notifications warn you 14 and 7 days before, then daily from 3 days before.

## Set up the key server

You need this once, before pairing. It takes about ten minutes.

### 1. Pick a machine

- **Not the Unraid server you want to unlock.** Its Docker lives on its encrypted array, which is still
  locked at boot. Use another Unraid server, a NAS, a Raspberry Pi (64-bit), a mini PC or a VM: anything
  that runs Docker.
- **Always on**, and up before the Unraid servers boot (or within a few minutes: the plugin keeps retrying,
  5 minutes by default).
- **A fixed address.** Give it a static IP or a DHCP reservation in your router. The Unraid servers find it
  by that address, and the address goes into its certificate.

Below, `192.168.1.50` stands for that machine's address: use your own.

### 2. Start the container

Pick one way.

<details open><summary><b>On another Unraid server</b> (Community Applications)</summary>

1. *Apps* tab, search **remote-keyfile-keyserver**, *Install*.
2. **Server names:** the address the Unraid servers will use to reach it, e.g. `192.168.1.50`. Several are
   fine, comma-separated (`192.168.1.50,keyserver.lan`). With the default *bridge* network, this is the
   address of the Unraid server it runs on.
3. **CA lifetime:** leave 20 years unless you have a reason; it renews itself anyway.
4. Leave the ports (8443 and 8444) and the data path as they are, and *Apply*.

</details>

<details><summary><b>Docker Compose</b> (any Docker host)</summary>

```bash
mkdir -p ~/remote-keyfile-keyserver && cd ~/remote-keyfile-keyserver
curl -fsSLO https://raw.githubusercontent.com/maxandcheeses/unraid-remote-keyfile/main/keyserver/compose.example.yml
mv compose.example.yml compose.yml
nano compose.yml          # set SERVER_NAMES to this machine's address
docker compose up -d
```

</details>

<details><summary><b>docker run</b></summary>

```bash
docker run -d --name remote-keyfile-keyserver --restart unless-stopped \
  -p 8443:8443 -p 8444:8444 \
  -e SERVER_NAMES=192.168.1.50 \
  -v /srv/remote-keyfile-keyserver:/data \
  ghcr.io/maxandcheeses/remote-keyfile-keyserver:latest
```

</details>

### 3. Check it started, and get the first password

Open the container's log: on Unraid, the *Docker* tab, click the icon, *Logs*; elsewhere,
`docker logs remote-keyfile-keyserver`. You should see:

```
creating the CA (ca.pem / ca.key)
issuing the server certificate for IP:192.168.1.50
web UI password for this start: XXXX-XXXX-XXXX-XXXX-XXXX  (temporary ...)
API on port 8443 (TLS 1.3, client certificates); web UI on port 8444 (password); ...
```

### 4. Log in and set your own password

1. Open `https://192.168.1.50:8444` (note **https**).
2. Your browser warns that the certificate isn't trusted. That's expected: the key server makes its own.
   Continue (in Chrome: *Advanced*, *Proceed*). To stop the warning, give the web UI your own certificate
   later (Global settings, *Web UI certificate*; see the key server's README).
3. Log in with the password from the log.
4. *Settings*, **Admin password**: set your own (10 characters or more). Until you do, a new temporary one
   is made at every restart.

### 5. Let the Unraid servers in

- The Unraid servers you unlock need to reach **port 8443** (the *API port*).
- You need **port 8444** (the web UI) from your own computer.
- With a firewall between them, allow exactly that. To limit it in the key server itself, set
  `ALLOWED_IPS` (e.g. `192.168.1.0/24`); see [keyserver/README.md](keyserver/README.md#settings-environment).

### 6. Back up its data folder

The data folder (`/mnt/user/appdata/remote-keyfile-keyserver` on Unraid) holds its CA and each server's
encrypted passphrase. Back it up: without it, every Unraid server has to be paired again. It holds no
passphrase in plain text.

**Updating:** on Unraid, *Docker* tab, *Check for updates*; with Compose, `docker compose pull && docker
compose up -d`. The data folder is kept.

Next: [install the plugin and pair](#install).

## Install

1. **Key server:** set it up on another machine first, as [above](#set-up-the-key-server).
2. **Plugin:** in Community Applications on the Unraid server to unlock, install **Remote Keyfile**. Or
   under Plugins → Install Plugin, paste
   `https://raw.githubusercontent.com/maxandcheeses/unraid-remote-keyfile/main/remote-keyfile.plg`.
3. **Pair them**, under Settings → User Utilities → Remote Keyfile:
   1. Enter the **Key server** (host name or IP) and **API port** (8443 unless changed), then press
      **Generate pairing code**. This shows this server's code.
   2. In the key server's web UI, under **Add an Unraid server**: a name, the array passphrase and that
      code. The key server shows its own code.
   3. Back on Unraid, enter it under **Code shown by the key server** and press **Finish pairing**.

   Both codes are needed, one from each side, so each side knows it is talking to the other. Instead,
   you can paste a client bundle from the key server. **Test** then checks the whole chain.

**Test** checks the connection and that the key server holds a passphrase for this server; with the array
stopped it also checks the passphrase against a disk. With the array running it fetches nothing.
**Verify passphrase** (asked first) checks the passphrase any time, also with the array running: it fetches
it, tests it against an encrypted disk (`cryptsetup --test-passphrase`, read-only) and deletes it at once.

## What happens at boot

**Boot never waits for it.** Unraid installs plugins before it starts its web server. This plugin's install
step only starts a detached background worker and returns at once. The worker then:

1. Asks the key server for this server's passphrase, retrying every few seconds for a set time if the key
   server isn't reachable yet. It asks **only while the array is locked**, never once it is unlocked.
2. Decrypts it with this server's own private key.
3. Checks that it opens an encrypted disk (`cryptsetup --test-passphrase`, read-only). It tries each encrypted
   disk until one opens, so a disk with its own passphrase (Unassigned Devices, a disk from another system)
   can't make the right one look wrong. A passphrase that opens none is never used.
4. Places it at `/root/keyfile` (RAM). If it arrived in time, Unraid's own autostart uses it.
5. If it arrived after the autostart, starts the array (*Late start*), only when Unraid's autostart is **on**,
   the configuration is valid, no disk is missing and nothing is waiting for a decision on the Main page.
   Nothing is requested at boot with autostart off or in safe mode. *Check the array first* (off by default)
   also waits for Unraid to read the disks and check that the array can start before asking.
6. Deletes the keyfile **the moment the array has started** (all disks unlocked and mounted), or a set
   number of minutes (default 5) after it arrived if the array doesn't start.

**Unlock approval** (off by default, set per server on the key server): the key server then holds each
request until someone presses **Approve** there. The worker keeps asking every 10 seconds, for as long as
the key server says its request waits (30 minutes by default; set there, also per server), and sends a
*Waiting for approval* notification. **Deny**, or nobody answering in time, ends it like a failure. Approval covers one fetch, within 10 minutes. A newer request
from the same server revokes the open one. Requests can also be posted in **Discord**, **Slack** or **Telegram**,
in a channel per server or as a direct message to each approver, with Approve and Deny buttons (see the key server's README). It makes a stolen flash drive useless on its own, at
the cost of an unattended start after a power cut.

Failures (key server unreachable, certificate refused, wrong passphrase, array not started) send an Unraid
notification; then the array waits for the passphrase as usual. In safe mode no plugins load.

**Notifications** go through Unraid's own system. Under *Notifications* on the plugin page, each one has its
own row: tick the channels it goes to (or none to turn it off; the box at the top of a column ticks or unticks
the whole column), and choose its importance in Unraid: *Alert*, *Warning* or *Notice*. The defaults:

| Notification | Default | Importance |
|---|---|---|
| Waiting for approval (the key server holds the passphrase until it's approved) | browser, email | warning |
| Not approved; key server unreachable; passphrase not received or not fetched; wrong passphrase; array not started | browser, email, agents | alert |
| Array started | none | normal |
| Certificate expiring (not renewed yet) | browser, email | warning |
| Certificate expired | browser, email, agents | alert |
| Certificate renewed | none | normal |

*Browser* is the popup and the list under the bell. *Email* and *agents* (Discord, Pushover, Telegram and
others) are delivered as set up under Settings → Notifications; the page warns if a ticked one isn't set up.

**Log:** the plugin's log (on the plugin page, and in the system log tagged `remote-keyfile`) keeps its entries for
1, 5, 10 or 30 days (Settings, Log; 30 by default): the daily check clears older ones. *Clear log* empties it at once.

## Certificates

**Renewal:** each Unraid server's certificate expires (1 year by default) and an expired one is refused, so
the plugin renews it itself. A daily job (at a random time) renews it in its last days (30, or a third of its
lifetime), for the same key, so the passphrase keeps working and nothing is paired again. An Unraid
notification warns if that keeps failing (14 and 7 days before, then daily from 3), and when it has expired;
then the server has to pair again. On the key server, a server can be set to need approval for each
renewal: in its last days the plugin asks, the request shows on the key server's page (and in Discord, Slack or
Telegram, if set up), and the plugin keeps asking until it is approved (240 minutes by default). **Renew** allows one at any time.

**Clocks:** certificates are checked against each side's clock, so a wrong clock (for example before NTP has set
it) makes a valid certificate look not yet valid or expired. The plugin reads the key server's time from its
replies; when the two differ by more than 5 minutes, Test and Check server say so, the log records it, and the
daily check sends a *Clocks differ* warning through Unraid's own channels for warnings (Settings → Notifications).
It never stops the passphrase being fetched.

**CA rollover:** the key server's CA (20 years by default) is replaced on its own before it expires. The
daily job collects the new CA and the key server switches once every server has it. Nothing to do, unless a
server is offline for the whole rollover (years); then it has to pair again.

**Changed the array passphrase?** Use *New passphrase* on the key server and *Re-pair* in the plugin.

## Security

- The key server keeps each passphrase only encrypted to that Unraid server's key (RSA-OAEP): no plaintext,
  no private key. Its data alone gives no passphrases away.
- Mutual TLS 1.3: the key server answers only certificates it issued and still knows; the plugin checks the
  key server against the same CA. Pairing uses two one-time codes (80 bits each, 15 minutes, single use).
- The plugin asks only while the array is locked, and the keyfile lives in RAM for minutes at most. The one
  exception is **Verify passphrase**, which you press yourself: it holds the passphrase in RAM for a second
  and logs it.
- **Whoever has an Unraid flash drive holds that server's certificate**, so they could fetch its passphrase.
  If a drive is lost, remove that server on the key server. Keep the key server on a network the flash
  drive's thief can't reach (for example `ALLOWED_IPS`, or a separate network). Turn on **unlock approval**
  for a server to make its flash drive useless on its own: every fetch then waits for you on the key server.
- **The private key stays out of Unraid Connect's flash backup.** The plugin puts a `.gitignore` in its
  folder that leaves out `client.pem`; the settings and the CA are still backed up. After restoring a flash
  backup, pair that server again (*Re-pair*).
- Until you set your own web UI password, the key server's temporary one is printed in its container log
  (an accepted trade-off for an easy first login). Set your own right after installing.

More in [keyserver/README.md](keyserver/README.md#security).

## Command line

`remote-keyfile status | test | fetch | check-server [HOST [PORT]] | pair SERVER [--port N] |
pair-confirm CODE | re-pair | renew | install-bundle FILE | unpair`

## Files

| Path | What |
|---|---|
| `/boot/config/plugins/remote-keyfile/remote-keyfile.cfg` | settings |
| `/boot/config/plugins/remote-keyfile/client.pem`, `ca.pem` | this server's certificate + private key, and the key server's CA(s) |
| `/boot/config/plugins/remote-keyfile/remote-keyfile.cron` | the daily renewal job |
| `/boot/config/plugins/remote-keyfile/.gitignore` | keeps `client.pem` out of Unraid Connect's flash backup |
| `/var/log/remote-keyfile.log` | log (RAM); also syslog tag `remote-keyfile` |
| `/root/keyfile` | the passphrase, only while the array is being started |

## Development

- `./build.sh` builds the plugin package. To try it on a server, copy the `.txz` to
  `/boot/config/plugins/remote-keyfile/`, put its MD5 into `pkgMD5` in `remote-keyfile.plg`, and run
  `plugin install remote-keyfile.plg`.
- `tests/smoke/run.sh` runs the plugin script against the real key server image in two containers
  (Docker): pairing both ways, the passphrase round trip, renewal and a CA rollover. CI runs it on every push.
- Releasing: bump the version in `build.sh` and `remote-keyfile.plg` (with a CHANGES entry), push, then push
  the tag `v<version>`. The release workflow publishes the plugin package as a GitHub Release, sets
  `pkgMD5` on main, and pushes the key server image to `ghcr.io` with the same version. See
  [AGENTS.md](AGENTS.md).

## Support

Questions and bugs: [GitHub issues](https://github.com/maxandcheeses/unraid-remote-keyfile/issues). If the
plugin saves you typing the passphrase after every reboot, you can buy me a coffee:

[![Buy me a coffee](https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20coffee&emoji=%F0%9F%A4%96&slug=maxwellluong&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff)](https://www.buymeacoffee.com/maxwellluong)

## License

[GPL-3.0](LICENSE)
