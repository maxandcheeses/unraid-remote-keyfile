#!/bin/bash
# Smoke test: the plugin script against the real key server image, in two containers on a private Docker
# network. Needs Docker; never touches a real server. Covers pairing (bundle and two codes), the passphrase
# round trip, unlock approval (web, command line, and Discord, Slack and Telegram through a fake chat server, in
# channels and direct messages), the web UI's settings, certificate renewal (automatic, approval, early), history,
# pause, the key server passphrase and a CA rollover.
set -euo pipefail
cd "$(dirname "$0")/../.."
id=rk-smoke-$$
ks=$id-ks node=$id-node
pass="smoke-test-passphrase-$$"
script=/repo/source/remote-keyfile/usr/local/emhttp/plugins/remote-keyfile/scripts/remote-keyfile
fails=0

cleanup() {
  docker rm -f "$ks" "$node" >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

ok()   { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; fails=$((fails + 1)); }
is() {  # description test...
  local d=$1; shift
  if "$@"; then ok "$d"; else fail "$d"; fi
}
expect() {  # description pattern output
  if grep -qE -- "$2" <<< "$3"; then ok "$1"; else fail "$1"; echo "       expected /$2/, got: $3"; fi
}
# Waiting. Never "cmd | grep -q X && break": with pipefail, grep -q quitting early fails the writer, so such a loop
# never breaks and always runs to its timeout.
has() {  # pattern command... : the command's output (and errors) matches
  local p=$1 out; shift
  out=$("$@" 2>&1) || true
  grep -qE -- "$p" <<< "$out"
}
until_ok() {  # command... : run it until it succeeds, up to $WAIT seconds (default 15)
  local i
  for ((i = 0; i < ${WAIT:-15} * 5; i++)); do "$@" && return 0; sleep 0.2; done
  return 1
}
soon() {  # description pattern command... : like expect, for something that happens in the background
  local d=$1 p=$2; shift 2
  if until_ok has "$p" "$@"; then ok "$d"; else fail "$d"; echo "       expected /$p/, got: $("$@" 2>&1)"; fi
}
K()  { docker exec -i "$ks" keyserver "$@"; }                                    # key server command line
ks_up()       { docker exec "$ks" python3 -c "import socket; socket.create_connection(('127.0.0.1', 8443), 1)" 2>/dev/null; }
ks_log_has()  { has "$1" docker logs "$ks"; }
node_log()    { docker exec "$node" cat /cfg/log; }
log_has()     { has "$1" node_log; }                                             # the plugin's log
worker_gone() { ! docker exec "$node" pgrep -f "$script worker" >/dev/null; }
P()  { docker exec -i -e REMOTE_KEYFILE_DIR="${DIR:-/cfg}" -e REMOTE_KEYFILE_LOG="${DIR:-/cfg}/log" "$node" bash "$script" "$@"; }
meta_set() {  # name key days-from-now : edit a client record (expires)
  docker exec -u 10001 "$ks" python3 -c "
import json, time; p = '/data/clients/$1/meta.json'; m = json.load(open(p))
m['$2'] = time.strftime('%b %d %H:%M:%S %Y GMT', time.gmtime(time.time() + $3 * 86400)); json.dump(m, open(p, 'w'))"
}

echo "== building images"
docker build -q -t rk-smoke-keyserver keyserver >/dev/null
docker build -q -t rk-smoke-node tests/smoke >/dev/null
docker network create "$id" >/dev/null
docker run -d --name "$ks" --network "$id" --network-alias keyserver.test \
  -e SERVER_NAMES=keyserver.test -e RATE_LIMIT=1000 -e DISCORD_API=http://127.0.0.1:8099/api/v10 -e DISCORD_GATEWAY=ws://127.0.0.1:8098 \
  -e SLACK_API=http://127.0.0.1:8099/slack/api -e TELEGRAM_API=http://127.0.0.1:8099/tg -e CHAT_POLL=0.3 rk-smoke-keyserver >/dev/null
docker run -d --name "$node" --network "$id" -v "$PWD:/repo:ro" rk-smoke-node sleep infinity >/dev/null
until_ok ks_up || { echo "key server did not start:"; docker logs "$ks"; exit 1; }
docker exec "$node" mkdir -p /cfg /cfg2

echo "== pairing with a bundle, and the passphrase"
printf '%s\n' "$pass" | K add smoke --bundle 2>/dev/null | docker exec -i "$node" sh -c 'cat > /cfg/bundle'
expect "bundle installed" "installed the client bundle" "$(P install-bundle /cfg/bundle 2>&1)"
docker exec "$node" sed -i 's/^\(NOTIFY_[A-Z]*\)=.*/\1="off"/' /cfg/remote-keyfile.cfg
expect "check: connected" "^Connected to keyserver.test:8443" "$(P check-server 2>&1)"
# Clocks: the containers share the host's clock, so the plugin's is faked with REMOTE_KEYFILE_NOW
PN() { docker exec -i -e REMOTE_KEYFILE_DIR=/cfg -e REMOTE_KEYFILE_LOG=/cfg/log -e REMOTE_KEYFILE_NOW="$(( $(date +%s) + $1 ))" "$node" bash "$script" "${@:2}"; }
is "clock: no warning when they agree" [ -z "$(P check-server 2>&1 | grep -i clock)" ]
expect "clock: 2 h ahead warned" "Warning: this server's clock is 2 h 0 min ahead of the key server's" "$(PN 7200 check-server 2>&1)"
expect "clock: 3 days behind warned" "clock is 3 days behind the key server's" "$(PN -259200 check-server 2>&1)"
is "clock: under 5 min not warned" [ -z "$(PN 200 check-server 2>&1 | grep -i clock)" ]
rc=0; out=$(PN $((400 * 86400)) auto-renew 2>&1) || rc=$?
expect "clock: expired only by this clock: not called expired" "^0$" "$rc$(grep -i expired <<< "$out")"
is "clock: the daily check logs the warning" log_has "WARNING clock: this server's clock is 400 days ahead"
# Log schedule: the daily job clears entries older than LOG_CLEAR_DAYS
docker exec "$node" sh -c 'd=$(date -d "-7 days" "+%Y-%m-%d %H:%M:%S"); { echo "$d smoke-old-entry"; cat /cfg/log; } > /cfg/log.n && mv /cfg/log.n /cfg/log
  echo "$(date "+%Y-%m-%d %H:%M:%S") smoke-new-entry" >> /cfg/log; echo LOG_CLEAR_DAYS=\"10\" >> /cfg/remote-keyfile.cfg'
P auto-renew >/dev/null 2>&1 || true
is "log: 10 days keeps a 7-day-old entry" log_has smoke-old-entry
docker exec "$node" sed -i 's/^LOG_CLEAR_DAYS=.*/LOG_CLEAR_DAYS="5"/' /cfg/remote-keyfile.cfg
P auto-renew >/dev/null 2>&1 || true
is "log: 5 days clears it" [ "$(node_log | grep -c smoke-old-entry)" = 0 ]
is "...and keeps today's" log_has smoke-new-entry
docker exec "$node" sed -i '/^LOG_CLEAR_DAYS=/d' /cfg/remote-keyfile.cfg
expect "flash backup: key ignored, CA kept" "^ca.pem$" "$(docker exec "$node" sh -c 'cd /cfg && git init -q . && git add -A && git ls-files; rm -rf .git')"
is "flash backup: client.pem not added" [ -z "$(docker exec "$node" sh -c 'cd /cfg && git init -q . && git add -A && git ls-files client.pem; rm -rf .git')" ]
expect "test: fetched and decrypted" "passphrase received and decrypted" "$(P test 2>&1)"
got=$(docker exec "$node" sh -c 'curl -s --cacert /cfg/ca.pem --cert /cfg/client.pem --key /cfg/client.pem https://keyserver.test:8443/v1/passphrase |
  openssl pkeyutl -decrypt -inkey /cfg/client.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256')
is "decrypted passphrase is the one entered" [ "$got" = "$pass" ]
expect "no certificate: refused" "^(403|000)" "$(docker exec "$node" curl -s -o /dev/null -w '%{http_code}' --cacert /cfg/ca.pem https://keyserver.test:8443/v1/passphrase || true)"

echo "== array running: Test fetches nothing, Verify does (and deletes it)"
docker exec "$node" sh -c 'cp /bin/sleep /tmp/emhttpd; printf "mdState=\"STARTED\"\nfsState=\"Started\"\n" > /tmp/var.ini'
docker exec -d "$node" /tmp/emhttpd 300   # stands in for Unraid's emhttpd: the array is "started"
Pu() { docker exec -i -e REMOTE_KEYFILE_DIR=/cfg -e REMOTE_KEYFILE_LOG=/cfg/log -e REMOTE_KEYFILE_VAR_INI=/tmp/var.ini "$node" bash "$script" "$@"; }
served() { docker logs "$ks" 2>&1 | grep -c "served the encrypted passphrase to client=smoke " || true; }
n=$(served)
expect "test, array running: passphrase not fetched" "not fetched" "$(Pu test 2>&1)"
is "test, array running: nothing served" [ "$(served)" = "$n" ]
expect "verify, array running: fetched, decrypted, deleted" "no encrypted disk found.*deleted" "$(Pu verify 2>&1 || true)"
is "verify, array running: served once" [ "$(served)" = "$((n + 1))" ]
is "verify: nothing left behind" [ -z "$(docker exec "$node" sh -c 'ls -d /root/.remote-keyfile* /root/keyfile 2>/dev/null')" ]
expect "verify logged" "verify: fetching the passphrase" "$(node_log)"
docker exec "$node" pkill -f /tmp/emhttpd || true

echo "== unlock approval"
K approval smoke on >/dev/null 2>&1
Pa() { P test --again; }   # the page asking again: the same request
expect "check tells it needs approval" "waits for approval" "$(P check-server 2>&1)"
expect "test: waits for approval" "^Waiting for approval" "$(P test 2>&1 || true)"
expect "the key server says how often to ask; the plugin keeps it" "^10$" "$(docker exec "$node" cat /tmp/remote-keyfile-retry-after 2>&1)"
pe() { docker exec -e REMOTE_KEYFILE_RETRY=/tmp/pe "$node" bash -c "printf '%s' '$1' > /tmp/pe; APPROVAL_POLL=10; RETRY_FILE=/tmp/pe
$(sed -n '/^poll_every() {/,/^}/p' source/remote-keyfile/usr/local/emhttp/plugins/remote-keyfile/scripts/remote-keyfile)
poll_every"; }
expect "...and follows it" "^3$" "$(pe 3)"
expect "...up to a day (a renewal's)" "^86400$" "$(pe 86400)"
expect "...within reason (else its own 10 s)" "^10 10 10$" "$(pe 86401) $(pe abc) $(pe 0)"
expect "poll interval set on the key server" "passphrase request ask every 3 seconds" "$(K poll-every unlock 3 2>&1)"
expect "...passphrase requests: up to 600 s" "1 to 600 seconds" "$(K poll-every unlock 601 2>&1 || true)"
expect "...renewals: up to 24 hours, with units" "renewal request ask every 24 hours" "$(K poll-every renewal 24h 2>&1)"
expect "...in minutes" "renewal request ask every 90 minutes" "$(K poll-every renewal 5400 2>&1)"
expect "...but not longer" "1 second to 24 hours" "$(K poll-every renewal 25h 2>&1 || true)"
K poll-every renewal 10 >/dev/null 2>&1
P test --again >/dev/null 2>&1 || true
expect "...and told to the plugin" "^3$" "$(docker exec "$node" cat /tmp/remote-keyfile-retry-after 2>&1)"
expect "...renewals keep theirs" "renewal request ask every 10 seconds" "$(K poll-every renewal 2>&1)"
K poll-every unlock 1 >/dev/null 2>&1; K poll-every renewal 1 >/dev/null 2>&1   # from here on: waiting plugins ask every second
expect "key server lists the request" "^smoke" "$(K approvals 2>&1)"
K approve smoke >/dev/null 2>&1
expect "approved: the page asking again collects it" "passphrase received and decrypted" "$(Pa 2>&1)"
expect "approval is for one fetch" "^Waiting for approval" "$(P test 2>&1 || true)"
K deny smoke >/dev/null 2>&1
expect "denied: plugin says so" "FAILED: denied on the key server" "$(Pa 2>&1 || true)"
docker exec "$node" sh -c ': > /cfg/log; printf "configValid=\"yes\"\nmdState=\"STOPPED\"\nfsState=\"Stopped\"\n" > /tmp/var-stopped.ini'
W() { docker exec -d -e REMOTE_KEYFILE_DIR=/cfg -e REMOTE_KEYFILE_LOG=/cfg/log -e REMOTE_KEYFILE_PATH=/cfg/keyfile \
  -e REMOTE_KEYFILE_VAR_INI=/tmp/var-stopped.ini -e REMOTE_KEYFILE_APPROVAL_POLL=1 -e REMOTE_KEYFILE_EMHTTP_WAIT=1 "$node" bash "$script" worker fetch; }
W
until_ok has '^smoke' K approvals
expect "worker: waits for approval" "approve it on the key server" "$(node_log)"
expect "test while the worker waits: refused, its request kept" "^Not now: the boot fetch is running" "$(P test 2>&1 || true)"
K approve smoke >/dev/null 2>&1 || true
until_ok log_has 'keyfile in place'
expect "worker: fetched once approved" "keyfile in place" "$(node_log)"
expect "worker: logs which request was approved" "approved on the key server: request [0-9a-f]{4}-[0-9a-f]{4}" "$(node_log)"
until_ok worker_gone
K approval-wait 5 >/dev/null 2>&1
expect "key server's wait reaches the plugin" "expires in 5 min" "$(P test 2>&1 || true)"
K approval-wait smoke 2 >/dev/null 2>&1
expect "server's own wait reaches the plugin" "expires in 2 min" "$(P test 2>&1 || true)"
K approval-wait smoke default >/dev/null 2>&1; K deny smoke >/dev/null 2>&1 || true
docker exec "$node" sh -c ': > /cfg/log'; W
until_ok log_has 'approve it on the key server'
docker exec -u 10001 "$ks" python3 -c "
import json, time; p = '/data/clients/smoke/approval.json'; r = json.load(open(p)); r['expires'] = time.time() - 1; json.dump(r, open(p, 'w'))"
until_ok log_has 'ERROR'
expect "worker: stops when the request expires" "approval request expired" "$(node_log)"
expect "key server logged the expiry" "request [0-9a-f]{4}-[0-9a-f]{4} from .* expired: nobody approved it within" "$(docker logs "$ks" 2>&1)"
until_ok worker_gone

echo "== a denied fetch notifies Not approved, with its own importance"
docker exec "$node" sh -c 'mkdir -p /usr/local/emhttp/webGui/scripts && printf "#!/bin/sh\necho \"\$*\" >> /tmp/notified\n" > /usr/local/emhttp/webGui/scripts/notify && chmod +x /usr/local/emhttp/webGui/scripts/notify; : > /tmp/notified; : > /cfg/log'
docker exec "$node" sh -c 'printf "NOTIFY_NOT_APPROVED=\"browser\"\nNOTIFY_NOT_APPROVED_LEVEL=\"warning\"\nNOTIFY_NOT_RECEIVED=\"browser\"\nNOTIFY_WAITING=\"\"\n" >> /cfg/remote-keyfile.cfg'
W
until_ok log_has 'approve it on the key server'
K deny smoke >/dev/null 2>&1 || true
until_ok log_has 'ERROR'
expect "denied: Not approved, at the importance set for it" "-s Not approved .*-i warning 1" "$(docker exec "$node" cat /tmp/notified)"
is "denied: not Passphrase not received" bash -c "! docker exec $node grep -q 'Passphrase not received' /tmp/notified"
is "Waiting for approval with no channels: not sent" bash -c "! docker exec $node grep -q 'Waiting for approval' /tmp/notified"
until_ok worker_gone
docker exec "$node" sh -c 'sed -i "/^NOTIFY_.*=/d" /cfg/remote-keyfile.cfg; rm -f /usr/local/emhttp/webGui/scripts/notify'

echo "== the page's step, and Cancel fetch"
docker exec "$node" sh -c ': > /cfg/log'; W
until_ok log_has 'approve it on the key server'
expect "step: waiting for approval, with the request" "^waiting for approval on the key server \(request [0-9a-f]{4}-[0-9a-f]{4}\)$" "$(docker exec "$node" cat /tmp/remote-keyfile-step 2>&1)"
cancel_fetch() { docker exec -e REMOTE_KEYFILE_DIR=/cfg -e REMOTE_KEYFILE_LOG=/cfg/log -e REMOTE_KEYFILE_PATH=/cfg/keyfile -e REMOTE_KEYFILE_VAR_INI=/tmp/var-stopped.ini "$node" bash "$script" cancel; }
expect "cancel: done" "^Fetch cancelled" "$(cancel_fetch 2>&1)"
is "cancel: the worker is gone" bash -c "! docker exec $node pgrep -f '$script worker' >/dev/null"
is "cancel: no keyfile, request id or step left" docker exec "$node" sh -c "[ ! -e /cfg/keyfile ] && [ ! -e /tmp/remote-keyfile-request ] && [ ! -e /tmp/remote-keyfile-step ]"
expect "cancel: logged" "fetch cancelled on the plugin page" "$(node_log)"
expect "cancel with nothing running: told" "^No fetch is running" "$(cancel_fetch 2>&1 || true)"
K deny smoke >/dev/null 2>&1 || true

echo "== each press is a new request; a new one revokes the open one"
label() {  # the label of smoke's current unlock request on the key server
  docker exec "$ks" python3 -c "import json; h = json.load(open('/data/clients/smoke/approval.json'))['id']; print(h[:4] + '-' + h[4:8])"; }
expect "press 1: waits" "^Waiting for approval" "$(P test 2>&1 || true)"
l1=$(label)
expect "press 2: waits, as a new request" "^Waiting for approval" "$(P test 2>&1 || true)"
l2=$(label)
is "press 2 has a new request id" [ "$l1" != "$l2" ]
expect "key server logged the replacement" "request $l1 from .* revoked: replaced by a new request from" "$(docker logs "$ks" 2>&1)"
expect "the plugin keeps the address the key server gave" "^/v1/requests/[A-Za-z0-9_-]{20,}$" "$(docker exec "$node" cat /tmp/remote-keyfile-request)"
PA() { docker exec -i -e REMOTE_KEYFILE_DIR=/cfg -e REMOTE_KEYFILE_LOG=/cfg/log -e REMOTE_KEYFILE_REQ="$1" "$node" bash "$script" test ${2:+"$2"}; }
expect "first place: waits" "^Waiting for approval" "$(PA /tmp/req-a 2>&1 || true)"
expect "second place: waits, as a new request" "^Waiting for approval" "$(PA /tmp/req-b 2>&1 || true)"
expect "first place asking again: told it was revoked" "FAILED: replaced by a newer request on the key server" "$(PA /tmp/req-a --again 2>&1 || true)"
lbl=$(label)
expect "waiting names the request and when (local time)" "request $lbl, made [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8};" "$(PA /tmp/req-b --again 2>&1 || true)"
expect "key server shows the same request" "request $lbl" "$(docker logs "$ks" 2>&1 | grep 'approval needed' | tail -n1)"
n=$(docker exec "$node" grep -c 'test: waiting' /cfg/log || true)
for i in $(seq 15); do PA /tmp/req-b --again >/dev/null 2>&1 || true; done
expect "asking again 15 times quickly: not rate-limited" "^Waiting for approval" "$(PA /tmp/req-b --again 2>&1 || true)"
is "asking again: not logged each time" [ "$(docker exec "$node" grep -c 'test: waiting' /cfg/log || true)" = "$n" ]
K approve smoke >/dev/null 2>&1
expect "approved: collected, and says which" "decrypted.*Approved on the key server: request $lbl; approved [0-9-]+ [0-9:]+ \(command line\)" "$(PA /tmp/req-b --again 2>&1)"
K approval smoke off >/dev/null 2>&1
expect "approval off: fetched at once" "passphrase received and decrypted" "$(P test 2>&1)"

echo "== Discord approval (a fake chat server inside the key server's container)"
docker cp tests/smoke/fakediscord.py "$ks:/tmp/fakediscord.py" >/dev/null
docker exec -d "$ks" python3 /tmp/fakediscord.py
ch=123456789012345678 alice=111111111111111111 bob=222222222222222222   # Discord channel and people
sch=C0SMOKE01 salice=UALICE001 sbob=UBOB00001                          # Slack
tch=-1001234567890 talice=555000111 tbob=555000222                     # Telegram
FD() {  # path [JSON body] : ask the fake chat server
  docker exec -i "$ks" python3 -c "import sys, urllib.request as u
d = sys.argv[2].encode() if len(sys.argv) > 2 else None
print(u.urlopen(u.Request('http://127.0.0.1:8099' + sys.argv[1], data=d, headers={'Content-Type': 'application/json'})).read().decode())" "$@"; }
field() { python3 -c "import sys, json; m = json.loads(sys.argv[1]); print(eval(sys.argv[2]))" "$1" "$2"; }   # JSON expression
KS() { docker exec -u 10001 "$ks" python3 -c "
import importlib.machinery, json; ks = importlib.machinery.SourceFileLoader('ks', '/usr/local/bin/keyserver').load_module()
$1" 2>/dev/null; }   # Python with the key server's code loaded as ks
posted() { FD "/test/messages?channel=${1:-$ch}"; }   # everything in a Discord channel, people's messages too
chat() {  # service chat : the bot's messages there, as JSON
  case $1 in
    discord)  posted "$2" | python3 -c "import sys, json; print(json.dumps([m for m in json.load(sys.stdin) if m['author'].get('bot')]))" ;;
    slack)    FD "/test/slack?channel=$2" ;;
    telegram) FD "/test/tg?chat=$2" ;;
  esac
}
chat_msg() {  # service chat text : the bot's last message there containing text, as JSON ({} if none)
  chat "$1" "$2" | python3 -c "import sys, json
m = [x for x in json.load(sys.stdin) if sys.argv[1] in x.get('content', x.get('text', ''))]
print(json.dumps(m[-1]) if m else '{}')" "$3"
}
rmsg() {  # service chat label : the message of request label
  if [ "$1" = telegram ]; then chat_msg "$1" "$2" "Request <code>$3</code>"; else chat_msg "$1" "$2" "Request \`$3\`"; fi
}
posted_req() { [ "$(rmsg "$@")" != "{}" ]; }          # service chat label : request label is posted there
msg_is() { field "$(rmsg "$1" "$2" "$3")" "$4"; }     # service chat label expression : True/False about its message
dbuttons() { field "$1" "m['id']"; field "$1" "m['components'][0]['components'][0]['custom_id']"; }
click() { FD /test/click "{\"message\": \"$1\", \"custom\": \"$2\", \"user\": \"$3\"}" >/dev/null; }   # Discord: message custom_id user
answer() { FD /test/answers | python3 -c "import sys, json; a = json.load(sys.stdin); print(json.dumps(a[-1]) if a else '{}')"; }
answer_is() { field "$(answer)" "$1"; }               # Discord: True/False about the last private answer
until_ok FD /test/answers >/dev/null
expect "old settings migrate: places per kind, waits, chat, keep" '"chat": \{"discord": \{"channel": "1234.*"keep_minutes": 60.*"places": \{"renew": \["web", "discord"\], "unlock": \["web", "discord"\]\}.*"waits": \{"renew": 90, "unlock": 90\}' \
  "$(KS "m = dict(approve_web=True, approve_discord=True, discord_channel='$ch', discord_users=['$bob'], discord_user_notes={}, discord_keep_minutes=60, approval_minutes=90, discord_bot='own')
ks.migrate_meta(m); print(json.dumps(m, sort_keys=True))")"
expect "...Discord unticked before: web only" '"unlock": \["web"\]' "$(KS "m = dict(approve_web=True, approve_discord=False, discord_channel='$ch'); ks.migrate_meta(m); print(json.dumps(m))")"
expect "wrong token refused" "token was refused" "$(printf 'not-the-right-token-0123456789abcdef\n' | K discord-token 2>&1 || true)"
expect "token saved, bot named" "it is rk-bot" "$(printf 'smoke-test-token-0123456789abcdefghij\n' | K discord-token 2>&1)"
expect "bad channel id refused" "Copy ID" "$(K chat smoke discord nope 2>&1 || true)"
expect "a place without its bot refused" "Slack.*Global settings" "$(K approve-in smoke unlock web,slack 2>&1 || true)"
K chat smoke discord $ch >/dev/null 2>&1; K approval smoke on >/dev/null 2>&1
expect "approve in: per kind" "approved in this web page or Discord" "$(K approve-in smoke unlock web,discord 2>&1)"
K chat-test smoke discord >/dev/null 2>&1
soon "test message posted" "Test from the Remote Keyfile key server" posted
soon "gateway connected" "Discord: connected as rk-bot; buttons work" docker logs "$ks"
expect "request: waits" "^Waiting for approval" "$(P test 2>&1 || true)"
l=$(label)
is "request posted in Discord with its name" until_ok posted_req discord $ch "$l"
FD /test/say "{\"channel\": \"$ch\", \"user\": \"$alice\", \"name\": \"alice\", \"content\": \"yes\", \"reply_to\": \"$(field "$(rmsg discord $ch "$l")" "m['id']")\"}" >/dev/null
sleep 1
expect "a typed yes decides nothing (buttons only)" "^Waiting for approval" "$(Pa 2>&1 || true)"
m=$(rmsg discord $ch "$l"); { read -r mid; read -r yes; } < <(dbuttons "$m"); no=${yes/rk:yes:/rk:no:}
expect "request message has Approve and Deny" "^Approve Deny$" "$(field "$m" "' '.join(b['label'] for b in m['components'][0]['components'])")"
click "$mid" "$yes" "$alice"
soon "Approve pressed: the message says so, buttons gone" "^True$" msg_is discord $ch "$l" "'Approved by $alice' in m['content'] and m['components'] == []"
expect "approved with the button: collected" "decrypted.*\(Discord, $alice\)" "$(Pa 2>&1)"
K chat smoke discord $ch $bob >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label); until_ok posted_req discord $ch "$l" || true
m=$(rmsg discord $ch "$l"); { read -r mid; read -r yes; } < <(dbuttons "$m"); no=${yes/rk:yes:/rk:no:}
expect "only bob: the request names him" "<@$bob>" "$(field "$m" "m['content']")"
click "$mid" "$yes" "$alice"
soon "someone not allowed: told privately" "^True$" answer_is "m['type'] == 4 and m['data']['flags'] == 64 and '$bob' in m['data']['content']"
expect "their click decides nothing" "^Waiting for approval" "$(Pa 2>&1 || true)"
click "$mid" "$no" "$bob"
soon "Deny pressed by bob: denied" "FAILED: denied on the key server .*Discord, $bob" Pa
click "$mid" "$yes" "$bob"
soon "a click on an ended request: told privately" "^True$" answer_is "m['type'] == 4 and 'Not counted' in m['data']['content']"
K chat smoke discord $ch >/dev/null 2>&1   # anyone again
P test >/dev/null 2>&1 || true; l1=$(label); until_ok posted_req discord $ch "$l1" || true
P test >/dev/null 2>&1 || true
soon "a replaced request is marked in Discord, its buttons gone" "^True$" msg_is discord $ch "$l1" "'replaced by a newer request' in m['content'] and m['components'] == []"
K deny smoke >/dev/null 2>&1 || true

echo "== Discord: picking approvers"
expect "without Server Members Intent: recent writers, and a hint" "$alice.*Server Members Intent" "$(KS "print(json.dumps(ks.SERVICES['discord'].members('$ch')))")"
FD /test/intent '{"on": true}' >/dev/null
expect "with the intent: the server's members, no bots, by display name" '^\[\{"111111111111111111": "Alice", "222222222222222222": "Bobby"\}, ""\]$' "$(KS "print(json.dumps(ks.SERVICES['discord'].members('$ch')))")"
KS "ks.set_server_chat('smoke', 'discord', '$ch', ['$bob', '$alice'], {'$bob': '  Bob   (laptop) ', '$alice': ''})" >/dev/null
expect "comments: kept per ID, tidied, empty ones dropped" "^\{'$bob': 'Bob \(laptop\)'\}$" "$(KS "print(ks.chat_cfg(ks.meta('smoke'), 'discord').get('notes'))")"
K chat smoke discord $ch $bob >/dev/null 2>&1
expect "comments: the command line keeps the comment of an ID that stays" "^\{'$bob': 'Bob \(laptop\)'\}$" "$(KS "print(ks.chat_cfg(ks.meta('smoke'), 'discord').get('notes'))")"

echo "== web UI: saving a server's settings (the real POST handler)"
WEB() { KS "
import io, secrets, urllib.parse
tok = secrets.token_urlsafe(32); ks.SESSIONS[tok] = {'csrf': 'c' * 32, 'expires': 9e12, 'end': 9e12, 'stamp': ks.admin_stamp()}
body = urllib.parse.urlencode([('csrf', 'c' * 32)] + $1).encode()
class H(ks.AdminHandler):
    def __init__(self):
        self.path, self.client_address, self.rfile = '${2:-/server-settings}', ('192.168.1.9', 1), io.BytesIO(body)
        self.headers = {'Content-Length': str(len(body)), 'Cookie': 'rk_session=' + tok, 'Host': 'x'}
    def redirect(self, to, headers=()): print('REDIRECT', to)
    def send(self, code, body, *a, **k): print('PAGE', code, (body if isinstance(body, str) else body.decode())[:300].replace(chr(10), ' '))
    def servers_page(self, s, **k): print('PAGE', k.get('set_err'), k.get('web_msg') or '')
H().do_POST()
c = ks.chat_cfg(ks.meta('smoke'), 'discord'); print(c.get('users'), c.get('notes'))"; }
U="('name', 'smoke'), ('approval', '1'), ('p_unlock', 'web'), ('p_unlock', 'discord'), ('discord_chan', '$ch'), ('dkeep', '0'), ('auto', '1')"
expect "Save with approver rows: saved" "^REDIRECT / .*\['$alice', '$bob'\] \{'$alice': 'Alice \(phone\)'\}" "$(WEB "[$U, ('wait_unlock', ''), ('discord_who', 'users'), ('discord_uid', '$alice'), ('discord_note', 'Alice (phone)'), ('discord_uid', '$bob'), ('discord_note', ''), ('discord_uid', ''), ('discord_note', '')]" | tr '\n' ' ')"
expect "Save: a comment without an ID is refused" "has no user ID" "$(WEB "[$U, ('discord_who', 'users'), ('discord_uid', ''), ('discord_note', 'nobody')]")"
S="('name', 'smoke'), ('ajax', '1')"   # one section's Save: only its fields are sent
st() { KS "m = ks.meta('smoke'); print(ks.approval_minutes('smoke', 'unlock'), ks.places(m, 'unlock'), ks.chat_target(m, 'discord', 'unlock')[0] or '-', ks.keep_minutes(m, 'discord'), m.get('auto_renew', True))"; }
expect "section Save: Unlock" '"kind": "ok"' "$(WEB "[$S, ('section', 'unlock'), ('approval', '1'), ('p_unlock', 'web'), ('wait_unlock', '42')]")"
expect "...only Unlock changed" "^42 \['web'\] $ch 0 True$" "$(st)"
K chat smoke discord off >/dev/null 2>&1
expect "section Save: a chat ticked before its channel is set: saved, and told to set it" '"kind": "info".*Now set Discord below' "$(WEB "[$S, ('section', 'unlock'), ('approval', '1'), ('p_unlock', 'web'), ('p_unlock', 'discord'), ('wait_unlock', '42')]")"
expect "section Save: that chat without its channel is refused" '"kind": "err".*Discord: enter the channel' "$(WEB "[$S, ('section', 'discord'), ('discord_to', 'channel'), ('discord_chan', ''), ('discord_who', 'any')]")"
expect "section Save: the chat, with its own Delete after" '"kind": "ok"' "$(WEB "[$S, ('section', 'discord'), ('discord_to', 'channel'), ('discord_chan', '$ch'), ('discord_who', 'any'), ('discord_rsame', 'same'), ('discord_keep', '60')]")"
expect "section Save: Renewal" '"kind": "ok"' "$(WEB "[$S, ('section', 'renew'), ('auto', '0'), ('p_renew', 'web'), ('wait_renew', '300')]")"
expect "...each kept what the others saved" "^42 \['web', 'discord'\] $ch 60 False$" "$(st)"
K chat-keep smoke 0 >/dev/null 2>&1
expect "Save: an approver listed twice is refused" "$bob is listed twice" "$(WEB "[$U, ('discord_who', 'users'), ('discord_uid', '$bob'), ('discord_note', ''), ('discord_uid', '<@$bob>'), ('discord_note', 'again')]")"
expect "...on the command line too" "$alice is listed twice" "$(K chat smoke discord $ch $alice,$bob,$alice 2>&1 || true)"
settings_py='
import html, json, re
h = ks.AdminHandler.__new__(ks.AdminHandler); h.csrf_field = lambda s: ""
out = h.settings_block({})
forms = re.findall(r"<form method=\"post\" action=\"([^\"]+)\" class=\"setform\"(?: data-defaults=\"([^\"]*)\")?>", out)
d = dict((a, json.loads(html.unescape(x))) for a, x in forms if x)
srv = h.server_settings({}, "smoke", ks.meta("smoke"))
print(len(forms), out.count("class=\"reset\""), d["/approval-wait"]["minutes"] == "30", d["/history-keep"] == dict(days="365", kb="1024"),
      "class=\"reset\"" in srv and "button class=\"small\">Save" not in out)'
expect "settings sections: Save, Cancel and Reset, with the defaults to fill in" "^6 3 True True True$" "$(KS "$settings_py")"
expect "Save: no place ticked is refused" "tick at least one place" "$(WEB "[('name', 'smoke'), ('approval', '1'), ('discord_chan', '$ch'), ('discord_who', 'any'), ('dkeep', '0'), ('auto', '1')]")"
expect "Save: a ticked chat needs its channel" "Discord: enter the channel" "$(WEB "[('name', 'smoke'), ('approval', '1'), ('p_unlock', 'discord'), ('discord_chan', ''), ('dkeep', '0'), ('auto', '1')]")"
expect "Save in the background: told, as JSON" '"kind": "ok", "text": "Saved."' "$(WEB "[$U, ('ajax', '1'), ('wait_unlock', '30'), ('discord_who', 'any')]")"
expect "...and a refusal too" '"kind": "err".*tick at least one place' "$(WEB "[('name', 'smoke'), ('ajax', '1'), ('approval', '1'), ('dkeep', '0'), ('auto', '1')]")"
expect "Save: renewals in their own channel, with their own wait" "^REDIRECT / .*'renew': \{'channel': '987654321098765432', 'users': \[\], 'notes': \{\}\}.*'renew': 300.*'renew': \['discord'\]" "$(WEB "[('name', 'smoke'), ('approval', '1'), ('p_unlock', 'web'), ('p_unlock', 'discord'), ('discord_chan', '$ch'), ('dkeep', '0'), ('discord_who', 'any'), ('auto', '0'), ('p_renew', 'discord'), ('wait_renew', '300'), ('discord_rsame', 'other'), ('discord_rchan', '987654321098765432'), ('discord_r_who', 'any')]" > /dev/null; KS "m = ks.meta('smoke'); print('REDIRECT /', m['chat']['discord'], m['waits'], m['places'])")"
expect "...the unlock channel stays" "^$ch$" "$(KS "print(ks.chat_target(ks.meta('smoke'), 'discord', 'unlock')[0])")"
expect "...and renewals use theirs" "^987654321098765432$" "$(KS "print(ks.chat_target(ks.meta('smoke'), 'discord', 'renew')[0])")"
expect "Save: direct messages need no channel, only approvers" "approvers: tick or enter at least one" "$(WEB "[('name', 'smoke'), ('approval', '1'), ('p_unlock', 'discord'), ('discord_to', 'dm'), ('discord_chan', ''), ('discord_who', 'any'), ('dkeep', '0'), ('auto', '1')]")"
expect "Save: direct messages to the listed people" "^\{'dm': True, 'users': \['$bob'\], 'notes': \{'$bob': 'Bob'\}\}$" "$(WEB "[('name', 'smoke'), ('approval', '1'), ('p_unlock', 'discord'), ('discord_to', 'dm'), ('discord_chan', ''), ('discord_who', 'any'), ('discord_uid', '$bob'), ('discord_note', 'Bob'), ('dkeep', '0'), ('auto', '1')]" >/dev/null; KS "print(ks.chat_cfg(ks.meta('smoke'), 'discord'))")"
expect "...the page shows it: direct messages chosen, the channel hidden" "^True True$" "$(KS "
h = ks.AdminHandler.__new__(ks.AdminHandler); h.csrf_field = lambda s: ''; out = h.server_settings({}, 'smoke', ks.meta('smoke'))
print('<option value=\"dm\" selected>' in out, '<div class=\"ifchan\" hidden>' in out)")"
K chat smoke discord $ch >/dev/null 2>&1
KS "ks.set_server_settings('smoke', True, True)" >/dev/null
K chat smoke discord $ch $bob >/dev/null 2>&1
out=$(WEB "[$U, ('ajax', '1'), ('svc', 'discord'), ('discord_who', 'users'), ('discord_uid', '$alice'), ('discord_note', '')]" /chat-test)
expect "Send a test message: posted, from the form's values" '"kind": "ok"' "$out"
expect "...naming the form's approver" "<@$alice>" "$(posted | python3 -c "import sys, json; print(json.load(sys.stdin)[-1]['content'])")"
expect "...and nothing saved" "\['$bob'\]" "$(echo "$out" | tail -1)"
expect "Send a test message without a channel: told" '"kind": "err".*enter the channel first' "$(WEB "[('name', 'smoke'), ('ajax', '1'), ('svc', 'discord'), ('discord_chan', ''), ('discord_who', 'any')]" /chat-test)"

echo "== Discord: deleting the bot's messages"
P test >/dev/null 2>&1 || true; l=$(label); until_ok posted_req discord $ch "$l" || true
n_bot() { chat discord $ch | python3 -c "import sys, json; print(len(json.load(sys.stdin)))"; }
n_me() { posted | python3 -c "import sys, json; print(sum(1 for x in json.load(sys.stdin) if not x['author'].get('bot')))"; }
mine=$(n_me)
expect "delete now: some deleted" "deleted [1-9][0-9]* of the bots' messages" "$(K chat-clear smoke 2>&1)"
is "only the open request's message is left from the bot" [ "$(n_bot)" = 1 ]
expect "the open request's message is the one kept" "^True$" "$(msg_is discord $ch "$l" "'Approve' in str(m['components'])")"
is "people's messages are left alone" [ "$(n_me)" = "$mine" ]
K deny smoke >/dev/null 2>&1
until_ok has '^True$' msg_is discord $ch "$l" "m['components'] == []"   # closed, so it counts as answered
K chat-test smoke discord >/dev/null 2>&1
expect "custom minutes" "deleted 90 minutes after" "$(K chat-keep smoke 90 2>&1)"
expect "custom minutes: out of range refused" "1 to 525600" "$(K chat-keep smoke 999999 2>&1 || true)"
expect "per chat: Slack its own" "in Slack are deleted 5 minutes after" "$(K chat-keep smoke 5 slack 2>&1)"
expect "...Discord keeps its own" "^90 5$" "$(KS "m = ks.meta('smoke'); print(ks.keep_minutes(m, 'discord'), ks.keep_minutes(m, 'slack'))")"
before=$(n_bot)
expect "Delete now in one chat" "deleted 0 of the bots' messages for smoke in Slack" "$(K chat-clear smoke slack 2>&1)"
is "...leaves the others' messages" [ "$(n_bot)" = "$before" ]
K chat-keep smoke 1 >/dev/null 2>&1
KS "ks.chat_clean_due()" >/dev/null
is "1 minute after it's answered: the just-answered request stays for now" [ "$(n_bot)" -ge 1 ]
KS "import time; t = time.time; ks.time.time = lambda: t() + 120; ks.chat_clean_due()" >/dev/null
is "...and goes a minute after the answer" [ "$(n_bot)" = 0 ]
K chat-keep smoke 0 >/dev/null 2>&1

echo "== Approve in: Discord only"
K approve-in smoke unlock discord >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label)
expect "the web page can't approve" "in Discord, not in this web page" "$(KS "
try: ks.decide_approval('smoke', True, 'web UI, from 192.168.1.9', place='web')
except ks.Fail as e: print(e)")"
until_ok posted_req discord $ch "$l" || true
{ read -r mid; read -r yes; } < <(dbuttons "$(rmsg discord $ch "$l")"); click "$mid" "$yes" "$bob"
soon "Discord still can" "decrypted.*\(Discord, $bob\)" Pa
K approve-in smoke unlock web >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label); sleep 1
is "Discord unticked: nothing posted" [ "$(rmsg discord $ch "$l")" = "{}" ]
expect "Discord unticked: its button doesn't count" "not in Discord" "$(KS "
try: ks.decide_approval('smoke', True, 'Discord, $bob', place='discord')
except ks.Fail as e: print(e)")"
K deny smoke >/dev/null 2>&1 || true

echo "== Slack (Socket Mode, through the fake)"
sclick() { FD /test/slack-click "{\"ts\": \"$1\", \"action\": \"$2\", \"user\": \"$3\"}" >/dev/null; }   # ts action_id user
expect "Slack: a token without xapp- refused" "starts with xapp-" "$(printf 'xoxb-smoke-slack-bot-token-0123456789\nnope\n' | K slack-token 2>&1 || true)"
expect "Slack: a wrong token refused" "token was refused" "$(printf 'xoxb-wrong-0123456789\nxapp-smoke-slack-app-token-0123456789\n' | K slack-token 2>&1 || true)"
expect "Slack: saved, bot named" "it is rk-slack" "$(printf 'xoxb-smoke-slack-bot-token-0123456789\nxapp-smoke-slack-app-token-0123456789\n' | K slack-token 2>&1)"
soon "Slack: Socket Mode connected" "Slack: connected as rk-slack; buttons work" docker logs "$ks"
expect "Slack: the channel's people, no bots" '^\[\{"UALICE001": "Alice S", "UBOB00001": "Bob S"\}, ""\]$' "$(KS "print(json.dumps(ks.SERVICES['slack'].members('$sch')))")"
K chat smoke slack $sch $sbob >/dev/null 2>&1; K approve-in smoke unlock web,slack >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label)
is "Slack: request posted" until_ok posted_req slack $sch "$l"
m=$(rmsg slack $sch "$l"); ts=$(field "$m" "m['ts']"); act=$(field "$m" "m['blocks'][1]['elements'][0]['action_id']")
expect "Slack: Approve and Deny buttons" "^Approve Deny$" "$(field "$m" "' '.join(b['text']['text'] for b in m['blocks'][1]['elements'])")"
sclick "$ts" "$act" "$salice"
soon "Slack: someone not allowed is told privately" "Not counted.*$sbob" FD /test/slack-ephemeral
expect "Slack: every envelope acknowledged" "env" "$(FD /test/slack-acks '{}')"
sclick "$ts" "$act" "$sbob"
soon "Slack: Approve pressed: message updated, buttons gone" "^True$" msg_is slack $sch "$l" "'Approved by' in m['text'] and len(m['blocks']) == 1"
expect "Slack: approved, collected" "decrypted.*\(Slack, ubob00001\)" "$(Pa 2>&1)"

echo "== Telegram (long polling, through the fake)"
tclick() { FD /test/tg-click "{\"message\": $1, \"data\": \"$2\", \"user\": \"$3\", \"name\": \"$4\"}" >/dev/null; }   # message data user name
tanswer_is() { FD /test/tg-answers | python3 -c "import sys, json; a = json.load(sys.stdin); m = a[-1] if a else {}; print(eval(sys.argv[1]))" "$1"; }
expect "Telegram: a malformed token refused" "looks like 123456789:AAE" "$(printf 'nope\n' | K telegram-token 2>&1 || true)"
expect "Telegram: a wrong token refused" "token was refused" "$(printf '123456789:wrong-telegram-token-0123456789abcdef\n' | K telegram-token 2>&1 || true)"
expect "Telegram: saved, bot named" "it is rk_tg_bot" "$(printf '123456789:smoke-telegram-token-0123456789abcdef\n' | K telegram-token 2>&1)"
soon "Telegram: polling" "Telegram: connected as rk_tg_bot; buttons work" docker logs "$ks"
K chat smoke telegram $tch $tbob >/dev/null 2>&1; K approve-in smoke unlock telegram >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label)
is "Telegram: request posted" until_ok posted_req telegram $tch "$l"
is "Telegram only: nothing in Slack" [ "$(rmsg slack $sch "$l")" = "{}" ]
m=$(rmsg telegram $tch "$l"); tid=$(field "$m" "m['message_id']"); data=$(field "$m" "m['reply_markup']['inline_keyboard'][0][0]['callback_data']")
tclick "$tid" "$data" "$talice" alice
soon "Telegram: someone not allowed: an alert" "^True$" tanswer_is "bool(m.get('show_alert')) and 'Not counted' in m['text'] and '$talice' in m['text']"
expect "Telegram: their ID is in the history, to copy" "alice \(ID $talice\)" "$(K history smoke 2>&1)"
tclick "$tid" "$data" "$tbob" bob
soon "Telegram: Approve pressed: message edited, buttons gone" "^True$" msg_is telegram $tch "$l" "'Approved by' in m['text'] and not m.get('reply_markup')"
expect "Telegram: approved, collected" "decrypted.*\(Telegram, bob\)" "$(Pa 2>&1)"

echo "== direct messages to each approver"
expect "DM: needs at least one approver" "add at least one" "$(K chat smoke discord dm 2>&1 || true)"
expect "DM: set on the command line" "Discord for smoke: direct messages" "$(K chat smoke discord dm $alice,$bob 2>&1)"
K approve-in smoke unlock discord >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label)
is "Discord DM: alice gets the request" until_ok posted_req discord 9$alice "$l"   # the fake's DM channels: 9 + the user ID
is "Discord DM: ...and bob, in his own" until_ok posted_req discord 9$bob "$l"
is "Discord DM: nothing in the channel" [ "$(rmsg discord $ch "$l")" = "{}" ]
expect "Discord DM: the message says who else has it" "first answer counts" "$(field "$(rmsg discord 9$alice "$l")" "m['content']")"
{ read -r mid; read -r yes; } < <(dbuttons "$(rmsg discord 9$alice "$l")"); click "$mid" "$yes" "$alice"
soon "Discord DM: alice's message says she approved" "^True$" msg_is discord 9$alice "$l" "'Approved by $alice' in m['content'] and m['components'] == []"
soon "Discord DM: bob's copy closes, saying so" "^True$" msg_is discord 9$bob "$l" "'Approved (Discord, $alice)' in m['content'] and m['components'] == []"
expect "Discord DM: collected" "decrypted.*\(Discord, $alice\)" "$(Pa 2>&1)"
K chat smoke discord dm $alice,400000000000000999 >/dev/null 2>&1
expect "Discord DM test: who couldn't get it, and why" "Sent to 1 of 2.*share a Discord server" "$(K chat-test smoke discord 2>&1 || true)"
expect "Discord: the people list without a channel (every server the bot is in)" '"111111111111111111": "Alice"' "$(KS "print(json.dumps(ks.SERVICES['discord'].members('')))")"
K chat smoke slack dm $salice,$sbob >/dev/null 2>&1; K approve-in smoke unlock slack >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label)
is "Slack DM: alice gets the request" until_ok posted_req slack DALICE001 "$l"   # D + the member ID
is "Slack DM: ...and bob" until_ok posted_req slack DBOB00001 "$l"
m=$(rmsg slack DBOB00001 "$l"); sclick "$(field "$m" "m['ts']")" "$(field "$m" "m['blocks'][1]['elements'][1]['action_id']")" "$sbob"
soon "Slack DM: bob denied in his message" "^True$" msg_is slack DBOB00001 "$l" "'Denied by' in m['text'] and len(m['blocks']) == 1"
soon "Slack DM: alice's copy closes" "^True$" msg_is slack DALICE001 "$l" "'Denied' in m['text'] and len(m['blocks']) == 1"
expect "Slack DM: denied" "FAILED: denied" "$(Pa 2>&1 || true)"
expect "Slack: the people list without a channel (the workspace)" '^\[\{"UALICE001": "Alice S", "UBOB00001": "Bob S"\}, ""\]$' "$(KS "print(json.dumps(ks.SERVICES['slack'].members('')))")"
K chat smoke telegram dm $talice,999999 >/dev/null 2>&1   # the fake: 999999 never pressed Start
expect "Telegram DM test: someone who never pressed Start" "Sent to 1 of 2.*press Start" "$(K chat-test smoke telegram 2>&1 || true)"
is "Telegram DM test: alice got it" until_ok has "sent to you here" chat telegram $talice
K chat smoke telegram dm $talice >/dev/null 2>&1; K approve-in smoke unlock telegram >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label)
is "Telegram DM: alice gets the request" until_ok posted_req telegram $talice "$l"
expect "Telegram DM: just her" "Sent to you only" "$(field "$(rmsg telegram $talice "$l")" "m['text']")"
K approve smoke >/dev/null 2>&1; Pa >/dev/null 2>&1 || true
K chat smoke discord $ch >/dev/null 2>&1; K chat smoke slack $sch $sbob >/dev/null 2>&1; K chat smoke telegram $tch $tbob >/dev/null 2>&1

echo "== every chat at once, renewals elsewhere, separate waits"
K approve-in smoke unlock web,discord,slack,telegram >/dev/null 2>&1
P test >/dev/null 2>&1 || true; l=$(label)
until_ok posted_req discord "$ch" "$l" || true; until_ok posted_req slack "$sch" "$l" || true; until_ok posted_req telegram "$tch" "$l" || true
K approve smoke >/dev/null 2>&1
soon "approved on the command line: closed in Discord" "^True$" msg_is discord $ch "$l" "'Approved' in m['content'] and m['components'] == []"
soon "...in Slack" "^True$" msg_is slack $sch "$l" "'Approved' in m['text'] and len(m['blocks']) == 1"
soon "...and in Telegram" "^True$" msg_is telegram $tch "$l" "'Approved' in m['text'] and not m.get('reply_markup')"
Pa >/dev/null 2>&1 || true
K approval-wait smoke unlock 30 >/dev/null 2>&1
expect "separate waits" "renewal requests from smoke wait 200 min" "$(K approval-wait smoke renewal 200 2>&1)"
expect "waits up to 48 hours" "requests from smoke wait 2880 min" "$(K approval-wait smoke renewal 2880 2>&1)"
expect "...not longer" "1 to 2880 minutes" "$(K approval-wait smoke renewal 2881 2>&1 || true)"
K approval-wait smoke renewal 200 >/dev/null 2>&1
KS "ks.set_server_settings('smoke', True, False, None, {'unlock': ['web'], 'renew': ['telegram']})" >/dev/null
K chat smoke telegram -1009999999999 --renew >/dev/null 2>&1
KS "import threading; ks.new_request('smoke', '10.9.9.9', 'renew')
[t.join(15) for t in threading.enumerate() if t is not threading.main_thread()]" >/dev/null   # posts in a thread
soon "a renewal goes to its own chat, with its own wait" "renewed certificate.*It expires in 200 min" chat telegram -1009999999999
is "...not to the unlock chat" [ "$(chat telegram $tch | grep -c 'renewed certificate' || true)" = 0 ]
K deny smoke renewal >/dev/null 2>&1 || true
KS "ks.set_server_settings('smoke', True, True, None, {'unlock': ['web', 'discord']})" >/dev/null
K chat smoke slack off >/dev/null 2>&1; K chat smoke telegram off >/dev/null 2>&1
expect "Slack bot removed" "Slack bot removed" "$(K slack-token remove 2>&1)"
K telegram-token remove >/dev/null 2>&1
K chat smoke discord off >/dev/null 2>&1; K deny smoke >/dev/null 2>&1 || true; K approval smoke off >/dev/null 2>&1
expect "nothing in the log gives a token away" "^0$" "$(docker logs "$ks" 2>&1 | grep -cE 'smoke-test-token|xoxb-smoke|xapp-smoke|smoke-telegram-token' || true)"
expect "...nor the history" "^0$" "$(docker exec "$ks" sh -c 'cat /data/clients/*/history* 2>/dev/null' | grep -cE 'smoke-test-token|xoxb-smoke|xapp-smoke|smoke-telegram-token' || true)"

echo "== renewal"
expect "not due yet: refused" "not due yet" "$(P renew 2>&1 || true)"
K renew smoke >/dev/null 2>&1
before=$(docker exec "$node" openssl x509 -in /cfg/client.pem -noout -serial)
expect "approved early renewal collected" "^Renewed" "$(P renew 2>&1)"
is "new certificate installed" [ "$before" != "$(docker exec "$node" openssl x509 -in /cfg/client.pem -noout -serial)" ]
expect "renewed certificate works" "^Connected" "$(P check-server 2>&1)"
meta_set smoke expires 5
expect "due: check announces it" "renewal is ready" "$(P check-server 2>&1)"
P auto-renew >/dev/null 2>&1 || true
expect "daily job renewed it" "certificate renewed" "$(docker exec "$node" tail -n 3 /cfg/log)"
K auto-renew smoke off >/dev/null 2>&1; meta_set smoke expires 5
expect "needs approval: check says it asks first" "asks for approval first" "$(P check-server 2>&1)"
docker exec "$node" sh -c ': > /cfg/log'
PW() { docker exec -i -e REMOTE_KEYFILE_DIR=/cfg -e REMOTE_KEYFILE_LOG=/cfg/log -e REMOTE_KEYFILE_APPROVAL_POLL=1 "$node" bash "$script" "$@"; }
expect "page's Renew: waits for approval in the background" "^Not renewed yet: Waiting for approval on the key server \(renewal request [0-9a-f]{4}-[0-9a-f]{4}" "$(PW renew --background 2>&1 || true)"
# shellcheck disable=SC2016  # expanded inside the container
is "the page can see the renewal waiting (its waiter's pid)" docker exec "$node" sh -c 'kill -0 "$(cat /tmp/remote-keyfile-renew.pid)"'
expect "key server lists the renewal request" "^smoke[[:blank:]]renewal[[:blank:]]" "$(K approvals 2>&1)"
expect "approve the renewal" "collects its renewed certificate" "$(K approve smoke renewal 2>&1)"
until_ok log_has 'certificate renewed'
expect "renewed once approved, in the background" "certificate renewed" "$(node_log)"
until_ok docker exec "$node" sh -c '! test -e /tmp/remote-keyfile-renew.pid'
is "...and that it ended" docker exec "$node" sh -c '! test -e /tmp/remote-keyfile-renew.pid'
expect "the approved request is marked collected" "used" "$(docker exec "$ks" cat /data/clients/smoke/renew-approval.json)"
meta_set smoke expires 5
docker exec -d -e REMOTE_KEYFILE_DIR=/cfg -e REMOTE_KEYFILE_LOG=/cfg/log -e REMOTE_KEYFILE_APPROVAL_POLL=1 "$node" bash "$script" auto-renew
until_ok has 'renewal' K approvals
K deny smoke renewal >/dev/null 2>&1
until_ok log_has 'renewal not approved'
expect "daily job: denied renewal is logged" "renewal not approved: renewal denied on the key server" "$(node_log)"
docker exec "$node" sh -c ': > /cfg/log'
expect "Renew, renewals need approval: allowed after approval" "after approval: its renewals need it" "$(K renew smoke --expires 400d --allow 3 2>&1)"
expect "...its own time to collect" "^3$" "$(KS "print(ks.meta('smoke')['renew']['allow'])")"
expect "...check: due, asks first" "asks for approval first" "$(P check-server 2>&1)"
expect "...its plugin's request waits" "^Not renewed yet: Waiting for approval" "$(PW renew --background 2>&1 || true)"
expect "...listed for approval" "^smoke[[:blank:]]renewal[[:blank:]]" "$(K approvals 2>&1)"
K approve smoke renewal >/dev/null 2>&1
until_ok log_has 'certificate renewed'
expect "...approved: renewed" "certificate renewed" "$(node_log)"
expect "...with the length Renew chose" "^400$" "$(KS "print(ks.meta('smoke')['lifetime'])")"
expect "renewed certificate works" "^Connected" "$(P check-server 2>&1)"
K renew smoke >/dev/null 2>&1
PW renew --background >/dev/null 2>&1 || true
until_ok has 'renewal' K approvals
docker exec "$node" sh -c ': > /cfg/log'; K deny smoke renewal >/dev/null 2>&1
until_ok log_has 'renewal not approved'   # its waiter hears it (retry_after)
expect "Renew, then Deny: the plugin is told" "renewal not approved: renewal denied" "$(node_log)"
expect "Renew, then Deny: the renewal is withdrawn" "^False$" "$(KS "print(bool(ks.meta('smoke').get('renew')))")"
K auto-renew smoke on >/dev/null 2>&1
expect "automatic renewals: Renew allows it at once, until a set time" "until 20[0-9-]+ " "$(K renew smoke --allow 2 2>&1)"
expect "...collected" "^Renewed" "$(P renew 2>&1)"
expect "Renew on the key server still works" "^Connected" "$(P check-server 2>&1)"
expect "renewal window: set" "within 5 days" "$(K renew-allow 5 2>&1)"
expect "...out of range refused" "1 to 30 days" "$(K renew-allow 31 2>&1 || true)"
K renew-allow 7 >/dev/null 2>&1
K auto-renew smoke on >/dev/null 2>&1

echo "== mark as expiring"
expect "not due: nothing announced" "ready to send\.$|approval on the key server\.$" "$(P check-server 2>&1)"
K expiring smoke on >/dev/null 2>&1
expect "marked: check announces a renewal" "renewal is ready" "$(P check-server 2>&1)"
expect "marked: renews" "^Renewed" "$(P renew 2>&1)"
expect "renewing clears the mark" "^0$" "$(docker exec "$ks" grep -c force_due /data/clients/smoke/meta.json || true)"
K auto-renew smoke off >/dev/null 2>&1; K expiring smoke on >/dev/null 2>&1
expect "marked, renewals need approval: it asks" "asks for approval first" "$(P check-server 2>&1)"
K expiring smoke off >/dev/null 2>&1; K auto-renew smoke on >/dev/null 2>&1
expect "mark cleared: not due" "not due yet" "$(P renew 2>&1 || true)"
expect "history records the mark" "marked as expiring" "$(K history smoke 2>&1)"

echo "== server history"
h=$(K history smoke 2>&1)
expect "history: passphrase requests" "served the encrypted passphrase to client=smoke" "$h"
expect "history: who asked" "approval needed: client=smoke from [0-9.]+ asks for its array passphrase" "$h"
expect "history: who approved in Discord" "approved \(Discord, " "$h"
expect "history: renewal approved on the command line" "renewal request.*|for a renewed certificate from .* approved \(command line\)" "$h"
expect "history: settings changes" "settings for smoke:" "$h"
expect "history: nothing secret" "^0$" "$(grep -c -e 'smoke-test-token' -e "$pass" <<< "$h" || true)"
expect "history: not in another server's" "^0$" "$(K history smoke2 2>&1 | grep -c smoke- || true)"
expect "history: old entries purged by age" "^1 0 1$" "$(KS "
import json, time
f = ks.hist_file('smoke'); open(f, 'a').write(json.dumps(dict(t=time.time() - 400 * 86400, msg='ancient')) + chr(10))
a = sum('ancient' in m for _, m in ks.history('smoke')); ks.history_purge()
print(a, sum('ancient' in m for _, m in ks.history('smoke')), int(len(ks.history('smoke')) > 0))")"
expect "history: kept under its size" "^ok$" "$(KS "
import os
ks.set_history_keep(365, 16)
for i in range(600): ks.hist('smoke', 'filler event number %d with some words to take up room' % i)
print('ok' if os.path.getsize(ks.hist_file('smoke')) <= 16 * 1024 else os.path.getsize(ks.hist_file('smoke')))
ks.set_history_keep(365, 1024)")"
expect "history: limits checked" "no age limit\) to 3650 days" "$(K history-keep 5000 100 2>&1 || true)"
expect "history page renders, newest first" "History of smoke.*filler event number 599" "$(KS "
class H(ks.AdminHandler):
    def __init__(self): pass
    def csrf_field(self, s): return ''
    def page(self, title, body, *a, **k): print(body.replace(chr(10), ' ')[:4000])
H().history_page({}, 'smoke')")"

echo "== pairing with two codes"
out=$(DIR=/cfg2 P pair keyserver.test --port 8443 2>&1)
code=$(sed -n 's/^Pairing code of this server: //p' <<< "$out")
is "plugin made a code" [ -n "$code" ] || echo "       $out"
scode=$(printf '%s\n%s\n' "$pass" "$pass" | K add smoke2 --code "$code" 2>&1 | sed -n 's/^Key server code.*: //p' | grep -oE '[A-Z0-9]{4}(-[A-Z0-9]{4}){3}' | head -n1 || true)
is "key server made its code" [ -n "$scode" ]
DIR=/cfg2 until_ok has '^state=received' P pair-status   # the plugin asks every 5 s
expect "pairing finished" "aired" "$(DIR=/cfg2 P pair-confirm "$scode" 2>&1)"
docker exec "$node" sed -i 's/^\(NOTIFY_[A-Z]*\)=.*/\1="off"/' /cfg2/remote-keyfile.cfg 2>/dev/null || true
expect "second server connected" "^Connected" "$(DIR=/cfg2 P check-server 2>&1)"
C() { docker exec "$node" curl -s -w ' HTTP %{http_code}' --cacert /cfg/ca.pem --cert "$1/client.pem" --key "$1/client.pem" "${@:2}"; }
tok=$(C /cfg -X POST --data kind=unlock https://keyserver.test:8443/v1/requests | grep -o '/v1/requests/[A-Za-z0-9_-]*')
is "request API: made a request" [ -n "$tok" ]
expect "another server's certificate can't ask about it" "HTTP 404" "$(C /cfg2 "https://keyserver.test:8443$tok" 2>&1 || true)"
expect "its own server collects it (no approval needed)" "HTTP 200" "$(C /cfg "https://keyserver.test:8443$tok" -o /dev/null 2>&1 || true)"
expect "collected once only" "already collected.* HTTP 410" "$(C /cfg "https://keyserver.test:8443$tok" 2>&1 | tr "\n" " " || true)"
expect "legacy GET /v1/passphrase still works" "HTTP 200" "$(C /cfg https://keyserver.test:8443/v1/passphrase -o /dev/null 2>&1 || true)"

echo "== pause (per server)"
expect "pause smoke for 5 minutes" "smoke paused: its requests are refused until" "$(K pause smoke 5m 2>&1)"
expect "paused: check-server says so" "key server has paused this server \\(until .*, .* left\\)" "$(P check-server 2>&1 || true)"
expect "paused: its requests answered 503, saying when it ends" "^paused: .* HTTP 503" "$(C /cfg https://keyserver.test:8443/v1/check 2>&1 | tr "\n" " " || true)"
expect "paused: another server is still answered" "^Connected" "$(DIR=/cfg2 P check-server 2>&1)"
expect "paused: shown in list" "PAUSED until" "$(K list 2>&1 | grep '^smoke	')"
docker exec "$node" sh -c ': > /cfg/log'; W
until_ok log_has 'ERROR'
expect "paused: the boot worker gives up at once" "ERROR fetch: the key server has paused this server \\(until .*, .* left\\): it refused the request.*Fetch once it is resumed" "$(node_log)"
is "paused: no retries" bash -c "! docker exec $node grep -q 'retrying every' /cfg/log"
expect "paused: in its history" "PAUSED: refused" "$(K history smoke 2>&1)"
expect "pause until resumed" "until resumed" "$(K pause smoke indefinitely 2>&1)"
expect "bad pause length refused" "pause:" "$(K pause smoke 400d 2>&1 || true)"
expect "unknown server refused" "no server named" "$(K pause nosuch 5m 2>&1 || true)"
expect "resume" "answered again" "$(K resume smoke 2>&1)"
expect "resumed: connected again" "^Connected" "$(P check-server 2>&1)"
docker exec -u 10001 "$ks" python3 -c "
import json, time; p = '/data/clients/smoke/meta.json'; m = json.load(open(p)); m['pause'] = {'until': time.time() - 1, 'since': 0, 'by': 'test'}
json.dump(m, open(p, 'w'))"
expect "a pause that ran out no longer applies" "^Connected" "$(P check-server 2>&1)"
K resume smoke >/dev/null 2>&1

echo "== key server passphrase"
Wb() { docker exec "$node" curl -sk -b /tmp/jar -c /tmp/jar "$@"; }   # the web UI, logged in
login() {
  local pw; pw=$(docker logs "$ks" 2>&1 | sed -n 's/.*web UI password for this start: \([^ ]*\) .*/\1/p' | tail -n1)
  docker exec "$node" rm -f /tmp/jar
  Wb -o /dev/null --data-urlencode "password=$pw" https://keyserver.test:8444/login
  csrf=$(Wb https://keyserver.test:8444/ | grep -o 'name="csrf" value="[^"]*"' | head -n1 | sed 's/.*value="//; s/"$//')
}
post() { local path=$1; shift; Wb --data-urlencode "csrf=$csrf" "$@" "https://keyserver.test:8444$path"; }
login
is "web UI: logged in" [ -n "$csrf" ]
post /approval-wait --data-urlencode minutes=30 --data-urlencode poll_renew=12 --data-urlencode poll_renew_unit=hours >/dev/null
expect "web: renewals ask again every 12 hours (a unit picker)" "ask every 12 hours" "$(K poll-every renewal 2>&1)"
expect "...the page shows it in that unit" 'value="12"> <select name="poll_renew_unit"' "$(Wb https://keyserver.test:8444/ | tr -d '\n' | grep -o 'value="[0-9]*"> <select name="poll_renew_unit"')"
expect "...and refuses more than 24 hours" "1 second to 24 hours" "$(post /approval-wait --data-urlencode minutes=30 --data-urlencode poll_renew=25 --data-urlencode poll_renew_unit=hours)"
expect "...or another unit" "seconds, minutes or hours" "$(post /approval-wait --data-urlencode minutes=30 --data-urlencode poll_renew=2 --data-urlencode poll_renew_unit=days)"
expect "...keeping what was saved" "ask every 12 hours" "$(K poll-every renewal 2>&1)"
K poll-every renewal 1 >/dev/null 2>&1
expect "too short refused" "12 or more" "$(post /vault-set --data-urlencode new1=short --data-urlencode new2=short)"
expect "turn it on" "Key server passphrase set" "$(post /vault-set --data-urlencode new1=correct-horse-battery --data-urlencode new2=correct-horse-battery)"
is "sealed: secret.enc gone, secret.sealed there" docker exec "$ks" sh -c '[ ! -e /data/clients/smoke/secret.enc ] && [ -s /data/clients/smoke/secret.sealed ]'
expect "unlocked (just set): still answered" "^Connected" "$(P check-server 2>&1)"
printf '%s\ncorrect-horse-battery\n' "$pass" | K add smoke3 --bundle >/dev/null 2>&1
is "command line add asks for it and seals" docker exec "$ks" test -s /data/clients/smoke3/secret.sealed
K remove smoke3 >/dev/null 2>&1
docker restart "$ks" >/dev/null
until_ok ks_up
expect "after a restart: locked" "key server is locked: waiting for someone to unlock it" "$(P check-server 2>&1 || true)"
docker exec "$node" sh -c ': > /cfg/log'; W
until_ok log_has 'unlock it on the key server'
expect "locked: the boot worker waits" "key server is locked.*unlock it on the key server's web page" "$(node_log)"
login
expect "locked: the page asks to unlock" "Locked: Unraid servers get no passphrase" "$(Wb https://keyserver.test:8444/)"
expect "wrong passphrase refused" "Wrong key server passphrase" "$(post /vault-unlock --data-urlencode pw=not-the-passphrase)"
post /vault-unlock --data-urlencode pw=correct-horse-battery >/dev/null
until_ok log_has 'the key server is unlocked'
expect "unlocked: the worker goes on" "the key server is unlocked" "$(node_log)"
docker exec "$node" pkill -f "$script worker" || true
expect "unlocked: answered again" "^Connected" "$(P check-server 2>&1)"
expect "change it" "Key server passphrase changed" "$(post /vault-change --data-urlencode old=correct-horse-battery --data-urlencode new1=another-long-phrase --data-urlencode new2=another-long-phrase)"
expect "changed: still answered" "^Connected" "$(P check-server 2>&1)"
expect "old one no longer works" "Not changed" "$(post /vault-remove --data-urlencode pw=correct-horse-battery)"
expect "turn it off" "Key server passphrase removed" "$(post /vault-remove --data-urlencode pw=another-long-phrase)"
is "unsealed: secret.enc back" docker exec "$ks" sh -c '[ -s /data/clients/smoke/secret.enc ] && [ ! -e /data/clients/smoke/secret.sealed ]'
expect "off: answered" "^Connected" "$(P check-server 2>&1)"

echo "== CA rollover"
K ca-rollover >/dev/null 2>&1
for d in /cfg /cfg2; do DIR=$d P check-server >/dev/null 2>&1 || true; done
is "plugin collected the new CA" [ "$(docker exec "$node" grep -c BEGIN /cfg/ca.pem)" = 2 ]
expect "key server knows everyone has it" "waiting for no one" "$(K list 2>&1 | head -n1)"
K ca-rollover >/dev/null 2>&1   # the daily step: switches, since every server has it
for d in /cfg /cfg2; do expect "$d connected after the switch" "^Connected" "$(DIR=$d P check-server 2>&1)"; done
is "plugin dropped the old CA" [ "$(docker exec "$node" grep -c BEGIN /cfg/ca.pem)" = 1 ]

echo "== certificates: a new server certificate, and your own for the web UI"
srv_serial() { docker exec "$ks" openssl x509 -in /data/server.pem -noout -serial; }
web_cn() { docker exec "$ks" sh -c 'echo | openssl s_client -connect 127.0.0.1:8444 2>/dev/null | openssl x509 -noout -subject'; }
s1=$(srv_serial)
K server-cert renew >/dev/null 2>&1
is "server-cert renew makes a new one" [ "$(srv_serial)" != "$s1" ]
expect "the plugin still connects (it trusts the CA)" "^Connected" "$(P check-server 2>&1)"
docker exec "$ks" sh -c 'cd /tmp && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout wk.pem -out wc.pem \
  -days 30 -subj /CN=web.example.test -addext subjectAltName=DNS:web.example.test 2>/dev/null && openssl genpkey -algorithm EC \
  -pkeyopt ec_paramgen_curve:P-256 -out wk2.pem && chmod 644 wk.pem wc.pem wk2.pem'
expect "web-cert: a key that doesn't match is refused" "doesn't belong" "$(K web-cert /tmp/wc.pem /tmp/wk2.pem 2>&1 || true)"
expect "web-cert installs your own" "now serves your certificate" "$(docker exec "$ks" cat /tmp/wc.pem /tmp/wk.pem | K web-cert - 2>&1)"
expect "the web UI serves it at once" "web.example.test" "$(web_cn)"
expect "the API port keeps the key server's own" "^Connected" "$(P check-server 2>&1)"
expect "web-cert remove" "own certificate again" "$(K web-cert remove 2>&1)"
expect "the web UI serves the key server's own again" "keyserver.test" "$(web_cn)"
UPLOAD() { KS "   # the Web UI certificate form: a real multipart upload of two files (paths in the container)
import io, secrets
tok = secrets.token_urlsafe(32); ks.SESSIONS[tok] = {'csrf': 'c' * 32, 'expires': 9e12, 'end': 9e12, 'stamp': ks.admin_stamp()}
b = 'rkboundary'; parts = [('csrf', None, b'c' * 32), ('cert', 'fullchain.pem', open('$1', 'rb').read()), ('key', 'privkey.pem', open('$2', 'rb').read())]
body = b''.join(f'--{b}\r\nContent-Disposition: form-data; name=\"{n}\"'.encode() + (f'; filename=\"{fn}\"'.encode() if fn else b'')
                + b'\r\n\r\n' + d + b'\r\n' for n, fn, d in parts) + f'--{b}--\r\n'.encode()
class H(ks.AdminHandler):
    def __init__(self):
        self.path, self.client_address, self.rfile = '/web-cert', ('192.168.1.9', 1), io.BytesIO(body)
        self.headers = {'Content-Length': str(len(body)), 'Content-Type': 'multipart/form-data; boundary=' + b,
                        'Cookie': 'rk_session=' + tok, 'Host': 'web.example.test:8444'}
    def send(self, code, body, *a, **k): print('PAGE', code)
    def servers_page(self, s, **k): print(k.get('web_msg') or '')
H().do_POST()"; }
expect "web UI upload: the key file chosen as the certificate is caught" "looks like the private key" "$(UPLOAD /tmp/wk.pem /tmp/wc.pem)"
expect "web UI upload: a key that does not match is refused" "the private key doesn.*belong to the certificate" "$(UPLOAD /tmp/wc.pem /tmp/wk2.pem)"
expect "web UI upload (the real POST handler)" "now served with your certificate.*no restart" "$(UPLOAD /tmp/wc.pem /tmp/wk.pem)"
expect "...served from the next connection, no restart" "web.example.test" "$(web_cn)"
expect "web UI: Use the key server's own" "Back to the key server.*certificate" "$(WEB "[('remove', '1')]" /web-cert)"
expect "...served from the next connection" "keyserver.test" "$(web_cn)"

echo "== web UI: add a server, Copy beside the key server code"
docker exec "$node" mkdir -p /cfg4
code=$(DIR=/cfg4 P pair keyserver.test --port 8443 2>&1 | sed -n 's/^Pairing code of this server: //p')
login
out=$(post /add --data-urlencode name=smoke4 --data-urlencode "p1=$pass" --data-urlencode "p2=$pass" --data-urlencode "code=$code")
expect "web add: the code has a Copy button" '<span class="code" id="scode">[A-Z0-9]{4}(-[A-Z0-9]{4}){3}</span> <button type="button" class="small" data-copy="scode">Copy</button>' "$out"
expect "...one handler for every Copy button (delegated)" 'closest\("\[data-copy\]"\)' "$out"
K remove smoke4 >/dev/null 2>&1

echo "== removal"
K remove smoke >/dev/null 2>&1
expect "removed server is refused" "refused" "$(P check-server 2>&1 || true)"

echo
if [ "$fails" != 0 ]; then echo "smoke test: $fails failure(s)"; docker logs "$ks" 2>&1 | tail -n 30; exit 1; fi
echo "smoke test passed"
