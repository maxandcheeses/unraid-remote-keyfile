#!/bin/bash
# Smoke test: the plugin script against the real key server image, in two containers on a private Docker
# network. Needs Docker; never touches a real server. Covers pairing (bundle and two codes), the passphrase
# round trip, certificate renewal (automatic, approval, early) and a CA rollover.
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
K()  { docker exec -i "$ks" keyserver "$@"; }                                    # key server command line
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
  -e SERVER_NAMES=keyserver.test -e RATE_LIMIT=1000 rk-smoke-keyserver >/dev/null
docker run -d --name "$node" --network "$id" -v "$PWD:/repo:ro" rk-smoke-node sleep infinity >/dev/null
for i in $(seq 50); do
  docker exec "$ks" python3 -c "import socket; socket.create_connection(('127.0.0.1', 8443), 1)" 2>/dev/null && break
  [ "$i" = 50 ] && { echo "key server did not start:"; docker logs "$ks"; exit 1; }
  sleep 0.2
done
docker exec "$node" mkdir -p /cfg /cfg2

echo "== pairing with a bundle, and the passphrase"
printf '%s\n' "$pass" | K add smoke --bundle 2>/dev/null | docker exec -i "$node" sh -c 'cat > /cfg/bundle'
expect "bundle installed" "installed the client bundle" "$(P install-bundle /cfg/bundle 2>&1)"
docker exec "$node" sed -i 's/^\(NOTIFY_[A-Z]*\)=.*/\1="off"/' /cfg/remote-keyfile.cfg
expect "check: connected" "^Connected to keyserver.test:8443" "$(P check-server 2>&1)"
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
expect "verify logged" "verify: fetching the passphrase" "$(docker exec "$node" cat /cfg/log)"
docker exec "$node" pkill -f /tmp/emhttpd || true

echo "== renewal"
expect "not due yet: refused" "not due yet" "$(P renew 2>&1 || true)"
K renew smoke >/dev/null 2>&1
before=$(docker exec "$node" openssl x509 -in /cfg/client.pem -noout -serial)
expect "approved early renewal collected" "^Renewed" "$(P renew 2>&1)"
is "new certificate installed" [ "$before" != "$(docker exec "$node" openssl x509 -in /cfg/client.pem -noout -serial)" ]
expect "renewed certificate works" "^Connected" "$(P check-server 2>&1)"
meta_set smoke expires 5
expect "due: check announces it" "renewed certificate is waiting" "$(P check-server 2>&1)"
P auto-renew >/dev/null 2>&1 || true
expect "daily job renewed it" "certificate renewed" "$(docker exec "$node" tail -n 3 /cfg/log)"
K auto-renew smoke off >/dev/null 2>&1; meta_set smoke expires 5
expect "needs approval: refused" "need approval" "$(P renew 2>&1 || true)"
K auto-renew smoke on >/dev/null 2>&1

echo "== pairing with two codes"
out=$(DIR=/cfg2 P pair keyserver.test --port 8443 2>&1)
code=$(sed -n 's/^Pairing code of this server: //p' <<< "$out")
is "plugin made a code" [ -n "$code" ] || echo "       $out"
scode=$(printf '%s\n%s\n' "$pass" "$pass" | K add smoke2 --code "$code" 2>&1 | sed -n 's/^Key server code.*: //p' | grep -oE '[A-Z0-9]{4}(-[A-Z0-9]{4}){3}' | head -n1 || true)
is "key server made its code" [ -n "$scode" ]
for i in $(seq 40); do DIR=/cfg2 P pair-status 2>/dev/null | grep -q '^state=received' && break; sleep 0.5; done
expect "pairing finished" "aired" "$(DIR=/cfg2 P pair-confirm "$scode" 2>&1)"
docker exec "$node" sed -i 's/^\(NOTIFY_[A-Z]*\)=.*/\1="off"/' /cfg2/remote-keyfile.cfg 2>/dev/null || true
expect "second server connected" "^Connected" "$(DIR=/cfg2 P check-server 2>&1)"

echo "== CA rollover"
K ca-rollover >/dev/null 2>&1
for d in /cfg /cfg2; do DIR=$d P check-server >/dev/null 2>&1 || true; done
is "plugin collected the new CA" [ "$(docker exec "$node" grep -c BEGIN /cfg/ca.pem)" = 2 ]
expect "key server knows everyone has it" "waiting for no one" "$(K list 2>&1 | head -n1)"
K ca-rollover >/dev/null 2>&1   # the daily step: switches, since every server has it
for d in /cfg /cfg2; do expect "$d connected after the switch" "^Connected" "$(DIR=$d P check-server 2>&1)"; done
is "plugin dropped the old CA" [ "$(docker exec "$node" grep -c BEGIN /cfg/ca.pem)" = 1 ]

echo "== removal"
K remove smoke >/dev/null 2>&1
expect "removed server is refused" "refused" "$(P check-server 2>&1 || true)"

echo
if [ "$fails" != 0 ]; then echo "smoke test: $fails failure(s)"; docker logs "$ks" 2>&1 | tail -n 30; exit 1; fi
echo "smoke test passed"
