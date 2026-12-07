# Remote Keyfile protocol, version 1

How the Remote Keyfile plugin (the *client*, one per Unraid server) and the key server talk. There are no
options: every client and server speak exactly this.

## Trust

- The key server has its own private CA (ECDSA P-256). It signs the server's TLS certificate (names and
  IPs from `SERVER_NAMES`) and one certificate per client.
- A client certificate is RSA-3072, subject `CN=<client name>`, extended key usage `clientAuth`, valid 10 years by default (set per client, never past the CA's end). The key server makes the key pair, then keeps **only the certificate's serial**. It doesn't
  keep the certificate or the private key.
- The client's passphrase is encrypted to that certificate's public key with RSA-OAEP (SHA-256, MGF1
  SHA-256) when it is entered. The key server stores only that ciphertext, so it can't read any passphrase.
- A passphrase is printable ASCII, 1 to 256 bytes, with no line break. Unraid uses these exact bytes as
  its keyfile.

## Client bundle

What the client needs, as one PEM text, in this order:

```
# Remote Keyfile client bundle for: <client name>
# url: https://<host>:<port>
<client certificate>      -----BEGIN CERTIFICATE-----
<client private key>      -----BEGIN PRIVATE KEY-----  (PKCS#8)
<CA certificate>          -----BEGIN CERTIFICATE-----
```

The client checks that the key matches the certificate, and that the certificate verifies against the CA.
It then stores `client.pem` (certificate + key) and `ca.pem`, plus the URL. The bundle reaches the client
by copy and paste, or by a pairing code.

## Endpoints (one HTTPS port, default 8443, TLS 1.3 only)

**Locked.** A key server with a passphrase set (see its README) is locked after every restart until someone
unlocks it. Meanwhile every mutual-TLS request is answered `503` `application/json`
`{"locked": true, "message": "...", "expires_in": <seconds to keep waiting>, "retry_after": <seconds>}` with
`X-Remote-Keyfile-Locked: 1`, before the pause and rate-limit checks. A client keeps asking every `retry_after`
seconds for up to `expires_in` (counted from the first such answer); it is not a failure to reach the server.

**Paused.** While a client is paused on the key server (*Pause* on its card, or `keyserver pause NAME`), every
mutual-TLS request it makes is answered `503` with a body starting `paused: ` and `X-Remote-Keyfile-Paused: <epoch
seconds the pause ends, 0 = until resumed>` (plus `Retry-After` for a timed pause), right after its certificate is
recognised. A client must treat it as final for the current attempt: stop retrying (boot fetch, Fetch, renewal) and
say so; the next attempt (Fetch, the next start, the daily check) asks again. Pairing pickups are never paused.

### Requests: `POST /v1/requests`, then `GET /v1/requests/<token>`

How a client gets its passphrase (`kind=unlock`) or a renewed certificate (`kind=renew`). Both work the same way:
the client asks once, the key server gives it an address, and the client polls that address until it gets an
answer. Both calls use mutual TLS, like every endpoint below; the client is the certificate it presents (its
serial), so no id of its own is needed.

**`POST /v1/requests`**, form field `kind=unlock|renew`:
- Revokes every open request of that kind from this client (waiting, or approved but not collected): polling
  one of those now answers 410 `replaced by a newer request`. A key server that posted it in a chat marks it
  there too.
- Makes a new request with a random token and answers **201** `{"poll": "/v1/requests/<token>", "request":
  "a1b2-c3d4", "state": "waiting"|"approved", "expires_in", "since", "retry_after"}`. `request` is the short name
  the key server shows next to the request, for the person approving it. A request that needs no approval
  starts `approved`.
- A renewal that isn't due yet answers **404** `not due yet` (see `POST /v1/renew` for when one is due).

**`GET /v1/requests/<token>`**: only the client that made the request may poll it. For an unlock request, it also
has to come from the address that made it.

| Answer | Meaning |
|---|---|
| 202, `application/json` | `{"state": "waiting", "expires_in", "retry_after"}`: waiting for approval, ask again after `retry_after` seconds |
| 200, `application/octet-stream` | unlock: the encrypted passphrase (as `/v1/passphrase`), with `X-Remote-Keyfile-Approved` naming who approved it, if someone did |
| 200, `application/x-pem-file` | renew: the new certificate (as `/v1/renew`) |
| 403 | `denied ...` (`renewal denied ...` for a renewal) |
| 410 | `replaced by a newer request`, `expired` (nobody approved it within `expires_in`), or `approval ran out before it was collected` |
| 404 | no such request (unknown token, or not this client's) |

Each kind has its own wait for approval, set on the key server (by default 30 minutes for unlock, 240 for a
renewal). `expires_in` always says what is left, and the client keeps polling exactly that long; `retry_after` says
how many seconds to wait between polls: set per kind on the key server (10 by default; 1 to 600 for unlock, up to
86400, a day, for a renewal, which has days left and stays collectable once approved); the plugin accepts 1 to
86400 (plugins before 2026.12.06: 1 to 600), else uses its own 10. A 200, 403, 410
or 404 ends the request: the next fetch makes a new one. Polls of a live token don't count against the rate
limit. `GET /v1/check` reports `"requests": 1` on key servers that have this; older ones answer 404 or 405 to
the POST, and the client then uses the calls below.

### `GET /v1/passphrase` (deprecated)

Kept for plugins older than the request API, and to be removed in a later release. The key server handles it as
a request (create, then poll) keyed by the client's address.

The client presents its certificate and checks the server against `ca.pem`.

| Answer | Meaning |
|---|---|
| 200, `application/octet-stream` | the RSA-OAEP ciphertext of the passphrase (384 bytes); the client decrypts it with its own key |
| 403 | no certificate, or a certificate whose serial the server no longer holds (removed or replaced) |
| 404 | no passphrase stored for this client |
| 429 | rate limit (default 10 per minute per IP) |

A certificate not issued by the server's CA fails the TLS handshake. The client sends this request only
while its array is locked: at boot before emhttp is up, or while the array is stopped. Once the array is
starting or started, it sends nothing, except when the user presses Verify passphrase (checked against a
disk and deleted at once).

### `GET /v1/check`

The same mutual TLS as `/v1/passphrase`, but nothing secret is sent: it tells the client that the
connection works both ways (the server accepts its certificate, and the handshake proved the client holds the
matching key) and that a passphrase encrypted for this certificate is stored and ready to send. The server
checks that the stored ciphertext is one RSA block of the certificate's key size. The client may send it at any
time, also while its array is unlocked; the plugin's Test button uses it.

| Answer | Meaning |
|---|---|
| 200, `application/json` | `{"client", "passphrase": "ready", "bytes", "certificate_expires"}` |
| 403 | no certificate, or a certificate whose serial the server no longer holds |
| 409 | no passphrase stored, or it does not match this certificate's key |
| 429 | rate limit (shared with `/v1/passphrase`) |

### `POST /v1/renew` (deprecated)

Kept for plugins older than the request API (`kind=renew` above follows the same rules), and to be removed in a
later release.

Mutual TLS, like `/v1/passphrase`, with a certificate that has not expired (an expired one fails the handshake:
the client must pair again). Answers with a certificate when either
- the client renews automatically (the default; `keyserver auto-renew NAME on|off`) and its certificate is in
  its last 30 days (at most a third of its lifetime), or
- the administrator allowed a renewal (web UI *Renew*, or `keyserver renew NAME`; open for the days chosen, 7 by
  default), early, for a
  client that renews automatically, or
- the client's renewals need approval, it is in those last days (or the administrator allowed one with *Renew*),
  and someone approved its request.

For a client whose renewals need approval, asking in its last days, or after *Renew*, makes a renewal request (posted in its chats
too, like an unlock request) and answers 202 with `{"approval": "waiting", "expires_in", "request", "since"}`.
The client asks again every few seconds (not counted by the rate limit while its request waits) until it gets the
certificate, 403 (denied) or 410 (nobody approved it within `expires_in`); each of those is said once, and the next
ask starts a new request. One request per client: no request id is needed.

The server signs a new certificate for the
**public key in the presented certificate**, with a new serial and expiry: the passphrase is encrypted to that
key, so it stays valid and nothing is paired again. The client checks that the certificate is for its own key
and from its CA before replacing its old one. The old serial keeps working until the new one is first used,
so a lost answer can be collected again with the old certificate.

| Answer | Meaning |
|---|---|
| 200, `application/x-pem-file` | the new certificate |
| 202, `application/json` | waiting for approval: ask again |
| 403 | no certificate, or one whose serial the server no longer holds; or `renewal denied ...`: the request was denied |
| 404 | not due yet |
| 410 | the renewal request expired: nobody approved it in time |

`GET /v1/check` reports `"renewal": true` while one can be collected or asked for, and `"renewal_needs_approval":
true` when asking makes a request.

### `POST /v1/pair`

Picks up a bundle by pairing. This runs before the client trusts the server, so it is sent without
checking the server's certificate. Two one-time codes protect it instead, one made by each side, so each
side is identified to the other for this one exchange:

- **Codes:** 16 symbols from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (80 bits), shown as `XXXX-XXXX-XXXX-XXXX`.
  - **P**, the plugin's code: made by the plugin and typed into the key server's *Add an Unraid server* (required).
  - **S**, the key server's code: made when the server is added, shown on the key server, and typed into
    the plugin.
  - Single use; the pickup expires after 15 minutes.
- **Request:** form field `id = HMAC-SHA256(key=P, "id")`, hex. No code is ever sent.
- **Host check:** the `Host` header must be one of `SERVER_NAMES`, or the answer is 400 with the valid
  names. This makes sure the stored address will verify later.
- **202:** no bundle for this P yet. The plugin polls every 5 seconds, for up to 30 minutes.
- **200:**
  - body = `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass <P+S>` of the bundle, where P+S is the
    two codes joined (32 symbols)
  - header `X-Pair-Mac = HMAC-SHA256(key=P+S, "resp\n" + body)`, hex
  - header `X-Client-Name`

  The plugin keeps the answer locked until S is entered. It then verifies the MAC before using anything,
  and decrypts. After 5 wrong entries of S it throws the answer away.

What this gives:
- Only the Unraid server that made P can collect the bundle: it is found by P.
- Only someone who read S on the key server can unlock it.
- A machine in the middle, or someone who saw only one code, can neither read the bundle nor slip in
  its own.

The key server keeps a waiting bundle only in that encrypted form, and deletes it when picked up or expired.

## CA rollover

Every mutual-TLS request from the plugin carries `X-Remote-Keyfile-CA: <fp>,<fp>`: the SHA-256 fingerprints
(lowercase hex) of the CA certificates in its `ca.pem`. The key server records them per client.

`GET /v1/check` answers `"cas": [...]`, the fingerprints of the CAs clients should trust. When they differ from
its own, the plugin fetches them with `GET /v1/ca` (mutual TLS; PEM, one to four CA certificates), and installs
them only if their fingerprints are exactly the announced ones and a `/v1/check` over a connection verified with
just the new list succeeds. That request carries the new fingerprints, which is the acknowledgement.

The key server:
1. 3 years before its CA expires (or `keyserver ca-rollover`), makes the next CA and announces both.
2. Signs a client's renewals with the next CA once that client trusts it. Pairing bundles carry both CAs, the
   current one first, and their client certificate comes from the current CA.
3. Moves its server certificate to the next CA when every client trusts it, or 1 year before the current CA
   expires (or `keyserver ca-rollover --switch`). From then on it announces only the new CA, so plugins drop the
   old one. Client certificates from the old CA are accepted until it expires; they renew into the new one.
4. Forgets the old CA when it expires. A client that never checked in during the rollover must pair again.

