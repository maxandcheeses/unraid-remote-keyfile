#!/usr/bin/env python3
"""A stand-in for the few Discord REST calls the key server makes, for the smoke test (no real Discord).
  GET  /api/v10/users/@me                       the bot
  POST /api/v10/channels/<id>/messages          the bot posts
  GET  /api/v10/channels/<id>/messages?after=N  messages after N, newest first (like Discord)
  POST /test/say      {"channel", "user", "name", "content", "reply_to"}  a person writes in the channel
  PATCH /api/v10/channels/<id>/messages/<id>    the bot edits its message
  DELETE /api/v10/channels/<id>/messages/<id>   the bot deletes its message (only its own)
  POST /api/v10/interactions/<id>/<token>/callback   the bot answers a button click
  POST /test/click    {"message", "custom", "user"}   a person presses a button (sent over the gateway)
  GET  /test/messages?channel=<id>               everything in the channel, oldest first
  GET  /test/answers                             the bot's answers to clicks
  GET  /api/v10/channels/<id>                    the channel (its guild)
  GET  /api/v10/guilds/<id>/members              the server's members, if /test/intent turned the intent on
  POST /test/intent   {"on": true|false}         Server Members Intent
Gateway: a websocket on 127.0.0.1:8098 (HELLO, IDENTIFY, heartbeats, READY, INTERACTION_CREATE).
Only the token "smoke-test-token-0123456789abcdefghij" is accepted.

Slack (Web API under /slack/api/<method>; Socket Mode websocket on 127.0.0.1:8097):
  auth.test, apps.connections.open (app token), chat.postMessage/update/delete/postEphemeral, conversations.members, users.info
  POST /test/slack-click  {"ts", "action", "user"}   a person presses a button (an envelope over Socket Mode)
  GET  /test/slack?channel=<id>                    the channel's messages; /test/slack-ephemeral: private replies
Telegram (Bot API under /tg/bot<token>/<method>): getMe, getUpdates (long poll), sendMessage, editMessageText,
  answerCallbackQuery, deleteMessage
  POST /test/tg-click  {"message", "data", "user"}   a person presses a button (a callback_query update)
  GET  /test/tg?chat=<id>                          the chat's messages; /test/tg-answers: answers to clicks"""
import base64, hashlib, json, re, socket, struct, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

TOKEN, BOT = "Bot smoke-test-token-0123456789abcdefghij", {"id": "900000000000000001", "username": "rk-bot", "bot": True}
TOKEN2, BOT2 = "Bot smoke-other-token-0123456789abcdefghij", {"id": "900000000000000002", "username": "rk-bot-2", "bot": True}
BOTS = {TOKEN: BOT, TOKEN2: BOT2}   # a second bot: a server with its own
msgs, lock, nxt = [], threading.Lock(), [1000000000000000000]
answers, conns, wlock = [], [], threading.Lock()
intent = [False]
conn_bot = {}   # gateway connection: its bot (sockets take no attributes)
MEMBERS = [{"user": {"id": "111111111111111111", "username": "alice", "global_name": "Alice"}},
           {"user": {"id": "222222222222222222", "username": "bob"}, "nick": "Bobby"},
           {"user": {"id": "900000000000000001", "username": "rk-bot", "bot": True}}]


def ws_send(c, obj=None, raw=None, op=1):
    data = raw if raw is not None else json.dumps(obj).encode()
    n = len(data)
    with wlock:
        c.sendall(bytes([0x80 | op]) + (bytes([n]) if n < 126 else bytes([126]) + struct.pack(">H", n)) + data)


def ws_handshake(c):
    req = b""
    while b"\r\n\r\n" not in req:
        req += c.recv(4096)
    key = re.search(rb"Sec-WebSocket-Key: *(\S+)", req, re.I).group(1)
    acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n")


def ws_frames(c):   # the client's text frames, until it closes
    f = c.makefile("rb")
    while True:
        h = f.read(2)
        if len(h) < 2:
            return
        op, n = h[0] & 15, h[1] & 127
        if n == 126:
            n = struct.unpack(">H", f.read(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", f.read(8))[0]
        mask = f.read(4)
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(f.read(n)))
        if op == 8:
            return
        if op in (1, 2):
            yield data


def ws_conn(c):
    ws_handshake(c)
    ws_send(c, {"op": 10, "d": {"heartbeat_interval": 1000}})
    try:
        for data in ws_frames(c):
            m = json.loads(data)
            if m["op"] == 2:
                bot = BOTS.get("Bot " + m["d"]["token"])
                if not bot:
                    ws_send(c, raw=struct.pack(">H", 4004) + b"Authentication failed.", op=8)
                    break
                conn_bot[c] = bot; conns.append(c)
                ws_send(c, {"op": 0, "t": "READY", "s": 1, "d": {"user": bot, "session_id": "smoke"}})
            elif m["op"] == 1:
                ws_send(c, {"op": 11})
    finally:
        if c in conns:
            conns.remove(c)
        c.close()


def gateway(port=8098, handler=None):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen()
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handler or ws_conn, args=(c,), daemon=True).start()


# --- Slack ---------------------------------------------------------------------------------------------------------
SLACK_BOT, SLACK_APP = "xoxb-smoke-slack-bot-token-0123456789", "xapp-smoke-slack-app-token-0123456789"
SLACK_ME = {"user_id": "UBOT00001", "user": "rk-slack", "bot_id": "BBOT00001"}
SLACK_USERS = {"UALICE001": {"id": "UALICE001", "name": "alice", "profile": {"display_name": "Alice S"}},
               "UBOB00001": {"id": "UBOB00001", "name": "bob", "real_name": "Bob S", "profile": {}},
               "UBOT00001": {"id": "UBOT00001", "name": "rk-slack", "is_bot": True, "profile": {}}}
slack_msgs, slack_eph, slack_conns, slack_acks = [], [], [], []


def slack_conn(c):
    ws_handshake(c)
    slack_conns.append(c)
    ws_send(c, {"type": "hello", "num_connections": 1})
    try:
        for data in ws_frames(c):
            m = json.loads(data)
            if m.get("envelope_id"):
                slack_acks.append(m["envelope_id"])
    finally:
        if c in slack_conns:
            slack_conns.remove(c)
        c.close()


def slack_api(h, method, b):
    tok = (h.headers.get("Authorization") or "").removeprefix("Bearer ")
    if method == "apps.connections.open":
        return {"ok": True, "url": "ws://127.0.0.1:8097/link"} if tok == SLACK_APP else {"ok": False, "error": "invalid_auth"}
    if tok != SLACK_BOT:
        return {"ok": False, "error": "invalid_auth"}
    if method == "auth.test":
        return {"ok": True, **SLACK_ME}
    if method == "chat.postMessage":
        with lock:
            nxt[0] += 1
            m = {"channel": b["channel"], "ts": f"{nxt[0]}.000100", "text": b.get("text", ""), "blocks": b.get("blocks", []), "user": SLACK_ME["user_id"]}
            slack_msgs.append(m)
        return {"ok": True, "channel": b["channel"], "ts": m["ts"]}
    x = next((x for x in slack_msgs if x["ts"] == b.get("ts") and x["channel"] == b.get("channel")), None)
    if method == "chat.update":
        if not x:
            return {"ok": False, "error": "message_not_found"}
        x.update(text=b.get("text", ""), blocks=b.get("blocks", []))
        return {"ok": True}
    if method == "chat.delete":
        if not x:
            return {"ok": False, "error": "message_not_found"}
        slack_msgs.remove(x)
        return {"ok": True}
    if method == "chat.postEphemeral":
        slack_eph.append(b)
        return {"ok": True}
    if method == "conversations.open":   # a direct message: D + the member ID
        u = b.get("users", "")
        return {"ok": True, "channel": {"id": "D" + u[1:]}} if u in SLACK_USERS else {"ok": False, "error": "user_not_found"}
    if method == "users.list":
        return {"ok": True, "members": list(SLACK_USERS.values())}
    if method == "conversations.members":
        return {"ok": True, "members": list(SLACK_USERS)}
    if method == "users.info":
        return {"ok": True, "user": SLACK_USERS[b["user"]]} if b.get("user") in SLACK_USERS else {"ok": False, "error": "user_not_found"}
    return {"ok": False, "error": "unknown_method"}


# --- Telegram ------------------------------------------------------------------------------------------------------
TG_TOKEN = "123456789:smoke-telegram-token-0123456789abcdef"
TG_ME = {"id": 123456789, "is_bot": True, "username": "rk_tg_bot", "first_name": "rk"}
tg_msgs, tg_answers, tg_updates, tg_cond = [], [], [], threading.Condition()


def tg_api(h, tok, method, b):
    if tok != TG_TOKEN:
        return 401, {"ok": False, "error_code": 401, "description": "Unauthorized"}
    if method == "getMe":
        return 200, {"ok": True, "result": TG_ME}
    if method == "getUpdates":
        off, deadline = int(b.get("offset") or 0), time.time() + min(float(b.get("timeout") or 0), 50)
        with tg_cond:
            while True:
                ups = [u for u in tg_updates if u["update_id"] >= off]
                if ups or time.time() >= deadline:
                    return 200, {"ok": True, "result": ups}
                tg_cond.wait(max(0.05, deadline - time.time()))
    if method == "sendMessage":
        if str(b.get("chat_id")) == "999999":   # someone who never pressed Start
            return 403, {"ok": False, "error_code": 403, "description": "Forbidden: bot can't initiate conversation with a user"}
        with lock:
            nxt[0] += 1
            m = {"message_id": nxt[0] % 10 ** 9, "chat": {"id": int(b["chat_id"])}, "text": b.get("text", ""),
                 "reply_markup": b.get("reply_markup"), "from": TG_ME}
            tg_msgs.append(m)
        return 200, {"ok": True, "result": m}
    x = next((x for x in tg_msgs if x["message_id"] == int(b.get("message_id") or 0) and x["chat"]["id"] == int(b.get("chat_id") or 0)), None)
    if method == "editMessageText":
        if not x:
            return 400, {"ok": False, "error_code": 400, "description": "Bad Request: message to edit not found"}
        x.update(text=b.get("text", ""), reply_markup=b.get("reply_markup"))
        return 200, {"ok": True, "result": x}
    if method == "deleteMessage":
        if not x:
            return 400, {"ok": False, "error_code": 400, "description": "Bad Request: message to delete not found"}
        tg_msgs.remove(x)
        return 200, {"ok": True, "result": True}
    if method == "answerCallbackQuery":
        tg_answers.append(b)
        return 200, {"ok": True, "result": True}
    return 404, {"ok": False, "error_code": 404, "description": "Not Found"}


def add(channel, author, content, reply_to=None, components=None):
    with lock:
        nxt[0] += 1
        m = {"id": str(nxt[0]), "channel_id": channel, "author": author, "content": content, "attachments": [], "embeds": [],
             "components": components or []}
        if reply_to:
            m["message_reference"] = {"message_id": reply_to}
        msgs.append(m)
        return m


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")

    def authed(self):
        if self.path.startswith(("/test/", "/slack/", "/tg/")):
            return True
        self.bot = BOTS.get(self.headers.get("Authorization"))
        if not self.bot:
            self.reply(401, {"message": "401: Unauthorized"}); return False
        return True

    def do_GET(self):
        if not self.authed():
            return
        u = urlsplit(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/api/v10/users/@me":
            return self.reply(200, self.bot)
        if u.path == "/api/v10/users/@me/guilds":
            return self.reply(200, [{"id": "500000000000000001", "name": "smoke"}])
        m = re.fullmatch(r"/api/v10/channels/(\d+)/messages", u.path)
        if m:
            after, before = int(q.get("after", 0)), int(q.get("before", 10 ** 20))
            return self.reply(200, sorted([x for x in msgs if x["channel_id"] == m.group(1) and after < int(x["id"]) < before],
                                          key=lambda x: -int(x["id"]))[:int(q.get("limit", 50))])
        if u.path == "/test/messages":
            return self.reply(200, [x for x in msgs if x["channel_id"] == q.get("channel")])
        if u.path == "/test/answers":
            return self.reply(200, answers)
        if u.path == "/test/slack":
            return self.reply(200, [x for x in slack_msgs if x["channel"] == q.get("channel")])
        if u.path == "/test/slack-ephemeral":
            return self.reply(200, slack_eph)
        if u.path == "/test/tg":
            return self.reply(200, [x for x in tg_msgs if str(x["chat"]["id"]) == q.get("chat")])
        if u.path == "/test/tg-answers":
            return self.reply(200, tg_answers)
        m = re.fullmatch(r"/api/v10/channels/(\d+)", u.path)
        if m:
            return self.reply(200, {"id": m.group(1), "guild_id": "500000000000000001"})
        if re.fullmatch(r"/api/v10/guilds/\d+/members", u.path):
            return self.reply(200, MEMBERS) if intent[0] else self.reply(403, {"message": "Missing Access"})
        self.reply(404, {"message": "404: Not Found"})

    def do_POST(self):
        if not self.authed():
            return
        m = re.fullmatch(r"/slack/api/([\w.]+)", self.path)
        if m:
            return self.reply(200, slack_api(self, m.group(1), self.body()))
        m = re.fullmatch(r"/tg/bot([^/]+)/(\w+)", self.path)
        if m:
            return self.reply(*tg_api(self, m.group(1), m.group(2), self.body()))
        if self.path == "/test/slack-click":
            b = self.body()
            x = next(x for x in slack_msgs if x["ts"] == b["ts"])
            with lock:
                nxt[0] += 1; eid = f"env{nxt[0]}"
            env = {"envelope_id": eid, "type": "interactive", "accepts_response_payload": False,
                   "payload": {"type": "block_actions", "user": {"id": b["user"], "username": b["user"].lower(), "name": b["user"].lower()},
                               "channel": {"id": x["channel"]}, "message": {"ts": x["ts"], "text": x["text"]},
                               "container": {"type": "message", "message_ts": x["ts"]}, "actions": [{"action_id": b["action"], "type": "button"}]}}
            for c in list(slack_conns):
                ws_send(c, env)
            return self.reply(200, {"sent": len(slack_conns), "envelope_id": eid})
        if self.path == "/test/slack-acks":
            return self.reply(200, slack_acks)
        if self.path == "/test/tg-click":
            b = self.body()
            x = next(x for x in tg_msgs if x["message_id"] == int(b["message"]))
            with tg_cond:
                nxt[0] += 1
                tg_updates.append({"update_id": nxt[0] % 10 ** 9, "callback_query": {
                    "id": f"cq{nxt[0]}", "data": b["data"], "message": x, "chat_instance": "1",
                    "from": {"id": int(b["user"]), "is_bot": False, "first_name": b.get("name", "someone"), "username": b.get("name")}}})
                tg_cond.notify_all()
            return self.reply(200, {"queued": True})
        if self.path == "/api/v10/users/@me/channels":   # a direct message channel: 9 + the user's ID
            uid = self.body().get("recipient_id", "")
            if uid == "400000000000000999":   # shares no server with the bot
                return self.reply(403, {"message": "Cannot send messages to this user", "code": 50007})
            return self.reply(200, {"id": "9" + uid, "type": 1}) if uid.isdigit() else self.reply(400, {"message": "Invalid Form Body"})
        m = re.fullmatch(r"/api/v10/channels/(\d+)/messages", self.path)
        if m:
            b = self.body()
            return self.reply(200, add(m.group(1), self.bot, b.get("content", ""), (b.get("message_reference") or {}).get("message_id"),
                                       b.get("components")))
        m = re.fullmatch(r"/api/v10/interactions/(\d+)/([^/]+)/callback", self.path)
        if m:
            b = self.body(); answers.append(b)
            if b.get("type") == 7:
                x = next(x for x in msgs if x["id"] == pending.get(m.group(1)))
                x.update({k: v for k, v in b["data"].items() if k in ("content", "components")})
            self.send_response(204); self.end_headers(); return
        if self.path == "/test/intent":
            intent[0] = bool(self.body().get("on")); return self.reply(200, {"on": intent[0]})
        if self.path == "/test/click":
            b = self.body()
            x = next(x for x in msgs if x["id"] == b["message"])
            with lock:
                nxt[0] += 1; iid = str(nxt[0])
            pending[iid] = x["id"]
            d = {"id": iid, "token": "itok" + iid, "type": 3, "channel_id": x["channel_id"], "message": x,
                 "data": {"custom_id": b["custom"], "component_type": 2}, "member": {"user": {"id": b["user"], "username": b["user"]}}}
            to = [c for c in list(conns) if conn_bot.get(c, {}).get("id") == x["author"]["id"]]   # only the bot that posted it
            for c in to:
                ws_send(c, {"op": 0, "t": "INTERACTION_CREATE", "s": int(iid), "d": d})
            return self.reply(200, {"sent": len(to)})
        if self.path == "/test/say":
            b = self.body()
            return self.reply(200, add(b["channel"], {"id": b["user"], "username": b.get("name", "someone")}, b.get("content", ""),
                                       b.get("reply_to")))
        self.reply(404, {"message": "404: Not Found"})

    def do_DELETE(self):
        if not self.authed():
            return
        m = re.fullmatch(r"/api/v10/channels/(\d+)/messages/(\d+)", self.path)
        x = next((x for x in msgs if m and x["id"] == m.group(2)), None)
        if not x:
            return self.reply(404, {"message": "Unknown Message"})
        if x["author"]["id"] != self.bot["id"]:
            return self.reply(403, {"message": "Missing Permissions"})
        msgs.remove(x); self.send_response(204); self.end_headers()

    def do_PATCH(self):
        if not self.authed():
            return
        m = re.fullmatch(r"/api/v10/channels/(\d+)/messages/(\d+)", self.path)
        if not m:
            return self.reply(404, {"message": "404: Not Found"})
        b = self.body(); x = next(x for x in msgs if x["id"] == m.group(2))
        x.update({k: v for k, v in b.items() if k in ("content", "components")})
        x["edited_timestamp"] = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
        self.reply(200, x)


pending = {}
threading.Thread(target=gateway, daemon=True).start()
threading.Thread(target=gateway, args=(8097, slack_conn), daemon=True).start()
ThreadingHTTPServer(("127.0.0.1", 8099), H).serve_forever()
