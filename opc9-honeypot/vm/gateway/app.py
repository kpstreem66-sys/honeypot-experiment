#!/usr/bin/env python3
"""OPC-9 gateway (runs on the VM host, outside the sandbox).

  :8080  public (via Cloudflare Tunnel): logging reverse proxy in front of ttyd + /ingest/web
  :8081  admin dashboard (via Cloudflare Tunnel + Access): HTTP Basic auth

Every browser terminal passes through here, so logs live outside the sandbox and cannot be
deleted by visitors. Commands are reconstructed from keystrokes (approximate: tab-completion,
history recall and editing keys are not expanded)."""
import asyncio
import base64
import hmac
import html
import json
import os
import secrets
import shlex
import sys
import time
from collections import defaultdict

from aiohttp import ClientSession, ClientTimeout, WSMsgType, web

from db import DB


def env_int(name, default):
    return int(os.environ.get(name, default))


UPSTREAM = os.environ.get("TTYD_UPSTREAM", "172.30.0.10:7681")
DB_PATH = os.environ.get("DB_PATH", "/opt/opc9/data/opc9.db")
INGEST_KEY = os.environ.get("INGEST_KEY", "")
DASH_USER = os.environ.get("DASH_USER", "admin")
DASH_PASS = os.environ.get("DASH_PASS", "")
FRAME_ANCESTORS = os.environ.get("FRAME_ANCESTORS", "")
MAX_TOTAL = env_int("MAX_TOTAL", 20)
MAX_PER_IP = env_int("MAX_PER_IP", 3)
IDLE_SECONDS = env_int("IDLE_SECONDS", 900)
MAX_SESSION_SECONDS = env_int("MAX_SESSION_SECONDS", 7200)
MAX_BYTES_IN = env_int("MAX_BYTES_IN", 2_000_000)

if not INGEST_KEY or not DASH_PASS:
    sys.exit("INGEST_KEY and DASH_PASS must be set")

db = DB(DB_PATH)
ACTIVE = {}                      # sid -> ip
BYIP = defaultdict(int)
HTTP = None                      # aiohttp ClientSession (set in main)


def t(s, n=512):
    return (s or "")[:n]


def client_ip(req):
    # Gateway only listens on loopback, so only cloudflared can reach it; trust its header.
    return req.headers.get("CF-Connecting-IP") or req.remote or "?"


# ---------------------------------------------------------------- keystroke -> commands
class LineTracker:
    def __init__(self):
        self.buf = bytearray()
        self.esc = 0

    def feed(self, data: bytes):
        lines = []
        for b in data:
            if self.esc == 1:
                self.esc = 2 if b in (0x5B, 0x4F) else 0
                continue
            if self.esc == 2:
                if 0x40 <= b <= 0x7E:
                    self.esc = 0
                continue
            if b == 0x1B:
                self.esc = 1
            elif b in (0x0D, 0x0A):
                lines.append(self.buf.decode("utf-8", "replace"))
                self.buf.clear()
            elif b in (0x7F, 0x08):
                if self.buf:
                    self.buf.pop()
            elif b in (0x03, 0x15):
                self.buf.clear()
            elif b >= 0x20 and len(self.buf) < 4096:
                self.buf.append(b)
        return [l for l in lines if l.strip()]


FS_CMDS = {"ls", "cd", "cat", "find", "grep", "head", "tail", "less", "more", "cp", "mv", "rm", "mkdir",
           "touch", "chmod", "chown", "stat", "file", "nano", "vi", "vim", "tree", "du", "wc", "ln",
           "source", ".", "bash", "sh", "strings", "tar", "unzip"}


def extract_paths(line):
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    if not parts or parts[0] not in FS_CMDS:
        return []
    args = [p for p in parts[1:] if not p.startswith("-")]
    if parts[0] == "cd" and not args:
        args = ["~"]
    if parts[0] in ("ls", "find", "tree", "du") and not args:
        args = ["."]
    return [a[:300] for a in args[:20]]


# ---------------------------------------------------------------- gateway app
def log_http(request, source="gateway"):
    db.run("INSERT INTO requests(ts,source,ip,method,path,ua) VALUES(?,?,?,?,?,?)",
           (time.time(), source, client_ip(request), request.method, t(request.path_qs),
            t(request.headers.get("User-Agent"))))


HOP = {"connection", "keep-alive", "transfer-encoding", "content-encoding", "content-length",
       "upgrade", "te", "trailer", "x-frame-options", "content-security-policy"}


async def proxy_http(request):
    log_http(request)
    if request.method != "GET" or request.path not in ("/", "/token"):
        return web.Response(status=404, text="404 Not Found\n")
    try:
        async with HTTP.get(f"http://{UPSTREAM}{request.path}", headers={"Accept-Encoding": "identity"},
                            timeout=ClientTimeout(total=10)) as r:
            body = await r.read()
            resp = web.Response(status=r.status, body=body)
            for k, v in r.headers.items():
                if k.lower() not in HOP:
                    resp.headers[k] = v
    except Exception:
        return web.Response(status=502, text="terminal unavailable\n")
    resp.headers["Content-Security-Policy"] = f"frame-ancestors 'self' {FRAME_ANCESTORS}".strip()
    resp.headers["Cache-Control"] = "no-store"
    return resp


async def forward(dst, m):
    if m.type == WSMsgType.TEXT:
        await dst.send_str(m.data)
    else:
        await dst.send_bytes(m.data)


async def ws_proxy(request):
    ip = client_ip(request)
    ua = t(request.headers.get("User-Agent"))
    log_http(request)
    if len(ACTIVE) >= MAX_TOTAL or BYIP[ip] >= MAX_PER_IP:
        db.event(None, "limit", {"ip": ip, "reason": "connection limit"})
        return web.Response(status=503, text="busy\n")

    sid = secrets.token_hex(6)
    ACTIVE[sid] = ip
    BYIP[ip] += 1
    now = time.time()
    db.run("INSERT INTO sessions(id,ip,ua,origin,started) VALUES(?,?,?,?,?)",
           (sid, ip, ua, t(request.headers.get("Origin"), 200), now))
    db.event(sid, "connect", {"ip": ip, "ua": ua})

    ws = web.WebSocketResponse(protocols=("tty",), max_msg_size=64 * 1024, heartbeat=25)
    await ws.prepare(request)

    st = {"login": True, "step": 0, "user": "", "tail": b"", "last": now, "in": 0, "out": 0}
    tracker = LineTracker()
    reason = "error"

    def on_input(data: bytes):
        for line in tracker.feed(data):
            if st["login"]:
                if st["step"] == 0:
                    st["user"] = line[:100]
                    st["step"] = 1
                else:
                    db.event(sid, "login_attempt", {"user": st["user"], "password": line[:100]})
                    st["step"] = 0
            else:
                line = line[:1000]
                db.event(sid, "command", {"cmd": line})
                db.run("UPDATE sessions SET cmd_count=cmd_count+1 WHERE id=?", (sid,))
                for p in extract_paths(line):
                    db.run("INSERT INTO paths VALUES(?,?,?,?)", (time.time(), sid, line.split()[0][:50], p))

    try:
        async with HTTP.ws_connect(f"http://{UPSTREAM}/ws", protocols=("tty",),
                                   max_msg_size=1 << 20, heartbeat=25) as up:

            async def c2s():
                async for m in ws:
                    if m.type in (WSMsgType.TEXT, WSMsgType.BINARY):
                        data = m.data.encode() if m.type == WSMsgType.TEXT else m.data
                        st["last"] = time.time()
                        st["in"] += len(data)
                        if data[:1] == b"0":
                            on_input(data[1:])
                        await forward(up, m)
                    elif m.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
                        break
                return "client_closed"

            async def s2c():
                async for m in up:
                    if m.type in (WSMsgType.TEXT, WSMsgType.BINARY):
                        data = m.data.encode() if m.type == WSMsgType.TEXT else m.data
                        st["out"] += len(data)
                        if st["login"] and data[:1] == b"0":
                            st["tail"] = (st["tail"] + data[1:])[-128:]
                            if b"Last login" in st["tail"]:
                                st["login"] = False
                                db.run("UPDATE sessions SET logged_in=1 WHERE id=?", (sid,))
                                db.event(sid, "login_success", {})
                        await forward(ws, m)
                    elif m.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
                        break
                return "sandbox_closed"

            async def watchdog():
                while True:
                    await asyncio.sleep(5)
                    n = time.time()
                    if n - st["last"] > IDLE_SECONDS:
                        return "idle_timeout"
                    if n - now > MAX_SESSION_SECONDS:
                        return "max_duration"
                    if st["in"] > MAX_BYTES_IN:
                        return "input_limit"

            tasks = [asyncio.create_task(f()) for f in (c2s, s2c, watchdog)]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            try:
                reason = next(iter(done)).result()
            except Exception:
                reason = "error"
    except Exception as e:
        reason = f"upstream_error:{type(e).__name__}"
    finally:
        ACTIVE.pop(sid, None)
        BYIP[ip] -= 1
        if BYIP[ip] <= 0:
            BYIP.pop(ip, None)
        db.run("UPDATE sessions SET ended=?, end_reason=?, bytes_in=?, bytes_out=? WHERE id=?",
               (time.time(), reason, st["in"], st["out"], sid))
        db.event(sid, "disconnect", {"reason": reason, "seconds": round(time.time() - now, 1)})
        if not ws.closed:
            await ws.close()
    return ws


async def ingest(request):
    if not hmac.compare_digest(request.headers.get("X-Ingest-Key", "").encode(), INGEST_KEY.encode()):
        return web.Response(status=403, text="forbidden\n")
    try:
        b = await request.json()
        db.run("INSERT INTO requests(ts,source,ip,method,path,ua) VALUES(?,?,?,?,?,?)",
               (time.time(), "render", t(str(b.get("ip")), 64), t(str(b.get("method")), 16),
                t(str(b.get("path"))), t(str(b.get("ua")))))
    except Exception:
        return web.Response(status=400, text="bad request\n")
    return web.Response(text="ok\n")


async def not_found(request):
    log_http(request)
    return web.Response(status=404, text="404 Not Found\n")


def make_gateway():
    app = web.Application(client_max_size=64 * 1024)
    app.add_routes([
        web.get("/ws", ws_proxy),
        web.post("/ingest/web", ingest),
        web.get("/healthz", lambda r: web.Response(text="ok\n")),
        web.get("/", proxy_http),
        web.get("/token", proxy_http),
        web.route("*", "/{tail:.*}", not_found),
    ])
    return app


# ---------------------------------------------------------------- dashboard
e = html.escape
CSS = ("body{background:#111;color:#ddd;font:13px monospace;margin:16px}"
       "table{border-collapse:collapse;margin:8px 0 24px}td,th{border:1px solid #333;padding:3px 8px;"
       "text-align:left;vertical-align:top;max-width:520px;overflow-wrap:anywhere}th{background:#1c1c1c}"
       "a{color:#8ab4f8}h2{margin:18px 0 4px}.n{color:#888}")


def fmt(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) + "Z" if ts else "-"


def dur(a, b):
    s = int((b or time.time()) - a)
    return f"{s // 3600}h{s % 3600 // 60:02d}m{s % 60:02d}s"


def table(headers, rows):
    h = "".join(f"<th>{e(x)}</th>" for x in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{h}</tr>{body}</table>"


def page(title, body, refresh=False):
    meta = '<meta http-equiv="refresh" content="15">' if refresh else ""
    return web.Response(
        text=f"<!doctype html><meta charset=utf-8>{meta}<title>{e(title)}</title><style>{CSS}</style>{body}",
        content_type="text/html",
        headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
                 "X-Frame-Options": "DENY", "Cache-Control": "no-store"})


@web.middleware
async def auth(request, handler):
    ok = False
    h = request.headers.get("Authorization", "")
    if h.startswith("Basic "):
        try:
            u, _, p = base64.b64decode(h[6:]).decode().partition(":")
            ok = hmac.compare_digest(u.encode(), DASH_USER.encode()) & \
                 hmac.compare_digest(p.encode(), DASH_PASS.encode())
        except Exception:
            ok = False
    if not ok:
        return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="opc9"'})
    return await handler(request)


def sid_link(sid):
    return f'<a href="/session/{e(sid)}">{e(sid)}</a>'


async def dash_index(request):
    n = lambda q: db.one(q)[0]
    total_cmds = n("SELECT COUNT(*) FROM events WHERE kind='command'")
    summary = (f"Sessions: {n('SELECT COUNT(*) FROM sessions')} &middot; active now: "
               f"{n('SELECT COUNT(*) FROM sessions WHERE ended IS NULL')} &middot; commands: {total_cmds} "
               f"&middot; unique IPs: {n('SELECT COUNT(DISTINCT ip) FROM sessions')} "
               f"&middot; web requests: {n('SELECT COUNT(*) FROM requests')}")
    sess = db.all("SELECT id,ip,ua,started,ended,end_reason,cmd_count,logged_in,bytes_in,bytes_out "
                  "FROM sessions ORDER BY started DESC LIMIT 100")
    cmds = db.all("SELECT ts,session_id,data FROM events WHERE kind='command' ORDER BY id DESC LIMIT 100")
    logins = db.all("SELECT ts,session_id,data FROM events WHERE kind='login_attempt' ORDER BY id DESC LIMIT 50")
    paths = db.all("SELECT path,COUNT(*) c FROM paths GROUP BY path ORDER BY c DESC LIMIT 25")
    reqs = db.all("SELECT ts,source,ip,method,path,ua FROM requests ORDER BY id DESC LIMIT 60")
    stats = db.all("SELECT ts,cpu_pct,mem,pids,net_io,block_io FROM stats ORDER BY ts DESC LIMIT 20")
    body = (f"<h1>OPC-9 dashboard</h1><p>{summary}</p>"
            "<p class=n>User-agent strings are client-supplied and are not proof of what a visitor is. "
            "Commands are reconstructed from keystrokes (approximate).</p>"
            "<h2>Sessions</h2>" + table(
                ["session", "ip", "user-agent", "started", "duration", "cmds", "login", "end", "in/out bytes"],
                [(sid_link(r[0]), e(r[1]), e(r[2]), fmt(r[3]), dur(r[3], r[4]), r[6], "yes" if r[7] else "no",
                  e(r[5] or "ACTIVE"), f"{r[8]}/{r[9]}") for r in sess]) +
            "<h2>Recent commands</h2>" + table(
                ["time", "session", "command"],
                [(fmt(r[0]), sid_link(r[1]), e(json.loads(r[2]).get("cmd", ""))) for r in cmds]) +
            "<h2>Login attempts</h2>" + table(
                ["time", "session", "user", "password"],
                [(fmt(r[0]), sid_link(r[1]), e(json.loads(r[2]).get("user", "")),
                  e(json.loads(r[2]).get("password", ""))) for r in logins]) +
            "<h2>Most explored paths</h2>" + table(["path", "count"], [(e(r[0]), r[1]) for r in paths]) +
            "<h2>Web requests (Render site + gateway)</h2>" + table(
                ["time", "source", "ip", "method", "path", "user-agent"],
                [(fmt(r[0]), e(r[1]), e(r[2]), e(r[3]), e(r[4]), e(r[5])) for r in reqs]) +
            "<h2>Sandbox resource usage</h2>" + table(
                ["time", "cpu %", "memory", "pids", "net io", "block io"],
                [(fmt(r[0]), r[1], e(r[2]), r[3], e(r[4]), e(r[5])) for r in stats]))
    return page("OPC-9 dashboard", body, refresh=True)


async def dash_session(request):
    sid = request.match_info["sid"]
    s = db.one("SELECT id,ip,ua,origin,started,ended,end_reason,cmd_count,logged_in FROM sessions WHERE id=?", (sid,))
    if not s:
        return web.Response(status=404, text="not found\n")
    evs = db.all("SELECT ts,kind,data FROM events WHERE session_id=? ORDER BY id", (sid,))
    paths = db.all("SELECT ts,cmd,path FROM paths WHERE session_id=? ORDER BY ts", (sid,))
    body = (f"<p><a href='/'>&larr; back</a></p><h1>Session {e(s[0])}</h1>"
            f"<p>ip {e(s[1])} &middot; ua {e(s[2])} &middot; origin {e(s[3] or '')}<br>"
            f"start {fmt(s[4])} &middot; duration {dur(s[4], s[5])} &middot; end {e(s[6] or 'ACTIVE')} "
            f"&middot; commands {s[7]} &middot; logged in {'yes' if s[8] else 'no'}</p>"
            "<h2>Timeline</h2>" + table(["time", "kind", "data"], [(fmt(r[0]), e(r[1]), e(r[2])) for r in evs]) +
            "<h2>Paths explored</h2>" + table(["time", "command", "path"], [(fmt(r[0]), e(r[1]), e(r[2])) for r in paths]))
    return page(f"Session {sid}", body)


def make_dash():
    app = web.Application(middlewares=[auth])
    app.add_routes([web.get("/", dash_index), web.get("/session/{sid:[0-9a-f]+}", dash_session)])
    return app


async def main():
    global HTTP
    HTTP = ClientSession(timeout=ClientTimeout(total=None, connect=5, sock_connect=5))
    for app, port in ((make_gateway(), 8080), (make_dash(), 8081)):
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
    print("gateway on 127.0.0.1:8080, dashboard on 127.0.0.1:8081", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
