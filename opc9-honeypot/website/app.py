"""OPC-9 public website (runs on Render). Plain terminal page + fictional docs.
Every request is forwarded (best effort) to the gateway on the VM for logging."""
import os
import queue
import threading

import requests
from flask import Flask, Response, jsonify, render_template, request

app = Flask(__name__)

TERMINAL_URL = os.environ.get("TERMINAL_URL", "")
INGEST_URL = os.environ.get("GATEWAY_INGEST_URL", "")
INGEST_KEY = os.environ.get("INGEST_KEY", "")
SITE_URL = os.environ.get("SITE_URL", "https://example.invalid").rstrip("/")

_q: "queue.Queue[dict]" = queue.Queue(maxsize=1000)


def _worker():
    while True:
        payload = _q.get()
        try:
            requests.post(INGEST_URL, json=payload, headers={"X-Ingest-Key": INGEST_KEY}, timeout=3)
        except Exception:
            pass  # logging must never break the site


if INGEST_URL and INGEST_KEY:
    threading.Thread(target=_worker, daemon=True).start()


@app.before_request
def _log_request():
    if request.path == "/healthz" or not (INGEST_URL and INGEST_KEY):
        return
    ip = (request.headers.get("CF-Connecting-IP")
          or request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
          or request.remote_addr or "")
    try:
        _q.put_nowait({"ip": ip, "method": request.method,
                       "path": request.full_path.rstrip("?"),
                       "ua": request.headers.get("User-Agent", "")})
    except queue.Full:
        pass  # drop under flood


@app.after_request
def _headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


PAGES = {
    "about": ("About OPC-9", """
<p>OPC-9 Compute Systems is a <b>fictional</b> company. It does not exist, is not affiliated with any real
organization, and sells nothing.</p>
<p>This site is a public research honeypot: a disposable, shared Linux sandbox used to observe automated
scanners and bots. All activity in the sandbox is logged. Do not enter personal information or real credentials.</p>"""),
    "docs": ("Documentation", """
<p>OPC-9 Node is a fictional remote shell service. The demo node is reachable from the home page.</p>
<ul>
<li>Demo login: <code>root</code> / <code>123456789</code> (public, sandbox only).</li>
<li>The sandbox is shared, reset on a schedule, and has no outbound network access.</li>
<li>Other visitors can see and terminate your processes, and read files you create.</li>
<li>Sessions end after inactivity. Connections and commands are logged.</li>
</ul>
<p>See also the <a href="/api">API reference</a>.</p>"""),
    "api": ("API reference (fictional)", """
<p>The OPC-9 Node status API is a read-only JSON endpoint describing this demo service.</p>
<pre>GET /api/v1/status
200 OK
{"service":"opc9-node","version":"0.1.0","sandbox":"shared","login":"public-demo"}</pre>
<p>There are no write endpoints and no API keys. Shell access is only via the web terminal on the home page.</p>"""),
}


@app.route("/")
def home():
    return render_template("terminal.html", terminal_url=TERMINAL_URL)


@app.route("/<page>")
def page(page):
    if page not in PAGES:
        return Response("404 Not Found\n", status=404, mimetype="text/plain")
    title, body = PAGES[page]
    return render_template("page.html", title=title, body=body)


@app.route("/api/v1/status")
def status():
    return jsonify(service="opc9-node", version="0.1.0", sandbox="shared", login="public-demo",
                   notice="OPC-9 Compute Systems is fictional; this is a research honeypot.")


@app.route("/robots.txt")
def robots():
    return Response(f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}/sitemap.xml\n", mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap():
    urls = ["/", "/about", "/docs", "/api"]
    body = "".join(f"<url><loc>{SITE_URL}{u}</loc></url>" for u in urls)
    return Response('<?xml version="1.0" encoding="UTF-8"?>'
                    f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{body}</urlset>',
                    mimetype="application/xml")


@app.route("/healthz")
def healthz():
    return "ok"


@app.errorhandler(404)
def nf(_):
    return Response("404 Not Found\n", status=404, mimetype="text/plain")
