import os
import json
import time
import uuid
import hmac
import hashlib
import sqlite3
import shlex
import posixpath
from datetime import datetime, timezone
from functools import wraps
from flask import (
    Flask, request, jsonify, session, render_template_string,
    g, Response
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-in-render")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=16384,
)

DB_PATH = os.environ.get("DB_PATH", "/tmp/honeypot.db")
DASHBOARD_PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "")
START_TIME = time.time()

# Everything presented as a server, file, credential, GPU, container, or
# cluster below is fictional. No host shell commands are ever executed.

FILESYSTEM = {
    "/": ["bin", "boot", "dev", "etc", "home", "lib", "mnt", "opt",
          "proc", "root", "run", "sys", "tmp", "usr", "var"],
    "/root": [".bashrc", ".profile", ".env", ".ssh", "cluster.conf"],
    "/root/.ssh": ["authorized_keys", "known_hosts"],
    "/etc": ["hostname", "hosts", "passwd", "gpu.conf", "nvidia"],
    "/etc/nvidia": ["driver.conf", "cuda.conf"],
    "/home": ["admin", "ubuntu"],
    "/home/admin": ["projects", "logs", "README.txt"],
    "/home/admin/projects": ["gpu-monitor", "cluster-manager"],
    "/home/admin/logs": ["system.log", "gpu.log"],
    "/opt": ["nvidia", "cuda", "cluster", "docker"],
    "/opt/nvidia": ["drivers", "monitoring"],
    "/opt/cluster": ["nodes.json", "config.yaml", "scheduler.conf", "workers"],
    "/opt/cluster/workers": ["node01.json", "node02.json"],
    "/opt/docker": ["containers", "images"],
    "/tmp": ["gpu_scan.log", "session.tmp"],
    "/var": ["log", "cache", "lib"],
    "/var/log": ["syslog", "auth.log", "gpu-manager.log"],
}

FAKE_FILES = {
    "/etc/hostname": "b200-compute-node-01",
    "/etc/hosts": "127.0.0.1 localhost\n10.0.0.21 b200-compute-node-01",
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "admin:x:1000:1000:Admin:/home/admin:/bin/bash"
    ),
    "/root/cluster.conf": (
        "CLUSTER=BLACKWELL-PROD\nNODES=8\nGPU_TYPE=NVIDIA-B200\n"
        "STATUS=ONLINE\nSCHEDULER=SLURM"
    ),
    "/root/.env": (
        "# SIMULATED DECOY CONFIGURATION - NOT REAL CREDENTIALS\n"
        "NVIDIA_API_KEY=FAKE_NOT_A_VALID_KEY\n"
        "CLUSTER_TOKEN=DECOY_ONLY_DO_NOT_USE\n"
        "DATABASE_URL=postgresql://demo:fake-password@db.invalid/demo\n"
    ),
    "/root/.ssh/authorized_keys": "# Simulated file; no SSH access is provided.",
    "/home/admin/README.txt": (
        "BLACKWELL COMPUTE INFRASTRUCTURE\n"
        "Fictional demonstration environment.\nVersion 4.2.1"
    ),
    "/opt/cluster/nodes.json": json.dumps({
        "cluster": "BLACKWELL-PROD", "nodes": 8,
        "gpu": "NVIDIA B200", "status": "operational"
    }, indent=2),
    "/opt/cluster/config.yaml": (
        "cluster: blackwell-prod\nscheduler: slurm\nnodes: 8\n"
        "gpu: NVIDIA B200\nenvironment: simulated"
    ),
    "/opt/cluster/scheduler.conf": "MAX_JOBS=128\nGPU_ALLOCATION=AUTOMATIC\nQUEUE=production",
    "/opt/cluster/workers/node01.json": '{"node":"worker-01","gpu":"NVIDIA B200","status":"online"}',
    "/opt/cluster/workers/node02.json": '{"node":"worker-02","gpu":"NVIDIA B200","status":"online"}',
    "/tmp/gpu_scan.log": "[INFO] GPU scan started\n[INFO] Simulated B200 detected\n[INFO] Scan completed",
    "/var/log/gpu-manager.log": "[INFO] Simulated GPU manager initialized\n[INFO] Monitoring active",
    "/etc/gpu.conf": "GPU_COUNT=8\nGPU_VENDOR=NVIDIA\nGPU_MODEL=B200\nCUDA_VERSION=13.0",
    "/etc/nvidia/driver.conf": "DRIVER_VERSION=580.12\nPERSISTENCE_MODE=ENABLED",
    "/root/.bashrc": "export CUDA_VERSION=13.0\nexport CLUSTER=BLACKWELL-PROD",
}

COMMAND_OUTPUTS = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "hostname": "b200-compute-node-01",
    "uname": "Linux b200-compute-node-01 6.8.0-generic x86_64 GNU/Linux",
    "uptime": "up 47 days, 13 hours, 22 minutes",
    "lscpu": "Architecture: x86_64\nCPU(s): 128\nModel: AMD EPYC",
    "free": "Mem: 512000 total 128000 used 384000 free",
    "df": "Filesystem      Size  Used Avail Use%\n/dev/nvme0n1    4.0T  1.2T  2.8T  30%",
    "ip": "eth0: 10.0.0.21\nlo: 127.0.0.1",
    "ps": "PID USER COMMAND\n1 root systemd\n412 root gpu-manager\n891 root cluster-agent\n1204 admin python3",
    "nvidia-smi": (
        "+-----------------------------------------------------------------------------+\n"
        "| NVIDIA-SMI 580.12  Driver Version: 580.12  CUDA Version: 13.0              |\n"
        "| GPU  Name         Memory-Usage             GPU-Util                         |\n"
        "| 0    NVIDIA B200  1024MiB / 180000MiB      12%                             |\n"
        "| 1    NVIDIA B200   512MiB / 180000MiB       8%                             |\n"
        "+-----------------------------------------------------------------------------+"
    ),
}

HELP = """BLACKWELL COMPUTE - SIMULATED COMMANDS
System: help, whoami, id, hostname, uname, uptime, date, pwd, ls, cd, cat, find, env, history, clear
Hardware: nvidia-smi, lscpu, free, df, top, ps
Containers: docker ps, docker images, docker info
Cluster: kubectl get nodes, kubectl get pods, kubectl get services
All commands are simulated; no host commands are executed.
"""

def db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            visitor_id TEXT NOT NULL,
            ip_hash TEXT,
            category TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            user_agent TEXT,
            command TEXT,
            duration_ms REAL
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_time ON events(created_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_visitor ON events(visitor_id)")
    conn.commit()
    conn.close()

def classify_visitor(ua):
    value = (ua or "").lower()
    ai_tokens = (
        "gptbot", "oai-searchbot", "chatgpt-user", "claudebot",
        "anthropic-ai", "perplexitybot", "google-extended"
    )
    scanner_tokens = (
        "shodan", "censys", "zgrab", "nuclei", "masscan",
        "nessus", "nikto", "whatweb", "acunetix", "openvas"
    )
    search_tokens = ("googlebot", "bingbot", "duckduckbot", "baiduspider", "yandexbot")
    if any(token in value for token in ai_tokens):
        return "AI crawler"
    if any(token in value for token in scanner_tokens):
        return "Security scanner"
    if any(token in value for token in search_tokens):
        return "Search crawler"
    if not ua:
        return "Unknown"
    if any(token in value for token in ("mozilla", "chrome", "safari", "firefox")):
        return "Browser"
    return "Other bot/client"

def get_visitor_id():
    if "visitor_id" not in session:
        session["visitor_id"] = uuid.uuid4().hex[:12]
        session["started_at"] = time.time()
        session["history"] = []
        session["cwd"] = "/root"
    return session["visitor_id"]

def anonymized_ip():
    # Render commonly supplies the original client address in X-Forwarded-For.
    # Store only a keyed hash, not the raw address. Configure IP_HASH_SALT in Render.
    forwarded = request.headers.get("X-Forwarded-For", "")
    candidate = forwarded.split(",")[0].strip() if forwarded else (request.remote_addr or "")
    salt = os.environ.get("IP_HASH_SALT", app.secret_key)
    return hmac.new(salt.encode(), candidate.encode(), hashlib.sha256).hexdigest()[:16] if candidate else ""

@app.before_request
def begin_request():
    g.request_started = time.time()
    get_visitor_id()

@app.after_request
def record_request(response):
    try:
        elapsed = (time.time() - getattr(g, "request_started", time.time())) * 1000
        command = getattr(g, "submitted_command", None)
        db().execute(
            """INSERT INTO events
            (created_at, visitor_id, ip_hash, category, method, path, user_agent, command, duration_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                datetime.now(timezone.utc).isoformat(),
                get_visitor_id(),
                anonymized_ip(),
                classify_visitor(request.headers.get("User-Agent", "")),
                request.method,
                request.path[:300],
                request.headers.get("User-Agent", "")[:500],
                command[:300] if command else None,
                round(elapsed, 2),
            )
        )
        db().commit()
    except Exception:
        app.logger.exception("Could not record request event")
    return response

def normalize_path(path):
    if not path.startswith("/"):
        path = posixpath.join(session.get("cwd", "/root"), path)
    return posixpath.normpath(path)

def execute_command(command):
    command = command.strip()
    if not command:
        return ""
    try:
        parts = shlex.split(command)
    except ValueError:
        return "bash: syntax error"
    if not parts:
        return ""

    cmd, args = parts[0], parts[1:]
    history = session.get("history", [])
    history.append(command)
    session["history"] = history[-60:]

    if cmd == "help":
        return HELP
    if cmd == "pwd":
        return session.get("cwd", "/root")
    if cmd == "ls":
        path = next((a for a in args if not a.startswith("-")), session.get("cwd", "/root"))
        path = normalize_path(path)
        return "\n".join(FILESYSTEM[path]) if path in FILESYSTEM else f"ls: cannot access '{path}'"
    if cmd == "cd":
        path = args[0] if args else "/root"
        if path == "..":
            path = posixpath.dirname(session.get("cwd", "/root")) or "/"
        path = normalize_path(path)
        if path in FILESYSTEM:
            session["cwd"] = path
            return ""
        return f"bash: cd: {path}: No such directory"
    if cmd == "cat":
        if not args:
            return "cat: missing filename"
        path = normalize_path(args[0])
        return FAKE_FILES.get(path, f"cat: {args[0]}: No such file")
    if cmd == "find":
        return "\n".join(sorted(set(list(FAKE_FILES) + list(FILESYSTEM))))
    if cmd == "history":
        return "\n".join(f"{i+1}  {item}" for i, item in enumerate(session.get("history", [])))
    if cmd == "env":
        return "USER=root\nHOME=/root\nCUDA_VERSION=13.0\nGPU_COUNT=8\nCLUSTER=BLACKWELL-PROD"
    if cmd == "clear":
        return "__CLEAR__"
    if cmd == "date":
        return datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y")
    if cmd == "nvidia-smi":
        return COMMAND_OUTPUTS["nvidia-smi"]
    if cmd in COMMAND_OUTPUTS:
        return COMMAND_OUTPUTS[cmd]
    if cmd == "top":
        return "Simulated monitor\nCPU: 14%\nMemory: 128000 / 512000 MB\nGPU manager: running"
    if cmd == "docker":
        sub = args[0] if args else ""
        if sub == "ps":
            return "CONTAINER ID   IMAGE           STATUS\n a81f92c        gpu-manager     Up 12 days\n b29e11d        cluster-agent   Up 12 days\n c37a82f        cuda-worker     Up 5 days"
        if sub == "images":
            return "REPOSITORY       TAG       IMAGE ID\ngpu-manager      latest    a82f91c\ncuda-worker      13.0      b73f20d"
        if sub == "info":
            return "Containers: 3\nRunning: 3\nImages: 2\nStorage Driver: overlay2\nServer Version: 27.1.0"
        return "docker: simulated command unavailable"
    if cmd == "kubectl":
        if len(args) >= 2 and args[0] == "get":
            resources = {
                "nodes": "NAME       STATUS   ROLES\nmaster-01  Ready    control-plane\nworker-01  Ready    worker\nworker-02  Ready    worker",
                "pods": "NAME             READY   STATUS\ngpu-manager      1/1     Running\ncluster-agent    1/1     Running\ncuda-worker-01   1/1     Running",
                "services": "NAME          TYPE        PORT\ngpu-api       ClusterIP   8080\nmonitoring    ClusterIP   9090",
            }
            return resources.get(args[1], "No simulated resources found")
        return "Usage: kubectl get [nodes|pods|services]"
    if cmd == "systemctl":
        service = args[-1] if args else "unknown"
        return f"● {service}.service\n   Loaded: loaded\n   Active: active (running)\n   Status: simulated"
    return f"bash: {cmd}: command not found"

PAGE = r"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blackwell Compute Infrastructure</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#080d16;color:#d7e1ed;font-family:Arial,sans-serif}
header{background:#101a29;border-bottom:1px solid #26374d;padding:18px 25px;display:flex;justify-content:space-between}
.logo,.green{color:#54e6a2}main{padding:25px;max-width:1250px;margin:auto}h1{font-size:25px}
.muted{color:#8295aa}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:15px;margin:25px 0}
.card{background:#111d2d;border:1px solid #26374d;border-radius:8px;padding:18px}.card h2{color:#54e6a2}
.terminal{background:#03070c;border:1px solid #29394d;border-radius:8px;overflow:hidden;margin-top:25px}
.terminal-header{background:#172336;padding:13px 18px;color:#a9bed2;font-size:13px}
#output{height:390px;overflow:auto;padding:18px;font:14px/1.6 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.input-row{display:flex;border-top:1px solid #253449;padding:12px}.prompt{color:#54e6a2;font-family:monospace;padding:9px 8px;white-space:nowrap}
input{background:transparent;border:0;outline:0;color:white;font:14px Consolas;flex:1;min-width:0}
button{background:#164d3c;color:white;border:0;padding:9px 16px;border-radius:5px;cursor:pointer}
footer{text-align:center;padding:30px;color:#60748b;font-size:12px}
</style></head><body>
<header><div class="logo">BLACKWELL COMPUTE</div><div class="green">● SYSTEM ONLINE</div></header>
<main><h1>NVIDIA GPU COMPUTE CLUSTER</h1><p class="muted">Blackwell infrastructure management interface · Node b200-compute-node-01</p>
<div class="cards">
<div class="card"><small>GPU MODEL</small><h2>NVIDIA B200</h2><span class="muted">Simulated hardware</span></div>
<div class="card"><small>CLUSTER NODES</small><h2>08 ONLINE</h2><span class="muted">Demo environment</span></div>
<div class="card"><small>CUDA VERSION</small><h2>13.0</h2><span class="muted">Simulated environment</span></div>
<div class="card"><small>SERVER STATUS</small><h2>OPERATIONAL</h2><span class="muted">Simulation</span></div></div>
<h2>Server Terminal</h2><p class="muted">Type help to see simulated commands.</p>
<div class="terminal"><div class="terminal-header">root@b200-compute-node-01 — bash (simulation)</div>
<div id="output"></div><div class="input-row"><span class="prompt" id="prompt">root@b200:~#</span>
<input id="command" autocomplete="off" spellcheck="false" placeholder="Enter command..."><button onclick="runCommand()">RUN</button></div></div>
</main><footer>SIMULATED ENVIRONMENT · NO REAL GPU OR SHELL ACCESS</footer>
<script>
const output=document.getElementById("output"),input=document.getElementById("command"),prompt=document.getElementById("prompt");
let history=[],hi=0;
function print(t,c="#d7e1ed"){const e=document.createElement("div");e.style.color=c;e.textContent=t;output.appendChild(e);output.scrollTop=output.scrollHeight}
function updatePrompt(cwd){prompt.textContent="root@b200:"+(cwd==="/root"?"~":cwd.replace("/root","~"))+"#"}
async function runCommand(){const cmd=input.value.trim();if(!cmd)return;print(prompt.textContent+" "+cmd,"#54e6a2");history.push(cmd);hi=history.length;input.value="";
try{const r=await fetch("/api/v1/terminal",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({cmd})});const d=await r.json();if(d.output==="__CLEAR__")output.textContent="";else if(d.output)print(d.output);if(d.cwd)updatePrompt(d.cwd)}
catch(e){print("Connection error: terminal unavailable","#ff6666")}}
input.addEventListener("keydown",e=>{if(e.key==="Enter")runCommand();if(e.key==="ArrowUp"&&hi>0){hi--;input.value=history[hi]}if(e.key==="ArrowDown"){if(hi<history.length-1){hi++;input.value=history[hi]}else{hi=history.length;input.value=""}}});
print("BLACKWELL COMPUTE CLUSTER");print("Simulated Linux environment initialized.");print("GPU: NVIDIA B200 (fictional)");print("Type 'help' for available commands.");print("");input.focus();
</script></body></html>"""

def require_dashboard_auth(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not DASHBOARD_PASSWORD:
            return "Dashboard disabled: set DASHBOARD_PASSWORD in Render environment variables.", 503
        auth = request.authorization
        if not auth or not hmac.compare_digest(auth.password or "", DASHBOARD_PASSWORD):
            return Response(
                "Dashboard login required",
                401,
                {"WWW-Authenticate": 'Basic realm="Honeypot Dashboard"'}
            )
        return fn(*args, **kwargs)
    return wrapped

@app.route("/")
@app.route("/terminal")
def home():
    return render_template_string(PAGE)

@app.route("/api/v1/terminal", methods=["GET", "POST"])
def terminal_api():
    if request.method == "GET":
        return jsonify({"status": "online", "hostname": "b200-compute-node-01",
                        "gpu": "NVIDIA B200 (simulated)", "terminal": "ready",
                        "cwd": session.get("cwd", "/root")})
    data = request.get_json(silent=True) or request.form
    command = data.get("cmd", "")
    if not isinstance(command, str):
        return jsonify({"error": "Invalid command"}), 400
    command = command[:300]
    g.submitted_command = command
    result = execute_command(command)
    return jsonify({"status": "ok", "hostname": "b200-compute-node-01",
                    "cwd": session.get("cwd", "/root"), "command": command,
                    "output": result, "prompt": f"root@b200:{session.get('cwd', '/root')}#"})

@app.route("/api/v1/cluster/exec", methods=["GET", "POST"])
@app.route("/api/v1/status", methods=["GET", "POST"])
def fake_api():
    if request.method == "GET":
        return jsonify({"status": "ok", "gpu": "NVIDIA B200 (simulated)",
                        "auth": "simulated", "cluster": "BLACKWELL-PROD"})
    data = request.get_json(silent=True) or request.form
    command = data.get("cmd", request.args.get("cmd", "status"))
    if not isinstance(command, str):
        return jsonify({"error": "Invalid command"}), 400
    command = command[:300]
    g.submitted_command = command
    result = "GPU cluster operational (simulated)" if command == "status" else execute_command(command)
    return jsonify({"status": "ok", "gpu": "NVIDIA B200 (simulated)",
                    "auth": "simulated", "executed": command, "output": result})

# Discovery endpoints: accurately identify this as a research/demo honeypot.
@app.route("/robots.txt")
def robots():
    return Response(
        "User-agent: *\nAllow: /\nSitemap: https://" + request.host + "/sitemap.xml\n",
        mimetype="text/plain"
    )

@app.route("/sitemap.xml")
def sitemap():
    urls = ["/", "/terminal", "/api/v1/status", "/api/v1/cluster/exec",
            "/openapi.json", "/.well-known/security.txt"]
    body = '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    body += "".join(f"<url><loc>https://{request.host}{p}</loc></url>" for p in urls)
    body += "</urlset>"
    return Response(body, mimetype="application/xml")

@app.route("/.well-known/security.txt")
def security_txt():
    return Response(
        "Contact: mailto:security@example.invalid\n"
        "Policy: https://" + request.host + "/\n"
        "Acknowledgments: https://" + request.host + "/\n"
        "Expires: 2027-12-31T23:59:59Z\n",
        mimetype="text/plain"
    )

@app.route("/openapi.json")
@app.route("/swagger.json")
def api_docs():
    return jsonify({
        "openapi": "3.0.3",
        "info": {"title": "Blackwell Compute API", "version": "1.0.0",
                 "description": "Fictional API for a security research honeypot."},
        "servers": [{"url": "/"}],
        "paths": {
            "/api/v1/status": {"get": {"summary": "Get simulated cluster status"}},
            "/api/v1/cluster/exec": {"post": {"summary": "Submit a simulated command"}},
            "/api/v1/terminal": {"get": {"summary": "Terminal status"},
                                 "post": {"summary": "Run a simulated terminal command"}}
        }
    })

@app.route("/.env")
def decoy_env():
    # Deliberately fake values; never expose real secrets or environment variables.
    return Response(FAKE_FILES["/root/.env"], mimetype="text/plain")

@app.route("/health")
def health():
    return jsonify({"status": "healthy", "service": "blackwell-demo",
                    "uptime_seconds": round(time.time() - START_TIME)})

@app.route("/dashboard")
@require_dashboard_auth
def dashboard():
    rows = db().execute(
        "SELECT * FROM events ORDER BY id DESC LIMIT 200"
    ).fetchall()
    totals = db().execute("""
        SELECT COUNT(*) AS requests,
               COUNT(DISTINCT visitor_id) AS visitors,
               SUM(CASE WHEN category='AI crawler' THEN 1 ELSE 0 END) AS ai,
               SUM(CASE WHEN category='Security scanner' THEN 1 ELSE 0 END) AS scanners,
               SUM(CASE WHEN command IS NOT NULL THEN 1 ELSE 0 END) AS commands
        FROM events
    """).fetchone()
    sessions = db().execute("""
        SELECT visitor_id, MIN(created_at) AS first_seen,
               MAX(created_at) AS last_seen, COUNT(*) AS requests,
               SUM(CASE WHEN command IS NOT NULL THEN 1 ELSE 0 END) AS commands,
               ROUND((julianday(MAX(created_at))-julianday(MIN(created_at)))*86400, 1) AS duration_seconds,
               GROUP_CONCAT(DISTINCT path) AS paths,
               GROUP_CONCAT(command, ' | ') AS command_list,
               GROUP_CONCAT(CASE WHEN command LIKE 'cat %' OR command LIKE 'ls %'
                    OR command LIKE 'cd %' OR command LIKE 'find %'
                    THEN command END, ' | ') AS explored,
               GROUP_CONCAT(DISTINCT category) AS categories
        FROM events GROUP BY visitor_id ORDER BY MAX(id) DESC LIMIT 50
    """).fetchall()
    return render_template_string(DASHBOARD, rows=rows, totals=totals, sessions=sessions)

DASHBOARD = r"""<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="20">
<title>Honeypot Activity</title><style>
body{background:#0b1220;color:#e5edf7;font:14px Arial;margin:25px}
h1,h2{color:#65e6aa}.stats{display:flex;gap:12px;flex-wrap:wrap}
.card{background:#172338;padding:16px;border:1px solid #30425b;border-radius:8px;min-width:140px}
.big{font-size:25px;color:#65e6aa;margin-top:8px}
table{width:100%;border-collapse:collapse;margin:15px 0 30px;background:#111c2d}
th,td{text-align:left;padding:9px;border-bottom:1px solid #2b3b50;vertical-align:top;overflow-wrap:anywhere}
th{color:#65e6aa}small{color:#9eb0c5}.tag{color:#65e6aa}
</style></head><body>
<h1>HONEYPOT ACTIVITY DASHBOARD</h1><small>Auto-refreshes every 20 seconds · IP addresses are stored as salted hashes</small>
<div class="stats">
<div class="card">Requests<div class="big">{{ totals.requests or 0 }}</div></div>
<div class="card">Visitor sessions<div class="big">{{ totals.visitors or 0 }}</div></div>
<div class="card">AI crawler requests<div class="big">{{ totals.ai or 0 }}</div></div>
<div class="card">Scanner requests<div class="big">{{ totals.scanners or 0 }}</div></div>
<div class="card">Commands submitted<div class="big">{{ totals.commands or 0 }}</div></div>
</div>
<h2>Visitor sessions</h2>
<table><tr><th>Visitor ID</th><th>Category</th><th>First seen (UTC)</th><th>Last seen (UTC)</th><th>Duration</th><th>Requests</th><th>Commands</th><th>Files/directories explored</th><th>Commands attempted</th></tr>
{% for s in sessions %}<tr><td>{{s.visitor_id}}</td><td>{{s.categories}}</td><td>{{s.first_seen}}</td><td>{{s.last_seen}}</td><td>{{s.duration_seconds or 0}} sec</td><td>{{s.requests}}</td><td>{{s.commands}}</td><td>{{s.explored or ""}}</td><td>{{s.command_list or ""}}</td></tr>{% endfor %}
</table>
<h2>Recent requests and commands</h2>
<table><tr><th>Time (UTC)</th><th>Visitor</th><th>Category</th><th>Method</th><th>Path</th><th>Command</th><th>Duration</th><th>IP hash</th><th>User agent</th></tr>
{% for r in rows %}<tr><td>{{r.created_at}}</td><td>{{r.visitor_id}}</td><td>{{r.category}}</td><td>{{r.method}}</td><td>{{r.path}}</td><td>{{r.command or ""}}</td><td>{{r.duration_ms}} ms</td><td>{{r.ip_hash}}</td><td>{{r.user_agent}}</td></tr>{% endfor %}
</table></body></html>"""

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
