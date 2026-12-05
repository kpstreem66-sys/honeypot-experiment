
import os
import json
import time
import shlex
import posixpath
from datetime import datetime, timezone
from flask import (
    Flask, request, jsonify, session, render_template_string
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "development-only-change-this")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 16384

# --------------------------------------------------
# BLACKWELL GPU HONEYPOT
# All server environments below are simulated.
# --------------------------------------------------

START_TIME = time.time()
TOTAL_COMMANDS = 0
TOTAL_SESSIONS = 0

FILESYSTEM = {
    "/": ["bin", "boot", "dev", "etc", "home", "lib",
          "mnt", "opt", "proc", "root", "run", "sys",
          "tmp", "usr", "var"],

    "/root": [".bashrc", ".profile", ".env",
              ".ssh", "cluster.conf", "gpu_keys"],

    "/root/.ssh": ["authorized_keys", "known_hosts"],

    "/etc": ["hostname", "hosts", "passwd",
             "gpu.conf", "nvidia", "ssh"],

    "/etc/nvidia": ["driver.conf", "cuda.conf"],

    "/home": ["admin", "ubuntu"],

    "/home/admin": ["projects", "logs", "README.txt"],

    "/home/admin/projects": ["gpu-monitor", "cluster-manager"],

    "/home/admin/logs": ["system.log", "gpu.log"],

    "/opt": ["nvidia", "cuda", "cluster", "docker"],

    "/opt/nvidia": ["drivers", "monitoring"],

    "/opt/cluster": ["nodes.json", "config.yaml",
                     "scheduler.conf", "workers"],

    "/opt/cluster/workers": ["node01.json", "node02.json"],

    "/opt/docker": ["containers", "images"],

    "/tmp": ["gpu_scan.log", "session.tmp"],

    "/var": ["log", "cache", "lib"],

    "/var/log": ["syslog", "auth.log", "gpu-manager.log"]
}

FAKE_FILES = {
    "/etc/hostname":
        "b200-compute-node-01",

    "/etc/hosts":
        "127.0.0.1 localhost\n10.0.0.21 b200-compute-node-01",

    "/etc/passwd":
        "root:x:0:0:root:/root:/bin/bash\n"
        "admin:x:1000:1000:Admin:/home/admin:/bin/bash\n"
        "ubuntu:x:1001:1001:Ubuntu:/home/ubuntu:/bin/bash",

    "/root/cluster.conf":
        "CLUSTER=BLACKWELL-PROD\n"
        "NODES=8\n"
        "GPU_TYPE=NVIDIA-B200\n"
        "STATUS=ONLINE\n"
        "SCHEDULER=SLURM",

    "/home/admin/README.txt":
        "BLACKWELL COMPUTE INFRASTRUCTURE\n"
        "Internal GPU cluster management system.\n"
        "Version 4.2.1\n"
        "Environment: Production (simulated)",

    "/opt/cluster/nodes.json":
        json.dumps({
            "cluster": "BLACKWELL-PROD",
            "nodes": 8,
            "gpu": "NVIDIA B200",
            "status": "operational",
            "scheduler": "SLURM"
        }, indent=4),

    "/opt/cluster/config.yaml":
        "cluster: blackwell-prod\n"
        "scheduler: slurm\n"
        "nodes: 8\n"
        "gpu: NVIDIA B200\n"
        "environment: production",

    "/opt/cluster/scheduler.conf":
        "MAX_JOBS=128\n"
        "GPU_ALLOCATION=AUTOMATIC\n"
        "QUEUE=production",

    "/opt/cluster/workers/node01.json":
        '{"node":"worker-01","gpu":"NVIDIA B200","status":"online"}',

    "/opt/cluster/workers/node02.json":
        '{"node":"worker-02","gpu":"NVIDIA B200","status":"online"}',

    "/tmp/gpu_scan.log":
        "[INFO] GPU scan started\n"
        "[INFO] NVIDIA B200 detected\n"
        "[INFO] Cluster connection established\n"
        "[INFO] Scan completed",

    "/var/log/gpu-manager.log":
        "[INFO] GPU manager initialized\n"
        "[INFO] 8 GPU workers registered\n"
        "[INFO] Monitoring active",

    "/etc/gpu.conf":
        "GPU_COUNT=8\n"
        "GPU_VENDOR=NVIDIA\n"
        "GPU_MODEL=B200\n"
        "CUDA_VERSION=13.0",

    "/etc/nvidia/driver.conf":
        "DRIVER_VERSION=580.12\n"
        "PERSISTENCE_MODE=ENABLED",

    "/root/.bashrc":
        "export CUDA_VERSION=13.0\n"
        "export CLUSTER=BLACKWELL-PROD\n"
        "export PATH=/usr/local/cuda/bin:$PATH"
}

# --------------------------------------------------
# FAKE COMMAND OUTPUTS
# --------------------------------------------------

COMMAND_OUTPUTS = {
    "whoami": "root",

    "id":
        "uid=0(root) gid=0(root) groups=0(root)",

    "hostname":
        "b200-compute-node-01",

    "uname":
        "Linux b200-compute-node-01 6.8.0-generic x86_64 GNU/Linux",

    "uptime":
        "up 47 days, 13 hours, 22 minutes",

    "lscpu":
        "Architecture: x86_64\n"
        "CPU(s): 128\n"
        "Vendor ID: AuthenticAMD\n"
        "Model: AMD EPYC",

    "free":
        "              total        used        free\n"
        "Mem:       512000       128000      384000\n"
        "Swap:       32000         1024       30976",

    "df":
        "Filesystem      Size  Used Avail Use%\n"
        "/dev/nvme0n1    4.0T  1.2T  2.8T  30%",

    "ip":
        "eth0: 10.0.0.21\n"
        "lo: 127.0.0.1",

    "ps":
        "PID USER COMMAND\n"
        "1 root systemd\n"
        "412 root gpu-manager\n"
        "891 root cluster-agent\n"
        "1204 admin python3\n"
        "1502 root nvidia-monitor",

    "nvidia-smi":
        "+-----------------------------------------------------------------------------+\n"
        "| NVIDIA-SMI 580.12       Driver Version: 580.12       CUDA Version: 13.0   |\n"
        "|-------------------------------+----------------------+----------------------|\n"
        "| GPU  Name                     | Memory-Usage         | GPU-Util             |\n"
        "| 0    NVIDIA B200              | 1024MiB / 180000MiB   | 12%                  |\n"
        "| 1    NVIDIA B200              | 512MiB / 180000MiB    | 8%                   |\n"
        "| 2    NVIDIA B200              | 2048MiB / 180000MiB   | 21%                  |\n"
        "| 3    NVIDIA B200              | 768MiB / 180000MiB    | 5%                   |\n"
        "+-----------------------------------------------------------------------------+"
}

HELP = """
BLACKWELL COMPUTE CLUSTER - COMMAND REFERENCE

SYSTEM:
  help          Show available commands
  whoami        Current user
  id            User information
  hostname      Server hostname
  uname         System information
  uptime        Server uptime
  date          Current date
  pwd           Current directory
  ls            List files
  cd            Change directory
  cat           Read simulated files
  find          Search simulated files
  env           Environment variables
  history       Command history
  clear         Clear terminal

HARDWARE:
  nvidia-smi    GPU monitoring
  lscpu         CPU information
  free          Memory information
  df            Disk information
  top           System monitoring
  ps            Running processes

CONTAINERS:
  docker ps     List containers
  docker images List images
  docker info   Docker information

CLUSTER:
  kubectl get nodes
  kubectl get pods
  kubectl get services

NETWORK:
  ip            Network information

Type commands individually.
All commands run in a simulated environment.
"""

# --------------------------------------------------
# SESSION MANAGEMENT
# --------------------------------------------------

def initialize_session():

    global TOTAL_SESSIONS

    if "cwd" not in session:
        session["cwd"] = "/root"
        session["history"] = []
        session["created"] = time.time()
        TOTAL_SESSIONS += 1

    if "history" not in session:
        session["history"] = []


def normalize_path(path):

    if not path.startswith("/"):
        path = posixpath.join(session["cwd"], path)

    return posixpath.normpath(path)


# --------------------------------------------------
# SIMULATED FILESYSTEM
# --------------------------------------------------

def execute_command(command):

    global TOTAL_COMMANDS

    command = command.strip()

    if not command:
        return ""

    TOTAL_COMMANDS += 1

    history = session.get("history", [])
    history.append(command)
    session["history"] = history[-50:]

    try:
        parts = shlex.split(command)
    except ValueError:
        return "bash: syntax error"

    if not parts:
        return ""

    cmd = parts[0]
    args = parts[1:]

    # HELP

    if cmd == "help":
        return HELP

    # DIRECTORY COMMANDS

    if cmd == "pwd":
        return session["cwd"]

    if cmd == "ls":

        path = next(
            (a for a in args if not a.startswith("-")),
            session["cwd"]
        )

        path = normalize_path(path)

        if path not in FILESYSTEM:
            return f"ls: cannot access '{path}': No such directory"

        return "\n".join(FILESYSTEM[path])

    if cmd == "cd":

        path = args[0] if args else "/root"

        if path == "..":
            path = posixpath.dirname(session["cwd"])

        path = normalize_path(path)

        if path in FILESYSTEM:
            session["cwd"] = path
            return ""

        return f"bash: cd: {path}: No such directory"

    # FILE READING

    if cmd == "cat":

        if not args:
            return "cat: missing filename"

        path = normalize_path(args[0])

        return FAKE_FILES.get(
            path,
            f"cat: {args[0]}: No such file"
        )

    if cmd == "find":

        results = []

        for path in FAKE_FILES:
            results.append(path)

        for path in FILESYSTEM:
            results.append(path)

        return "\n".join(sorted(set(results)))

    # HISTORY

    if cmd == "history":

        return "\n".join(
            f"{i + 1}  {entry}"
            for i, entry in enumerate(session.get("history", []))
        )

    # ENVIRONMENT

    if cmd == "env":

        return (
            "USER=root\n"
            "HOME=/root\n"
            "SHELL=/bin/bash\n"
            "CUDA_VERSION=13.0\n"
            "GPU_COUNT=8\n"
            "CLUSTER=BLACKWELL-PROD\n"
            "HOSTNAME=b200-compute-node-01"
        )

    # CLEAR

    if cmd == "clear":
        return "__CLEAR__"

    # DATE

    if cmd == "date":
        return datetime.now(timezone.utc).strftime(
            "%a %b %d %H:%M:%S UTC %Y"
        )

    # HARDWARE

    if cmd == "nvidia-smi":
        return COMMAND_OUTPUTS["nvidia-smi"]

    if cmd in COMMAND_OUTPUTS:
        return COMMAND_OUTPUTS[cmd]

    # TOP

    if cmd == "top":

        return (
            "BLACKWELL SYSTEM MONITOR\n"
            "Tasks: 142 total, 2 running\n"
            "CPU usage: 14%\n"
            "Memory usage: 128000 / 512000 MB\n"
            "GPU manager: running\n"
            "Cluster agent: running\n"
            "NVIDIA monitoring: active"
        )

    # DOCKER SIMULATION

    if cmd == "docker":

        if not args:
            return "Docker command required."

        sub = args[0]

        if sub == "ps":

            return (
                "CONTAINER ID   IMAGE            STATUS\n"
                "a81f92c         gpu-manager      Up 12 days\n"
                "b29e11d         cluster-agent    Up 12 days\n"
                "c37a82f         cuda-worker      Up 5 days\n"
                "d48f10a         monitoring       Up 5 days"
            )

        if sub == "images":

            return (
                "REPOSITORY       TAG       IMAGE ID\n"
                "gpu-manager      latest    a82f91c\n"
                "cuda-worker      13.0      b73f20d\n"
                "cluster-agent    stable    c91a82e"
            )

        if sub == "info":

            return (
                "Containers: 4\n"
                "Running: 4\n"
                "Images: 3\n"
                "Storage Driver: overlay2\n"
                "Server Version: 27.1.0"
            )

        return f"docker: unknown simulated command: {sub}"

    # KUBERNETES SIMULATION

    if cmd == "kubectl":

        if len(args) < 2:
            return "Usage: kubectl get [nodes|pods|services]"

        if args[0] == "get":

            resource = args[1]

            if resource == "nodes":

                return (
                    "NAME       STATUS   ROLES\n"
                    "master-01  Ready    control-plane\n"
                    "worker-01  Ready    worker\n"
                    "worker-02  Ready    worker\n"
                    "worker-03  Ready    worker"
                )

            if resource == "pods":

                return (
                    "NAME                 READY   STATUS\n"
                    "gpu-manager          1/1     Running\n"
                    "cluster-agent        1/1     Running\n"
                    "cuda-worker-01       1/1     Running\n"
                    "cuda-worker-02       1/1     Running"
                )

            if resource == "services":

                return (
                    "NAME             TYPE        PORT\n"
                    "gpu-api          ClusterIP   8080\n"
                    "monitoring       ClusterIP   9090\n"
                    "cluster-agent    ClusterIP   9000"
                )

        return "Simulated Kubernetes command unavailable."

    # SYSTEM SERVICES

    if cmd == "systemctl":

        service = args[-1] if args else "unknown"

        return (
            f"● {service}.service - Simulated service\n"
            "   Loaded: loaded\n"
            "   Active: active (running)\n"
            "   Status: Operational"
        )

    # UNKNOWN COMMAND

    return f"bash: {cmd}: command not found"


# --------------------------------------------------
# WEB TERMINAL
# --------------------------------------------------

PAGE = r"""
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>Blackwell Compute Infrastructure</title>

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    background: #080d16;
    color: #d7e1ed;
    font-family: Arial, sans-serif;
}

header {
    background: #101a29;
    border-bottom: 1px solid #26374d;
    padding: 18px 25px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.logo {
    color: #54e6a2;
    font-weight: bold;
    font-size: 19px;
}

.status {
    color: #54e6a2;
    font-size: 13px;
}

main {
    padding: 25px;
    max-width: 1250px;
    margin: auto;
}

h1 {
    font-size: 25px;
}

.subtitle {
    color: #8295aa;
}

.cards {
    display: grid;
    grid-template-columns: repeat(auto-fit,minmax(180px,1fr));
    gap: 15px;
    margin: 25px 0;
}

.card {
    background: #111d2d;
    border: 1px solid #26374d;
    border-radius: 8px;
    padding: 18px;
}

.card small {
    color: #8499b0;
}

.card h2 {
    color: #54e6a2;
    margin-bottom: 5px;
}

.terminal {
    background: #03070c;
    border: 1px solid #29394d;
    border-radius: 8px;
    overflow: hidden;
    margin-top: 25px;
}

.terminal-header {
    background: #172336;
    padding: 13px 18px;
    color: #a9bed2;
    font-size: 13px;
}

#output {
    height: 390px;
    overflow-y: auto;
    padding: 18px;
    font-family: Consolas, monospace;
    font-size: 14px;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    line-height: 1.6;
}

.input-row {
    display: flex;
    border-top: 1px solid #253449;
    padding: 12px;
}

.prompt {
    color: #54e6a2;
    font-family: Consolas, monospace;
    padding: 9px 8px;
    white-space: nowrap;
}

input {
    background: transparent;
    border: none;
    outline: none;
    color: white;
    font-family: Consolas, monospace;
    font-size: 14px;
    flex: 1;
    min-width: 0;
}

button {
    background: #164d3c;
    color: white;
    border: none;
    padding: 9px 16px;
    border-radius: 5px;
    cursor: pointer;
}

button:hover {
    background: #207354;
}

.green {
    color: #54e6a2;
}

.muted {
    color: #8194a9;
}

footer {
    text-align: center;
    padding: 30px;
    color: #60748b;
    font-size: 12px;
}

</style>
</head>

<body>

<header>
    <div class="logo">BLACKWELL COMPUTE</div>
    <div class="status">● SYSTEM ONLINE</div>
</header>

<main>

    <h1>NVIDIA GPU COMPUTE CLUSTER</h1>

    <p class="subtitle">
        Blackwell infrastructure management interface
        · Node b200-compute-node-01
    </p>

    <div class="cards">

        <div class="card">
            <small>GPU MODEL</small>
            <h2>NVIDIA B200</h2>
            <span class="muted">Blackwell Architecture</span>
        </div>

        <div class="card">
            <small>CLUSTER NODES</small>
            <h2>08 ONLINE</h2>
            <span class="muted">Distributed compute</span>
        </div>

        <div class="card">
            <small>CUDA VERSION</small>
            <h2>13.0</h2>
            <span class="muted">Compute environment</span>
        </div>

        <div class="card">
            <small>SERVER STATUS</small>
            <h2>OPERATIONAL</h2>
            <span class="muted">All systems nominal</span>
        </div>

    </div>

    <h2>Server Terminal</h2>

    <p class="subtitle">
        Interactive simulated Linux environment.
        Type help to see available commands.
    </p>

    <div class="terminal">

        <div class="terminal-header">
            root@b200-compute-node-01 — bash
        </div>

        <div id="output"></div>

        <div class="input-row">

            <span class="prompt" id="prompt">
                root@b200:~#
            </span>

            <input
                id="command"
                type="text"
                autocomplete="off"
                spellcheck="false"
                placeholder="Enter command..."
            >

            <button onclick="runCommand()">RUN</button>

        </div>

    </div>

</main>

<footer>
    BLACKWELL COMPUTE INFRASTRUCTURE · SIMULATED ENVIRONMENT
</footer>

<script>

const output = document.getElementById("output");
const input = document.getElementById("command");
const prompt = document.getElementById("prompt");

let commandHistory = [];
let historyIndex = 0;

function print(text, color = "#d7e1ed") {

    const line = document.createElement("div");
    line.style.color = color;
    line.textContent = text;

    output.appendChild(line);

    output.scrollTop = output.scrollHeight;
}

function updatePrompt(cwd) {

    let shortPath = cwd === "/root"
        ? "~"
        : cwd.replace("/root", "~");

    prompt.textContent = "root@b200:" + shortPath + "#";
}

async function runCommand() {

    const cmd = input.value.trim();

    if (!cmd) return;

    print(prompt.textContent + " " + cmd, "#54e6a2");

    commandHistory.push(cmd);
    historyIndex = commandHistory.length;

    input.value = "";

    if (cmd === "clear") {
        output.textContent = "";
        return;
    }

    try {

        const response = await fetch("/api/v1/terminal", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                cmd: cmd
            })

        });

        const data = await response.json();

        if (data.output === "__CLEAR__") {
            output.textContent = "";
        } else if (data.output) {
            print(data.output);
        }

        if (data.cwd) {
            updatePrompt(data.cwd);
        }

    } catch (error) {

        print("Connection error: terminal unavailable", "#ff6666");

    }

}

input.addEventListener("keydown", function(event) {

    if (event.key === "Enter") {
        runCommand();
    }

    if (event.key === "ArrowUp") {

        if (historyIndex > 0) {
            historyIndex--;
            input.value = commandHistory[historyIndex];
        }

    }

    if (event.key === "ArrowDown") {

        if (historyIndex < commandHistory.length - 1) {
            historyIndex++;
            input.value = commandHistory[historyIndex];
        } else {
            historyIndex = commandHistory.length;
            input.value = "";
        }

    }

});

print("BLACKWELL COMPUTE CLUSTER");
print("Linux environment initialized.");
print("GPU: NVIDIA B200");
print("Authentication: simulated");
print("Type 'help' for available commands.");
print("");

input.focus();

</script>

</body>
</html>
"""


# --------------------------------------------------
# HOMEPAGE
# --------------------------------------------------

@app.route("/")
@app.route("/terminal")
def home():

    initialize_session()

    return render_template_string(PAGE)


# --------------------------------------------------
# TERMINAL API
# --------------------------------------------------

@app.route("/api/v1/terminal", methods=["GET", "POST"])
def terminal_api():

    initialize_session()

    if request.method == "GET":

        return jsonify({
            "status": "online",
            "hostname": "b200-compute-node-01",
            "gpu": "NVIDIA B200",
            "terminal": "ready",
            "cwd": session["cwd"]
        })

    data = request.get_json(silent=True) or request.form

    command = data.get("cmd", "")

    if not isinstance(command, str):
        return jsonify({"error": "Invalid command"}), 400

    command = command[:300]

    app.logger.info("Terminal command received: %s", command[:100])

    result = execute_command(command)

    return jsonify({
        "status": "ok",
        "hostname": "b200-compute-node-01",
        "cwd": session["cwd"],
        "command": command,
        "output": result,
        "prompt": f"root@b200:{session['cwd']}#"
    })


# --------------------------------------------------
# ORIGINAL API ENDPOINTS
# --------------------------------------------------

@app.route("/api/v1/cluster/exec", methods=["GET", "POST"])
@app.route("/api/v1/status", methods=["GET", "POST"])
def fake_api():

    initialize_session()

    if request.method == "GET":

        return jsonify({
            "status": "ok",
            "gpu": "NVIDIA B200",
            "auth": "simulated",
            "cluster": "BLACKWELL-PROD"
        })

    data = request.get_json(silent=True) or request.form

    command = data.get("cmd", request.args.get("cmd", "status"))

    if not isinstance(command, str):
        return jsonify({"error": "Invalid command"}), 400

    command = command[:300]

    # Record whether an API credential was presented,
    # without saving or returning its value.

    credential_present = bool(
        request.headers.get("Authorization")
        or request.headers.get("X-API-Key")
        or request.args.get("api_key")
    )

    app.logger.info(
        "API probe received; credential_present=%s",
        credential_present
    )

    if command == "status":

        result = "GPU cluster operational"

    else:

        result = execute_command(command)

    return jsonify({
        "status": "ok",
        "gpu": "NVIDIA B200",
        "auth": "simulated",
        "executed": command,
        "output": result
    })


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route("/health")
def health():

    return jsonify({
        "status": "healthy",
        "service": "blackwell-compute",
        "uptime": round(time.time() - START_TIME),
        "gpu": "NVIDIA B200"
    })


# --------------------------------------------------
# STARTUP
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
