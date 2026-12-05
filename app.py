
from flask import Flask, request, jsonify
import time
import random
import json

app = Flask(__name__)

sessions = {}
hits = []

FILESYSTEM = {
    "/": ["bin", "etc", "home", "opt", "root", "tmp", "var"],
    "/root": [".bashrc", ".env", ".ssh", "cluster.conf"],
    "/etc": ["hostname", "hosts", "passwd", "gpu.conf"],
    "/home": ["admin", "ubuntu"],
    "/home/admin": ["projects", "logs", "README.txt"],
    "/opt": ["nvidia", "cuda", "cluster"],
    "/opt/nvidia": ["drivers", "monitoring"],
    "/opt/cluster": ["nodes.json", "config.yaml"],
    "/tmp": ["gpu_scan.log", "session.tmp"],
}

FAKE_FILES = {
    "/etc/hostname": "b200-compute-node-01",
    "/root/cluster.conf": "CLUSTER=BLACKWELL-PROD\nNODES=8\nSTATUS=ONLINE",
    "/home/admin/README.txt": "Welcome to Blackwell Compute Infrastructure.",
    "/opt/cluster/nodes.json": json.dumps({
        "nodes": 8,
        "gpu": "NVIDIA B200",
        "status": "operational"
    }, indent=2),
    "/opt/cluster/config.yaml": "scheduler: slurm\ncluster: blackwell-prod\nnodes: 8",
    "/tmp/gpu_scan.log": "[INFO] GPU cluster scan completed successfully."
}

COMMANDS = {
    "help": "Available commands: help, ls, pwd, whoami, id, hostname, uname, date, uptime, nvidia-smi, df, free, ps, top, lscpu, ip, cat, cd, find, env, history, exit",
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "hostname": "b200-compute-node-01",
    "uname": "Linux b200-compute-node-01 6.8.0-generic x86_64 GNU/Linux",
    "uptime": "up 47 days, 13 hours, 22 minutes",
    "date": "Sat Dec 05 17:00:00 UTC 2026",
    "nvidia-smi": """+-----------------------------------------------------------------------------+
| NVIDIA-SMI 580.12       Driver Version: 580.12       CUDA Version: 13.0     |
|-------------------------------+----------------------+----------------------+
| GPU  Name                     | Memory-Usage         | GPU-Util             |
|  0   NVIDIA B200              | 1024MiB / 180000MiB  | 12%                  |
|  1   NVIDIA B200              |  512MiB / 180000MiB  |  8%                  |
+-------------------------------+----------------------+----------------------+""",
    "df": "Filesystem      Size  Used Avail Use%\n/dev/nvme0n1    4.0T  1.2T  2.8T  30%",
    "free": "Mem: 512000 total 128000 used 384000 free",
    "ps": "PID USER COMMAND\n1 root systemd\n412 root gpu-manager\n891 root cluster-agent\n1204 admin python3",
    "lscpu": "Architecture: x86_64\nCPU(s): 128\nModel: AMD EPYC",
    "ip": "eth0: 10.0.0.21\nlo: 127.0.0.1",
}

def log_hit(ip, command):
    hits.append({
        "ip": ip,
        "command": command,
        "time": time.time()
    })

def get_session(ip):
    if ip not in sessions:
        sessions[ip] = {
            "cwd": "/root",
            "history": [],
            "started": time.time()
        }
    return sessions[ip]

def execute_fake_command(command, state):
    parts = command.strip().split()

    if not parts:
        return ""

    cmd = parts[0]
    args = parts[1:]

    if cmd == "exit":
        return "Connection closed."

    if cmd == "pwd":
        return state["cwd"]

    if cmd == "ls":
        path = args[0] if args else state["cwd"]

        if not path.startswith("/"):
            path = state["cwd"].rstrip("/") + "/" + path

        return "\n".join(FILESYSTEM.get(path, ["Permission denied or directory not found"]))

    if cmd == "cd":
        path = args[0] if args else "/root"

        if path == "..":
            path = state["cwd"].rsplit("/", 1)[0] or "/"
        elif not path.startswith("/"):
            path = state["cwd"].rstrip("/") + "/" + path

        if path in FILESYSTEM:
            state["cwd"] = path
            return ""
        return "bash: cd: No such directory"

    if cmd == "cat":
        if not args:
            return "cat: missing filename"

        path = args[0]
        if not path.startswith("/"):
            path = state["cwd"].rstrip("/") + "/" + path

        return FAKE_FILES.get(path, f"cat: {path}: No such file")

    if cmd == "history":
        return "\n".join(
            f"{i+1}  {c}"
            for i, c in enumerate(state["history"])
        )

    if cmd == "env":
        return "USER=root\nHOME=/root\nCUDA_VERSION=13.0\nGPU_COUNT=8\nCLUSTER=BLACKWELL-PROD"

    if cmd in COMMANDS:
        return COMMANDS[cmd]

    if cmd == "find":
        return "\n".join(
            ["/root/cluster.conf",
             "/etc/gpu.conf",
             "/opt/cluster/nodes.json",
             "/tmp/gpu_scan.log"]
        )

    if cmd == "top":
        return "Simulated system monitor:\nGPU manager: running\nCluster agent: running\nCPU usage: 14%"

    return f"bash: {cmd}: command not found"

@app.route("/terminal", methods=["GET", "POST"])
@app.route("/api/v1/terminal", methods=["GET", "POST"])
@app.route("/api/v1/cluster/exec", methods=["GET", "POST"])
@app.route("/api/v1/status", methods=["GET", "POST"])
def fake_terminal():

    ip = request.remote_addr or "unknown"
    state = get_session(ip)

    if request.method == "GET":
        return jsonify({
            "banner": "BLACKWELL GPU COMPUTE CLUSTER",
            "hostname": "b200-compute-node-01",
            "user": "root",
            "gpu": "NVIDIA B200",
            "terminal": "ready",
            "prompt": "root@b200-compute-node-01:~#"
        })

    data = request.get_json(silent=True) or request.form

    command = data.get("cmd", "")

    if not command:
        command = request.args.get("cmd", "")

    if not isinstance(command, str):
        return jsonify({"error": "Invalid command"}), 400

    command = command[:300]

    log_hit(ip, command)
    state["history"].append(command)

    output = execute_fake_command(command, state)

    return jsonify({
        "status": "ok",
        "hostname": "b200-compute-node-01",
        "cwd": state["cwd"],
        "command": command,
        "output": output,
        "prompt": f"root@b200-compute-node-01:{state['cwd']}#"
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
