from flask import Flask, request, Response
from datetime import datetime
import json

app = Flask(__name__)


def log_hit(extra=""):
    if request.path == "/wp-login.php":
        # Never persist submitted passwords, even for this decoy login.
        form_data = request.form.to_dict()
        if form_data:
            if "pwd" in form_data:
                form_data["pwd"] = "[REDACTED]"
            data = form_data
        else:
            data = "[redacted login body]"
    else:
        data = request.form.to_dict() or request.get_data(as_text=True)[:300]

    entry = {
        "time": datetime.utcnow().isoformat() + "Z",
        "ip": request.headers.get("X-Forwarded-For", request.remote_addr),
        "method": request.method,
        "path": request.path,
        "user_agent": request.headers.get("User-Agent", ""),
        "data": data,
        "note": extra
    }
    print("HONEYPOT_HIT:", json.dumps(entry), flush=True)


@app.route("/")
def index():
    log_hit("Visited landing page")
    return """
    <h2>NVIDIA Blackwell B200 Cluster - Internal Control Node</h2>
    <p>GPU 0: NVIDIA B200 (184320 MiB VRAM) - ONLINE</p>
    <p>Status: Production API Active (<a href="/api/v1/status">/api/v1/status</a>)</p>
    <form action="/wp-login.php" method="POST">
      User: <input name="log"><br>
      Pass: <input name="pwd" type="password"><br>
      <button type="submit">Login</button>
    </form>
    """


@app.route("/.env")
def fake_env():
    log_hit("BOT GRABBED FAKE .ENV FILE!")
    fake_secrets = """APP_NAME=NVIDIA_Blackwell_Cluster_Prod
APP_ENV=production
APP_DEBUG=true
DB_CONNECTION=mysql
DB_HOST=10.0.4.88
DB_PORT=3306
DB_DATABASE=gpu_billing_prod
DB_USERNAME=cluster_admin
DB_PASSWORD=B200_SuperSecret_2026!
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
OPENAI_API_KEY=sk-proj-99887766554433221100aabbccddeeff0011223344556677
NVIDIA_NGC_API_KEY=nvapi-FakeBlackwellToken99887766554433221100
ADMIN_ENDPOINT=/api/v1/cluster/exec
"""
    return Response(fake_secrets, status=200, mimetype="text/plain")


@app.route("/api/v1/cluster/exec", methods=["GET", "POST"])
@app.route("/api/v1/status", methods=["GET", "POST"])
def fake_api():
    log_hit("BOT PROBED DECOY GPU API ENDPOINT!")
    return Response('{"status": "ok", "gpu": "NVIDIA B200", "auth": "invalid_signature"}\n', status=403, mimetype="application/json")


@app.route("/wp-login.php", methods=["GET", "POST"])
def login_trap():
    user = request.form.get("log", "")
    pw = request.form.get("pwd", "")
    log_hit("Login attempt")

    if user == "root" and pw == "987654321":
        log_hit("BOT CRACKED LOGIN! Serving fake Blackwell console")
        return """
        <h2>NVIDIA B200 Cluster - Root Shell</h2>
        <pre>GPU 0: NVIDIA B200 (184320 MiB) | Driver: 570.86.15 | CUDA: 12.8</pre>
        <form action="/api/v1/cluster/exec" method="POST">
          Command: <input name="cmd" size="40" placeholder="nvidia-smi">
          <button type="submit">Run</button>
        </form>
        """
    return Response("Invalid credentials or access denied.\n", status=401)


@app.route("/admin", methods=["GET", "POST"])
@app.route("/.git/config")
@app.route("/phpmyadmin")
def trap():
    log_hit("Triggered trap path")
    return Response("Invalid credentials or access denied.\n", status=401)


@app.route("/<path:anything>", methods=["GET", "POST", "PUT", "DELETE"])
def catch_all(anything):
    log_hit("Scanner probing random path")
    return Response("Not Found", status=404)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
