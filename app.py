from flask import Flask, request, Response
from datetime import datetime
import json

app = Flask(__name__)

def log_hit(extra=""):
    entry = {
        "time": datetime.utcnow().isoformat() + "Z",
        "ip": request.headers.get("X-Forwarded-For", request.remote_addr),
        "method": request.method,
        "path": request.path,
        "user_agent": request.headers.get("User-Agent", ""),
        "data": request.form.to_dict() or request.get_data(as_text=True)[:300],
        "note": extra
    }
    print("HONEYPOT_HIT:", json.dumps(entry), flush=True)

@app.route("/")
def index():
    log_hit("Visited landing page")
    return """
    <h2>NVIDIA Blackwell B200 Cluster - Admin Portal</h2>
    <p>GPU 0: NVIDIA B200 (184320 MiB VRAM) - ONLINE</p>
    <form action="/wp-login.php" method="POST">
      User: <input name="log"><br>
      Pass: <input name="pwd" type="password"><br>
      <button type="submit">Login</button>
    </form>
    """

@app.route("/wp-login.php", methods=["GET", "POST"])
@app.route("/admin", methods=["GET", "POST"])
@app.route("/.env")
@app.route("/.git/config")
def trap():
    log_hit("Triggered trap path")
    return Response("Invalid credentials or access denied.\n", status=401)

@app.route("/<path:anything>", methods=["GET", "POST", "PUT", "DELETE"])
def catch_all(anything):
    log_hit("Scanner probing random path")
    return Response("Not Found", status=404)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
