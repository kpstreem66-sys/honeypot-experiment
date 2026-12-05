@app.route("/")
def home():
    return """
    <html>
    <head>
        <title>Blackwell GPU Cluster</title>
    </head>
    <body style="background:#080d16;color:#00ff90;font-family:monospace;padding:30px">
        <h1>NVIDIA BLACKWELL COMPUTE CLUSTER</h1>
        <p>Server Status: ONLINE</p>
        <p>GPU: NVIDIA B200</p>
        <p>Cluster: BLACKWELL-PROD</p>
        <a href="/terminal" style="color:#00ff90">Open Terminal API</a>
    </body>
    </html>
    """
