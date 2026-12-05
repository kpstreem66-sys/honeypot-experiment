#!/usr/bin/env python3
"""Samples sandbox resource usage into the log DB every 15s. Runs as a separate service
(the only component with docker access); the internet-facing gateway has none."""
import json
import os
import re
import subprocess
import time

from db import DB

DB_PATH = os.environ.get("DB_PATH", "/opt/opc9/data/opc9.db")
CONTAINER = os.environ.get("SANDBOX_NAME", "opc9-sandbox")
db = DB(DB_PATH)

while True:
    try:
        out = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", CONTAINER],
                             capture_output=True, text=True, timeout=20).stdout.strip()
        if out:
            s = json.loads(out.splitlines()[0])
            cpu = float(re.sub(r"[^0-9.]", "", s.get("CPUPerc", "0")) or 0)
            db.run("INSERT INTO stats VALUES(?,?,?,?,?,?)",
                   (time.time(), cpu, s.get("MemUsage", ""), int(s.get("PIDs", 0) or 0),
                    s.get("NetIO", ""), s.get("BlockIO", "")))
            db.run("DELETE FROM stats WHERE ts < ?", (time.time() - 7 * 86400,))
    except Exception as e:  # keep running
        print("sampler error:", e, flush=True)
    time.sleep(15)
