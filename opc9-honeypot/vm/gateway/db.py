import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, ip TEXT, ua TEXT, origin TEXT, started REAL, ended REAL, end_reason TEXT,
  cmd_count INTEGER DEFAULT 0, bytes_in INTEGER DEFAULT 0, bytes_out INTEGER DEFAULT 0, logged_in INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, session_id TEXT, kind TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS ev_kind ON events(kind, id);
CREATE INDEX IF NOT EXISTS ev_sess ON events(session_id, id);
CREATE TABLE IF NOT EXISTS paths(ts REAL, session_id TEXT, cmd TEXT, path TEXT);
CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, source TEXT, ip TEXT, method TEXT, path TEXT, ua TEXT);
CREATE TABLE IF NOT EXISTS stats(ts REAL, cpu_pct REAL, mem TEXT, pids INTEGER, net_io TEXT, block_io TEXT);
"""


class DB:
    def __init__(self, path):
        self.c = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.execute("PRAGMA busy_timeout=5000")
        self.lock = threading.Lock()
        with self.lock:
            self.c.executescript(SCHEMA)

    def run(self, sql, args=()):
        with self.lock:
            return self.c.execute(sql, args)

    def all(self, sql, args=()):
        with self.lock:
            return self.c.execute(sql, args).fetchall()

    def one(self, sql, args=()):
        with self.lock:
            return self.c.execute(sql, args).fetchone()

    def event(self, sid, kind, data):
        self.run("INSERT INTO events(ts,session_id,kind,data) VALUES(?,?,?,?)",
                 (time.time(), sid, kind, json.dumps(data)[:4000]))
