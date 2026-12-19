"""Локальное хранилище пользователей, назначений и результатов занятия."""
import hashlib
import hmac
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat()


def dump(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def password_hash(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
    return salt.hex() + ":" + digest.hex()


def password_ok(password, stored):
    salt, digest = stored.split(":", 1)
    actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1)
    return hmac.compare_digest(actual, bytes.fromhex(digest))


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path):
        self.memory = str(path) == ":memory:"
        self.path = "file:ptl-" + secrets.token_hex(12) + "?mode=memory&cache=shared" if self.memory else str(path)
        if self.memory:
            self.anchor = self.connect()
        else:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.tx() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('teacher','student')));
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY, student INTEGER NOT NULL REFERENCES users(id),
                    title TEXT NOT NULL, mode TEXT NOT NULL, minutes INTEGER NOT NULL,
                    state TEXT NOT NULL DEFAULT 'assigned', facts TEXT NOT NULL, files TEXT NOT NULL,
                    deadline TEXT, started TEXT, created TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS runs_by_student ON runs(student, id);
                CREATE TABLE IF NOT EXISTS reports (
                    id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES runs(id),
                    text TEXT NOT NULL, evidence TEXT NOT NULL, submitted TEXT NOT NULL,
                    decision TEXT, comment TEXT NOT NULL DEFAULT '', score INTEGER);
                CREATE INDEX IF NOT EXISTS reports_by_run ON reports(run_id, id);
                CREATE TABLE IF NOT EXISTS trials (
                    id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES runs(id),
                    checked TEXT NOT NULL, snapshot TEXT NOT NULL, result TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS trials_by_run ON trials(run_id, id);
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
                    run_id INTEGER REFERENCES runs(id), event TEXT NOT NULL, created TEXT NOT NULL);
            """)

    def connect(self):
        conn = sqlite3.connect(self.path, uri=self.memory, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    @contextmanager
    def tx(self, write=False):
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()


def audit(conn, user, run, event):
    conn.execute("INSERT INTO audit(user_id,run_id,event,created) VALUES(?,?,?,?)", (user, run, event, now()))
