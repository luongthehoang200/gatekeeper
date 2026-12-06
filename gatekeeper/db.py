"""SQLite storage. All queries are parameterized (no string-built SQL)."""

import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    pw_hash       TEXT NOT NULL,
    role          TEXT NOT NULL,
    department    TEXT NOT NULL,
    manager_id    INTEGER,
    totp_secret   TEXT NOT NULL,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    disabled      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS devices (
    user_id    INTEGER NOT NULL,
    device_hash TEXT NOT NULL,
    first_seen REAL NOT NULL,
    PRIMARY KEY (user_id, device_hash)
);
CREATE TABLE IF NOT EXISTS signins (
    id          INTEGER PRIMARY KEY,
    ts          REAL NOT NULL,
    username    TEXT NOT NULL,
    user_id     INTEGER,
    ip          TEXT NOT NULL,
    country     TEXT, city TEXT, lat REAL, lon REAL,
    device_hash TEXT,
    outcome     TEXT NOT NULL,   -- bad_password | pending | mfa_required | blocked | success | throttled
    risk_score  INTEGER, risk_level TEXT, reasons TEXT, policy TEXT
);
CREATE TABLE IF NOT EXISTS ip_blocks (ip TEXT PRIMARY KEY, until REAL NOT NULL, reason TEXT);
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY, user_id INTEGER NOT NULL, device_hash TEXT NOT NULL,
    created_at REAL NOT NULL, amr TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY, family_id TEXT NOT NULL, sid TEXT NOT NULL,
    user_id INTEGER NOT NULL, device_hash TEXT NOT NULL,
    expires_at REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS consumed_jti (jti TEXT PRIMARY KEY, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL,
    title TEXT NOT NULL, salary INTEGER NOT NULL, notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, event TEXT NOT NULL,
    actor TEXT, ip TEXT, detail TEXT
);
"""


class DB:
    def __init__(self, path: str):
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._conn.executescript(SCHEMA)

    def all(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, args).fetchone()

    def run(self, sql: str, args: tuple = ()) -> int:
        with self._lock:
            return self._conn.execute(sql, args).lastrowid
