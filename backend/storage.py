
from contextlib import closing
from datetime import datetime
import sqlite3
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH = DATA_DIR / "burpguard.db"
SQLITE_TIMEOUT_SECONDS = 5
SQLITE_BUSY_TIMEOUT_MS = 5000


def _resolve_db_path(db_path=None):
    return Path(db_path) if db_path is not None else DB_PATH


def parse_utc_timestamp(timestamp):
    if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
        raise ValueError("Timestamp must be UTC")
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))


def open_connection(db_path=None, timeout=SQLITE_TIMEOUT_SECONDS):
    target = _resolve_db_path(db_path)
    conn = sqlite3.connect(target, timeout=timeout)
    conn.execute(f"PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}")
    return conn


def initialize_database(db_path=None):
    target = _resolve_db_path(db_path)
    target.parent.mkdir(mode=0o700, exist_ok=True)

    with closing(open_connection(target)) as conn:
        with conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS auth_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    https INTEGER NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    outcome TEXT NOT NULL
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_host_timestamp
                ON auth_events (host, timestamp)
            """)

    target.chmod(0o600)


def store_event(event, db_path=None):
    target = _resolve_db_path(db_path)

    with closing(open_connection(target)) as conn:
        with conn:
            cursor = conn.execute("""
                INSERT INTO auth_events (
                    request_id, timestamp, host,
                    port, https, method, path,
                    status_code, outcome
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event["request_id"],
                event["timestamp"],
                event["host"],
                event["port"],
                int(event["https"]),
                event["method"],
                event["path"],
                event["status_code"],
                event["outcome"]
            ))

            return cursor.lastrowid
