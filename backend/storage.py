
import sqlite3
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH = DATA_DIR / "burpguard.db"


def initialize_database():
    DATA_DIR.mkdir(mode=0o700, exist_ok=True)

    with sqlite3.connect(DB_PATH) as conn:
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

    DB_PATH.chmod(0o600)


def store_event(event):
    with sqlite3.connect(DB_PATH, timeout=5) as conn:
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
