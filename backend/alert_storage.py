
from contextlib import closing
import sqlite3
from datetime import datetime, timedelta

from storage import DB_PATH
from detection_config import ALERT_COOLDOWN_SECONDS


def initialize_alert_table(db_path=None):
    target = DB_PATH if db_path is None else db_path

    with closing(sqlite3.connect(target, timeout=5)) as conn:
        with conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    detection_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    host TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    failure_count INTEGER NOT NULL,
                    threshold INTEGER NOT NULL,
                    window_seconds INTEGER NOT NULL
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_alert_host_timestamp
                ON security_alerts (host, timestamp)
            """)


def store_alert(alert, db_path=None):
    target = DB_PATH if db_path is None else db_path

    current_time = datetime.fromisoformat(
        alert["timestamp"].replace("Z", "+00:00")
    )

    cooldown_start = current_time - timedelta(
        seconds=ALERT_COOLDOWN_SECONDS
    )

    with closing(sqlite3.connect(target, timeout=5)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")

            existing = conn.execute("""
                SELECT id
                FROM security_alerts
                WHERE host = ?
                AND detection_type = ?
                AND julianday(timestamp) > julianday(?)
                AND julianday(timestamp) <= julianday(?)
                LIMIT 1
            """, (
                alert["host"],
                alert["detection_type"],
                cooldown_start.isoformat(),
                current_time.isoformat()
            )).fetchone()

            if existing:
                return None

            cursor = conn.execute("""
                INSERT INTO security_alerts (
                    detection_type,
                    severity,
                    host,
                    timestamp,
                    failure_count,
                    threshold,
                    window_seconds
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                alert["detection_type"],
                alert["severity"],
                alert["host"],
                alert["timestamp"],
                alert["failure_count"],
                alert["threshold"],
                alert["window_seconds"]
            ))

            return cursor.lastrowid

