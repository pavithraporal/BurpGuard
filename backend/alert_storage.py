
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


def list_alerts(
    db_path=None,
    limit=50,
    offset=0,
    host=None,
    severity=None,
    detection_type=None
):
    target = DB_PATH if db_path is None else db_path

    clauses = []
    params = []

    if host is not None:
        clauses.append("host = ?")
        params.append(host)

    if severity is not None:
        clauses.append("severity = ?")
        params.append(severity)

    if detection_type is not None:
        clauses.append("detection_type = ?")
        params.append(detection_type)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with closing(sqlite3.connect(target, timeout=5)) as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM security_alerts {where_sql}",
            params
        ).fetchone()[0]

        rows = conn.execute(
            f"""
            SELECT
                id,
                detection_type,
                severity,
                host,
                timestamp,
                failure_count,
                threshold,
                window_seconds
            FROM security_alerts
            {where_sql}
            ORDER BY julianday(timestamp) DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset]
        ).fetchall()

    alerts = [
        {
            "id": row[0],
            "detection_type": row[1],
            "severity": row[2],
            "host": row[3],
            "timestamp": row[4],
            "failure_count": row[5],
            "threshold": row[6],
            "window_seconds": row[7],
        }
        for row in rows
    ]

    return alerts, total

