
from contextlib import closing
import sqlite3
from datetime import datetime, timedelta

from storage import DB_PATH

from detection_config import (
    FAILURE_THRESHOLD,
    TIME_WINDOW_SECONDS,
    DETECTION_TYPE,
    ALERT_SEVERITY
)


def count_recent_failures(host, timestamp, db_path=None):
    target = DB_PATH if db_path is None else db_path

    end_time = datetime.fromisoformat(
        timestamp.replace("Z", "+00:00")
    )

    start_time = end_time - timedelta(
        seconds=TIME_WINDOW_SECONDS
    )

    with closing(sqlite3.connect(target, timeout=5)) as conn:

        result = conn.execute("""
            SELECT COUNT(*)
            FROM auth_events
            WHERE host = ?
            AND outcome = 'FAILURE'
            AND julianday(timestamp) >= julianday(?)
            AND julianday(timestamp) <= julianday(?)
        """, (
            host,
            start_time.isoformat(),
            end_time.isoformat()
        )).fetchone()

    return result[0]


def detect_threat(event, db_path=None):

    if event["outcome"] != "FAILURE":
        return None

    failure_count = count_recent_failures(
        event["host"],
        event["timestamp"],
        db_path=db_path
    )

    if failure_count < FAILURE_THRESHOLD:
        return None

    return {
        "detection_type": DETECTION_TYPE,
        "severity": ALERT_SEVERITY,
        "host": event["host"],
        "timestamp": event["timestamp"],
        "failure_count": failure_count,
        "threshold": FAILURE_THRESHOLD,
        "window_seconds": TIME_WINDOW_SECONDS
    }

