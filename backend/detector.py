
from contextlib import closing
from datetime import timedelta

from storage import open_connection, parse_utc_timestamp

from detection_config import (
    FAILURE_THRESHOLD,
    TIME_WINDOW_SECONDS,
    DETECTION_TYPE,
    ALERT_SEVERITY
)


def count_recent_failures(
    host,
    timestamp,
    db_path=None,
    window_seconds=TIME_WINDOW_SECONDS
):
    end_time = parse_utc_timestamp(timestamp)

    start_time = end_time - timedelta(
        seconds=window_seconds
    )

    with closing(open_connection(db_path)) as conn:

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


def detect_threat(
    event,
    db_path=None,
    threshold=FAILURE_THRESHOLD,
    window_seconds=TIME_WINDOW_SECONDS
):

    if event["outcome"] != "FAILURE":
        return None

    failure_count = count_recent_failures(
        event["host"],
        event["timestamp"],
        db_path=db_path,
        window_seconds=window_seconds
    )

    if failure_count < threshold:
        return None

    return {
        "detection_type": DETECTION_TYPE,
        "severity": ALERT_SEVERITY,
        "host": event["host"],
        "timestamp": event["timestamp"],
        "failure_count": failure_count,
        "threshold": threshold,
        "window_seconds": window_seconds
    }

