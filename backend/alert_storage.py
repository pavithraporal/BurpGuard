
from contextlib import closing
from datetime import datetime, timedelta, timezone

from storage import open_connection, parse_utc_timestamp
from detection_config import ALERT_COOLDOWN_SECONDS


def initialize_alert_table(db_path=None):
    with closing(open_connection(db_path)) as conn:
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


def store_alert(
    alert,
    db_path=None,
    cooldown_seconds=ALERT_COOLDOWN_SECONDS
):
    current_time = parse_utc_timestamp(alert["timestamp"])

    cooldown_start = current_time - timedelta(
        seconds=cooldown_seconds
    )

    cooldown_end = current_time + timedelta(
        seconds=cooldown_seconds
    )

    with closing(open_connection(db_path)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")

            existing = conn.execute("""
                SELECT id
                FROM security_alerts
                WHERE host = ?
                AND detection_type = ?
                AND julianday(timestamp) > julianday(?)
                AND julianday(timestamp) < julianday(?)
                LIMIT 1
            """, (
                alert["host"],
                alert["detection_type"],
                cooldown_start.isoformat(),
                cooldown_end.isoformat()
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
    detection_type=None,
    since=None,
    until=None
):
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

    if since is not None:
        clauses.append("julianday(timestamp) >= julianday(?)")
        params.append(since)

    if until is not None:
        clauses.append("julianday(timestamp) <= julianday(?)")
        params.append(until)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with closing(open_connection(db_path)) as conn:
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


def get_analytics_summary(
    db_path=None,
    host=None,
    since=None,
    until=None,
    bucket_minutes=5,
    max_buckets=24
):
    bucket_seconds = bucket_minutes * 60

    clauses = []
    params = []
    if host is not None:
        clauses.append("host = ?")
        params.append(host)
    if since is not None:
        clauses.append("julianday(timestamp) >= julianday(?)")
        params.append(since)
    if until is not None:
        clauses.append("julianday(timestamp) <= julianday(?)")
        params.append(until)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    epoch_expr = "((julianday(timestamp) - 2440587.5) * 86400.0)"
    bucket_expr = f"(CAST({epoch_expr} / ? AS INTEGER) * ?)"

    with closing(open_connection(db_path)) as conn:
        event_totals = conn.execute(
            f"""
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN outcome = 'FAILURE' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN outcome = 'UNKNOWN' THEN 1 ELSE 0 END), 0)
            FROM auth_events
            {where_sql}
            """,
            params
        ).fetchone()

        alert_total = conn.execute(
            f"SELECT COUNT(*) FROM security_alerts {where_sql}",
            params
        ).fetchone()[0]

        severity_rows = conn.execute(
            f"""
            SELECT severity, COUNT(*)
            FROM security_alerts
            {where_sql}
            GROUP BY severity
            """,
            params
        ).fetchall()

        host_rows = conn.execute(
            """
            SELECT DISTINCT host FROM (
                SELECT host FROM auth_events
                UNION
                SELECT host FROM security_alerts
            )
            ORDER BY host ASC
            LIMIT 100
            """
        ).fetchall()

        monitored_hosts_count = conn.execute(
            """
            SELECT COUNT(*) FROM (
                SELECT host FROM auth_events
                UNION
                SELECT host FROM security_alerts
            )
            """
        ).fetchone()[0]

        event_buckets = conn.execute(
            f"""
            SELECT
                {bucket_expr} AS bucket_epoch,
                COUNT(*),
                COALESCE(SUM(CASE WHEN outcome = 'FAILURE' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN outcome = 'UNKNOWN' THEN 1 ELSE 0 END), 0)
            FROM auth_events
            {where_sql}
            GROUP BY bucket_epoch
            ORDER BY bucket_epoch DESC
            LIMIT ?
            """,
            [bucket_seconds, bucket_seconds, *params, max_buckets]
        ).fetchall()

        alert_buckets = conn.execute(
            f"""
            SELECT
                {bucket_expr} AS bucket_epoch,
                COUNT(*)
            FROM security_alerts
            {where_sql}
            GROUP BY bucket_epoch
            ORDER BY bucket_epoch DESC
            LIMIT ?
            """,
            [bucket_seconds, bucket_seconds, *params, max_buckets]
        ).fetchall()

    severity_counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
    }
    for sev, cnt in severity_rows:
        if sev in severity_counts:
            severity_counts[sev] = cnt

    bucket_map = {}
    for epoch, total_ev, fail_ev, unk_ev in event_buckets:
        if epoch is None:
            continue
        bucket_map[int(epoch)] = {
            "total_events": total_ev,
            "failure_events": fail_ev,
            "unknown_events": unk_ev,
            "alerts": 0,
        }

    for epoch, alert_cnt in alert_buckets:
        if epoch is None:
            continue
        key = int(epoch)
        entry = bucket_map.setdefault(
            key,
            {
                "total_events": 0,
                "failure_events": 0,
                "unknown_events": 0,
                "alerts": 0,
            }
        )
        entry["alerts"] = alert_cnt

    selected_epochs = sorted(bucket_map.keys())[-max_buckets:]
    timeline = [
        {
            "bucket_start": datetime.fromtimestamp(
                epoch, tz=timezone.utc
            ).isoformat().replace("+00:00", "Z"),
            **bucket_map[epoch],
        }
        for epoch in selected_epochs
    ]

    return {
        "total_events": event_totals[0],
        "failure_events": event_totals[1],
        "unknown_events": event_totals[2],
        "total_alerts": alert_total,
        "monitored_hosts": monitored_hosts_count,
        "hosts": [row[0] for row in host_rows],
        "severity_counts": severity_counts,
        "timeline": timeline,
    }

