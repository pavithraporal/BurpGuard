
from contextlib import closing
from datetime import datetime, timedelta
import sqlite3
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH = DATA_DIR / "burpguard.db"
SQLITE_TIMEOUT_SECONDS = 5
SQLITE_BUSY_TIMEOUT_MS = 5000


def _resolve_db_path(db_path=None):
    return Path(db_path) if db_path is not None else DB_PATH


def parse_utc_timestamp(timestamp):
    if (
        not isinstance(timestamp, str)
        or not timestamp.endswith("Z")
        or "T" not in timestamp
    ):
        raise ValueError("Timestamp must be UTC")
    parsed = datetime.fromisoformat(timestamp[:-1] + "+00:00")
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError("Timestamp must be UTC")
    return parsed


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


def list_events(
    db_path=None,
    limit=50,
    offset=0,
    host=None,
    outcome=None,
    since=None,
    until=None
):
    clauses = []
    params = []

    if host is not None:
        clauses.append("host = ?")
        params.append(host)

    if outcome is not None:
        clauses.append("outcome = ?")
        params.append(outcome)

    if since is not None:
        clauses.append("julianday(timestamp) >= julianday(?)")
        params.append(since)

    if until is not None:
        clauses.append("julianday(timestamp) <= julianday(?)")
        params.append(until)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with closing(open_connection(db_path)) as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM auth_events {where_sql}",
            params
        ).fetchone()[0]

        rows = conn.execute(
            f"""
            SELECT
                id,
                request_id,
                timestamp,
                host,
                port,
                https,
                method,
                path,
                status_code,
                outcome
            FROM auth_events
            {where_sql}
            ORDER BY julianday(timestamp) DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset]
        ).fetchall()

    events = [
        {
            "id": row[0],
            "request_id": row[1],
            "timestamp": row[2],
            "host": row[3],
            "port": row[4],
            "https": bool(row[5]),
            "method": row[6],
            "path": row[7],
            "status_code": row[8],
            "outcome": row[9],
        }
        for row in rows
    ]

    return events, total
