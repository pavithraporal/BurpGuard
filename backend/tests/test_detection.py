import sys
import tempfile
import threading
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from storage import (
    SQLITE_BUSY_TIMEOUT_MS,
    initialize_database,
    open_connection,
    parse_utc_timestamp,
    store_event,
)
from detector import detect_threat, count_recent_failures
from alert_storage import initialize_alert_table, list_alerts, store_alert
from detection_config import (
    FAILURE_THRESHOLD,
    TIME_WINDOW_SECONDS,
    ALERT_COOLDOWN_SECONDS,
    DETECTION_TYPE,
    ALERT_SEVERITY,
)

BASE_TIME = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
HOST_A = "lab-alpha.web-security-academy.net"
HOST_B = "lab-beta.web-security-academy.net"


def iso_utc(dt):
    return dt.isoformat().replace("+00:00", "Z")


def make_event(request_id, ts, host=HOST_A, outcome="FAILURE"):
    return {
        "request_id": request_id,
        "timestamp": iso_utc(ts),
        "host": host,
        "port": 443,
        "https": True,
        "method": "POST",
        "path": "/login",
        "status_code": 200,
        "outcome": outcome,
    }


def make_alert(ts, host=HOST_A, failure_count=5):
    return {
        "detection_type": DETECTION_TYPE,
        "severity": ALERT_SEVERITY,
        "host": host,
        "timestamp": iso_utc(ts),
        "failure_count": failure_count,
        "threshold": FAILURE_THRESHOLD,
        "window_seconds": TIME_WINDOW_SECONDS,
    }


class TestDetectionAndCooldown(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_burpguard.db"
        initialize_database(self.db_path)
        initialize_alert_table(self.db_path)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _insert_failures(self, timestamps, host=HOST_A, start_id=1):
        last_event = None
        for idx, ts in enumerate(timestamps, start=start_id):
            ev = make_event(idx, ts, host=host, outcome="FAILURE")
            store_event(ev, db_path=self.db_path)
            last_event = ev
        return last_event

    def _count_alerts(self, host=None):
        with closing(sqlite3.connect(self.db_path)) as conn:
            if host is None:
                return conn.execute(
                    "SELECT COUNT(*) FROM security_alerts"
                ).fetchone()[0]
            return conn.execute(
                "SELECT COUNT(*) FROM security_alerts WHERE host = ?",
                (host,),
            ).fetchone()[0]

    def test_threshold_four_vs_five_failures(self):
        four = [BASE_TIME + timedelta(seconds=i) for i in range(4)]
        last_four = self._insert_failures(four)
        self.assertIsNone(detect_threat(last_four, db_path=self.db_path))

        fifth = make_event(5, BASE_TIME + timedelta(seconds=4))
        store_event(fifth, db_path=self.db_path)
        alert = detect_threat(fifth, db_path=self.db_path)
        self.assertIsNotNone(alert)
        self.assertEqual(alert["detection_type"], DETECTION_TYPE)
        self.assertEqual(alert["severity"], ALERT_SEVERITY)
        self.assertEqual(alert["failure_count"], FAILURE_THRESHOLD)
        self.assertEqual(alert["threshold"], FAILURE_THRESHOLD)
        self.assertEqual(alert["window_seconds"], TIME_WINDOW_SECONDS)

    def test_window_boundaries_59_60_61_seconds(self):
        self.assertEqual(TIME_WINDOW_SECONDS, 60)

        for offset_sec, expected_count, should_alert in [
            (59, 5, True),
            (60, 5, True),
            (61, 4, False),
        ]:
            with self.subTest(offset_sec=offset_sec):
                db = Path(self.tmp_dir.name) / f"win_{offset_sec}.db"
                initialize_database(db)
                initialize_alert_table(db)

                end = BASE_TIME + timedelta(seconds=offset_sec)
                times = [
                    BASE_TIME,
                    end - timedelta(seconds=3),
                    end - timedelta(seconds=2),
                    end - timedelta(seconds=1),
                    end,
                ]
                last = None
                for idx, ts in enumerate(times, start=1):
                    ev = make_event(idx, ts)
                    store_event(ev, db_path=db)
                    last = ev

                self.assertEqual(
                    count_recent_failures(HOST_A, iso_utc(end), db_path=db),
                    expected_count,
                )
                alert = detect_threat(last, db_path=db)
                self.assertEqual(alert is not None, should_alert)

    def test_unknown_outcome_ignored(self):
        times = [BASE_TIME + timedelta(seconds=i) for i in range(4)]
        self._insert_failures(times)
        unknown_ev = make_event(
            5, BASE_TIME + timedelta(seconds=4), outcome="UNKNOWN"
        )
        store_event(unknown_ev, db_path=self.db_path)
        self.assertIsNone(detect_threat(unknown_ev, db_path=self.db_path))

        self.assertEqual(
            count_recent_failures(
                HOST_A,
                iso_utc(BASE_TIME + timedelta(seconds=4)),
                db_path=self.db_path,
            ),
            4,
        )

    def test_host_isolation(self):
        times = [BASE_TIME + timedelta(seconds=i) for i in range(4)]
        self._insert_failures(times, host=HOST_A, start_id=1)
        last_b = self._insert_failures(
            [BASE_TIME + timedelta(seconds=4)], host=HOST_B, start_id=10
        )
        self.assertIsNone(detect_threat(last_b, db_path=self.db_path))
        self.assertEqual(
            count_recent_failures(
                HOST_A,
                iso_utc(BASE_TIME + timedelta(seconds=4)),
                db_path=self.db_path,
            ),
            4,
        )

    def test_cooldown_boundaries_119_120_121_seconds(self):
        self.assertEqual(ALERT_COOLDOWN_SECONDS, 120)

        for offset_sec, should_create in [
            (119, False),
            (120, True),
            (121, True),
        ]:
            with self.subTest(offset_sec=offset_sec):
                db = Path(self.tmp_dir.name) / f"cool_{offset_sec}.db"
                initialize_database(db)
                initialize_alert_table(db)

                first_id = store_alert(make_alert(BASE_TIME), db_path=db)
                self.assertIsNotNone(first_id)

                follow_ts = BASE_TIME + timedelta(seconds=offset_sec)
                follow_id = store_alert(make_alert(follow_ts), db_path=db)
                if should_create:
                    self.assertIsNotNone(follow_id)
                else:
                    self.assertIsNone(follow_id)

    def test_cooldown_is_host_isolated(self):
        id_a = store_alert(make_alert(BASE_TIME, host=HOST_A), db_path=self.db_path)
        id_b = store_alert(
            make_alert(BASE_TIME + timedelta(seconds=10), host=HOST_B),
            db_path=self.db_path,
        )
        self.assertIsNotNone(id_a)
        self.assertIsNotNone(id_b)
        self.assertEqual(self._count_alerts(), 2)
        self.assertEqual(self._count_alerts(HOST_A), 1)
        self.assertEqual(self._count_alerts(HOST_B), 1)

    def test_list_alerts_ordering_pagination_filtering_and_parameterization(self):
        store_alert(make_alert(BASE_TIME, host=HOST_A, failure_count=5), db_path=self.db_path)
        store_alert(
            make_alert(BASE_TIME + timedelta(seconds=120), host=HOST_A, failure_count=6),
            db_path=self.db_path,
        )
        store_alert(
            make_alert(BASE_TIME + timedelta(seconds=60), host=HOST_B, failure_count=7),
            db_path=self.db_path,
        )

        all_alerts, total = list_alerts(db_path=self.db_path, limit=2, offset=0)
        self.assertEqual(total, 3)
        self.assertEqual(len(all_alerts), 2)
        self.assertEqual(all_alerts[0]["host"], HOST_A)
        self.assertEqual(all_alerts[0]["failure_count"], 6)
        self.assertEqual(all_alerts[1]["host"], HOST_B)

        page_two, total_two = list_alerts(db_path=self.db_path, limit=2, offset=2)
        self.assertEqual(total_two, 3)
        self.assertEqual(len(page_two), 1)
        self.assertEqual(page_two[0]["failure_count"], 5)

        host_filtered, host_total = list_alerts(db_path=self.db_path, host=HOST_B)
        self.assertEqual(host_total, 1)
        self.assertEqual(host_filtered[0]["host"], HOST_B)

        sqli_alerts, sqli_total = list_alerts(
            db_path=self.db_path, host="' OR '1'='1"
        )
        self.assertEqual(sqli_total, 0)
        self.assertEqual(sqli_alerts, [])

    def test_concurrent_store_alert_creates_single_alert(self):
        barrier = threading.Barrier(8)
        results = []
        errors = []
        lock = threading.Lock()

        def worker(offset_ms):
            try:
                barrier.wait(timeout=5)
                ts = BASE_TIME + timedelta(milliseconds=offset_ms)
                alert_id = store_alert(make_alert(ts, host=HOST_A), db_path=self.db_path)
                with lock:
                    results.append(alert_id)
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(i,))
            for i in range(8)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        created = [r for r in results if r is not None]
        self.assertEqual(len(created), 1)
        self.assertEqual(self._count_alerts(HOST_A), 1)

    def test_open_connection_busy_timeout_and_timestamp_helper(self):
        with closing(open_connection(self.db_path)) as conn:
            timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        self.assertEqual(timeout, SQLITE_BUSY_TIMEOUT_MS)

        parsed = parse_utc_timestamp("2026-12-25T12:00:00Z")
        self.assertEqual(parsed.utcoffset(), timedelta(0))
        with self.assertRaises(ValueError):
            parse_utc_timestamp("2026-12-25T12:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
