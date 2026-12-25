import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app import create_app

SYNTHETIC_TOKEN = "f" * 64
WRONG_TOKEN = "0" * 64
BASE_TIME = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


def iso_utc(offset_seconds=0):
    return (
        (BASE_TIME + timedelta(seconds=offset_seconds))
        .isoformat()
        .replace("+00:00", "Z")
    )


def make_event(request_id, ts_offset=0, host="host-a.web-security-academy.net", outcome="FAILURE"):
    return {
        "request_id": request_id,
        "timestamp": iso_utc(ts_offset),
        "host": host,
        "port": 443,
        "https": True,
        "method": "POST",
        "path": "/login",
        "status_code": 200,
        "outcome": outcome,
    }


class TestPhase10MonitoringAndSettings(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "phase10_test.db"
        self.app = create_app(token=SYNTHETIC_TOKEN, db_path=self.db_path)
        self.client = self.app.test_client()
        self.auth_headers = {"X-BurpGuard-Token": SYNTHETIC_TOKEN}

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _seed_sample_data(self):
        # 5 failures on host-a at t=0..4 -> alert #1
        for i in range(5):
            resp = self.client.post(
                "/api/events",
                json=make_event(i + 1, ts_offset=i, host="host-a.web-security-academy.net", outcome="FAILURE"),
                headers=self.auth_headers,
            )
            self.assertEqual(resp.status_code, 200)
        # 2 unknown events on host-b at t=360..361 (next 5m bucket)
        for i in range(2):
            resp = self.client.post(
                "/api/events",
                json=make_event(20 + i, ts_offset=360 + i, host="host-b.web-security-academy.net", outcome="UNKNOWN"),
                headers=self.auth_headers,
            )
            self.assertEqual(resp.status_code, 200)

    def test_new_routes_require_authentication(self):
        for method, path in [
            ("GET", "/api/events"),
            ("GET", "/api/analytics"),
            ("GET", "/api/settings"),
            ("PUT", "/api/settings"),
        ]:
            for headers in [{}, {"X-BurpGuard-Token": WRONG_TOKEN}]:
                with self.subTest(method=method, path=path, has_header=bool(headers)):
                    resp = self.client.open(path, method=method, headers=headers)
                    self.assertEqual(resp.status_code, 401)

    def test_get_events_pagination_filters_and_validation(self):
        self._seed_sample_data()

        resp = self.client.get("/api/events?limit=2&offset=0", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["total"], 7)
        self.assertEqual(body["count"], 2)
        self.assertEqual(body["events"][0]["host"], "host-b.web-security-academy.net")
        self.assertEqual(body["events"][0]["outcome"], "UNKNOWN")
        self.assertIs(body["events"][0]["https"], True)

        resp = self.client.get(
            f"/api/events?host=host-a.web-security-academy.net&outcome=FAILURE&since={iso_utc(1)}&until={iso_utc(3)}",
            headers=self.auth_headers,
        )
        self.assertEqual(resp.status_code, 200)
        filtered = resp.get_json()
        self.assertEqual(filtered["total"], 3)
        self.assertEqual(filtered["count"], 3)

        for bad_query in [
            "unknown=1",
            "limit=0",
            "limit=201",
            "offset=-1",
            "outcome=SUCCESS",
            "host=evil.com",
            "since=not-utc",
            f"since={iso_utc(10)}&until={iso_utc(5)}",
        ]:
            with self.subTest(bad_query=bad_query):
                bad = self.client.get(f"/api/events?{bad_query}", headers=self.auth_headers)
                self.assertEqual(bad.status_code, 400)

    def test_get_alerts_time_range_filter(self):
        self._seed_sample_data()

        in_range = self.client.get(
            f"/api/alerts?since={iso_utc(0)}&until={iso_utc(10)}",
            headers=self.auth_headers,
        )
        self.assertEqual(in_range.status_code, 200)
        self.assertEqual(in_range.get_json()["total"], 1)

        out_of_range = self.client.get(
            f"/api/alerts?since={iso_utc(300)}&until={iso_utc(400)}",
            headers=self.auth_headers,
        )
        self.assertEqual(out_of_range.status_code, 200)
        self.assertEqual(out_of_range.get_json()["total"], 0)

        bad_range = self.client.get(
            f"/api/alerts?since={iso_utc(50)}&until={iso_utc(10)}",
            headers=self.auth_headers,
        )
        self.assertEqual(bad_range.status_code, 400)

    def test_analytics_summary_hosts_severity_and_timeline(self):
        self._seed_sample_data()

        resp = self.client.get("/api/analytics?bucket_minutes=5", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["total_events"], 7)
        self.assertEqual(data["failure_events"], 5)
        self.assertEqual(data["unknown_events"], 2)
        self.assertEqual(data["total_alerts"], 1)
        self.assertEqual(data["monitored_hosts"], 2)
        self.assertEqual(
            data["hosts"],
            [
                "host-a.web-security-academy.net",
                "host-b.web-security-academy.net",
            ],
        )
        self.assertEqual(data["severity_counts"]["MEDIUM"], 1)
        self.assertEqual(len(data["timeline"]), 2)
        self.assertEqual(data["timeline"][0]["failure_events"], 5)
        self.assertEqual(data["timeline"][0]["alerts"], 1)
        self.assertEqual(data["timeline"][1]["unknown_events"], 2)

        host_resp = self.client.get(
            "/api/analytics?host=host-b.web-security-academy.net",
            headers=self.auth_headers,
        )
        self.assertEqual(host_resp.status_code, 200)
        host_data = host_resp.get_json()
        self.assertEqual(host_data["total_events"], 2)
        self.assertEqual(host_data["failure_events"], 0)
        self.assertEqual(host_data["total_alerts"], 0)
        self.assertEqual(host_data["monitored_hosts"], 2)

        for bad_query in ["bucket_minutes=0", "bucket_minutes=61", "extra=1", "host=bad.example"]:
            self.assertEqual(
                self.client.get(f"/api/analytics?{bad_query}", headers=self.auth_headers).status_code,
                400,
            )

    def test_settings_defaults_update_validation_and_persistence(self):
        resp = self.client.get("/api/settings", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(
            body["settings"],
            {
                "failure_threshold": 5,
                "time_window_seconds": 60,
                "alert_cooldown_seconds": 120,
            },
        )

        # Reject invalid payloads
        for bad_payload in [
            {"failure_threshold": 0, "time_window_seconds": 60, "alert_cooldown_seconds": 120},
            {"failure_threshold": True, "time_window_seconds": 60, "alert_cooldown_seconds": 120},
            {"failure_threshold": 5, "time_window_seconds": 5, "alert_cooldown_seconds": 120},
            {"failure_threshold": 5, "time_window_seconds": 60, "alert_cooldown_seconds": 999999},
            {"failure_threshold": 5, "time_window_seconds": 60},
            {"failure_threshold": 5, "time_window_seconds": 60, "alert_cooldown_seconds": 120, "extra": 1},
        ]:
            with self.subTest(bad_payload=bad_payload):
                r = self.client.put("/api/settings", json=bad_payload, headers=self.auth_headers)
                self.assertEqual(r.status_code, 400)

        new_settings = {
            "failure_threshold": 2,
            "time_window_seconds": 30,
            "alert_cooldown_seconds": 45,
        }
        upd = self.client.put("/api/settings", json=new_settings, headers=self.auth_headers)
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.get_json()["settings"], new_settings)

        # Verify threshold=2 triggers alert on 2nd failure immediately
        self.client.post("/api/events", json=make_event(1, ts_offset=0), headers=self.auth_headers)
        second = self.client.post("/api/events", json=make_event(2, ts_offset=1), headers=self.auth_headers)
        self.assertEqual(second.get_json()["detection_status"], "ALERT_CREATED")

        # Verify persistence across create_app reload
        reloaded = create_app(token=SYNTHETIC_TOKEN, db_path=self.db_path)
        reloaded_settings = reloaded.test_client().get("/api/settings", headers=self.auth_headers)
        self.assertEqual(reloaded_settings.get_json()["settings"], new_settings)

        settings_file = self.db_path.parent / "detection_settings.json"
        self.assertTrue(settings_file.exists())
        self.assertEqual(settings_file.stat().st_mode & 0o777, 0o600)

    def test_security_headers_duplicate_params_and_json_errors(self):
        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(health.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(health.headers.get("Cache-Control"), "no-store")

        for path in [
            "/api/alerts?limit=10&limit=20",
            "/api/events?limit=10&limit=20",
            "/api/analytics?bucket_minutes=5&bucket_minutes=10",
        ]:
            with self.subTest(path=path):
                dup = self.client.get(path, headers=self.auth_headers)
                self.assertEqual(dup.status_code, 400)
                self.assertEqual(dup.get_json()["message"], "Duplicate query parameter")

        missing = self.client.get("/api/does-not-exist", headers=self.auth_headers)
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.get_json(), {"status": "error", "message": "Not found"})

        wrong_method = self.client.delete("/api/alerts", headers=self.auth_headers)
        self.assertEqual(wrong_method.status_code, 405)
        self.assertEqual(wrong_method.get_json(), {"status": "error", "message": "Method not allowed"})

    def test_corrupt_settings_file_falls_back_to_defaults(self):
        settings_file = self.db_path.parent / "detection_settings.json"
        for bad_content in [
            "{not-valid-json",
            '{"failure_threshold": 999, "time_window_seconds": 60, "alert_cooldown_seconds": 120}',
            '{"failure_threshold": true, "time_window_seconds": 60, "alert_cooldown_seconds": 120}',
        ]:
            with self.subTest(bad_content=bad_content):
                settings_file.write_text(bad_content, encoding="utf-8")
                reloaded = create_app(token=SYNTHETIC_TOKEN, db_path=self.db_path)
                resp = reloaded.test_client().get("/api/settings", headers=self.auth_headers)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(
                    resp.get_json()["settings"],
                    {
                        "failure_threshold": 5,
                        "time_window_seconds": 60,
                        "alert_cooldown_seconds": 120,
                    },
                )

    def test_malformed_json_primitives_and_settings_edge_cases(self):
        for body in ["[]", "123", "false", '"string"', "null"]:
            with self.subTest(body=body):
                resp = self.client.post(
                    "/api/events",
                    data=body,
                    headers={**self.auth_headers, "Content-Type": "application/json"},
                )
                self.assertEqual(resp.status_code, 400)
                upd = self.client.put(
                    "/api/settings",
                    data=body,
                    headers={**self.auth_headers, "Content-Type": "application/json"},
                )
                self.assertEqual(upd.status_code, 400)

        bad_ct = self.client.put(
            "/api/settings",
            data="plain",
            headers={**self.auth_headers, "Content-Type": "text/plain"},
        )
        self.assertEqual(bad_ct.status_code, 400)


if __name__ == "__main__":
    unittest.main()
