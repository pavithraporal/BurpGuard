import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app import create_app

SYNTHETIC_TOKEN = "a" * 64
WRONG_TOKEN = "b" * 64
BASE_TIME = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


def make_event(request_id, ts_offset=0, host="lab-api.web-security-academy.net", outcome="FAILURE"):
    ts = (BASE_TIME + timedelta(seconds=ts_offset)).isoformat().replace("+00:00", "Z")
    return {
        "request_id": request_id,
        "timestamp": ts,
        "host": host,
        "port": 443,
        "https": True,
        "method": "POST",
        "path": "/login",
        "status_code": 200,
        "outcome": outcome,
    }


class TestBackendApi(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "api_test.db"
        self.app = create_app(token=SYNTHETIC_TOKEN, db_path=self.db_path)
        self.client = self.app.test_client()
        self.auth_headers = {"X-BurpGuard-Token": SYNTHETIC_TOKEN}

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_create_app_rejects_invalid_token_format(self):
        with self.assertRaises(RuntimeError):
            create_app(token="short", db_path=self.db_path)

    def test_health_endpoint_unauthenticated(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.get_json(),
            {"status": "healthy", "service": "BurpGuard Backend"},
        )

    def test_auth_required_on_events_endpoint(self):
        payload = make_event(1)
        for headers in [{}, {"X-BurpGuard-Token": WRONG_TOKEN}]:
            resp = self.client.post("/api/events", json=payload, headers=headers)
            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.get_json()["message"], "Unauthorized")

    def test_invalid_content_type_json_and_schema(self):
        resp = self.client.post(
            "/api/events",
            data="plain text",
            headers={**self.auth_headers, "Content-Type": "text/plain"},
        )
        self.assertEqual(resp.status_code, 400)

        resp = self.client.post(
            "/api/events",
            data="{not-json",
            headers={**self.auth_headers, "Content-Type": "application/json"},
        )
        self.assertEqual(resp.status_code, 400)

        bad_scope = make_event(1, host="unauthorized.example.com")
        resp = self.client.post("/api/events", json=bad_scope, headers=self.auth_headers)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(
            resp.get_json()["message"],
            "Host outside permitted lab domain",
        )

    def test_payload_too_large_returns_413(self):
        oversized = json.dumps({"pad": "x" * (16 * 1024 + 64)})
        resp = self.client.post(
            "/api/events",
            data=oversized,
            headers={**self.auth_headers, "Content-Type": "application/json"},
        )
        self.assertEqual(resp.status_code, 413)
        self.assertEqual(resp.get_json()["message"], "Payload too large")

    def test_event_to_alert_cooldown_and_realert_at_120s(self):
        # First 4 failures -> NO_ALERT
        for i in range(4):
            resp = self.client.post(
                "/api/events",
                json=make_event(i + 1, ts_offset=i),
                headers=self.auth_headers,
            )
            self.assertEqual(resp.status_code, 200)
            body = resp.get_json()
            self.assertEqual(body["detection_status"], "NO_ALERT")
            self.assertIsNone(body["alert_id"])

        # 5th failure at t=4 -> ALERT_CREATED
        resp = self.client.post(
            "/api/events",
            json=make_event(5, ts_offset=4),
            headers=self.auth_headers,
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["detection_status"], "ALERT_CREATED")
        first_alert_id = body["alert_id"]
        self.assertIsNotNone(first_alert_id)

        # 6th failure at t=5 (inside 120s cooldown) -> ALERT_SUPPRESSED
        resp = self.client.post(
            "/api/events",
            json=make_event(6, ts_offset=5),
            headers=self.auth_headers,
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["detection_status"], "ALERT_SUPPRESSED")
        self.assertIsNone(body["alert_id"])

        # Burst at t=124 (exactly 120s after alert at t=4) -> re-alert permitted
        for i in range(4):
            self.client.post(
                "/api/events",
                json=make_event(10 + i, ts_offset=120 + i),
                headers=self.auth_headers,
            )
        resp = self.client.post(
            "/api/events",
            json=make_event(14, ts_offset=124),
            headers=self.auth_headers,
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["detection_status"], "ALERT_CREATED")
        self.assertGreater(body["alert_id"], first_alert_id)

    def test_all_api_routes_require_authentication(self):
        for method, path in [
            ("GET", "/api/alerts"),
            ("GET", "/api/nonexistent"),
            ("POST", "/api/events"),
        ]:
            for headers in [{}, {"X-BurpGuard-Token": WRONG_TOKEN}]:
                with self.subTest(method=method, path=path, has_header=bool(headers)):
                    resp = self.client.open(path, method=method, headers=headers)
                    self.assertEqual(resp.status_code, 401)
                    self.assertEqual(resp.get_json()["message"], "Unauthorized")

    def test_get_alerts_empty_db(self):
        resp = self.client.get("/api/alerts", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.get_json(),
            {
                "status": "ok",
                "alerts": [],
                "count": 0,
                "total": 0,
                "limit": 50,
                "offset": 0,
            },
        )

    def test_get_alerts_pagination_and_filters(self):
        # Create 5 failures on host A (t=0..4) -> alert #1
        for i in range(5):
            self.client.post(
                "/api/events",
                json=make_event(i + 1, ts_offset=i, host="host-a.web-security-academy.net"),
                headers=self.auth_headers,
            )
        # Create 5 failures on host B (t=10..14) -> alert #2 (newer)
        for i in range(5):
            self.client.post(
                "/api/events",
                json=make_event(10 + i, ts_offset=10 + i, host="host-b.web-security-academy.net"),
                headers=self.auth_headers,
            )

        resp = self.client.get(
            "/api/alerts?limit=1&offset=0",
            headers=self.auth_headers,
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["total"], 2)
        self.assertEqual(body["count"], 1)
        self.assertEqual(body["limit"], 1)
        self.assertEqual(body["offset"], 0)
        alert = body["alerts"][0]
        self.assertEqual(alert["host"], "host-b.web-security-academy.net")
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(alert["detection_type"], "POTENTIAL_BRUTE_FORCE")
        self.assertEqual(alert["failure_count"], 5)
        self.assertEqual(alert["threshold"], 5)
        self.assertEqual(alert["window_seconds"], 60)
        self.assertIn("id", alert)
        self.assertIn("timestamp", alert)

        resp = self.client.get(
            "/api/alerts?host=host-a.web-security-academy.net&severity=MEDIUM&detection_type=POTENTIAL_BRUTE_FORCE",
            headers=self.auth_headers,
        )
        self.assertEqual(resp.status_code, 200)
        filtered = resp.get_json()
        self.assertEqual(filtered["total"], 1)
        self.assertEqual(filtered["alerts"][0]["host"], "host-a.web-security-academy.net")

    def test_get_alerts_rejects_invalid_query_params(self):
        for query in [
            "unknown=1",
            "limit=0",
            "limit=201",
            "limit=-5",
            "limit=abc",
            "offset=-1",
            "offset=100001",
            "offset=1.5",
            "host=evil.example.com",
            "host=' OR '1'='1",
            "severity=INVALID",
            "severity=medium",
            "detection_type=bad-type!",
        ]:
            with self.subTest(query=query):
                resp = self.client.get(
                    f"/api/alerts?{query}",
                    headers=self.auth_headers,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(resp.get_json()["status"], "error")

    def test_get_alerts_handles_sqlite_error(self):
        with patch("app.list_alerts", side_effect=sqlite3.OperationalError("boom")):
            resp = self.client.get("/api/alerts", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(
            resp.get_json(),
            {"status": "error", "message": "Alert retrieval failed"},
        )


if __name__ == "__main__":
    unittest.main()
