import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
