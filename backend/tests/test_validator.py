import sys
import unittest
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parent.parent)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from validator import validate_event


def make_event(**overrides):
    event = {
        "request_id": 1,
        "timestamp": "2026-12-25T12:00:00Z",
        "host": "0a1b2c3d.web-security-academy.net",
        "port": 443,
        "https": True,
        "method": "POST",
        "path": "/login",
        "status_code": 200,
        "outcome": "FAILURE",
    }
    event.update(overrides)
    return event


class TestValidator(unittest.TestCase):

    def test_valid_failure_and_unknown_events(self):
        self.assertIsNone(validate_event(make_event(outcome="FAILURE")))
        self.assertIsNone(validate_event(make_event(outcome="UNKNOWN")))

    def test_non_dict_rejected(self):
        self.assertEqual(validate_event([]), "Event must be a JSON object")
        self.assertEqual(validate_event("x"), "Event must be a JSON object")

    def test_missing_and_extra_fields_rejected(self):
        missing = make_event()
        del missing["outcome"]
        self.assertEqual(
            validate_event(missing),
            "Missing or unexpected event fields",
        )
        extra = make_event(extra="nope")
        self.assertEqual(
            validate_event(extra),
            "Missing or unexpected event fields",
        )

    def test_request_id_validation(self):
        self.assertIsNone(validate_event(make_event(request_id=0)))
        self.assertEqual(
            validate_event(make_event(request_id=-1)),
            "Invalid request_id",
        )
        self.assertEqual(
            validate_event(make_event(request_id=True)),
            "Invalid request_id",
        )
        self.assertEqual(
            validate_event(make_event(request_id="1")),
            "Invalid request_id",
        )

    def test_timestamp_validation(self):
        for bad_ts in [
            "2026-12-25T12:00:00+00:00",
            12345,
        ]:
            self.assertEqual(
                validate_event(make_event(timestamp=bad_ts)),
                "Timestamp must be UTC",
            )
        for bad_utc in [
            "not-a-timestampZ",
            "2026-12-25Z",
            "2026-12-25T12:00:00+02:00Z",
            "2026-12-25TZ",
        ]:
            self.assertEqual(
                validate_event(make_event(timestamp=bad_utc)),
                "Invalid timestamp",
            )
        self.assertIsNone(
            validate_event(make_event(timestamp="2026-12-25T12:00:00.123456Z"))
        )

    def test_host_scope_validation(self):
        for bad_host in [
            "example.com",
            "evil.web-security-academy.net.attacker.com",
            "a.b.web-security-academy.net",
            "web-security-academy.net",
            "bad_host.web-security-academy.net",
        ]:
            self.assertEqual(
                validate_event(make_event(host=bad_host)),
                "Host outside permitted lab domain",
            )
        too_long = ("a" * 230) + ".web-security-academy.net"
        self.assertEqual(
            validate_event(make_event(host=too_long)),
            "Invalid host",
        )

    def test_port_https_method_path_status_outcome(self):
        for bad_port in [0, 65536, False, "443"]:
            self.assertEqual(
                validate_event(make_event(port=bad_port)),
                "Invalid port",
            )
        self.assertIsNone(validate_event(make_event(port=1)))
        self.assertIsNone(validate_event(make_event(port=65535)))

        self.assertEqual(
            validate_event(make_event(https=1)),
            "Invalid HTTPS value",
        )
        self.assertEqual(
            validate_event(make_event(method="GET")),
            "Invalid HTTP method",
        )
        self.assertEqual(
            validate_event(make_event(path="/admin")),
            "Invalid authentication path",
        )
        for bad_status in [99, 600, True, "200"]:
            self.assertEqual(
                validate_event(make_event(status_code=bad_status)),
                "Invalid HTTP status code",
            )
        self.assertEqual(
            validate_event(make_event(outcome="SUCCESS")),
            "Invalid authentication outcome",
        )


if __name__ == "__main__":
    unittest.main()
