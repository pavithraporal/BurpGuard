
import re

from storage import parse_utc_timestamp

REQUIRED_FIELDS = {
    "request_id",
    "timestamp",
    "host",
    "port",
    "https",
    "method",
    "path",
    "status_code",
    "outcome"
}


def validate_event(event):

    if not isinstance(event, dict):
        return "Event must be a JSON object"

    if set(event) != REQUIRED_FIELDS:
        return "Missing or unexpected event fields"

    if type(event["request_id"]) is not int or event["request_id"] < 0:
        return "Invalid request_id"

    timestamp = event["timestamp"]

    if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
        return "Timestamp must be UTC"

    try:
        parse_utc_timestamp(timestamp)
    except ValueError:
        return "Invalid timestamp"

    host = event["host"]

    if not isinstance(host, str) or len(host) > 253:
        return "Invalid host"

    if not re.fullmatch(
        r"[a-zA-Z0-9-]+\.web-security-academy\.net",
        host
    ):
        return "Host outside permitted lab domain"

    if type(event["port"]) is not int or not 1 <= event["port"] <= 65535:
        return "Invalid port"

    if type(event["https"]) is not bool:
        return "Invalid HTTPS value"

    if event["method"] != "POST":
        return "Invalid HTTP method"

    if event["path"] != "/login":
        return "Invalid authentication path"

    if type(event["status_code"]) is not int or not 100 <= event["status_code"] <= 599:
        return "Invalid HTTP status code"

    if event["outcome"] not in ("FAILURE", "UNKNOWN"):
        return "Invalid authentication outcome"

    return None
