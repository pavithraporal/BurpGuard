
import hmac
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path

from flask import Flask, request, jsonify

from validator import validate_event
from detection_config import (
    SETTINGS_BOUNDS,
    default_detection_settings,
    validate_detection_settings,
)
from storage import (
    DB_PATH,
    initialize_database,
    list_events,
    parse_utc_timestamp,
    store_event,
)
from detector import detect_threat
from alert_storage import (
    get_analytics_summary,
    initialize_alert_table,
    list_alerts,
    store_alert,
)

TOKEN_FILE = (
    Path(__file__).resolve().parent.parent
    / "config"
    / "backend.token"
)

ALLOWED_ALERT_PARAMS = {
    "limit",
    "offset",
    "host",
    "severity",
    "detection_type",
    "since",
    "until",
}
ALLOWED_EVENT_PARAMS = {
    "limit",
    "offset",
    "host",
    "outcome",
    "since",
    "until",
}
ALLOWED_ANALYTICS_PARAMS = {
    "host",
    "since",
    "until",
    "bucket_minutes",
}
ALLOWED_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
ALLOWED_OUTCOMES = {"FAILURE", "UNKNOWN"}
HOST_PATTERN = re.compile(r"[a-zA-Z0-9-]+\.web-security-academy\.net")
DETECTION_TYPE_PATTERN = re.compile(r"[A-Z0-9_]{1,64}")
MAX_ALERT_LIMIT = 200
DEFAULT_ALERT_LIMIT = 50
MAX_ALERT_OFFSET = 100000
DEFAULT_BUCKET_MINUTES = 5
MAX_BUCKET_MINUTES = 60
SETTINGS_FILENAME = "detection_settings.json"


def _parse_bounded_int(raw_value, name, minimum, maximum):
    if not raw_value.isascii() or not raw_value.isdigit():
        return None, f"Invalid {name}"
    value = int(raw_value)
    if not minimum <= value <= maximum:
        return None, f"Invalid {name}"
    return value, None


def _has_duplicate_params(args):
    return any(len(values) > 1 for _, values in args.lists())


def _parse_time_range(args):
    since = args.get("since")
    until = args.get("until")
    since_dt = None
    until_dt = None

    if since is not None:
        try:
            since_dt = parse_utc_timestamp(since)
        except ValueError:
            return None, None, "Invalid since timestamp"

    if until is not None:
        try:
            until_dt = parse_utc_timestamp(until)
        except ValueError:
            return None, None, "Invalid until timestamp"

    if since_dt is not None and until_dt is not None and since_dt > until_dt:
        return None, None, "Invalid time range"

    return since, until, None


def _load_detection_settings(settings_path):
    defaults = default_detection_settings()
    if not settings_path.exists():
        return defaults
    try:
        raw = json.loads(settings_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return defaults
    if validate_detection_settings(raw) is not None:
        return defaults
    return raw


def _save_detection_settings(settings_path, settings):
    settings_path.parent.mkdir(mode=0o700, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=settings_path.parent,
        prefix=".settings_",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(settings, handle, indent=2)
            handle.write("\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, settings_path)
    except OSError:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def create_app(token=None, db_path=None):
    app = Flask(__name__)

    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    if token is None:
        backend_token = TOKEN_FILE.read_text(
            encoding="ascii"
        ).strip()
    else:
        backend_token = token

    if (
        not isinstance(backend_token, str)
        or not re.fullmatch(r"[0-9a-f]{64}", backend_token)
    ):
        raise RuntimeError("Invalid backend authentication token")

    target_db = DB_PATH if db_path is None else Path(db_path)
    settings_path = target_db.parent / SETTINGS_FILENAME

    app.config["BACKEND_TOKEN"] = backend_token
    app.config["DB_PATH"] = target_db
    app.config["SETTINGS_PATH"] = settings_path

    initialize_database(target_db)
    initialize_alert_table(target_db)
    app.config["DETECTION_SETTINGS"] = _load_detection_settings(settings_path)

    @app.before_request
    def authenticate_api():

        if request.path == "/api" or request.path.startswith("/api/"):

            supplied_token = request.headers.get(
                "X-BurpGuard-Token", ""
            )

            if not hmac.compare_digest(
                supplied_token.encode("utf-8"),
                app.config["BACKEND_TOKEN"].encode("ascii")
            ):
                return jsonify({
                    "status": "error",
                    "message": "Unauthorized"
                }), 401

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.route("/health", methods=["GET"])
    def health():

        return jsonify({
            "status": "healthy",
            "service": "BurpGuard Backend"
        }), 200

    @app.route("/api/alerts", methods=["GET"])
    def get_alerts():

        if _has_duplicate_params(request.args):
            return jsonify({
                "status": "error",
                "message": "Duplicate query parameter"
            }), 400

        unexpected = set(request.args.keys()) - ALLOWED_ALERT_PARAMS
        if unexpected:
            return jsonify({
                "status": "error",
                "message": "Unexpected query parameter"
            }), 400

        limit = DEFAULT_ALERT_LIMIT
        if "limit" in request.args:
            limit, err = _parse_bounded_int(
                request.args.get("limit", ""),
                "limit",
                1,
                MAX_ALERT_LIMIT
            )
            if err:
                return jsonify({
                    "status": "error",
                    "message": err
                }), 400

        offset = 0
        if "offset" in request.args:
            offset, err = _parse_bounded_int(
                request.args.get("offset", ""),
                "offset",
                0,
                MAX_ALERT_OFFSET
            )
            if err:
                return jsonify({
                    "status": "error",
                    "message": err
                }), 400

        host = request.args.get("host")
        if host is not None:
            if len(host) > 253 or not HOST_PATTERN.fullmatch(host):
                return jsonify({
                    "status": "error",
                    "message": "Invalid host"
                }), 400

        severity = request.args.get("severity")
        if severity is not None and severity not in ALLOWED_SEVERITIES:
            return jsonify({
                "status": "error",
                "message": "Invalid severity"
            }), 400

        detection_type = request.args.get("detection_type")
        if detection_type is not None:
            if not DETECTION_TYPE_PATTERN.fullmatch(detection_type):
                return jsonify({
                    "status": "error",
                    "message": "Invalid detection_type"
                }), 400

        since, until, err = _parse_time_range(request.args)
        if err:
            return jsonify({
                "status": "error",
                "message": err
            }), 400

        try:
            alerts, total = list_alerts(
                db_path=app.config["DB_PATH"],
                limit=limit,
                offset=offset,
                host=host,
                severity=severity,
                detection_type=detection_type,
                since=since,
                until=until
            )
        except sqlite3.Error:
            app.logger.error("Alert retrieval failed")
            return jsonify({
                "status": "error",
                "message": "Alert retrieval failed"
            }), 500

        return jsonify({
            "status": "ok",
            "alerts": alerts,
            "count": len(alerts),
            "total": total,
            "limit": limit,
            "offset": offset
        }), 200

    @app.route("/api/events", methods=["GET"])
    def get_events():

        if _has_duplicate_params(request.args):
            return jsonify({
                "status": "error",
                "message": "Duplicate query parameter"
            }), 400

        unexpected = set(request.args.keys()) - ALLOWED_EVENT_PARAMS
        if unexpected:
            return jsonify({
                "status": "error",
                "message": "Unexpected query parameter"
            }), 400

        limit = DEFAULT_ALERT_LIMIT
        if "limit" in request.args:
            limit, err = _parse_bounded_int(
                request.args.get("limit", ""),
                "limit",
                1,
                MAX_ALERT_LIMIT
            )
            if err:
                return jsonify({
                    "status": "error",
                    "message": err
                }), 400

        offset = 0
        if "offset" in request.args:
            offset, err = _parse_bounded_int(
                request.args.get("offset", ""),
                "offset",
                0,
                MAX_ALERT_OFFSET
            )
            if err:
                return jsonify({
                    "status": "error",
                    "message": err
                }), 400

        host = request.args.get("host")
        if host is not None:
            if len(host) > 253 or not HOST_PATTERN.fullmatch(host):
                return jsonify({
                    "status": "error",
                    "message": "Invalid host"
                }), 400

        outcome = request.args.get("outcome")
        if outcome is not None and outcome not in ALLOWED_OUTCOMES:
            return jsonify({
                "status": "error",
                "message": "Invalid outcome"
            }), 400

        since, until, err = _parse_time_range(request.args)
        if err:
            return jsonify({
                "status": "error",
                "message": err
            }), 400

        try:
            events, total = list_events(
                db_path=app.config["DB_PATH"],
                limit=limit,
                offset=offset,
                host=host,
                outcome=outcome,
                since=since,
                until=until
            )
        except sqlite3.Error:
            app.logger.error("Event retrieval failed")
            return jsonify({
                "status": "error",
                "message": "Event retrieval failed"
            }), 500

        return jsonify({
            "status": "ok",
            "events": events,
            "count": len(events),
            "total": total,
            "limit": limit,
            "offset": offset
        }), 200

    @app.route("/api/analytics", methods=["GET"])
    def get_analytics():

        if _has_duplicate_params(request.args):
            return jsonify({
                "status": "error",
                "message": "Duplicate query parameter"
            }), 400

        unexpected = set(request.args.keys()) - ALLOWED_ANALYTICS_PARAMS
        if unexpected:
            return jsonify({
                "status": "error",
                "message": "Unexpected query parameter"
            }), 400

        host = request.args.get("host")
        if host is not None:
            if len(host) > 253 or not HOST_PATTERN.fullmatch(host):
                return jsonify({
                    "status": "error",
                    "message": "Invalid host"
                }), 400

        bucket_minutes = DEFAULT_BUCKET_MINUTES
        if "bucket_minutes" in request.args:
            bucket_minutes, err = _parse_bounded_int(
                request.args.get("bucket_minutes", ""),
                "bucket_minutes",
                1,
                MAX_BUCKET_MINUTES
            )
            if err:
                return jsonify({
                    "status": "error",
                    "message": err
                }), 400

        since, until, err = _parse_time_range(request.args)
        if err:
            return jsonify({
                "status": "error",
                "message": err
            }), 400

        try:
            summary = get_analytics_summary(
                db_path=app.config["DB_PATH"],
                host=host,
                since=since,
                until=until,
                bucket_minutes=bucket_minutes
            )
        except sqlite3.Error:
            app.logger.error("Analytics retrieval failed")
            return jsonify({
                "status": "error",
                "message": "Analytics retrieval failed"
            }), 500

        return jsonify({
            "status": "ok",
            **summary
        }), 200

    @app.route("/api/settings", methods=["GET"])
    def get_settings():
        return jsonify({
            "status": "ok",
            "settings": app.config["DETECTION_SETTINGS"],
            "defaults": default_detection_settings(),
            "bounds": {
                key: {"min": bounds[0], "max": bounds[1]}
                for key, bounds in SETTINGS_BOUNDS.items()
            },
        }), 200

    @app.route("/api/settings", methods=["PUT"])
    def update_settings():
        if not request.is_json:
            return jsonify({
                "status": "error",
                "message": "Content-Type must be application/json"
            }), 400

        data = request.get_json(silent=True)
        if data is None:
            return jsonify({
                "status": "error",
                "message": "Invalid JSON payload"
            }), 400

        err = validate_detection_settings(data)
        if err:
            return jsonify({
                "status": "error",
                "message": err
            }), 400

        try:
            _save_detection_settings(app.config["SETTINGS_PATH"], data)
        except OSError:
            app.logger.error("Settings persistence failed")
            return jsonify({
                "status": "error",
                "message": "Settings storage failed"
            }), 500

        app.config["DETECTION_SETTINGS"] = dict(data)
        return jsonify({
            "status": "ok",
            "settings": app.config["DETECTION_SETTINGS"],
        }), 200

    @app.route("/api/events", methods=["POST"])
    def receive_event():

        if not request.is_json:
            return jsonify({
                "status": "error",
                "message": "Content-Type must be application/json"
            }), 400

        data = request.get_json(silent=True)

        if data is None:
            return jsonify({
                "status": "error",
                "message": "Invalid JSON payload"
            }), 400

        error = validate_event(data)

        if error:
            return jsonify({
                "status": "error",
                "message": error
            }), 400

        current_db = app.config["DB_PATH"]

        try:
            event_id = store_event(data, db_path=current_db)

        except sqlite3.Error:

            app.logger.error("Database insertion failed")

            return jsonify({
                "status": "error",
                "message": "Event storage failed"
            }), 500

        alert_id = None
        detection_status = "NO_ALERT"

        settings = app.config["DETECTION_SETTINGS"]

        try:

            alert = detect_threat(
                data,
                db_path=current_db,
                threshold=settings["failure_threshold"],
                window_seconds=settings["time_window_seconds"]
            )

            if alert is not None:

                alert_id = store_alert(
                    alert,
                    db_path=current_db,
                    cooldown_seconds=settings["alert_cooldown_seconds"]
                )

                if alert_id is not None:

                    detection_status = "ALERT_CREATED"

                    app.logger.warning(
                        "SECURITY ALERT | Type: %s | "
                        "Host: %s | Failures: %s | "
                        "Severity: %s | Alert ID: %s",
                        alert["detection_type"],
                        alert["host"],
                        alert["failure_count"],
                        alert["severity"],
                        alert_id
                    )

                else:
                    detection_status = "ALERT_SUPPRESSED"

        except (sqlite3.Error, ValueError):

            detection_status = "DETECTION_ERROR"
            app.logger.error("Threat detection failed")

        return jsonify({
            "status": "received",
            "message": "Event stored successfully",
            "event_id": event_id,
            "detection_status": detection_status,
            "alert_id": alert_id
        }), 200

    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            "status": "error",
            "message": "Not found"
        }), 404

    @app.errorhandler(405)
    def method_not_allowed(error):
        return jsonify({
            "status": "error",
            "message": "Method not allowed"
        }), 405

    @app.errorhandler(413)
    def payload_too_large(error):

        return jsonify({
            "status": "error",
            "message": "Payload too large"
        }), 413

    return app


if __name__ == "__main__":

    app = create_app()
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

