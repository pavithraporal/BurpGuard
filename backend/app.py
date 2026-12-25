
import hmac
import re
import sqlite3
from pathlib import Path

from flask import Flask, request, jsonify

from validator import validate_event
from storage import DB_PATH, initialize_database, store_event
from detector import detect_threat
from alert_storage import initialize_alert_table, store_alert

TOKEN_FILE = (
    Path(__file__).resolve().parent.parent
    / "config"
    / "backend.token"
)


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

    app.config["BACKEND_TOKEN"] = backend_token
    app.config["DB_PATH"] = target_db

    initialize_database(target_db)
    initialize_alert_table(target_db)

    @app.before_request
    def authenticate_event():

        if request.path == "/api/events":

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

    @app.route("/health", methods=["GET"])
    def health():

        return jsonify({
            "status": "healthy",
            "service": "BurpGuard Backend"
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

        try:

            alert = detect_threat(data, db_path=current_db)

            if alert is not None:

                alert_id = store_alert(alert, db_path=current_db)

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

