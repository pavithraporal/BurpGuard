FAILURE_THRESHOLD = 5

TIME_WINDOW_SECONDS = 60

ALERT_COOLDOWN_SECONDS = 120

DETECTION_TYPE = "POTENTIAL_BRUTE_FORCE"

ALERT_SEVERITY = "MEDIUM"

SETTINGS_BOUNDS = {
    "failure_threshold": (1, 100),
    "time_window_seconds": (10, 3600),
    "alert_cooldown_seconds": (10, 86400),
}


def default_detection_settings():
    return {
        "failure_threshold": FAILURE_THRESHOLD,
        "time_window_seconds": TIME_WINDOW_SECONDS,
        "alert_cooldown_seconds": ALERT_COOLDOWN_SECONDS,
    }


def validate_detection_settings(payload):
    if not isinstance(payload, dict):
        return "Settings must be a JSON object"
    expected_keys = set(SETTINGS_BOUNDS.keys())
    if set(payload.keys()) != expected_keys:
        return "Missing or unexpected settings fields"
    for key, (minimum, maximum) in SETTINGS_BOUNDS.items():
        value = payload[key]
        if type(value) is not int or not minimum <= value <= maximum:
            return f"Invalid {key}"
    return None

