package com.burpguard;

public record DetectionSettings(
    int failureThreshold,
    int timeWindowSeconds,
    int alertCooldownSeconds
) {
    public static final int DEFAULT_FAILURE_THRESHOLD = 5;
    public static final int DEFAULT_TIME_WINDOW_SECONDS = 60;
    public static final int DEFAULT_ALERT_COOLDOWN_SECONDS = 120;

    public DetectionSettings {
        if (failureThreshold < 1 || failureThreshold > 100) {
            throw new IllegalArgumentException("Failure threshold must be between 1 and 100.");
        }
        if (timeWindowSeconds < 10 || timeWindowSeconds > 3600) {
            throw new IllegalArgumentException("Time window must be between 10 and 3600 seconds.");
        }
        if (alertCooldownSeconds < 10 || alertCooldownSeconds > 86400) {
            throw new IllegalArgumentException("Alert cooldown must be between 10 and 86400 seconds.");
        }
    }

    public static DetectionSettings defaults() {
        return new DetectionSettings(
            DEFAULT_FAILURE_THRESHOLD,
            DEFAULT_TIME_WINDOW_SECONDS,
            DEFAULT_ALERT_COOLDOWN_SECONDS
        );
    }

    public String toJson() {
        return """
            {"failure_threshold": %d, "time_window_seconds": %d, "alert_cooldown_seconds": %d}
            """.formatted(
                failureThreshold,
                timeWindowSeconds,
                alertCooldownSeconds
            ).strip();
    }
}
