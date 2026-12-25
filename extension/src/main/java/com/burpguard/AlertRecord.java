package com.burpguard;

import java.util.Objects;

public record AlertRecord(
    long id,
    String detectionType,
    String severity,
    String host,
    String timestamp,
    int failureCount,
    int threshold,
    int windowSeconds
) {
    public AlertRecord {
        Objects.requireNonNull(detectionType, "detectionType");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(host, "host");
        Objects.requireNonNull(timestamp, "timestamp");
    }
}
