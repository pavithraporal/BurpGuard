package com.burpguard;

import java.util.Objects;

public record EventRecord(
    long id,
    int requestId,
    String timestamp,
    String host,
    int port,
    boolean https,
    String method,
    String path,
    int statusCode,
    String outcome
) {
    public EventRecord {
        Objects.requireNonNull(timestamp, "timestamp");
        Objects.requireNonNull(host, "host");
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(outcome, "outcome");
    }
}
