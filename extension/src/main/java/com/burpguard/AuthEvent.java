
package com.burpguard;

import java.time.Instant;

public record AuthEvent(
    int requestId,
    Instant timestamp,
    String host,
    int port,
    boolean https,
    int statusCode,
    String outcome
) {

    public AuthEvent {

        if (requestId < 0
            || timestamp == null
            || host == null
            || !host.matches(
                "[a-zA-Z0-9-]+\\.web-security-academy\\.net"
            )
            || host.length() > 253
            || port < 1
            || port > 65535
            || statusCode < 100
            || statusCode > 599
            || (!"FAILURE".equals(outcome)
                && !"UNKNOWN".equals(outcome))) {

            throw new IllegalArgumentException(
                "Invalid authentication metadata"
            );
        }
    }

    public String toJson() {

        return """
            {
                "request_id": %d,
                "timestamp": "%s",
                "host": "%s",
                "port": %d,
                "https": %b,
                "method": "POST",
                "path": "/login",
                "status_code": %d,
                "outcome": "%s"
            }
            """.formatted(
                requestId,
                timestamp.toString(),
                host,
                port,
                https,
                statusCode,
                outcome
            );
    }
}

