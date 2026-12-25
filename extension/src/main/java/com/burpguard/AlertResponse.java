package com.burpguard;

import java.util.List;

public record AlertResponse(
    List<AlertRecord> alerts,
    int count,
    int total,
    int limit,
    int offset
) {
    public AlertResponse {
        alerts = List.copyOf(alerts);
    }
}
