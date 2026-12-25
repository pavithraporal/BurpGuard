package com.burpguard;

import java.util.Objects;

public record TimelineBucket(
    String bucketStart,
    int totalEvents,
    int failureEvents,
    int unknownEvents,
    int alerts
) {
    public TimelineBucket {
        Objects.requireNonNull(bucketStart, "bucketStart");
    }
}
