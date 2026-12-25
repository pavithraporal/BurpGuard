package com.burpguard;

import java.util.List;

public record EventResponse(
    List<EventRecord> events,
    int count,
    int total,
    int limit,
    int offset
) {
    public EventResponse {
        events = List.copyOf(events);
    }
}
