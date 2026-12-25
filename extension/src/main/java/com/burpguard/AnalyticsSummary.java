package com.burpguard;

import java.util.List;

public record AnalyticsSummary(
    int totalEvents,
    int failureEvents,
    int unknownEvents,
    int totalAlerts,
    int monitoredHosts,
    List<String> hosts,
    int lowAlerts,
    int mediumAlerts,
    int highAlerts,
    int criticalAlerts,
    List<TimelineBucket> timeline
) {
    public AnalyticsSummary {
        hosts = List.copyOf(hosts);
        timeline = List.copyOf(timeline);
    }
}
