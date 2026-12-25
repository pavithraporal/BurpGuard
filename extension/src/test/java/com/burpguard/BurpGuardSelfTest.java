package com.burpguard;

import com.sun.net.httpserver.HttpServer;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public final class BurpGuardSelfTest {

    private static final String TOKEN = "c".repeat(64);
    private static int passed = 0;

    private static void check(boolean cond, String name) {
        if (!cond) {
            throw new AssertionError("FAILED: " + name);
        }
        passed++;
        System.out.println("PASS: " + name);
    }

    private static void checkThrows(Runnable action, String name) {
        try {
            action.run();
        } catch (RuntimeException ex) {
            passed++;
            System.out.println("PASS: " + name + " (" + ex.getClass().getSimpleName() + ")");
            return;
        }
        throw new AssertionError("FAILED (did not throw): " + name);
    }

    private static void testAlertParser() {
        String valid = """
            {
              "status": "ok",
              "alerts": [
                {
                  "id": 2,
                  "detection_type": "POTENTIAL_BRUTE_FORCE",
                  "severity": "MEDIUM",
                  "host": "lab-b.web-security-academy.net",
                  "timestamp": "2026-12-25T12:00:10Z",
                  "failure_count": 5,
                  "threshold": 5,
                  "window_seconds": 60
                }
              ],
              "count": 1,
              "total": 1,
              "limit": 50,
              "offset": 0
            }
            """;
        AlertResponse resp = AlertParser.parseAlertsResponse(valid);
        check(resp.count() == 1 && resp.alerts().get(0).failureCount() == 5, "parser_alerts_valid");
        check(AlertParser.parseAlertsResponse(
            "{\"status\":\"ok\",\"alerts\":[],\"count\":0,\"total\":0,\"limit\":50,\"offset\":0}"
        ).alerts().isEmpty(), "parser_alerts_empty");
        checkThrows(() -> AlertParser.parseAlertsResponse("{bad"), "parser_malformed");
        checkThrows(() -> AlertParser.parseAlertsResponse(
            "{\"status\":\"ok\",\"alerts\":[{\"id\":1.5}],\"count\":1,\"total\":1,\"limit\":50,\"offset\":0}"
        ), "parser_rejects_float");
        checkThrows(() -> AlertParser.parseAlertsResponse(
            "{\"status\":\"error\",\"alerts\":[],\"count\":0,\"total\":0,\"limit\":50,\"offset\":0}"
        ), "parser_non_ok_status");
        checkThrows(() -> AlertParser.parseAlertsResponse("{".repeat(30) + "}".repeat(30)), "parser_max_depth");
        checkThrows(() -> AlertParser.parseAlertsResponse(" ".repeat(256 * 1024 + 1)), "parser_oversized");
        checkThrows(() -> AlertParser.parseAlertsResponse(
            "{\"status\":\"ok\",\"alerts\":[{\"id\":1,\"detection_type\":\"X\",\"severity\":\"MEDIUM\",\"host\":\"a\\u12\",\"timestamp\":\"2026-12-25T12:00:00Z\",\"failure_count\":5,\"threshold\":5,\"window_seconds\":60}],\"count\":1,\"total\":1,\"limit\":50,\"offset\":0}"
        ), "parser_rejects_bad_unicode");
        checkThrows(() -> AlertParser.parseAlertsResponse(
            "{\"status\":\"ok\",\"alerts\":[],\"count\":0,\"total\":0,\"limit\":50,\"offset\":0} extra"
        ), "parser_rejects_trailing_content");

        check("NO_ALERT".equals(AlertParser.parseEventStatus(
            "{\"status\":\"received\",\"detection_status\":\"NO_ALERT\",\"event_id\":1,\"alert_id\":null}"
        )), "parser_event_no_alert");
        check("ALERT_CREATED".equals(AlertParser.parseEventStatus(
            "{\"status\":\"received\",\"detection_status\":\"ALERT_CREATED\",\"event_id\":5,\"alert_id\":1}"
        )), "parser_event_created");
        check("DETECTION_ERROR".equals(AlertParser.parseEventStatus(
            "{\"status\":\"received\",\"detection_status\":\"DETECTION_ERROR\",\"event_id\":5,\"alert_id\":null}"
        )), "parser_event_detection_error");
        checkThrows(() -> AlertParser.parseEventStatus(
            "{\"status\":\"received\",\"detection_status\":\"BOGUS\"}"
        ), "parser_event_rejects_unknown_status");
        checkThrows(() -> AlertParser.parseEventStatus(
            "{\"status\":\"error\",\"detection_status\":\"NO_ALERT\"}"
        ), "parser_event_rejects_non_received");
    }

    private static void testAuthEvent() {
        AuthEvent ev = new AuthEvent(
            7,
            Instant.parse("2026-12-25T12:00:00Z"),
            "lab-1.web-security-academy.net",
            443,
            true,
            200,
            "FAILURE"
        );
        String json = ev.toJson();
        check(json.contains("\"request_id\": 7") && json.contains("\"outcome\": \"FAILURE\""), "auth_event_json");
        checkThrows(
            () -> new AuthEvent(1, Instant.now(), "evil.example.com", 443, true, 200, "FAILURE"),
            "auth_event_rejects_host"
        );
        checkThrows(
            () -> new AuthEvent(1, Instant.now(), "lab-1.web-security-academy.net", 0, true, 200, "FAILURE"),
            "auth_event_rejects_port"
        );
    }

    private static void testBackendClientLoopback() throws Exception {
        AtomicInteger healthCode = new AtomicInteger(200);
        AtomicInteger alertsCode = new AtomicInteger(200);
        AtomicInteger eventsCode = new AtomicInteger(200);
        AtomicReference<String> alertsBody = new AtomicReference<>(
            "{\"status\":\"ok\",\"alerts\":[{\"id\":1,\"detection_type\":\"POTENTIAL_BRUTE_FORCE\",\"severity\":\"MEDIUM\",\"host\":\"lab-1.web-security-academy.net\",\"timestamp\":\"2026-12-25T12:00:04Z\",\"failure_count\":5,\"threshold\":5,\"window_seconds\":60}],\"count\":1,\"total\":1,\"limit\":50,\"offset\":0}"
        );
        AtomicReference<String> eventsBody = new AtomicReference<>(
            "{\"status\":\"received\",\"detection_status\":\"NO_ALERT\",\"event_id\":1,\"alert_id\":null}"
        );
        AtomicReference<String> receivedToken = new AtomicReference<>();
        AtomicReference<CountDownLatch> eventLatch = new AtomicReference<>(new CountDownLatch(1));
        List<String> outLogs = new CopyOnWriteArrayList<>();
        List<String> errLogs = new CopyOnWriteArrayList<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();

        server.createContext("/health", exchange -> {
            byte[] bytes = "{\"status\":\"healthy\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(healthCode.get(), bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });

        server.createContext("/api/alerts", exchange -> {
            receivedToken.set(exchange.getRequestHeaders().getFirst("X-BurpGuard-Token"));
            byte[] bytes = alertsBody.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(alertsCode.get(), bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });

        server.createContext("/api/events", exchange -> {
            receivedToken.set(exchange.getRequestHeaders().getFirst("X-BurpGuard-Token"));
            exchange.getRequestBody().readAllBytes();
            byte[] bytes = eventsBody.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(eventsCode.get(), bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
            eventLatch.get().countDown();
        });

        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + port;
            BackendClient client = new BackendClient(baseUrl, TOKEN, outLogs::add, errLogs::add);

            check(Boolean.TRUE.equals(client.checkHealth().get(3, TimeUnit.SECONDS)), "client_health_200");
            healthCode.set(503);
            check(Boolean.FALSE.equals(client.checkHealth().get(3, TimeUnit.SECONDS)), "client_health_503");

            AlertResponse resp = client.fetchAlerts(50).get(3, TimeUnit.SECONDS);
            check(TOKEN.equals(receivedToken.get()) && resp.total() == 1, "client_fetch_alerts_ok");

            alertsCode.set(401);
            boolean rejected401 = false;
            try {
                client.fetchAlerts(50).get(3, TimeUnit.SECONDS);
            } catch (Exception ex) {
                rejected401 = ex.getMessage().contains("401");
            }
            check(rejected401, "client_rejects_401");

            alertsCode.set(200);
            alertsBody.set("a".repeat(256 * 1024 + 10));
            boolean rejectedSize = false;
            try {
                client.fetchAlerts(50).get(3, TimeUnit.SECONDS);
            } catch (Exception ex) {
                rejectedSize = ex.getMessage().toLowerCase().contains("size limit");
            }
            check(rejectedSize, "client_rejects_oversized_response");

            // Event status reporting: NO_ALERT
            outLogs.clear();
            errLogs.clear();
            client.sendEvent("{\"request_id\":1}");
            check(eventLatch.get().await(3, TimeUnit.SECONDS), "client_event_no_alert_sent");
            waitForLog(() -> !outLogs.isEmpty(), 2000);
            check(outLogs.stream().anyMatch(m -> m.contains("NO_ALERT")), "client_logs_no_alert");

            // Event status reporting: DETECTION_ERROR must log to error stream
            outLogs.clear();
            errLogs.clear();
            eventLatch.set(new CountDownLatch(1));
            eventsBody.set("{\"status\":\"received\",\"detection_status\":\"DETECTION_ERROR\",\"event_id\":2,\"alert_id\":null}");
            client.sendEvent("{\"request_id\":2}");
            check(eventLatch.get().await(3, TimeUnit.SECONDS), "client_event_detection_error_sent");
            waitForLog(() -> !errLogs.isEmpty(), 2000);
            check(errLogs.stream().anyMatch(m -> m.contains("DETECTION_ERROR")), "client_logs_detection_error");

            // Event status reporting: HTTP 500
            errLogs.clear();
            eventLatch.set(new CountDownLatch(1));
            eventsCode.set(500);
            client.sendEvent("{\"request_id\":3}");
            check(eventLatch.get().await(3, TimeUnit.SECONDS), "client_event_500_sent");
            waitForLog(() -> !errLogs.isEmpty(), 2000);
            check(errLogs.stream().anyMatch(m -> m.contains("HTTP 500")), "client_logs_http_500");

            // DashboardPanel lifecycle
            healthCode.set(200);
            alertsCode.set(200);
            alertsBody.set(
                "{\"status\":\"ok\",\"alerts\":[],\"count\":0,\"total\":0,\"limit\":50,\"offset\":0}"
            );
            DashboardPanel panel = new DashboardPanel(client);
            panel.shutdown();
            panel.shutdown();
            panel.refreshAsync(); // must safely no-op after shutdown
            check(panel.isDisposed(), "dashboard_shutdown_idempotent");
        } finally {
            server.stop(0);
        }

        // Backend outage check against closed loopback port
        BackendClient offlineClient = new BackendClient("http://127.0.0.1:" + port, TOKEN, outLogs::add, errLogs::add);
        check(Boolean.FALSE.equals(offlineClient.checkHealth().get(3, TimeUnit.SECONDS)), "client_outage_health_false");
        boolean outageFetchFailed = false;
        try {
            offlineClient.fetchAlerts(50).get(3, TimeUnit.SECONDS);
        } catch (Exception ex) {
            outageFetchFailed = true;
        }
        check(outageFetchFailed, "client_outage_fetch_fails");
    }

    private static void waitForLog(java.util.function.BooleanSupplier condition, long timeoutMs)
        throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (!condition.getAsBoolean() && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
    }

    private static void testPhase10ParsersAndCsv() {
        String eventsJson = """
            {
              "status": "ok",
              "events": [
                {
                  "id": 1,
                  "request_id": 9,
                  "timestamp": "2026-12-25T12:00:00Z",
                  "host": "lab-1.web-security-academy.net",
                  "port": 443,
                  "https": true,
                  "method": "POST",
                  "path": "/login",
                  "status_code": 200,
                  "outcome": "FAILURE"
                }
              ],
              "count": 1,
              "total": 1,
              "limit": 50,
              "offset": 0
            }
            """;
        EventResponse evResp = AlertParser.parseEventsResponse(eventsJson);
        check(evResp.total() == 1 && evResp.events().get(0).https(), "parser_events_valid");

        String analyticsJson = """
            {
              "status": "ok",
              "total_events": 7,
              "failure_events": 5,
              "unknown_events": 2,
              "total_alerts": 1,
              "monitored_hosts": 2,
              "hosts": ["a.web-security-academy.net", "b.web-security-academy.net"],
              "severity_counts": {"LOW": 0, "MEDIUM": 1, "HIGH": 0, "CRITICAL": 0},
              "timeline": [
                {"bucket_start": "2026-12-25T12:00:00Z", "total_events": 5, "failure_events": 5, "unknown_events": 0, "alerts": 1}
              ]
            }
            """;
        AnalyticsSummary sum = AlertParser.parseAnalyticsResponse(analyticsJson);
        check(sum.totalEvents() == 7 && sum.monitoredHosts() == 2 && sum.timeline().size() == 1, "parser_analytics_valid");

        String settingsJson = """
            {"status":"ok","settings":{"failure_threshold":5,"time_window_seconds":60,"alert_cooldown_seconds":120}}
            """;
        DetectionSettings s = AlertParser.parseSettingsResponse(settingsJson);
        check(s.failureThreshold() == 5 && s.timeWindowSeconds() == 60 && s.alertCooldownSeconds() == 120, "parser_settings_valid");
        checkThrows(() -> new DetectionSettings(0, 60, 120), "settings_rejects_low_threshold");
        checkThrows(() -> new DetectionSettings(5, 9, 120), "settings_rejects_low_window");
        checkThrows(() -> new DetectionSettings(5, 60, 999999), "settings_rejects_high_cooldown");

        // CSV formula-injection neutralization & RFC 4180 quoting
        check("'=SUM(A1)".equals(CsvExporter.escapeCell("=SUM(A1)")), "csv_neutralizes_equals");
        check("'+cmd".equals(CsvExporter.escapeCell("+cmd")), "csv_neutralizes_plus");
        check("'-1+1".equals(CsvExporter.escapeCell("-1+1")), "csv_neutralizes_minus");
        check("'@SUM(1)".equals(CsvExporter.escapeCell("@SUM(1)")), "csv_neutralizes_at");
        check("'  =1+1".equals(CsvExporter.escapeCell("  =1+1")), "csv_neutralizes_leading_ws_formula");
        check("\"'\\t=1\"".equals(CsvExporter.escapeCell("\t=1")) || "'\\t=1".equals(CsvExporter.escapeCell("\t=1")) || CsvExporter.escapeCell("\t=1").startsWith("'"), "csv_neutralizes_tab");
        check("\"a,b\"".equals(CsvExporter.escapeCell("a,b")), "csv_quotes_comma");
        check("\"say \"\"hi\"\"\"".equals(CsvExporter.escapeCell("say \"hi\"")), "csv_escapes_quotes");
        check("42".equals(CsvExporter.escapeCell(42)), "csv_preserves_number");

        String csv = CsvExporter.formatAlertsCsv(List.of(new AlertRecord(
            1L, "POTENTIAL_BRUTE_FORCE", "MEDIUM", "=evil.web-security-academy.net", "2026-12-25T12:00:00Z", 5, 5, 60
        )));
        check(csv.contains("'=evil.web-security-academy.net"), "csv_alerts_row_protected");

        // ActivityTimelinePanel headless paint check
        ActivityTimelinePanel timeline = new ActivityTimelinePanel();
        timeline.setSize(640, 240);
        BufferedImage img = new BufferedImage(640, 240, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g2 = img.createGraphics();
        timeline.paint(g2); // empty state
        timeline.setBuckets(sum.timeline(), null);
        timeline.paint(g2); // populated state
        g2.dispose();
        check(timeline.getBucketCount() == 1, "timeline_paints_headless");
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2) {
            List<String> outLogs = new CopyOnWriteArrayList<>();
            List<String> errLogs = new CopyOnWriteArrayList<>();
            BackendClient client = new BackendClient(args[0], args[1], outLogs::add, errLogs::add);
            check(Boolean.TRUE.equals(client.checkHealth().get(3, TimeUnit.SECONDS)), "e2e_health_ok");
            for (int i = 0; i < 5; i++) {
                AuthEvent ev = new AuthEvent(
                    i + 1,
                    Instant.parse("2026-12-25T12:00:0" + i + "Z"),
                    "e2e-lab.web-security-academy.net",
                    443,
                    true,
                    200,
                    "FAILURE"
                );
                client.sendEvent(ev.toJson());
                Thread.sleep(100);
            }
            waitForLog(() -> outLogs.stream().anyMatch(m -> m.contains("ALERT_CREATED")), 3000);
            check(outLogs.stream().anyMatch(m -> m.contains("ALERT_CREATED")), "e2e_alert_created_logged");
            AlertResponse alerts = client.fetchAlerts(50, "e2e-lab.web-security-academy.net", "MEDIUM", null, null)
                .get(3, TimeUnit.SECONDS);
            check(alerts.total() == 1 && alerts.count() == 1, "e2e_alert_created_and_fetched");
            AlertRecord r = alerts.alerts().get(0);
            check("e2e-lab.web-security-academy.net".equals(r.host())
                && "MEDIUM".equals(r.severity())
                && r.failureCount() == 5, "e2e_alert_fields_match");

            EventResponse events = client.fetchEvents(50, "e2e-lab.web-security-academy.net", "FAILURE", null, null)
                .get(3, TimeUnit.SECONDS);
            check(events.total() == 5 && events.count() == 5, "e2e_events_fetched");

            AnalyticsSummary analytics = client.fetchAnalytics("e2e-lab.web-security-academy.net", null, null, 5)
                .get(3, TimeUnit.SECONDS);
            check(analytics.totalEvents() == 5 && analytics.totalAlerts() == 1 && !analytics.timeline().isEmpty(),
                "e2e_analytics_ok");

            DetectionSettings defaults = client.fetchSettings().get(3, TimeUnit.SECONDS);
            check(defaults.failureThreshold() == 5 && defaults.timeWindowSeconds() == 60 && defaults.alertCooldownSeconds() == 120,
                "e2e_settings_defaults");

            DetectionSettings updated = client.updateSettings(new DetectionSettings(3, 45, 90))
                .get(3, TimeUnit.SECONDS);
            check(updated.failureThreshold() == 3 && updated.timeWindowSeconds() == 45 && updated.alertCooldownSeconds() == 90,
                "e2e_settings_updated");

            check(errLogs.isEmpty(), "e2e_no_client_errors");
            System.out.println("E2E_PASSED=" + passed);
            return;
        }

        testAlertParser();
        testAuthEvent();
        testPhase10ParsersAndCsv();
        testBackendClientLoopback();
        System.out.println("ALL_JAVA_SELF_TESTS_PASSED=" + passed);
    }
}
