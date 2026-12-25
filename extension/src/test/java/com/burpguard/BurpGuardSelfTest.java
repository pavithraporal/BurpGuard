package com.burpguard;

import com.sun.net.httpserver.HttpServer;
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
            check(panel.isDisposed(), "dashboard_shutdown_idempotent");
        } finally {
            server.stop(0);
        }
    }

    private static void waitForLog(java.util.function.BooleanSupplier condition, long timeoutMs)
        throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (!condition.getAsBoolean() && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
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
            AlertResponse alerts = client.fetchAlerts(50).get(3, TimeUnit.SECONDS);
            check(alerts.total() == 1 && alerts.count() == 1, "e2e_alert_created_and_fetched");
            AlertRecord r = alerts.alerts().get(0);
            check("e2e-lab.web-security-academy.net".equals(r.host())
                && "MEDIUM".equals(r.severity())
                && r.failureCount() == 5, "e2e_alert_fields_match");
            check(errLogs.isEmpty(), "e2e_no_client_errors");
            System.out.println("E2E_PASSED=" + passed);
            return;
        }

        testAlertParser();
        testAuthEvent();
        testBackendClientLoopback();
        System.out.println("ALL_JAVA_SELF_TESTS_PASSED=" + passed);
    }
}
