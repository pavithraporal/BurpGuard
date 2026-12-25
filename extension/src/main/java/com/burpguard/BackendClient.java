
package com.burpguard;

import burp.api.montoya.MontoyaApi;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Semaphore;
import java.util.function.Consumer;
import java.util.function.Function;

public class BackendClient {

    private static final String DEFAULT_BASE_URL = "http://127.0.0.1:5000";
    private static final int MAX_RESPONSE_BYTES = 256 * 1024;
    private static final int MAX_EVENT_RESPONSE_BYTES = 16 * 1024;
    private static final int DEFAULT_ALERT_LIMIT = 50;
    private static final int MAX_ALERT_LIMIT = 200;

    private final URI eventsEndpoint;
    private final URI alertsBaseEndpoint;
    private final URI analyticsEndpoint;
    private final URI settingsEndpoint;
    private final URI healthEndpoint;
    private final Consumer<String> outputLogger;
    private final Consumer<String> errorLogger;
    private final HttpClient client;
    private final String token;
    private final Semaphore pendingEvents = new Semaphore(32);
    private final Semaphore pendingAlerts = new Semaphore(2);
    private final Semaphore pendingAux = new Semaphore(4);

    public BackendClient(MontoyaApi api) {
        this(
            DEFAULT_BASE_URL,
            loadToken(),
            api.logging()::logToOutput,
            api.logging()::logToError
        );
    }

    public BackendClient(
        String baseUrl,
        String token,
        Consumer<String> outputLogger,
        Consumer<String> errorLogger
    ) {
        if (token == null || !token.matches("[0-9a-f]{64}")) {
            throw new IllegalStateException(
                "Invalid backend token format."
            );
        }

        String normalized = baseUrl.endsWith("/")
            ? baseUrl.substring(0, baseUrl.length() - 1)
            : baseUrl;

        this.eventsEndpoint = URI.create(normalized + "/api/events");
        this.alertsBaseEndpoint = URI.create(normalized + "/api/alerts");
        this.analyticsEndpoint = URI.create(normalized + "/api/analytics");
        this.settingsEndpoint = URI.create(normalized + "/api/settings");
        this.healthEndpoint = URI.create(normalized + "/health");
        this.token = token;
        this.outputLogger = outputLogger;
        this.errorLogger = errorLogger;

        this.client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2))
            .proxy(HttpClient.Builder.NO_PROXY)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    }

    private static String loadToken() {

        Path path = Path.of(
            System.getProperty("user.home"),
            "BurpGuard", "config", "backend.token"
        );

        try {

            String value = Files.readString(
                path, StandardCharsets.US_ASCII
            ).strip();

            if (!value.matches("[0-9a-f]{64}")) {
                throw new IllegalStateException(
                    "Invalid backend token format."
                );
            }

            return value;

        } catch (IOException error) {

            throw new IllegalStateException(
                "Unable to read backend token."
            );
        }
    }

    public void sendEvent(String json) {

        if (!pendingEvents.tryAcquire()) {

            errorLogger.accept(
                "Backend queue limit reached. Event dropped."
            );

            return;
        }

        try {

            HttpRequest request = HttpRequest.newBuilder()
                .uri(eventsEndpoint)
                .timeout(Duration.ofSeconds(3))
                .header("Content-Type", "application/json")
                .header("X-BurpGuard-Token", token)
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();

            client.sendAsync(
                request,
                HttpResponse.BodyHandlers.ofInputStream()
            ).whenComplete((response, error) -> {

                pendingEvents.release();

                if (error != null) {

                    errorLogger.accept(
                        "Backend communication failed."
                    );

                    return;
                }

                int statusCode = response.statusCode();
                try (InputStream bodyStream = response.body()) {
                    if (statusCode != 200) {
                        errorLogger.accept(
                            "Backend rejected event: HTTP " + statusCode
                        );
                        return;
                    }

                    String body = readBoundedUtf8(
                        bodyStream,
                        MAX_EVENT_RESPONSE_BYTES
                    );
                    String detectionStatus = AlertParser.parseEventStatus(body);

                    if ("DETECTION_ERROR".equals(detectionStatus)) {
                        errorLogger.accept(
                            "Backend event stored, but threat detection failed (DETECTION_ERROR)."
                        );
                    } else {
                        outputLogger.accept(
                            "Backend event accepted (" + detectionStatus + ")."
                        );
                    }
                } catch (IOException | IllegalArgumentException | IllegalStateException parseError) {
                    errorLogger.accept(
                        "Backend event accepted with unexpected detection response."
                    );
                }
            });

        } catch (RuntimeException error) {

            pendingEvents.release();

            errorLogger.accept(
                "Backend event submission failed."
            );
        }
    }

    public CompletableFuture<AlertResponse> fetchAlerts(int limit) {
        return fetchAlerts(limit, null, null, null, null);
    }

    public CompletableFuture<AlertResponse> fetchAlerts(
        int limit,
        String host,
        String severity,
        String since,
        String until
    ) {
        int boundedLimit = limit < 1
            ? DEFAULT_ALERT_LIMIT
            : Math.min(limit, MAX_ALERT_LIMIT);

        List<String> params = new ArrayList<>();
        params.add(queryParam("limit", Integer.toString(boundedLimit)));
        addOptionalParam(params, "host", host);
        addOptionalParam(params, "severity", severity);
        addOptionalParam(params, "since", since);
        addOptionalParam(params, "until", until);

        URI uri = URI.create(alertsBaseEndpoint + "?" + String.join("&", params));
        return sendAuthenticatedGet(
            uri,
            pendingAlerts,
            MAX_RESPONSE_BYTES,
            AlertParser::parseAlertsResponse,
            "Alert refresh already in progress."
        );
    }

    public CompletableFuture<EventResponse> fetchEvents(
        int limit,
        String host,
        String outcome,
        String since,
        String until
    ) {
        int boundedLimit = limit < 1
            ? DEFAULT_ALERT_LIMIT
            : Math.min(limit, MAX_ALERT_LIMIT);

        List<String> params = new ArrayList<>();
        params.add(queryParam("limit", Integer.toString(boundedLimit)));
        addOptionalParam(params, "host", host);
        addOptionalParam(params, "outcome", outcome);
        addOptionalParam(params, "since", since);
        addOptionalParam(params, "until", until);

        URI uri = URI.create(eventsEndpoint + "?" + String.join("&", params));
        return sendAuthenticatedGet(
            uri,
            pendingAux,
            MAX_RESPONSE_BYTES,
            AlertParser::parseEventsResponse,
            "Event history request already in progress."
        );
    }

    public CompletableFuture<AnalyticsSummary> fetchAnalytics(
        String host,
        String since,
        String until,
        int bucketMinutes
    ) {
        int boundedBucket = Math.max(1, Math.min(bucketMinutes, 60));
        List<String> params = new ArrayList<>();
        params.add(queryParam("bucket_minutes", Integer.toString(boundedBucket)));
        addOptionalParam(params, "host", host);
        addOptionalParam(params, "since", since);
        addOptionalParam(params, "until", until);

        URI uri = URI.create(analyticsEndpoint + "?" + String.join("&", params));
        return sendAuthenticatedGet(
            uri,
            pendingAux,
            MAX_RESPONSE_BYTES,
            AlertParser::parseAnalyticsResponse,
            "Analytics refresh already in progress."
        );
    }

    public CompletableFuture<DetectionSettings> fetchSettings() {
        return sendAuthenticatedGet(
            settingsEndpoint,
            pendingAux,
            MAX_EVENT_RESPONSE_BYTES,
            AlertParser::parseSettingsResponse,
            "Settings request already in progress."
        );
    }

    public CompletableFuture<DetectionSettings> updateSettings(DetectionSettings settings) {
        if (!pendingAux.tryAcquire()) {
            return CompletableFuture.failedFuture(
                new IllegalStateException("Settings update already in progress.")
            );
        }

        HttpRequest request;
        try {
            request = HttpRequest.newBuilder()
                .uri(settingsEndpoint)
                .timeout(Duration.ofSeconds(3))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("X-BurpGuard-Token", token)
                .PUT(HttpRequest.BodyPublishers.ofString(settings.toJson(), StandardCharsets.UTF_8))
                .build();
        } catch (RuntimeException error) {
            pendingAux.release();
            return CompletableFuture.failedFuture(
                new IllegalStateException("Failed to construct settings request.")
            );
        }

        try {
            return client.sendAsync(
                request,
                HttpResponse.BodyHandlers.ofInputStream()
            ).thenApply(response -> {
                int statusCode = response.statusCode();
                try (InputStream bodyStream = response.body()) {
                    if (statusCode != 200) {
                        throw new IllegalStateException(
                            "Backend returned HTTP " + statusCode
                        );
                    }
                    String body = readBoundedUtf8(bodyStream, MAX_EVENT_RESPONSE_BYTES);
                    return AlertParser.parseSettingsResponse(body);
                } catch (IllegalStateException error) {
                    throw error;
                } catch (IOException error) {
                    throw new IllegalStateException("Failed to read settings response.");
                }
            }).whenComplete((result, error) -> pendingAux.release());
        } catch (RuntimeException error) {
            pendingAux.release();
            return CompletableFuture.failedFuture(
                new IllegalStateException("Settings request submission failed.")
            );
        }
    }

    private <T> CompletableFuture<T> sendAuthenticatedGet(
        URI uri,
        Semaphore guard,
        int maxBytes,
        Function<String, T> parser,
        String busyMessage
    ) {
        if (!guard.tryAcquire()) {
            return CompletableFuture.failedFuture(
                new IllegalStateException(busyMessage)
            );
        }

        HttpRequest request;
        try {
            request = HttpRequest.newBuilder()
                .uri(uri)
                .timeout(Duration.ofSeconds(3))
                .header("Accept", "application/json")
                .header("X-BurpGuard-Token", token)
                .GET()
                .build();
        } catch (RuntimeException error) {
            guard.release();
            return CompletableFuture.failedFuture(
                new IllegalStateException("Failed to construct request.")
            );
        }

        try {
            return client.sendAsync(
                request,
                HttpResponse.BodyHandlers.ofInputStream()
            ).thenApply(response -> {
                int statusCode = response.statusCode();
                try (InputStream bodyStream = response.body()) {
                    if (statusCode != 200) {
                        throw new IllegalStateException(
                            "Backend returned HTTP " + statusCode
                        );
                    }
                    String body = readBoundedUtf8(bodyStream, maxBytes);
                    return parser.apply(body);
                } catch (IllegalStateException error) {
                    throw error;
                } catch (IOException error) {
                    throw new IllegalStateException("Failed to read backend response.");
                }
            }).whenComplete((result, error) -> guard.release());
        } catch (RuntimeException error) {
            guard.release();
            return CompletableFuture.failedFuture(
                new IllegalStateException("Backend request submission failed.")
            );
        }
    }

    private static void addOptionalParam(List<String> params, String key, String value) {
        if (value != null && !value.isBlank()) {
            params.add(queryParam(key, value));
        }
    }

    private static String queryParam(String key, String value) {
        return URLEncoder.encode(key, StandardCharsets.UTF_8)
            + "="
            + URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    public CompletableFuture<Boolean> checkHealth() {
        HttpRequest request = HttpRequest.newBuilder()
            .uri(healthEndpoint)
            .timeout(Duration.ofSeconds(2))
            .header("Accept", "application/json")
            .GET()
            .build();

        return client.sendAsync(
            request,
            HttpResponse.BodyHandlers.discarding()
        ).thenApply(response -> response.statusCode() == 200)
         .exceptionally(error -> false);
    }

    private static String readBoundedUtf8(InputStream in, int maxBytes)
        throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new IllegalStateException("Response exceeds size limit.");
            }
            out.write(buffer, 0, read);
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}
