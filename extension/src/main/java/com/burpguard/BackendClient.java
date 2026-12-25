
package com.burpguard;

import burp.api.montoya.MontoyaApi;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Semaphore;
import java.util.function.Consumer;

public class BackendClient {

    private static final String DEFAULT_BASE_URL = "http://127.0.0.1:5000";
    private static final int MAX_RESPONSE_BYTES = 256 * 1024;
    private static final int MAX_EVENT_RESPONSE_BYTES = 16 * 1024;
    private static final int DEFAULT_ALERT_LIMIT = 50;
    private static final int MAX_ALERT_LIMIT = 200;

    private final URI eventsEndpoint;
    private final URI alertsBaseEndpoint;
    private final URI healthEndpoint;
    private final Consumer<String> outputLogger;
    private final Consumer<String> errorLogger;
    private final HttpClient client;
    private final String token;
    private final Semaphore pendingEvents = new Semaphore(32);
    private final Semaphore pendingAlerts = new Semaphore(2);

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
                .POST(HttpRequest.BodyPublishers.ofString(json))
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
        int boundedLimit = limit < 1
            ? DEFAULT_ALERT_LIMIT
            : Math.min(limit, MAX_ALERT_LIMIT);

        if (!pendingAlerts.tryAcquire()) {
            return CompletableFuture.failedFuture(
                new IllegalStateException("Alert refresh already in progress.")
            );
        }

        URI uri = URI.create(alertsBaseEndpoint + "?limit=" + boundedLimit);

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
            pendingAlerts.release();
            return CompletableFuture.failedFuture(
                new IllegalStateException("Failed to construct alert request.")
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
                    String body = readBoundedUtf8(bodyStream, MAX_RESPONSE_BYTES);
                    return AlertParser.parseAlertsResponse(body);
                } catch (IllegalStateException error) {
                    throw error;
                } catch (IOException error) {
                    throw new IllegalStateException("Failed to read alert response.");
                }
            }).whenComplete((result, error) -> pendingAlerts.release());
        } catch (RuntimeException error) {
            pendingAlerts.release();
            return CompletableFuture.failedFuture(
                new IllegalStateException("Alert request submission failed.")
            );
        }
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
