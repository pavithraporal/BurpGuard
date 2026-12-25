
package com.burpguard;

import burp.api.montoya.MontoyaApi;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.Semaphore;

public class BackendClient {

    private static final URI ENDPOINT =
        URI.create("http://127.0.0.1:5000/api/events");

    private final MontoyaApi api;
    private final HttpClient client;
    private final String token;
    private final Semaphore pending = new Semaphore(32);

    public BackendClient(MontoyaApi api) {

        this.api = api;
        this.token = loadToken();

        this.client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2))
            .proxy(HttpClient.Builder.NO_PROXY)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    }

    private String loadToken() {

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

        if (!pending.tryAcquire()) {

            api.logging().logToError(
                "Backend queue limit reached. Event dropped."
            );

            return;
        }

        try {

            HttpRequest request = HttpRequest.newBuilder()
                .uri(ENDPOINT)
                .timeout(Duration.ofSeconds(3))
                .header("Content-Type", "application/json")
                .header("X-BurpGuard-Token", token)
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build();

            client.sendAsync(
                request,
                HttpResponse.BodyHandlers.discarding()
            ).whenComplete((response, error) -> {

                pending.release();

                if (error != null) {

                    api.logging().logToError(
                        "Backend communication failed."
                    );

                    return;
                }

                if (response.statusCode() == 200) {

                    api.logging().logToOutput(
                        "Backend event accepted."
                    );

                } else {

                    api.logging().logToError(
                        "Backend rejected event: HTTP "
                        + response.statusCode()
                    );
                }
            });

        } catch (RuntimeException error) {

            pending.release();

            api.logging().logToError(
                "Backend event submission failed."
            );
        }
    }
}
