
package com.burpguard;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.HttpService;
import java.time.Instant;

public class TrafficHandler implements HttpHandler {

    private final MontoyaApi api;
    private final BackendClient backendClient;

    public TrafficHandler(MontoyaApi api) {
        this(api, new BackendClient(api));
    }

    public TrafficHandler(MontoyaApi api, BackendClient backendClient) {
        this.api = api;
        this.backendClient = backendClient;
    }

    private static final String LAB_HOST_PATTERN =
        "[a-zA-Z0-9-]+\\.web-security-academy\\.net";

    private boolean isAuthorizedLabHost(HttpRequest request) {
        String host = request.httpService().host();
        return host != null && host.matches(LAB_HOST_PATTERN);
    }

    private boolean isAuthenticationRequest(HttpRequest request) {

        return "POST".equals(request.method())
            && "/login".equals(request.pathWithoutQuery())
            && isAuthorizedLabHost(request);
    }

    private void logSkippedAuthCandidate(HttpRequest request) {
        if (!isAuthorizedLabHost(request)) {
            return;
        }
        String path = request.pathWithoutQuery();
        if (path == null || !path.startsWith("/login")) {
            return;
        }
        String host = request.httpService().host();
        String method = request.method();
        if (!request.isInScope()) {
            api.logging().logToOutput(
                "AUTH SKIPPED: Out of scope"
                + " | Method: " + method
                + " | Host: " + host
                + " | Path: " + path
            );
        } else if (!isAuthenticationRequest(request)) {
            api.logging().logToOutput(
                "AUTH SKIPPED: Filter mismatch"
                + " | Method: " + method
                + " | Host: " + host
                + " | Path: " + path
            );
        }
    }

    private String classifyAuthenticationOutcome(
        HttpResponse response
    ) {

        if (response.contains("Invalid username", true)) {
            return "FAILURE";
        }

        return "UNKNOWN";
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(
        HttpRequestToBeSent request
    ) {

        if (!request.isInScope()
            || !isAuthenticationRequest(request)) {

            logSkippedAuthCandidate(request);
            return RequestToBeSentAction.continueWith(request);
        }

        HttpService service = request.httpService();

        api.logging().logToOutput(
            "AUTH REQUEST: POST /login"
            + " | ID: " + request.messageId()
            + " | Time: " + Instant.now()
            + " | Host: " + service.host()
            + " | Port: " + service.port()
            + " | HTTPS: " + service.secure()
        );

        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(
        HttpResponseReceived response
    ) {

        HttpRequest request = response.initiatingRequest();

        if (!request.isInScope()
            || !isAuthenticationRequest(request)) {

            return ResponseReceivedAction.continueWith(response);
        }

        String outcome = classifyAuthenticationOutcome(response);
        Instant timestamp = Instant.now();
        HttpService service = request.httpService();

        api.logging().logToOutput(
            "AUTH RESPONSE: " + response.statusCode()
            + " | ID: " + response.messageId()
            + " | Time: " + timestamp
            + " | Outcome: " + outcome
        );

        try {

            AuthEvent event = new AuthEvent(
                response.messageId(),
                timestamp,
                service.host(),
                service.port(),
                service.secure(),
                response.statusCode(),
                outcome
            );

            backendClient.sendEvent(event.toJson());

        } catch (RuntimeException error) {

            api.logging().logToError(
                "Authentication event processing failed."
            );
        }

        return ResponseReceivedAction.continueWith(response);
    }
}

