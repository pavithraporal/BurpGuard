
package com.burpguard;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class BurpGuard implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {

        api.extension().setName("BurpGuard");

        api.http().registerHttpHandler(new TrafficHandler(api));

        api.logging().logToOutput(
            "BurpGuard initialized successfully."
        );

        api.logging().logToOutput(
            "HTTP handler registered successfully."
        );
    }
}

