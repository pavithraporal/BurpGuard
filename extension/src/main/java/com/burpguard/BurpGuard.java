
package com.burpguard;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

public class BurpGuard implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {

        api.extension().setName("BurpGuard");

        BackendClient backendClient = new BackendClient(api);

        api.http().registerHttpHandler(
            new TrafficHandler(api, backendClient)
        );

        DashboardPanel dashboard = new DashboardPanel(backendClient);
        api.userInterface().applyThemeToComponent(dashboard);
        api.userInterface().registerSuiteTab("BurpGuard", dashboard);
        api.extension().registerUnloadingHandler(dashboard::shutdown);

        api.logging().logToOutput(
            "BurpGuard initialized successfully."
        );

        api.logging().logToOutput(
            "HTTP handler and dashboard registered successfully."
        );
    }
}

