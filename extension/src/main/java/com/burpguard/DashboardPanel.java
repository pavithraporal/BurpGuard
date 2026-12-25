package com.burpguard;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.BorderFactory;
import javax.swing.DefaultComboBoxModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableColumnModel;

public class DashboardPanel extends JPanel {

    private static final int DEFAULT_LIMIT = 50;
    private static final long AUTO_REFRESH_SECONDS = 10;
    private static final String ALL_HOSTS = "All Hosts";
    private static final String ALL_OPTION = "All";

    private static final String[] ALERT_COLUMNS = {
        "ID",
        "Severity",
        "Type",
        "Host",
        "Timestamp",
        "Failures",
        "Threshold",
        "Window (s)"
    };
    private static final int[] ALERT_WIDTHS = {55, 80, 175, 250, 185, 70, 75, 80};

    private static final String[] EVENT_COLUMNS = {
        "ID",
        "Req ID",
        "Timestamp",
        "Host",
        "Port",
        "HTTPS",
        "Method",
        "Path",
        "Status",
        "Outcome"
    };
    private static final int[] EVENT_WIDTHS = {55, 65, 185, 240, 55, 55, 65, 75, 60, 85};

    private static final String[] TIME_RANGES = {
        "All Time",
        "Last 15m",
        "Last 1h",
        "Last 24h",
        "Last 7d"
    };

    private final BackendClient backendClient;
    private final DefaultTableModel alertTableModel;
    private final DefaultTableModel eventTableModel;
    private final JTabbedPane tabbedPane;
    private final ActivityTimelinePanel timelinePanel;

    private final JLabel totalEventsValueLabel;
    private final JLabel failuresValueLabel;
    private final JLabel alertsValueLabel;
    private final JLabel hostsValueLabel;
    private final JLabel severityBreakdownLabel;

    private final JLabel backendStatusLabel;
    private final JLabel lastRefreshLabel;
    private final JLabel alertsEmptyLabel;
    private final JLabel eventsEmptyLabel;
    private final JLabel messageLabel;
    private final JLabel settingsStatusLabel;

    private final JButton refreshButton;
    private final JButton applyFiltersButton;
    private final JButton exportCsvButton;
    private final JCheckBox autoRefreshCheckBox;

    private final JComboBox<String> hostComboBox;
    private final JComboBox<String> severityComboBox;
    private final JComboBox<String> outcomeComboBox;
    private final JComboBox<String> timeRangeComboBox;

    private final JSpinner thresholdSpinner;
    private final JSpinner windowSpinner;
    private final JSpinner cooldownSpinner;
    private final JButton saveSettingsButton;
    private final JButton loadSettingsButton;
    private final JButton resetSettingsButton;

    private final ScheduledExecutorService scheduler;
    private final ScheduledFuture<?> refreshTask;
    private final AtomicBoolean disposed = new AtomicBoolean(false);
    private final AtomicBoolean refreshInFlight = new AtomicBoolean(false);
    private final AtomicInteger consecutiveFailures = new AtomicInteger(0);

    private volatile boolean autoRefreshEnabled = true;
    private volatile String selectedHost = null;
    private volatile String selectedSeverity = null;
    private volatile String selectedOutcome = null;
    private volatile String selectedTimeRange = "All Time";

    private List<AlertRecord> currentAlerts = List.of();
    private List<EventRecord> currentEvents = List.of();

    public DashboardPanel(BackendClient backendClient) {
        super(new BorderLayout(8, 8));
        this.backendClient = backendClient;

        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        // Metric cards
        this.totalEventsValueLabel = createMetricValue();
        this.failuresValueLabel = createMetricValue();
        this.alertsValueLabel = createMetricValue();
        this.hostsValueLabel = createMetricValue();

        JPanel metricsRow = new JPanel(new GridLayout(1, 4, 8, 0));
        metricsRow.add(createMetricCard("Total Events", totalEventsValueLabel));
        metricsRow.add(createMetricCard("Failures", failuresValueLabel));
        metricsRow.add(createMetricCard("Alerts", alertsValueLabel));
        metricsRow.add(createMetricCard("Monitored Hosts", hostsValueLabel));

        // Status & actions row
        this.backendStatusLabel = new JLabel("Backend: Checking...");
        this.lastRefreshLabel = new JLabel("Last refresh: -");
        this.autoRefreshCheckBox = new JCheckBox("Auto-refresh (10s)", true);
        this.refreshButton = new JButton("Refresh");
        this.exportCsvButton = new JButton("Export CSV...");

        JPanel statusBar = new JPanel(new BorderLayout(8, 2));
        JPanel statusLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 2));
        statusLeft.add(backendStatusLabel);
        statusLeft.add(lastRefreshLabel);
        JPanel statusRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 2));
        statusRight.add(autoRefreshCheckBox);
        statusRight.add(refreshButton);
        statusRight.add(exportCsvButton);
        statusBar.add(statusLeft, BorderLayout.WEST);
        statusBar.add(statusRight, BorderLayout.EAST);

        // Filter bar
        this.hostComboBox = new JComboBox<>(new String[] {ALL_HOSTS});
        this.severityComboBox = new JComboBox<>(new String[] {ALL_OPTION, "LOW", "MEDIUM", "HIGH", "CRITICAL"});
        this.outcomeComboBox = new JComboBox<>(new String[] {ALL_OPTION, "FAILURE", "UNKNOWN"});
        this.timeRangeComboBox = new JComboBox<>(TIME_RANGES);
        this.applyFiltersButton = new JButton("Apply");

        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        filterBar.add(new JLabel("Host:"));
        filterBar.add(hostComboBox);
        filterBar.add(new JLabel("Severity:"));
        filterBar.add(severityComboBox);
        filterBar.add(new JLabel("Outcome:"));
        filterBar.add(outcomeComboBox);
        filterBar.add(new JLabel("Range:"));
        filterBar.add(timeRangeComboBox);
        filterBar.add(applyFiltersButton);

        JPanel northContainer = new JPanel(new BorderLayout(0, 6));
        northContainer.add(metricsRow, BorderLayout.NORTH);
        northContainer.add(statusBar, BorderLayout.CENTER);
        northContainer.add(filterBar, BorderLayout.SOUTH);

        // Alerts tab
        this.alertTableModel = new DefaultTableModel(ALERT_COLUMNS, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }

            @Override
            public Class<?> getColumnClass(int columnIndex) {
                return switch (columnIndex) {
                    case 0 -> Long.class;
                    case 5, 6, 7 -> Integer.class;
                    default -> String.class;
                };
            }
        };
        JTable alertTable = createStyledTable(alertTableModel, ALERT_WIDTHS);
        this.alertsEmptyLabel = new JLabel("Loading alerts...");
        JPanel alertsTab = new JPanel(new BorderLayout(4, 4));
        alertsTab.add(new JScrollPane(alertTable), BorderLayout.CENTER);
        alertsTab.add(alertsEmptyLabel, BorderLayout.SOUTH);

        // Event History tab
        this.eventTableModel = new DefaultTableModel(EVENT_COLUMNS, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }

            @Override
            public Class<?> getColumnClass(int columnIndex) {
                return switch (columnIndex) {
                    case 0 -> Long.class;
                    case 1, 4, 8 -> Integer.class;
                    case 5 -> Boolean.class;
                    default -> String.class;
                };
            }
        };
        JTable eventTable = createStyledTable(eventTableModel, EVENT_WIDTHS);
        this.eventsEmptyLabel = new JLabel("Loading events...");
        JPanel eventsTab = new JPanel(new BorderLayout(4, 4));
        eventsTab.add(new JScrollPane(eventTable), BorderLayout.CENTER);
        eventsTab.add(eventsEmptyLabel, BorderLayout.SOUTH);

        // Timeline tab
        this.timelinePanel = new ActivityTimelinePanel();
        this.severityBreakdownLabel = new JLabel(
            "Severity breakdown — LOW: 0 | MEDIUM: 0 | HIGH: 0 | CRITICAL: 0"
        );
        JPanel timelineTab = new JPanel(new BorderLayout(6, 6));
        timelineTab.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        timelineTab.add(timelinePanel, BorderLayout.CENTER);
        timelineTab.add(severityBreakdownLabel, BorderLayout.SOUTH);

        // Settings tab
        this.thresholdSpinner = new JSpinner(new SpinnerNumberModel(
            DetectionSettings.DEFAULT_FAILURE_THRESHOLD, 1, 100, 1
        ));
        this.windowSpinner = new JSpinner(new SpinnerNumberModel(
            DetectionSettings.DEFAULT_TIME_WINDOW_SECONDS, 10, 3600, 5
        ));
        this.cooldownSpinner = new JSpinner(new SpinnerNumberModel(
            DetectionSettings.DEFAULT_ALERT_COOLDOWN_SECONDS, 10, 86400, 10
        ));
        this.saveSettingsButton = new JButton("Save Settings");
        this.loadSettingsButton = new JButton("Reload");
        this.resetSettingsButton = new JButton("Reset Defaults");
        this.settingsStatusLabel = new JLabel("Using default detection settings (5 / 60s / 120s).");

        JPanel settingsTab = buildSettingsPanel();

        // Tabbed center
        this.tabbedPane = new JTabbedPane();
        tabbedPane.addTab("Alerts", alertsTab);
        tabbedPane.addTab("Event History", eventsTab);
        tabbedPane.addTab("Activity Timeline", timelineTab);
        tabbedPane.addTab("Settings", settingsTab);

        // Bottom message bar
        this.messageLabel = new JLabel("Ready.");
        JPanel bottomBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        bottomBar.add(messageLabel);

        add(northContainer, BorderLayout.NORTH);
        add(tabbedPane, BorderLayout.CENTER);
        add(bottomBar, BorderLayout.SOUTH);

        // Listeners
        autoRefreshCheckBox.addActionListener(
            event -> autoRefreshEnabled = autoRefreshCheckBox.isSelected()
        );
        refreshButton.addActionListener(event -> refreshAsync());
        applyFiltersButton.addActionListener(event -> {
            captureFiltersFromEdt();
            refreshAsync();
        });
        exportCsvButton.addActionListener(event -> exportActiveTabCsv());
        saveSettingsButton.addActionListener(event -> saveSettingsAsync());
        loadSettingsButton.addActionListener(event -> loadSettingsAsync());
        resetSettingsButton.addActionListener(event -> {
            DetectionSettings defaults = DetectionSettings.defaults();
            applySettingsToForm(defaults);
            settingsStatusLabel.setText("Defaults loaded into form. Click Save Settings to apply.");
        });

        this.scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "burpguard-dashboard-refresh");
            thread.setDaemon(true);
            return thread;
        });

        this.refreshTask = this.scheduler.scheduleAtFixedRate(
            () -> {
                if (!disposed.get() && autoRefreshEnabled) {
                    refreshAsync();
                }
            },
            AUTO_REFRESH_SECONDS,
            AUTO_REFRESH_SECONDS,
            TimeUnit.SECONDS
        );

        loadSettingsAsync();
        refreshAsync();
    }

    private JPanel buildSettingsPanel() {
        JPanel wrapper = new JPanel(new BorderLayout(8, 8));
        wrapper.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.anchor = GridBagConstraints.WEST;

        gbc.gridx = 0; gbc.gridy = 0;
        form.add(new JLabel("Failure Threshold (1–100):"), gbc);
        gbc.gridx = 1;
        form.add(thresholdSpinner, gbc);

        gbc.gridx = 0; gbc.gridy = 1;
        form.add(new JLabel("Time Window seconds (10–3600):"), gbc);
        gbc.gridx = 1;
        form.add(windowSpinner, gbc);

        gbc.gridx = 0; gbc.gridy = 2;
        form.add(new JLabel("Alert Cooldown seconds (10–86400):"), gbc);
        gbc.gridx = 1;
        form.add(cooldownSpinner, gbc);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        buttons.add(saveSettingsButton);
        buttons.add(loadSettingsButton);
        buttons.add(resetSettingsButton);

        gbc.gridx = 0; gbc.gridy = 3; gbc.gridwidth = 2;
        form.add(buttons, gbc);

        gbc.gridy = 4;
        form.add(settingsStatusLabel, gbc);

        wrapper.add(form, BorderLayout.NORTH);
        return wrapper;
    }

    private static JLabel createMetricValue() {
        JLabel label = new JLabel("0", SwingConstants.CENTER);
        label.setFont(label.getFont().deriveFont(Font.BOLD, 20f));
        return label;
    }

    private static JPanel createMetricCard(String title, JLabel valueLabel) {
        JPanel card = new JPanel(new BorderLayout(4, 4));
        card.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createEtchedBorder(),
            BorderFactory.createEmptyBorder(6, 10, 6, 10)
        ));
        JLabel titleLabel = new JLabel(title, SwingConstants.CENTER);
        card.add(titleLabel, BorderLayout.NORTH);
        card.add(valueLabel, BorderLayout.CENTER);
        return card;
    }

    private static JTable createStyledTable(DefaultTableModel model, int[] widths) {
        JTable table = new JTable(model);
        table.setAutoCreateRowSorter(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);
        table.setRowHeight(22);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);

        TableColumnModel columns = table.getColumnModel();
        for (int i = 0; i < Math.min(widths.length, columns.getColumnCount()); i++) {
            columns.getColumn(i).setPreferredWidth(widths[i]);
        }
        return table;
    }

    private void captureFiltersFromEdt() {
        Object hostItem = hostComboBox.getSelectedItem();
        selectedHost = (hostItem == null || ALL_HOSTS.equals(hostItem))
            ? null
            : hostItem.toString();

        Object sevItem = severityComboBox.getSelectedItem();
        selectedSeverity = (sevItem == null || ALL_OPTION.equals(sevItem))
            ? null
            : sevItem.toString();

        Object outItem = outcomeComboBox.getSelectedItem();
        selectedOutcome = (outItem == null || ALL_OPTION.equals(outItem))
            ? null
            : outItem.toString();

        Object rangeItem = timeRangeComboBox.getSelectedItem();
        selectedTimeRange = rangeItem == null ? "All Time" : rangeItem.toString();
    }

    private String computeSinceTimestamp(String timeRange) {
        Instant now = Instant.now();
        return switch (timeRange) {
            case "Last 15m" -> now.minus(Duration.ofMinutes(15)).toString();
            case "Last 1h" -> now.minus(Duration.ofHours(1)).toString();
            case "Last 24h" -> now.minus(Duration.ofHours(24)).toString();
            case "Last 7d" -> now.minus(Duration.ofDays(7)).toString();
            default -> null;
        };
    }

    public void refreshAsync() {
        if (disposed.get() || !refreshInFlight.compareAndSet(false, true)) {
            return;
        }

        final String hostFilter = selectedHost;
        final String severityFilter = selectedSeverity;
        final String outcomeFilter = selectedOutcome;
        final String sinceFilter = computeSinceTimestamp(selectedTimeRange);
        final String untilFilter = null;

        SwingUtilities.invokeLater(() -> {
            if (!disposed.get()) {
                refreshButton.setEnabled(false);
                applyFiltersButton.setEnabled(false);
                messageLabel.setText(
                    consecutiveFailures.get() > 0
                        ? "Reconnecting to backend..."
                        : "Refreshing monitoring data..."
                );
            }
        });

        CompletableFuture<Boolean> healthFuture = backendClient.checkHealth();
        CompletableFuture<AlertResponse> alertsFuture =
            backendClient.fetchAlerts(DEFAULT_LIMIT, hostFilter, severityFilter, sinceFilter, untilFilter);
        CompletableFuture<EventResponse> eventsFuture =
            backendClient.fetchEvents(DEFAULT_LIMIT, hostFilter, outcomeFilter, sinceFilter, untilFilter);
        CompletableFuture<AnalyticsSummary> analyticsFuture =
            backendClient.fetchAnalytics(hostFilter, sinceFilter, untilFilter, 5);

        CompletableFuture.allOf(
            healthFuture.exceptionally(err -> false),
            alertsFuture.handle((r, e) -> null),
            eventsFuture.handle((r, e) -> null),
            analyticsFuture.handle((r, e) -> null)
        ).whenComplete((ignored, combinedErr) -> {
            boolean isHealthy = Boolean.TRUE.equals(healthFuture.getNow(false));

            AlertResponse alertsResp = null;
            EventResponse eventsResp = null;
            AnalyticsSummary analyticsResp = null;
            Throwable primaryError = null;

            try {
                alertsResp = alertsFuture.join();
            } catch (Throwable err) {
                primaryError = unwrapCause(err);
            }

            try {
                eventsResp = eventsFuture.join();
            } catch (Throwable err) {
                if (primaryError == null) {
                    primaryError = unwrapCause(err);
                }
            }

            try {
                analyticsResp = analyticsFuture.join();
            } catch (Throwable err) {
                if (primaryError == null) {
                    primaryError = unwrapCause(err);
                }
            }

            if (disposed.get()) {
                refreshInFlight.set(false);
                return;
            }

            final AlertResponse finalAlerts = alertsResp;
            final EventResponse finalEvents = eventsResp;
            final AnalyticsSummary finalAnalytics = analyticsResp;
            final Throwable finalError = primaryError;

            SwingUtilities.invokeLater(() -> {
                try {
                    if (disposed.get()) {
                        return;
                    }
                    refreshButton.setEnabled(true);
                    applyFiltersButton.setEnabled(true);
                    applyRefreshResult(isHealthy, finalAlerts, finalEvents, finalAnalytics, finalError);
                } finally {
                    refreshInFlight.set(false);
                }
            });
        });
    }

    private void applyRefreshResult(
        boolean isHealthy,
        AlertResponse alertsResp,
        EventResponse eventsResp,
        AnalyticsSummary analyticsResp,
        Throwable error
    ) {
        if (error != null && alertsResp == null && eventsResp == null && analyticsResp == null) {
            int failures = consecutiveFailures.incrementAndGet();
            String summary = sanitizeErrorMessage(error.getMessage());
            if (isAuthError(summary)) {
                backendStatusLabel.setText("Backend: Auth Error");
                messageLabel.setText(
                    "Authentication failed (" + summary + "). Check backend token."
                );
            } else if (!isHealthy) {
                backendStatusLabel.setText(
                    "Backend: Offline (" + failures + " failed)"
                );
                messageLabel.setText("Backend unreachable: " + summary);
            } else {
                backendStatusLabel.setText(
                    "Backend: Degraded (" + failures + " failed)"
                );
                messageLabel.setText("Refresh failed: " + summary);
            }
            return;
        }

        if (alertsResp != null) {
            updateAlertsTable(alertsResp);
        }
        if (eventsResp != null) {
            updateEventsTable(eventsResp);
        }
        if (analyticsResp != null) {
            updateAnalytics(analyticsResp);
        }

        if (error != null) {
            consecutiveFailures.incrementAndGet();
            backendStatusLabel.setText("Backend: Degraded");
            messageLabel.setText("Partial refresh error: " + sanitizeErrorMessage(error.getMessage()));
            return;
        }

        int previousFailures = consecutiveFailures.getAndSet(0);
        backendStatusLabel.setText(
            isHealthy ? "Backend: Online" : "Backend: Degraded"
        );
        lastRefreshLabel.setText("Last refresh: " + Instant.now());
        if (previousFailures > 0) {
            messageLabel.setText("Backend reconnected. Monitoring data updated.");
        } else {
            messageLabel.setText("Monitoring data updated.");
        }
    }

    private void updateAlertsTable(AlertResponse response) {
        currentAlerts = response.alerts();
        alertTableModel.setRowCount(0);
        for (AlertRecord alert : currentAlerts) {
            alertTableModel.addRow(new Object[] {
                alert.id(),
                alert.severity(),
                alert.detectionType(),
                alert.host(),
                alert.timestamp(),
                alert.failureCount(),
                alert.threshold(),
                alert.windowSeconds()
            });
        }
        if (currentAlerts.isEmpty()) {
            alertsEmptyLabel.setText("No alerts match the selected filters.");
        } else {
            alertsEmptyLabel.setText(
                "Showing " + response.count() + " of " + response.total() + " alert(s)."
            );
        }
    }

    private void updateEventsTable(EventResponse response) {
        currentEvents = response.events();
        eventTableModel.setRowCount(0);
        for (EventRecord ev : currentEvents) {
            eventTableModel.addRow(new Object[] {
                ev.id(),
                ev.requestId(),
                ev.timestamp(),
                ev.host(),
                ev.port(),
                ev.https(),
                ev.method(),
                ev.path(),
                ev.statusCode(),
                ev.outcome()
            });
        }
        if (currentEvents.isEmpty()) {
            eventsEmptyLabel.setText("No events match the selected filters.");
        } else {
            eventsEmptyLabel.setText(
                "Showing " + response.count() + " of " + response.total() + " event(s)."
            );
        }
    }

    private void updateAnalytics(AnalyticsSummary summary) {
        totalEventsValueLabel.setText(Integer.toString(summary.totalEvents()));
        failuresValueLabel.setText(Integer.toString(summary.failureEvents()));
        alertsValueLabel.setText(Integer.toString(summary.totalAlerts()));
        hostsValueLabel.setText(Integer.toString(summary.monitoredHosts()));
        severityBreakdownLabel.setText(
            "Severity breakdown — LOW: " + summary.lowAlerts()
            + " | MEDIUM: " + summary.mediumAlerts()
            + " | HIGH: " + summary.highAlerts()
            + " | CRITICAL: " + summary.criticalAlerts()
        );
        timelinePanel.setBuckets(
            summary.timeline(),
            "No authentication activity in the selected time range."
        );

        // Preserve selected host while updating dropdown options
        String prevHost = selectedHost == null ? ALL_HOSTS : selectedHost;
        DefaultComboBoxModel<String> model = new DefaultComboBoxModel<>();
        model.addElement(ALL_HOSTS);
        for (String h : summary.hosts()) {
            model.addElement(h);
        }
        if (selectedHost != null && !summary.hosts().contains(selectedHost)) {
            model.addElement(selectedHost);
        }
        hostComboBox.setModel(model);
        hostComboBox.setSelectedItem(prevHost);
    }

    private void loadSettingsAsync() {
        if (disposed.get()) {
            return;
        }
        backendClient.fetchSettings().whenComplete((settings, error) -> {
            if (disposed.get()) {
                return;
            }
            SwingUtilities.invokeLater(() -> {
                if (disposed.get()) {
                    return;
                }
                if (error != null) {
                    Throwable cause = unwrapCause(error);
                    settingsStatusLabel.setText(
                        "Unable to load settings: " + sanitizeErrorMessage(cause.getMessage())
                    );
                    return;
                }
                applySettingsToForm(settings);
                settingsStatusLabel.setText(
                    "Active settings: threshold=" + settings.failureThreshold()
                    + ", window=" + settings.timeWindowSeconds() + "s"
                    + ", cooldown=" + settings.alertCooldownSeconds() + "s."
                );
            });
        });
    }

    private void saveSettingsAsync() {
        DetectionSettings settings;
        try {
            settings = new DetectionSettings(
                ((Number) thresholdSpinner.getValue()).intValue(),
                ((Number) windowSpinner.getValue()).intValue(),
                ((Number) cooldownSpinner.getValue()).intValue()
            );
        } catch (IllegalArgumentException ex) {
            settingsStatusLabel.setText("Invalid settings: " + ex.getMessage());
            return;
        }

        saveSettingsButton.setEnabled(false);
        settingsStatusLabel.setText("Saving settings...");

        backendClient.updateSettings(settings).whenComplete((saved, error) -> {
            if (disposed.get()) {
                return;
            }
            SwingUtilities.invokeLater(() -> {
                if (disposed.get()) {
                    return;
                }
                saveSettingsButton.setEnabled(true);
                if (error != null) {
                    Throwable cause = unwrapCause(error);
                    settingsStatusLabel.setText(
                        "Save failed: " + sanitizeErrorMessage(cause.getMessage())
                    );
                    return;
                }
                applySettingsToForm(saved);
                settingsStatusLabel.setText(
                    "Saved: threshold=" + saved.failureThreshold()
                    + ", window=" + saved.timeWindowSeconds() + "s"
                    + ", cooldown=" + saved.alertCooldownSeconds() + "s."
                );
            });
        });
    }

    private void applySettingsToForm(DetectionSettings settings) {
        thresholdSpinner.setValue(settings.failureThreshold());
        windowSpinner.setValue(settings.timeWindowSeconds());
        cooldownSpinner.setValue(settings.alertCooldownSeconds());
    }

    private void exportActiveTabCsv() {
        int activeTab = tabbedPane.getSelectedIndex();
        if (activeTab != 0 && activeTab != 1) {
            messageLabel.setText("Switch to Alerts or Event History tab to export CSV.");
            return;
        }
        boolean exportEvents = activeTab == 1;
        String defaultName = exportEvents ? "burpguard-events.csv" : "burpguard-alerts.csv";
        String csvContent = exportEvents
            ? CsvExporter.formatEventsCsv(currentEvents)
            : CsvExporter.formatAlertsCsv(currentAlerts);
        int rowCount = exportEvents ? currentEvents.size() : currentAlerts.size();

        if (rowCount == 0) {
            messageLabel.setText("No metadata rows to export.");
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export BurpGuard Metadata CSV");
        chooser.setSelectedFile(new java.io.File(defaultName));
        chooser.setFileFilter(new FileNameExtensionFilter("CSV files", "csv"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        Path target = chooser.getSelectedFile().toPath();
        try {
            CsvExporter.writeCsv(target, csvContent);
            messageLabel.setText("Exported " + rowCount + " metadata row(s) to " + target.getFileName());
        } catch (IOException ex) {
            messageLabel.setText("CSV export failed: " + sanitizeErrorMessage(ex.getMessage()));
        }
    }

    private static Throwable unwrapCause(Throwable error) {
        Throwable current = error;
        while (current instanceof CompletionException && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    private static boolean isAuthError(String message) {
        return message.contains("HTTP 401") || message.contains("HTTP 403");
    }

    private static String sanitizeErrorMessage(String raw) {
        if (raw == null || raw.isBlank()) {
            return "Communication error.";
        }
        String singleLine = raw.replace('\n', ' ').replace('\r', ' ').strip();
        return singleLine.length() > 120
            ? singleLine.substring(0, 120) + "..."
            : singleLine;
    }

    public boolean isDisposed() {
        return disposed.get();
    }

    public int getConsecutiveFailures() {
        return consecutiveFailures.get();
    }

    public void shutdown() {
        if (disposed.compareAndSet(false, true)) {
            refreshTask.cancel(true);
            scheduler.shutdownNow();
            refreshInFlight.set(false);
        }
    }
}
