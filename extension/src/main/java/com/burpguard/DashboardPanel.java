package com.burpguard;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;

public class DashboardPanel extends JPanel {

    private static final int DEFAULT_LIMIT = 50;
    private static final long AUTO_REFRESH_SECONDS = 10;

    private static final String[] COLUMNS = {
        "ID",
        "Severity",
        "Type",
        "Host",
        "Timestamp",
        "Failures",
        "Threshold",
        "Window (s)"
    };

    private final BackendClient backendClient;
    private final DefaultTableModel tableModel;
    private final JLabel backendStatusLabel;
    private final JLabel alertCountLabel;
    private final JLabel lastRefreshLabel;
    private final JLabel messageLabel;
    private final JButton refreshButton;
    private final JCheckBox autoRefreshCheckBox;
    private final ScheduledExecutorService scheduler;
    private final AtomicBoolean disposed = new AtomicBoolean(false);
    private volatile boolean autoRefreshEnabled = true;

    public DashboardPanel(BackendClient backendClient) {
        super(new BorderLayout(8, 8));
        this.backendClient = backendClient;

        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        this.backendStatusLabel = new JLabel("Backend: Checking...");
        this.alertCountLabel = new JLabel("Alerts: 0 / 0");
        this.lastRefreshLabel = new JLabel("Last refresh: -");
        this.messageLabel = new JLabel("Ready.");
        this.refreshButton = new JButton("Refresh");
        this.autoRefreshCheckBox = new JCheckBox("Auto-refresh (10s)", true);

        JPanel topBar = new JPanel(new BorderLayout(8, 4));
        JPanel statusPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 2));
        statusPanel.add(backendStatusLabel);
        statusPanel.add(alertCountLabel);
        statusPanel.add(lastRefreshLabel);

        JPanel controlsPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 2));
        controlsPanel.add(autoRefreshCheckBox);
        controlsPanel.add(refreshButton);

        topBar.add(statusPanel, BorderLayout.WEST);
        topBar.add(controlsPanel, BorderLayout.EAST);

        this.tableModel = new DefaultTableModel(COLUMNS, 0) {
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

        JTable alertTable = new JTable(tableModel);
        alertTable.setAutoCreateRowSorter(true);
        alertTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        alertTable.setFillsViewportHeight(true);

        JScrollPane scrollPane = new JScrollPane(alertTable);

        JPanel bottomBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        bottomBar.add(messageLabel);

        add(topBar, BorderLayout.NORTH);
        add(scrollPane, BorderLayout.CENTER);
        add(bottomBar, BorderLayout.SOUTH);

        autoRefreshCheckBox.addActionListener(
            event -> autoRefreshEnabled = autoRefreshCheckBox.isSelected()
        );
        refreshButton.addActionListener(event -> refreshAsync());

        this.scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "burpguard-dashboard-refresh");
            thread.setDaemon(true);
            return thread;
        });

        this.scheduler.scheduleAtFixedRate(
            () -> {
                if (!disposed.get() && autoRefreshEnabled) {
                    refreshAsync();
                }
            },
            AUTO_REFRESH_SECONDS,
            AUTO_REFRESH_SECONDS,
            TimeUnit.SECONDS
        );

        refreshAsync();
    }

    public void refreshAsync() {
        if (disposed.get()) {
            return;
        }

        SwingUtilities.invokeLater(() -> {
            if (!disposed.get()) {
                refreshButton.setEnabled(false);
                messageLabel.setText("Refreshing alerts...");
            }
        });

        backendClient.checkHealth().whenComplete((healthy, healthError) -> {
            if (disposed.get()) {
                return;
            }
            boolean isHealthy = Boolean.TRUE.equals(healthy) && healthError == null;
            SwingUtilities.invokeLater(() -> {
                if (!disposed.get()) {
                    backendStatusLabel.setText(
                        isHealthy ? "Backend: Online" : "Backend: Offline"
                    );
                }
            });
        });

        backendClient.fetchAlerts(DEFAULT_LIMIT).whenComplete((response, error) -> {
            if (disposed.get()) {
                return;
            }
            SwingUtilities.invokeLater(() -> {
                if (disposed.get()) {
                    return;
                }
                refreshButton.setEnabled(true);
                if (error != null) {
                    Throwable cause = error instanceof CompletionException && error.getCause() != null
                        ? error.getCause()
                        : error;
                    String summary = sanitizeErrorMessage(cause.getMessage());
                    messageLabel.setText("Refresh failed: " + summary);
                    return;
                }
                updateTable(response);
                lastRefreshLabel.setText("Last refresh: " + Instant.now());
                messageLabel.setText("Alerts updated.");
            });
        });
    }

    private void updateTable(AlertResponse response) {
        tableModel.setRowCount(0);
        List<AlertRecord> alerts = response.alerts();
        for (AlertRecord alert : alerts) {
            tableModel.addRow(new Object[] {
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
        alertCountLabel.setText(
            "Alerts: " + response.count() + " / " + response.total()
        );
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

    public void shutdown() {
        if (disposed.compareAndSet(false, true)) {
            scheduler.shutdownNow();
        }
    }
}
