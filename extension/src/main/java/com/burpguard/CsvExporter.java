package com.burpguard;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class CsvExporter {

    private CsvExporter() {
    }

    public static String escapeCell(Object raw) {
        if (raw == null) {
            return "";
        }
        if (raw instanceof Number || raw instanceof Boolean) {
            return raw.toString();
        }

        String value = raw.toString();
        if (isFormulaRisk(value)) {
            value = "'" + value;
        }

        boolean needsQuotes = value.indexOf(',') >= 0
            || value.indexOf('"') >= 0
            || value.indexOf('\r') >= 0
            || value.indexOf('\n') >= 0;

        if (needsQuotes) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    private static boolean isFormulaRisk(String value) {
        if (value.isEmpty()) {
            return false;
        }
        char first = value.charAt(0);
        if (isFormulaLead(first)) {
            return true;
        }
        String stripped = value.stripLeading();
        return !stripped.isEmpty() && isFormulaLead(stripped.charAt(0));
    }

    private static boolean isFormulaLead(char c) {
        return c == '=' || c == '+' || c == '-' || c == '@' || c == '\t' || c == '\r';
    }

    public static String formatAlertsCsv(List<AlertRecord> alerts) {
        StringBuilder sb = new StringBuilder();
        sb.append("id,severity,detection_type,host,timestamp,failure_count,threshold,window_seconds\n");
        for (AlertRecord a : alerts) {
            appendRow(
                sb,
                a.id(),
                a.severity(),
                a.detectionType(),
                a.host(),
                a.timestamp(),
                a.failureCount(),
                a.threshold(),
                a.windowSeconds()
            );
        }
        return sb.toString();
    }

    public static String formatEventsCsv(List<EventRecord> events) {
        StringBuilder sb = new StringBuilder();
        sb.append("id,request_id,timestamp,host,port,https,method,path,status_code,outcome\n");
        for (EventRecord e : events) {
            appendRow(
                sb,
                e.id(),
                e.requestId(),
                e.timestamp(),
                e.host(),
                e.port(),
                e.https(),
                e.method(),
                e.path(),
                e.statusCode(),
                e.outcome()
            );
        }
        return sb.toString();
    }

    public static void writeCsv(Path target, String csvContent) throws IOException {
        Files.writeString(target, csvContent, StandardCharsets.UTF_8);
    }

    private static void appendRow(StringBuilder sb, Object... cells) {
        for (int i = 0; i < cells.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(escapeCell(cells[i]));
        }
        sb.append('\n');
    }
}
