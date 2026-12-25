package com.burpguard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class AlertParser {

    private static final int MAX_DEPTH = 16;
    private static final int MAX_INPUT_LENGTH = 256 * 1024;
    private static final int MAX_EVENT_RESPONSE_LENGTH = 16 * 1024;

    private AlertParser() {
    }

    public static String parseEventStatus(String json) {
        if (json == null || json.length() > MAX_EVENT_RESPONSE_LENGTH) {
            throw new IllegalArgumentException("Invalid or oversized event response");
        }

        JsonCursor cursor = new JsonCursor(json);
        Object root = cursor.parseValue(0);
        cursor.skipWhitespace();
        if (!cursor.isAtEnd()) {
            throw new IllegalArgumentException("Trailing content after JSON object");
        }

        Map<String, Object> obj = requireObject(root, "event_response");
        String status = requireString(obj, "status");
        if (!"received".equals(status)) {
            throw new IllegalArgumentException("Unexpected event API status");
        }

        String detectionStatus = requireString(obj, "detection_status");
        return switch (detectionStatus) {
            case "NO_ALERT", "ALERT_CREATED", "ALERT_SUPPRESSED", "DETECTION_ERROR" -> detectionStatus;
            default -> throw new IllegalArgumentException("Unexpected detection_status value");
        };
    }

    public static AlertResponse parseAlertsResponse(String json) {
        if (json == null || json.length() > MAX_INPUT_LENGTH) {
            throw new IllegalArgumentException("Invalid or oversized alert payload");
        }

        JsonCursor cursor = new JsonCursor(json);
        Object root = cursor.parseValue(0);
        cursor.skipWhitespace();
        if (!cursor.isAtEnd()) {
            throw new IllegalArgumentException("Trailing content after JSON object");
        }

        Map<String, Object> obj = requireObject(root, "root");
        String status = requireString(obj, "status");
        if (!"ok".equals(status)) {
            throw new IllegalArgumentException("Unexpected alert API status");
        }

        List<Object> rawAlerts = requireArray(obj, "alerts");
        List<AlertRecord> alerts = new ArrayList<>(rawAlerts.size());
        for (Object item : rawAlerts) {
            alerts.add(toAlertRecord(requireObject(item, "alert")));
        }

        int count = requireInt(obj, "count");
        int total = requireInt(obj, "total");
        int limit = requireInt(obj, "limit");
        int offset = requireInt(obj, "offset");

        return new AlertResponse(alerts, count, total, limit, offset);
    }

    private static AlertRecord toAlertRecord(Map<String, Object> obj) {
        return new AlertRecord(
            requireLong(obj, "id"),
            requireString(obj, "detection_type"),
            requireString(obj, "severity"),
            requireString(obj, "host"),
            requireString(obj, "timestamp"),
            requireInt(obj, "failure_count"),
            requireInt(obj, "threshold"),
            requireInt(obj, "window_seconds")
        );
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> requireObject(Object value, String name) {
        if (!(value instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("Expected JSON object for " + name);
        }
        return (Map<String, Object>) map;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> requireArray(Map<String, Object> obj, String key) {
        Object value = obj.get(key);
        if (!(value instanceof List<?> list)) {
            throw new IllegalArgumentException("Expected JSON array for " + key);
        }
        return (List<Object>) list;
    }

    private static String requireString(Map<String, Object> obj, String key) {
        Object value = obj.get(key);
        if (!(value instanceof String str)) {
            throw new IllegalArgumentException("Expected string for " + key);
        }
        return str;
    }

    private static long requireLong(Map<String, Object> obj, String key) {
        Object value = obj.get(key);
        if (!(value instanceof Long num)) {
            throw new IllegalArgumentException("Expected integer for " + key);
        }
        return num;
    }

    private static int requireInt(Map<String, Object> obj, String key) {
        long value = requireLong(obj, key);
        if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Integer out of range for " + key);
        }
        return (int) value;
    }

    private static final class JsonCursor {
        private final String input;
        private int pos;

        JsonCursor(String input) {
            this.input = input;
        }

        boolean isAtEnd() {
            return pos >= input.length();
        }

        void skipWhitespace() {
            while (pos < input.length()) {
                char c = input.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Object parseValue(int depth) {
            if (depth > MAX_DEPTH) {
                throw new IllegalArgumentException("JSON nesting too deep");
            }
            skipWhitespace();
            if (isAtEnd()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = input.charAt(pos);
            return switch (c) {
                case '{' -> parseObject(depth + 1);
                case '[' -> parseArray(depth + 1);
                case '"' -> parseString();
                case 't' -> parseLiteral("true", Boolean.TRUE);
                case 'f' -> parseLiteral("false", Boolean.FALSE);
                case 'n' -> parseLiteral("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield parseInteger();
                    }
                    throw new IllegalArgumentException("Unexpected token in JSON");
                }
            };
        }

        private Map<String, Object> parseObject(int depth) {
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (consumeIf('}')) {
                return map;
            }
            while (true) {
                skipWhitespace();
                if (isAtEnd() || input.charAt(pos) != '"') {
                    throw new IllegalArgumentException("Expected object key string");
                }
                String key = parseString();
                skipWhitespace();
                if (!consumeIf(':')) {
                    throw new IllegalArgumentException("Expected ':' after object key");
                }
                Object value = parseValue(depth);
                map.put(key, value);
                skipWhitespace();
                if (consumeIf('}')) {
                    return map;
                }
                if (!consumeIf(',')) {
                    throw new IllegalArgumentException("Expected ',' or '}' in object");
                }
            }
        }

        private List<Object> parseArray(int depth) {
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (consumeIf(']')) {
                return list;
            }
            while (true) {
                list.add(parseValue(depth));
                skipWhitespace();
                if (consumeIf(']')) {
                    return list;
                }
                if (!consumeIf(',')) {
                    throw new IllegalArgumentException("Expected ',' or ']' in array");
                }
            }
        }

        private String parseString() {
            pos++; // opening quote
            StringBuilder sb = new StringBuilder();
            while (pos < input.length()) {
                char c = input.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= input.length()) {
                        throw new IllegalArgumentException("Unterminated escape sequence");
                    }
                    char esc = input.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > input.length()) {
                                throw new IllegalArgumentException("Incomplete unicode escape");
                            }
                            String hex = input.substring(pos, pos + 4);
                            pos += 4;
                            try {
                                sb.append((char) Integer.parseInt(hex, 16));
                            } catch (NumberFormatException ex) {
                                throw new IllegalArgumentException("Invalid unicode escape");
                            }
                        }
                        default -> throw new IllegalArgumentException("Unsupported escape sequence");
                    }
                } else if (c < 0x20) {
                    throw new IllegalArgumentException("Unescaped control character in string");
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Object parseLiteral(String literal, Object value) {
            if (!input.startsWith(literal, pos)) {
                throw new IllegalArgumentException("Invalid JSON literal");
            }
            pos += literal.length();
            return value;
        }

        private Long parseInteger() {
            int start = pos;
            if (input.charAt(pos) == '-') {
                pos++;
            }
            int digitsStart = pos;
            while (pos < input.length()) {
                char c = input.charAt(pos);
                if (c >= '0' && c <= '9') {
                    pos++;
                } else {
                    break;
                }
            }
            if (pos == digitsStart) {
                throw new IllegalArgumentException("Invalid JSON number");
            }
            if (pos < input.length()) {
                char next = input.charAt(pos);
                if (next == '.' || next == 'e' || next == 'E') {
                    throw new IllegalArgumentException("Floating-point numbers are not supported");
                }
            }
            try {
                return Long.parseLong(input.substring(start, pos));
            } catch (NumberFormatException ex) {
                throw new IllegalArgumentException("JSON integer out of range");
            }
        }

        private boolean consumeIf(char expected) {
            if (pos < input.length() && input.charAt(pos) == expected) {
                pos++;
                return true;
            }
            return false;
        }
    }
}
