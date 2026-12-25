package com.burpguard;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.util.List;
import javax.swing.JPanel;

public class ActivityTimelinePanel extends JPanel {

    private static final Color COLOR_FAILURE = new Color(217, 119, 6);
    private static final Color COLOR_UNKNOWN = new Color(100, 116, 139);
    private static final Color COLOR_ALERT = new Color(220, 38, 38);

    private List<TimelineBucket> buckets = List.of();
    private String emptyMessage = "No activity in selected time range.";

    public ActivityTimelinePanel() {
        setPreferredSize(new Dimension(720, 260));
        setMinimumSize(new Dimension(320, 180));
    }

    public void setBuckets(List<TimelineBucket> buckets, String emptyMessage) {
        this.buckets = buckets == null ? List.of() : List.copyOf(buckets);
        if (emptyMessage != null && !emptyMessage.isBlank()) {
            this.emptyMessage = emptyMessage;
        }
        repaint();
    }

    public int getBucketCount() {
        return buckets.size();
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(
                RenderingHints.KEY_ANTIALIASING,
                RenderingHints.VALUE_ANTIALIAS_ON
            );

            Color fg = getForeground();
            Color grid = new Color(fg.getRed(), fg.getGreen(), fg.getBlue(), 45);
            int width = getWidth();
            int height = getHeight();

            drawLegend(g2, fg, width);

            if (buckets.isEmpty()) {
                g2.setColor(fg);
                FontMetrics fm = g2.getFontMetrics();
                int textW = fm.stringWidth(emptyMessage);
                g2.drawString(emptyMessage, (width - textW) / 2, height / 2);
                return;
            }

            int padLeft = 48;
            int padRight = 20;
            int padTop = 38;
            int padBottom = 42;
            int plotW = Math.max(40, width - padLeft - padRight);
            int plotH = Math.max(40, height - padTop - padBottom);

            int maxEvents = 1;
            for (TimelineBucket b : buckets) {
                int sum = b.failureEvents() + b.unknownEvents();
                if (sum > maxEvents) {
                    maxEvents = sum;
                }
            }

            // Grid lines & Y-axis ticks
            Font smallFont = getFont().deriveFont(Font.PLAIN, Math.max(10f, getFont().getSize2D() - 1f));
            g2.setFont(smallFont);
            FontMetrics fm = g2.getFontMetrics();
            int steps = Math.min(4, maxEvents);
            for (int i = 0; i <= steps; i++) {
                int value = (int) Math.round((maxEvents * i) / (double) steps);
                int y = padTop + plotH - (int) Math.round((plotH * i) / (double) steps);
                g2.setColor(grid);
                g2.drawLine(padLeft, y, padLeft + plotW, y);
                g2.setColor(fg);
                String label = Integer.toString(value);
                g2.drawString(label, padLeft - fm.stringWidth(label) - 8, y + fm.getAscent() / 2 - 1);
            }

            // Bars
            int count = buckets.size();
            double slotW = plotW / (double) count;
            int barW = Math.max(6, Math.min(40, (int) Math.floor(slotW * 0.65)));
            int labelStride = Math.max(1, (int) Math.ceil(count / 8.0));

            for (int i = 0; i < count; i++) {
                TimelineBucket b = buckets.get(i);
                int centerX = padLeft + (int) Math.round((i + 0.5) * slotW);
                int barX = centerX - barW / 2;

                int failH = (int) Math.round((b.failureEvents() / (double) maxEvents) * plotH);
                int unkH = (int) Math.round((b.unknownEvents() / (double) maxEvents) * plotH);

                int yBottom = padTop + plotH;
                if (failH > 0) {
                    g2.setColor(COLOR_FAILURE);
                    g2.fillRect(barX, yBottom - failH, barW, failH);
                }
                if (unkH > 0) {
                    g2.setColor(COLOR_UNKNOWN);
                    g2.fillRect(barX, yBottom - failH - unkH, barW, unkH);
                }
                if (b.alerts() > 0) {
                    int markerY = Math.max(padTop + 4, yBottom - failH - unkH - 10);
                    g2.setColor(COLOR_ALERT);
                    g2.fillOval(centerX - 4, markerY - 4, 8, 8);
                }

                if (i % labelStride == 0 || i == count - 1) {
                    String timeLabel = formatShortTime(b.bucketStart());
                    int labelW = fm.stringWidth(timeLabel);
                    g2.setColor(fg);
                    g2.drawString(timeLabel, centerX - labelW / 2, yBottom + fm.getAscent() + 8);
                }
            }

            // Axes
            g2.setColor(fg);
            g2.drawLine(padLeft, padTop, padLeft, padTop + plotH);
            g2.drawLine(padLeft, padTop + plotH, padLeft + plotW, padTop + plotH);
        } finally {
            g2.dispose();
        }
    }

    private void drawLegend(Graphics2D g2, Color fg, int width) {
        int x = Math.max(12, width - 290);
        int y = 18;
        Font font = getFont().deriveFont(Font.PLAIN, Math.max(11f, getFont().getSize2D() - 1f));
        g2.setFont(font);

        g2.setColor(COLOR_FAILURE);
        g2.fillRect(x, y - 9, 10, 10);
        g2.setColor(fg);
        g2.drawString("Failures", x + 14, y);

        x += 78;
        g2.setColor(COLOR_UNKNOWN);
        g2.fillRect(x, y - 9, 10, 10);
        g2.setColor(fg);
        g2.drawString("Unknown", x + 14, y);

        x += 82;
        g2.setColor(COLOR_ALERT);
        g2.fillOval(x, y - 8, 9, 9);
        g2.setColor(fg);
        g2.drawString("Alert Bucket", x + 14, y);
    }

    private static String formatShortTime(String isoUtc) {
        int tIdx = isoUtc.indexOf('T');
        if (tIdx >= 0 && isoUtc.length() >= tIdx + 6) {
            return isoUtc.substring(tIdx + 1, tIdx + 6);
        }
        return isoUtc;
    }
}
