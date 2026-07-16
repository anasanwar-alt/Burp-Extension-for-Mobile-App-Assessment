package com.arplo.burp.ai;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import java.awt.Component;
import java.awt.Dimension;
import java.util.List;

/**
 * Adds a right-click "Summarize with Claude" item to Burp's request tables
 * (e.g. Proxy history). Select one or more entries, right-click, and this
 * sends them to Claude and shows the summary in a dialog.
 *
 * On-demand only — nothing is sent unless the user clicks this.
 */
public class FindingsMenuProvider implements ContextMenuItemsProvider {

    private final MontoyaApi api;
    private final ClaudeSummarizer summarizer = new ClaudeSummarizer();

    public FindingsMenuProvider(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (selected.isEmpty()) {
            return List.of();
        }

        JMenuItem item = new JMenuItem("Summarize with Claude (" + selected.size() + " request(s))");
        item.addActionListener(e -> runSummary(selected));
        return List.of(item);
    }

    private void runSummary(List<HttpRequestResponse> selected) {
        api.logging().logToOutput("Sending " + selected.size() + " request(s) to Claude for summary...");
        // Run off the Swing event thread — this is a blocking network call.
        new Thread(() -> {
            try {
                String summary = summarizer.summarize(selected);
                javax.swing.SwingUtilities.invokeLater(() -> showSummary(summary));
            } catch (Exception ex) {
                api.logging().logToError("Claude summary failed: " + ex.getMessage());
                javax.swing.SwingUtilities.invokeLater(() ->
                        JOptionPane.showMessageDialog(null, "Claude summary failed: " + ex.getMessage(),
                                "Traffic Flagger", JOptionPane.ERROR_MESSAGE));
            }
        }, "claude-summary").start();
    }

    private void showSummary(String summary) {
        JTextArea area = new JTextArea(summary, 20, 60);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setEditable(false);
        JScrollPane scroll = new JScrollPane(area);
        scroll.setPreferredSize(new Dimension(600, 400));
        JOptionPane.showMessageDialog(null, scroll, "Claude Summary", JOptionPane.PLAIN_MESSAGE);
    }
}
