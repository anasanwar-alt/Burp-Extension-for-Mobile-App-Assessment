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
 * Adds right-click "analyze with Claude" items to Burp's request tables
 * (e.g. Proxy history) — one per task, each with its own system prompt but
 * sharing the same selected requests/responses. Select one or more entries,
 * right-click, and pick a task to send them to Claude for that goal.
 *
 * On-demand only — nothing is sent unless the user clicks one of these.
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

        JMenuItem summaryItem = buildTaskItem(
                "Summarize with Claude (" + selected.size() + " request(s))",
                "Claude Summary", selected, ClaudeSummarizer.GENERAL_SUMMARY_PROMPT);

        JMenuItem sensitiveDataItem = buildTaskItem(
                "Check Sensitive Data Exposure (" + selected.size() + " request(s))",
                "Claude — Sensitive Data Exposure", selected, ClaudeSummarizer.SENSITIVE_DATA_PROMPT);

        JMenuItem thirdPartyItem = buildTaskItem(
                "Check Third-Party Data Sharing (" + selected.size() + " request(s))",
                "Claude — Third-Party Data Sharing", selected, ClaudeSummarizer.THIRD_PARTY_PROMPT);

        return List.of(summaryItem, sensitiveDataItem, thirdPartyItem);
    }

    private JMenuItem buildTaskItem(String label, String dialogTitle,
                                     List<HttpRequestResponse> selected, String systemPrompt) {
        JMenuItem item = new JMenuItem(label);
        item.addActionListener(e -> runTask(selected, dialogTitle, systemPrompt));
        return item;
    }

    private void runTask(List<HttpRequestResponse> selected, String dialogTitle, String systemPrompt) {
        api.logging().logToOutput("Sending " + selected.size() + " request(s) to Claude (" + dialogTitle + ")...");
        // Run off the Swing event thread — this is a blocking network call.
        new Thread(() -> {
            try {
                String result = summarizer.analyze(selected, systemPrompt);
                javax.swing.SwingUtilities.invokeLater(() -> showResult(dialogTitle, result));
            } catch (Exception ex) {
                api.logging().logToError("Claude request failed: " + ex.getMessage());
                javax.swing.SwingUtilities.invokeLater(() ->
                        JOptionPane.showMessageDialog(null, "Claude request failed: " + ex.getMessage(),
                                "Traffic Flagger", JOptionPane.ERROR_MESSAGE));
            }
        }, "claude-task").start();
    }

    private void showResult(String dialogTitle, String result) {
        JTextArea area = new JTextArea(result, 20, 60);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setEditable(false);
        JScrollPane scroll = new JScrollPane(area);
        scroll.setPreferredSize(new Dimension(600, 400));
        JOptionPane.showMessageDialog(null, scroll, dialogTitle, JOptionPane.PLAIN_MESSAGE);
    }
}
