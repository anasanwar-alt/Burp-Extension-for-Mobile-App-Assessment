package com.arplo.burp.ai;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.anthropic.client.AnthropicClient;
import com.anthropic.client.okhttp.AnthropicOkHttpClient;
import com.anthropic.models.messages.Message;
import com.anthropic.models.messages.MessageCreateParams;
import com.anthropic.models.messages.Model;

import java.util.List;



/**
 * Sends selected requests/responses to Claude under a task-specific system
 * prompt and returns the plain-text result. Each menu item calls
 * {@link #analyze} with its own prompt — the traffic payload building is
 * shared, the goal isn't.
 *
 * Reads the API key from the ANTHROPIC_API_KEY environment variable (the SDK
 * default) — nothing is stored by this extension.
 */
public class ClaudeSummarizer {

    public static final String GENERAL_SUMMARY_PROMPT = """
            You are helping a security tester review captured HTTP traffic from a mobile app \
            during an assessment. Summarize what's notable in the traffic below in plain, \
            direct language — no filler, no "as an AI" framing. Call out: cleartext transport, \
            authentication tokens and how they're carried, and any sensitive or health-related \
            data in requests or responses. Keep it to a few short paragraphs or a short list.""";

    public static final String SENSITIVE_DATA_PROMPT = """
            You are reviewing captured HTTP traffic from a mobile app for a security assessment, \
            specifically for the "sensitive data exposure" finding. Inspect the requests and \
            responses below for identifiable or sensitive data — user identifiers, credentials, \
            auth tokens, or personal/health-related fields — appearing in URLs, query strings, \
            headers, or bodies. For each item you find, state plainly: what it is, where exactly \
            it appears (which request, which field/location), and whether that location is a \
            reasonable place for it to be (e.g. an auth token in a header is normal; a patient's \
            diagnosis in a URL query string is not). If nothing notable is exposed, say so \
            directly instead of padding the answer. Write in plain, direct language — no filler, \
            no "as an AI" framing — output must be usable as evidence in a written report.""";

    public static final String THIRD_PARTY_PROMPT = """
            You are reviewing captured HTTP traffic from a mobile app for a security assessment, \
            specifically to map third-party communication. List every distinct external host \
            contacted in the traffic below that is NOT the app's own first-party backend — \
            analytics, crash reporting, advertising, or other third-party SDKs. For each \
            third-party host, state what's actually sent to it (query parameters, headers, \
            request body fields) and whether any of it is user-identifiable or sensitive \
            (device/user IDs, location, health-related fields) — not just that data was sent, \
            but specifically what. If a host is only receiving generic app/OS telemetry with \
            nothing user-identifiable, say so plainly rather than padding the answer. Write in \
            plain, direct language — no filler, no "as an AI" framing — output must be usable \
            as evidence in a written report.""";

    public String summarize(List<HttpRequestResponse> items) {
        return analyze(items, GENERAL_SUMMARY_PROMPT);
    }

    public String analyze(List<HttpRequestResponse> items, String systemPrompt) {
        AnthropicClient client = AnthropicOkHttpClient.fromEnv();

        StringBuilder traffic = new StringBuilder();
        for (HttpRequestResponse item : items) {
            appendExchange(traffic, item);
        }

        MessageCreateParams params = MessageCreateParams.builder()
                .model(Model.CLAUDE_SONNET_4_6)
                .maxTokens(4096L)
                .system(systemPrompt)
                .addUserMessage(traffic.toString())
                .build();

        Message response = client.messages().create(params);
        StringBuilder summary = new StringBuilder();
        response.content().forEach(block ->
                block.text().ifPresent(t -> summary.append(t.text())));
        return summary.toString();
    }

    private static void appendExchange(StringBuilder sb, HttpRequestResponse item) {
        HttpRequest request = item.request();
        HttpResponse response = item.response();

        sb.append("### ").append(request.method()).append(' ').append(request.url()).append('\n');
        String reqBody = request.bodyToString();
        if (reqBody != null && !reqBody.isEmpty()) {
            sb.append("Request body:\n").append(reqBody).append('\n');
        }
        if (response != null) {
            sb.append("Response status: ").append(response.statusCode()).append('\n');
            String respBody = response.bodyToString();
            if (respBody != null && !respBody.isEmpty()) {
                sb.append("Response body:\n").append(respBody).append('\n');
            }
        }
        sb.append('\n');
    }
}
