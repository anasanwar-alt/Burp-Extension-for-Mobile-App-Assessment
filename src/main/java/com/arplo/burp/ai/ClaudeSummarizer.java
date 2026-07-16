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
 * Sends selected requests/responses to Claude and returns a plain-language
 * summary of what's interesting in them (auth, cleartext, sensitive data).
 *
 * Reads the API key from the ANTHROPIC_API_KEY environment variable (the SDK
 * default) — nothing is stored by this extension.
 */
public class ClaudeSummarizer {

    private static final String SYSTEM_PROMPT = """
            You are helping a security tester review captured HTTP traffic from a mobile app \
            during an assessment. Summarize what's notable in the traffic below in plain, \
            direct language — no filler, no "as an AI" framing. Call out: cleartext transport, \
            authentication tokens and how they're carried, and any sensitive or health-related \
            data in requests or responses. Keep it to a few short paragraphs or a short list.""";

    public String summarize(List<HttpRequestResponse> items) {
        AnthropicClient client = AnthropicOkHttpClient.fromEnv();

        StringBuilder traffic = new StringBuilder();
        for (HttpRequestResponse item : items) {
            appendExchange(traffic, item);
        }

        MessageCreateParams params = MessageCreateParams.builder()
                .model(Model.CLAUDE_SONNET_4_6)
                .maxTokens(4096L)
                .system(SYSTEM_PROMPT)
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
