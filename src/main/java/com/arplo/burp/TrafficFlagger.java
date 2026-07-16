package com.arplo.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.arplo.burp.ai.FindingsMenuProvider;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Generic traffic scanner (no per-app config needed):
 *   1. Filters out obvious OS/platform background noise.
 *   2. Prints every remaining request (first- OR third-party).
 *   3. Flags sensitive data (JWTs, emails, health fields) in each request/response,
 *      and marks cleartext requests.
 */
public class TrafficFlagger implements BurpExtension {

    // OS / platform BACKGROUND noise to filter out (Android GMS + Apple).
    // Generic across apps. Deliberately excludes firebase*.googleapis.com,
    // analytics, and ad domains — those are real traffic we want to see.
    private static final String[] PLATFORM_NOISE = {
            "clients6.google.com", "gstatic.com", "googleusercontent.com",
            "safebrowsing.googleapis.com", "clientservices.googleapis.com",
            "play.googleapis.com", "gmscompliance-pa.googleapis.com",
            "growth-pa.googleapis.com", "play.google.com", "mail.google.com",
            "calendar.google.com", "accounts.google.com", "chat.google.com",
            "jibe.google.com", "ls.apple.com", "pcms.apple.com",
            "valid.apple.com", "help.apple.com",
    };

    // Generic sensitive-data detectors — no per-app values needed.
    private static final String[] HEALTH_KEYWORDS = {
            "painlevel", "medication", "allerg", "diagnos", "symptom",
            "blood pressure", "bloodpressure", "heartissue", "surgery",
            "physicaltherapist", "emergencycontact", "dateofbirth", "\"dob\"",
    };
    // A JWT is three base64url segments. We match the shape rather than the usual
    // "eyJ" prefix, which isn't guaranteed.
    private static final Pattern JWT = Pattern.compile("[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}");
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Traffic Flagger");
        api.userInterface().registerContextMenuItemsProvider(new FindingsMenuProvider(api));

        List<ProxyHttpRequestResponse> history = api.proxy().history();
        api.logging().logToOutput("Scanning " + history.size() + " proxy history entries...");

        int shown = 0, noise = 0, cleartext = 0, sensitive = 0;

        for (ProxyHttpRequestResponse item : history) {
            HttpRequest request = item.finalRequest();
            String host = request.httpService().host();

            // Drop OS/platform background chatter.
            if (matchesAny(host, PLATFORM_NOISE)) {
                noise++;
                continue;
            }
            shown++;

            boolean secure = request.httpService().secure();
            api.logging().logToOutput("[REQUEST] " + host + "  |  " + request.method() + " "
                    + request.url() + (secure ? "" : "   (CLEARTEXT)"));

            // Print what's being sent: query string, relevant headers, request body.
            printDetails(api, request);

            // Scan URL, headers, and both bodies for sensitive data.
            HttpResponse response = item.response();
            boolean found = false;
            found |= scan(api, "URL/query", request.url());
            found |= scan(api, "request headers", headerBlock(request.headers()));
            found |= scan(api, "request body", request.bodyToString());
            if (response != null) {
                found |= scan(api, "response body", response.bodyToString());
            }

            // Highlight: cleartext = red (most serious), else sensitive = orange.
            if (!secure) {
                cleartext++;
                item.annotations().setHighlightColor(HighlightColor.RED);
                item.annotations().setNotes("Cleartext HTTP");
            } else if (found) {
                item.annotations().setHighlightColor(HighlightColor.ORANGE);
                item.annotations().setNotes("Sensitive data");
            }
            if (found) sensitive++;
        }

        api.logging().logToOutput("Done. Showed " + shown + " request(s) (" + noise
                + " OS-noise filtered). " + cleartext + " cleartext, " + sensitive + " with sensitive data.");
    }

    /** Scans one chunk of text for JWTs, emails, and health fields. Returns true if any hit. */
    private static boolean scan(MontoyaApi api, String where, String text) {
        if (text == null || text.isEmpty()) return false;
        boolean found = false;
        String lower = text.toLowerCase();

        if (JWT.matcher(text).find()) {
            hit(api, where, "a JWT-like token");
            found = true;
        }
        Matcher m = EMAIL.matcher(text);
        if (m.find()) {
            hit(api, where, "email " + mask(m.group()));
            found = true;
        }
        for (String kw : HEALTH_KEYWORDS) {
            if (lower.contains(kw)) {
                hit(api, where, "health field '" + kw + "'");
                found = true;
                break; // one per location is enough
            }
        }
        return found;
    }

    private static void hit(MontoyaApi api, String where, String what) {
        api.logging().logToOutput("    [SENSITIVE] " + where + " contains " + what);
    }

    private static boolean matchesAny(String host, String[] suffixes) {
        for (String s : suffixes) {
            if (host.equals(s) || host.endsWith("." + s)) return true;
        }
        return false;
    }

    private static String headerBlock(List<HttpHeader> headers) {
        StringBuilder sb = new StringBuilder();
        for (HttpHeader h : headers) {
            sb.append(h.name()).append(": ").append(h.value()).append('\n');
        }
        return sb.toString();
    }

    private static String mask(String s) {
        int at = s.indexOf('@');
        if (at > 0) return s.substring(0, Math.min(2, at)) + "***" + s.substring(at);
        return s.length() <= 8 ? "***" : s.substring(0, 6) + "…";
    }

    /** Prints the query string, security-relevant headers, and request body. */
    private static void printDetails(MontoyaApi api, HttpRequest request) {
        String query = request.query();
        if (query != null && !query.isEmpty()) {
            api.logging().logToOutput("    query:  " + query);
        }
        for (HttpHeader h : request.headers()) {
            if (isRelevantHeader(h.name())) {
                api.logging().logToOutput("    " + h.name() + ": " + truncate(h.value(), 200));
            }
        }
        String body = request.bodyToString();
        if (body != null && !body.isEmpty()) {
            String ct = request.headerValue("Content-Type");
            if (isTextType(ct) || (ct == null && isProbablyText(body))) {
                api.logging().logToOutput("    body:   " + truncate(body, 800));
            } else {
                api.logging().logToOutput("    body:   [" + body.length() + " bytes, "
                        + (ct == null ? "binary" : ct) + " — not shown]");
            }
        }
    }

    /** Only the headers worth looking at — auth/session/custom, not the boilerplate. */
    private static boolean isRelevantHeader(String name) {
        String n = name.toLowerCase();
        return n.equals("authorization") || n.equals("cookie") || n.equals("content-type")
                || n.startsWith("x-");
    }

    private static boolean isTextType(String ct) {
        if (ct == null) return false;
        String c = ct.toLowerCase();
        return c.contains("json") || c.contains("text") || c.contains("xml")
                || c.contains("x-www-form-urlencoded") || c.contains("form-data");
    }

    /** Rough check: is this string mostly printable (vs. protobuf/binary)? */
    private static boolean isProbablyText(String s) {
        int sample = Math.min(s.length(), 200), weird = 0;
        for (int i = 0; i < sample; i++) {
            char c = s.charAt(i);
            if (c < 0x09 || (c > 0x0D && c < 0x20)) weird++;   // control chars (tab/newline/CR allowed)
        }
        return weird < sample * 0.1;
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "… (" + s.length() + " chars)";
    }
}
