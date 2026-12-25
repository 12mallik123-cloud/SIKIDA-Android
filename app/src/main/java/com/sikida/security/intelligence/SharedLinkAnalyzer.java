package com.sikida.security.intelligence;

import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Offline URL-shape review. It does not visit the URL, resolve DNS, follow redirects,
 * or query an online reputation service.
 */
public final class SharedLinkAnalyzer {
    private static final Pattern URL_PATTERN =
            Pattern.compile("(?i)https?://[^\\s<>\\\"']+");
    private static final String[] SHORTENERS = {
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly",
            "is.gd", "ow.ly", "shorturl.at", "buff.ly", "rebrand.ly"
    };

    public Report analyze(String sharedText) {
        if (sharedText == null || sharedText.trim().isEmpty()) {
            return invalid("No link was supplied.");
        }

        String candidate = extractCandidate(sharedText.trim());
        if (candidate == null) {
            return invalid("No HTTP or HTTPS link was found in the shared text.");
        }
        while (candidate.endsWith(".") || candidate.endsWith(",")
                || candidate.endsWith(")") || candidate.endsWith("]")) {
            candidate = candidate.substring(0, candidate.length() - 1);
        }
        if (candidate.length() > 4096) {
            return invalid("The supplied link is longer than the local analysis limit.");
        }

        try {
            URI uri = new URI(candidate);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                return invalid("Only HTTP and HTTPS links are accepted.");
            }
            String authority = uri.getRawAuthority();
            if (authority == null || authority.isEmpty()) return invalid("The link has no host.");

            List<String> signals = new ArrayList<>();
            if (uri.getRawUserInfo() != null) {
                signals.add("The URL contains user-info before the host. This can disguise the real destination.");
            }
            if ("http".equals(scheme)) {
                signals.add("The link uses HTTP rather than HTTPS. The connection is not protected by HTTPS.");
            }

            String hostPort = authority;
            int at = hostPort.lastIndexOf('@');
            if (at >= 0) hostPort = hostPort.substring(at + 1);

            String host;
            int port = -1;
            if (hostPort.startsWith("[")) {
                int end = hostPort.indexOf(']');
                if (end < 0) return invalid("The link contains an invalid IP-literal host.");
                host = hostPort.substring(1, end);
                if (host.length() < hostPort.length() - 1) {
                    String suffix = hostPort.substring(end + 1);
                    if (suffix.startsWith(":")) port = parsePort(suffix.substring(1));
                }
                signals.add("The host is an IP address rather than a conventional domain name.");
            } else {
                int colon = hostPort.lastIndexOf(':');
                if (colon > -1 && hostPort.indexOf(':') == colon) {
                    String portText = hostPort.substring(colon + 1);
                    if (!portText.isEmpty()) port = parsePort(portText);
                    hostPort = hostPort.substring(0, colon);
                }
                host = hostPort;
                if (host.matches("[0-9.]+")) {
                    signals.add("The host appears to be an IPv4 address rather than a domain name.");
                }
            }
            if (port == -2) return invalid("The link contains an invalid network port.");
            if (port != -1 && port != 80 && port != 443) {
                signals.add("The link uses a non-standard port (" + port + ").");
            }
            if (host.isEmpty()) return invalid("The link has an empty host.");

            String asciiHost;
            try {
                asciiHost = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            } catch (IllegalArgumentException invalidHost) {
                return invalid("The link host could not be normalized safely.");
            }
            if (asciiHost.contains("xn--")) {
                signals.add("The domain uses an internationalized punycode label. Verify its spelling carefully.");
            }
            int dots = 0;
            for (int i = 0; i < asciiHost.length(); i++) if (asciiHost.charAt(i) == '.') dots++;
            if (dots >= 4) signals.add("The domain has many subdomain levels.");
            for (String shortener : SHORTENERS) {
                if (asciiHost.equals(shortener) || asciiHost.endsWith("." + shortener)) {
                    signals.add("This is a URL-shortening service. The final destination has not been expanded.");
                    break;
                }
            }
            if (candidate.length() > 180) {
                signals.add("The URL is unusually long. Long URLs can conceal the destination or parameters.");
            }
            if (candidate.toLowerCase(Locale.ROOT).contains("%40")) {
                signals.add("The URL contains an encoded @ symbol. Inspect the destination carefully.");
            }

            int score = signals.isEmpty() ? 0 : Math.min(75, signals.size() * 20);
            String level = score >= 60 ? "HIGH REVIEW"
                    : score >= 40 ? "MODERATE REVIEW"
                    : score > 0 ? "LOW REVIEW" : "NO LOCAL URL FLAGS";
            return new Report(candidate, asciiHost, signals, score, level,
                    "Offline URL-shape review only. SIKIDA did not open the link, inspect its page, resolve its domain, or check a live threat-reputation database. No local flags is not proof of safety.");
        } catch (URISyntaxException error) {
            return invalid("The supplied link is not a valid URI.");
        }
    }

    private String extractCandidate(String text) {
        Matcher matcher = URL_PATTERN.matcher(text);
        if (matcher.find()) return matcher.group();
        String candidate = text.trim();
        if (candidate.contains(" ") || candidate.contains("\n") || candidate.contains("\t")) return null;
        if (candidate.matches("(?i)^[a-z0-9.-]+(?::[0-9]{1,5})?(/.*)?$")) {
            return "https://" + candidate;
        }
        return null;
    }

    private int parsePort(String value) {
        try {
            int port = Integer.parseInt(value);
            return port >= 1 && port <= 65535 ? port : -2;
        } catch (NumberFormatException error) {
            return -2;
        }
    }

    private Report invalid(String message) {
        return new Report("", "", Collections.singletonList(message), 0,
                "INVALID LINK", "The URL was not opened or sent anywhere.");
    }

    public static final class Report {
        private final String url;
        private final String host;
        private final List<String> signals;
        private final int reviewScore;
        private final String reviewLevel;
        private final String limitation;

        Report(String url, String host, List<String> signals, int reviewScore,
               String reviewLevel, String limitation) {
            this.url = url;
            this.host = host;
            this.signals = Collections.unmodifiableList(new ArrayList<>(signals));
            this.reviewScore = reviewScore;
            this.reviewLevel = reviewLevel;
            this.limitation = limitation;
        }

        public String getUrl() { return url; }
        public String getHost() { return host; }
        public List<String> getSignals() { return signals; }
        public int getReviewScore() { return reviewScore; }
        public String getReviewLevel() { return reviewLevel; }
        public String getLimitation() { return limitation; }
    }
}
