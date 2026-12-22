package com.sikida.security.intelligence;

import com.sikida.security.model.HashLookupResult;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Optional CIRCL hashlookup client.
 * Sends only a SHA-256 digest over HTTPS; never sends APK bytes.
 * CIRCL is a known-file context source, not a malware verdict service.
 */
public final class CirclHashLookupClient {
    public static final String SOURCE_ATTRIBUTION = "CIRCL hashlookup (CC-BY)";
    private static final String BASE_URL =
            "https://hashlookup.circl.lu/lookup/sha256/";
    private static final int CONNECT_TIMEOUT_MS = 8000;
    private static final int READ_TIMEOUT_MS = 12000;
    private static final int MAX_RESPONSE_BYTES = 128 * 1024;

    public HashLookupResult lookup(String sha256) {
        String normalizedHash = normalizeSha256(sha256);
        if (normalizedHash == null) {
            return unavailable(sha256, "The supplied SHA-256 value is invalid.");
        }

        HttpURLConnection connection = null;
        try {
            URL url = new URL(BASE_URL + normalizedHash);
            connection = (HttpURLConnection) url.openConnection();
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
            connection.setReadTimeout(READ_TIMEOUT_MS);
            connection.setUseCaches(false);
            connection.setInstanceFollowRedirects(false);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("User-Agent", "SIKIDA-Android/0.5.0");

            int statusCode = connection.getResponseCode();
            if (statusCode == HttpURLConnection.HTTP_NOT_FOUND) {
                return new HashLookupResult(
                        HashLookupResult.NOT_FOUND,
                        normalizedHash,
                        null, null, null, null, -1,
                        "This hash was not found in the CIRCL known-file datasets. "
                                + "That does not mean the APK is malicious or safe.");
            }
            if (statusCode == 429) {
                return new HashLookupResult(
                        HashLookupResult.RATE_LIMITED,
                        normalizedHash,
                        null, null, null, null, -1,
                        "The provider rate-limited this request. Try again later.");
            }
            if (statusCode < 200 || statusCode >= 300) {
                return unavailable(normalizedHash,
                        "CIRCL returned HTTP " + statusCode + ".");
            }

            String body;
            try (InputStream input = connection.getInputStream()) {
                body = readLimited(input);
            }
            JSONObject json = new JSONObject(body);

            String returnedHash = json.optString("SHA-256", "");
            if (!normalizedHash.equalsIgnoreCase(returnedHash)) {
                return unavailable(normalizedHash,
                        "The provider response did not contain the requested SHA-256.");
            }

            int trust = json.has("hashlookup:trust")
                    ? json.optInt("hashlookup:trust", -1) : -1;

            return new HashLookupResult(
                    HashLookupResult.FOUND,
                    normalizedHash,
                    json.optString("FileName", "Unknown file"),
                    json.optString("source", "Unknown source"),
                    json.optString("db", "Unknown dataset"),
                    json.optString("FileSize", "Unknown"),
                    trust,
                    "A matching record exists in a known-file dataset. "
                            + "This is context only, not a malware scan or a safety verdict.");
        } catch (IOException | JSONException | RuntimeException error) {
            return unavailable(normalizedHash,
                    "The online lookup could not be completed ("
                            + error.getClass().getSimpleName() + ").");
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private String normalizeSha256(String hash) {
        if (!isValidSha256(hash)) return null;
        return hash.trim().toLowerCase(Locale.ROOT);
    }

    static boolean isValidSha256(String hash) {
        if (hash == null) return false;
        return hash.trim().matches("(?i)[0-9a-f]{64}");
    }

    private String readLimited(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        int total = 0;

        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > MAX_RESPONSE_BYTES) {
                throw new IOException("Provider response exceeded the size limit.");
            }
            output.write(buffer, 0, read);
        }
        return new String(output.toByteArray(), StandardCharsets.UTF_8);
    }

    private HashLookupResult unavailable(String hash, String message) {
        return new HashLookupResult(
                HashLookupResult.UNAVAILABLE,
                hash,
                null, null, null, null, -1,
                message);
    }
}
