package com.sikida.security.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Bounded, non-executing inspection for a user-shared file.
 * It hashes the stream and checks a small prefix for file signatures and selected active-content markers.
 * It does not unpack archives, render documents, execute files, or prove that a file is safe.
 */
public final class SharedFileAnalyzer {
    public static final long MAX_FILE_BYTES = 128L * 1024L * 1024L;
    private static final int BUFFER_SIZE = 32 * 1024;
    private static final int MAX_SAMPLE_BYTES = 256 * 1024;

    public Report analyze(InputStream input, String displayName, String declaredMimeType)
            throws IOException {
        if (input == null) throw new IllegalArgumentException("A readable shared file is required.");

        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IOException("SHA-256 is unavailable on this device.", unavailable);
        }

        ByteArrayOutputStream sample = new ByteArrayOutputStream(MAX_SAMPLE_BYTES);
        byte[] buffer = new byte[BUFFER_SIZE];
        long total = 0L;
        int read;
        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > MAX_FILE_BYTES) {
                throw new IOException("The shared file exceeds the 128 MB local analysis limit.");
            }
            digest.update(buffer, 0, read);
            int remaining = MAX_SAMPLE_BYTES - sample.size();
            if (remaining > 0) sample.write(buffer, 0, Math.min(read, remaining));
        }
        if (total == 0L) throw new IOException("The shared file is empty.");

        byte[] prefix = sample.toByteArray();
        String type = detectType(prefix);
        String name = displayName == null || displayName.trim().isEmpty()
                ? "Shared file" : displayName.trim();
        String mime = declaredMimeType == null || declaredMimeType.trim().isEmpty()
                ? "unknown" : declaredMimeType.trim().toLowerCase(Locale.ROOT);
        List<String> signals = new ArrayList<>();

        if ("WINDOWS_EXECUTABLE".equals(type) || "ELF_EXECUTABLE".equals(type)) {
            signals.add("Executable or native binary signature detected. Do not run it unless its publisher and source are trusted.");
        }

        String lowerName = name.toLowerCase(Locale.ROOT);
        String lowerSample = new String(prefix, java.nio.charset.StandardCharsets.UTF_8)
                .toLowerCase(Locale.ROOT);
        if ("PDF".equals(type)) {
            addIfContains(signals, lowerSample, "/javascript", "PDF contains a JavaScript marker in the inspected prefix.");
            addIfContains(signals, lowerSample, "/openaction", "PDF contains an automatic open-action marker in the inspected prefix.");
            addIfContains(signals, lowerSample, "/launch", "PDF contains a launch-action marker in the inspected prefix.");
            addIfContains(signals, lowerSample, "/embeddedfile", "PDF contains an embedded-file marker in the inspected prefix.");
        }
        if ("SVG".equals(type)) {
            addIfContains(signals, lowerSample, "<script", "SVG contains a script element.");
            addIfContains(signals, lowerSample, "javascript:", "SVG contains a JavaScript URL marker.");
            addIfContains(signals, lowerSample, "onload=", "SVG contains an event-handler marker.");
            addIfContains(signals, lowerSample, "<foreignobject", "SVG contains embedded foreign content.");
        }
        if (isScriptExtension(lowerName) || "HTML".equals(type)) {
            addIfContains(signals, lowerSample, "powershell", "Script contains a PowerShell command marker.");
            addIfContains(signals, lowerSample, "wscript.shell", "Script contains a Windows Script Host marker.");
            addIfContains(signals, lowerSample, "rundll32", "Script contains a rundll32 command marker.");
            addIfContains(signals, lowerSample, "mshta", "Script contains an mshta command marker.");
            addIfContains(signals, lowerSample, "javascript:", "Content contains a JavaScript URL marker.");
        }
        if ("ZIP_CONTAINER".equals(type)) {
            signals.add("Archive container detected. SIKIDA did not extract or recursively inspect its contents.");
        }
        if (lowerName.endsWith(".docm") || lowerName.endsWith(".xlsm")
                || lowerName.endsWith(".pptm")) {
            signals.add("Macro-enabled Office file extension detected. Embedded macros were not extracted or executed.");
        }

        if (isKnownExtension(lowerName) && !extensionMatches(lowerName, type)) {
            signals.add("The file extension does not match the detected file signature.");
        }
        if ("UNKNOWN".equals(type)) {
            signals.add("The file type could not be identified from its signature. Treat it cautiously.");
        }

        int score = 0;
        for (String signal : signals) {
            String normalizedSignal = signal.toLowerCase(Locale.ROOT);
            if (normalizedSignal.startsWith("executable")) score = Math.max(score, 75);
            else if (normalizedSignal.contains("javascript") || normalizedSignal.contains("script")
                    || normalizedSignal.contains("launch-action")
                    || normalizedSignal.contains("open-action")
                    || normalizedSignal.contains("embedded-file")
                    || normalizedSignal.contains("event-handler")) {
                score = Math.max(score, 45);
            } else if (normalizedSignal.contains("extension")
                    || normalizedSignal.contains("archive")
                    || normalizedSignal.contains("macro")
                    || normalizedSignal.contains("type could")) {
                score = Math.max(score, 20);
            }
        }

        String level = score >= 70 ? "HIGH REVIEW"
                : score >= 40 ? "ELEVATED REVIEW"
                : score >= 20 ? "MODERATE REVIEW" : "NO LOCAL SIGNATURE ALERT";
        return new Report(name, mime, type, total, toHex(digest.digest()), signals, score, level,
                "Local signature and limited-prefix analysis only. No file was executed or uploaded. No local alert is not proof of safety.");
    }

    private static String detectType(byte[] data) {
        if (starts(data, new int[]{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A})) return "PNG";
        if (starts(data, new int[]{0xFF, 0xD8, 0xFF})) return "JPEG";
        if (startsAscii(data, "GIF87a") || startsAscii(data, "GIF89a")) return "GIF";
        if (startsAscii(data, "%PDF-")) return "PDF";
        if (startsAscii(data, "Rar!")) return "RAR_ARCHIVE";
        if (starts(data, new int[]{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C})) return "7Z_ARCHIVE";
        if (startsAscii(data, "MZ")) return "WINDOWS_EXECUTABLE";
        if (starts(data, new int[]{0x7F, 0x45, 0x4C, 0x46})) return "ELF_EXECUTABLE";
        if (starts(data, new int[]{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})) return "OLE_CONTAINER";
        if (startsAscii(data, "RIFF") && containsAsciiAt(data, "WEBP", 8)) return "WEBP";
        if (starts(data, new int[]{0x50, 0x4B, 0x03, 0x04})
                || starts(data, new int[]{0x50, 0x4B, 0x05, 0x06})
                || starts(data, new int[]{0x50, 0x4B, 0x07, 0x08})) return "ZIP_CONTAINER";

        String prefix = new String(data, java.nio.charset.StandardCharsets.UTF_8)
                .replace("\uFEFF", "").trim().toLowerCase(Locale.ROOT);
        if (prefix.startsWith("<svg") || (prefix.startsWith("<?xml") && prefix.contains("<svg"))) return "SVG";
        if (prefix.startsWith("<!doctype html") || prefix.startsWith("<html")
                || prefix.contains("<script")) return "HTML";
        return "UNKNOWN";
    }

    private static boolean starts(byte[] data, int[] signature) {
        if (data.length < signature.length) return false;
        for (int i = 0; i < signature.length; i++) {
            if ((data[i] & 0xFF) != signature[i]) return false;
        }
        return true;
    }

    private static boolean startsAscii(byte[] data, String signature) {
        byte[] expected = signature.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        if (data.length < expected.length) return false;
        for (int i = 0; i < expected.length; i++) {
            if (data[i] != expected[i]) return false;
        }
        return true;
    }

    private static boolean containsAsciiAt(byte[] data, String expected, int offset) {
        byte[] bytes = expected.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        if (data.length < offset + bytes.length) return false;
        for (int i = 0; i < bytes.length; i++) {
            if (data[offset + i] != bytes[i]) return false;
        }
        return true;
    }

    private static boolean isScriptExtension(String name) {
        return name.endsWith(".js") || name.endsWith(".mjs") || name.endsWith(".html")
                || name.endsWith(".htm") || name.endsWith(".hta") || name.endsWith(".ps1")
                || name.endsWith(".bat") || name.endsWith(".cmd") || name.endsWith(".vbs")
                || name.endsWith(".sh") || name.endsWith(".py");
    }

    private static boolean isKnownExtension(String name) {
        String[] extensions = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip",
                ".rar", ".7z", ".apk", ".jar", ".exe", ".dll", ".doc", ".xls", ".ppt",
                ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".svg", ".html", ".htm", ".js", ".mjs",
                ".hta", ".ps1", ".bat", ".cmd", ".vbs", ".sh", ".py"};
        for (String extension : extensions) if (name.endsWith(extension)) return true;
        return false;
    }

    private static boolean extensionMatches(String name, String type) {
        if (type.equals("PNG")) return name.endsWith(".png");
        if (type.equals("JPEG")) return name.endsWith(".jpg") || name.endsWith(".jpeg");
        if (type.equals("GIF")) return name.endsWith(".gif");
        if (type.equals("WEBP")) return name.endsWith(".webp");
        if (type.equals("PDF")) return name.endsWith(".pdf");
        if (type.equals("ZIP_CONTAINER")) return name.endsWith(".zip") || name.endsWith(".apk")
                || name.endsWith(".jar") || name.endsWith(".docx") || name.endsWith(".xlsx")
                || name.endsWith(".pptx") || name.endsWith(".docm") || name.endsWith(".xlsm")
                || name.endsWith(".pptm");
        if (type.equals("RAR_ARCHIVE")) return name.endsWith(".rar");
        if (type.equals("7Z_ARCHIVE")) return name.endsWith(".7z");
        if (type.equals("WINDOWS_EXECUTABLE")) return name.endsWith(".exe") || name.endsWith(".dll");
        if (type.equals("ELF_EXECUTABLE")) return name.endsWith(".so") || name.endsWith(".elf");
        if (type.equals("SVG")) return name.endsWith(".svg");
        if (type.equals("HTML")) return name.endsWith(".html") || name.endsWith(".htm");
        if (type.equals("OLE_CONTAINER")) return name.endsWith(".doc") || name.endsWith(".xls")
                || name.endsWith(".ppt");
        return false;
    }

    private static void addIfContains(List<String> signals, String text,
                                      String marker, String message) {
        if (text.contains(marker)) signals.add(message);
    }

    private static String toHex(byte[] bytes) {
        StringBuilder output = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) output.append(String.format(Locale.ROOT, "%02x", value & 0xFF));
        return output.toString();
    }

    public static final class Report {
        private final String displayName;
        private final String declaredMimeType;
        private final String detectedType;
        private final long sizeBytes;
        private final String sha256;
        private final List<String> signals;
        private final int reviewScore;
        private final String reviewLevel;
        private final String limitation;

        Report(String displayName, String declaredMimeType, String detectedType,
               long sizeBytes, String sha256, List<String> signals, int reviewScore,
               String reviewLevel, String limitation) {
            this.displayName = displayName;
            this.declaredMimeType = declaredMimeType;
            this.detectedType = detectedType;
            this.sizeBytes = sizeBytes;
            this.sha256 = sha256;
            this.signals = Collections.unmodifiableList(new ArrayList<>(signals));
            this.reviewScore = reviewScore;
            this.reviewLevel = reviewLevel;
            this.limitation = limitation;
        }

        public String getDisplayName() { return displayName; }
        public String getDeclaredMimeType() { return declaredMimeType; }
        public String getDetectedType() { return detectedType; }
        public long getSizeBytes() { return sizeBytes; }
        public String getSha256() { return sha256; }
        public List<String> getSignals() { return signals; }
        public int getReviewScore() { return reviewScore; }
        public String getReviewLevel() { return reviewLevel; }
        public String getLimitation() { return limitation; }
    }
}
