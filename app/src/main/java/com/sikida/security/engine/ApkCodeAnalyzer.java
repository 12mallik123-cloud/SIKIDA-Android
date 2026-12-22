package com.sikida.security.engine;

import com.sikida.security.model.ApkCodeAnalysisResult;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Performs a bounded structural and DEX string-reference review.
 * API names are review indicators, not proof of malicious behavior.
 */
public final class ApkCodeAnalyzer {
    private static final long MAX_SINGLE_DEX_BYTES = 32L * 1024L * 1024L;
    private static final long MAX_TOTAL_DEX_BYTES = 96L * 1024L * 1024L;

    private static final Indicator[] INDICATORS = new Indicator[]{
            new Indicator("DexClassLoader", "Dynamic DEX class loading API"),
            new Indicator("PathClassLoader", "Path-based class loading API"),
            new Indicator("InMemoryDexClassLoader", "In-memory DEX loading API"),
            new Indicator("dalvik/system/DexFile", "Direct DEX file loading API"),
            new Indicator("java/lang/ProcessBuilder", "Process creation API"),
            new Indicator("android/accessibilityservice/AccessibilityService",
                    "Accessibility service API"),
            new Indicator("android/app/admin/DeviceAdminReceiver",
                    "Device administration receiver API"),
            new Indicator("android/media/projection/MediaProjectionManager",
                    "Screen capture projection API"),
            new Indicator("android/telephony/SmsManager", "SMS messaging API"),
            new Indicator("java/lang/reflect/Method", "Java reflection API")
    };

    public ApkCodeAnalysisResult analyze(File apkFile) {
        int dexFiles = 0;
        int scannedDexFiles = 0;
        int nativeLibraries = 0;
        int embeddedArchives = 0;
        long dexBytesScanned = 0L;
        boolean scanComplete = true;
        Set<String> found = new LinkedHashSet<>();

        try (ZipFile zip = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();

            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;

                String name = entry.getName();
                String lower = name.toLowerCase(Locale.ROOT);

                if (isDexEntry(lower)) {
                    dexFiles++;
                    long size = entry.getSize();

                    if (size < 0L || size > MAX_SINGLE_DEX_BYTES
                            || dexBytesScanned + size > MAX_TOTAL_DEX_BYTES) {
                        scanComplete = false;
                        continue;
                    }

                    byte[] dexBytes;
                    try (InputStream input = zip.getInputStream(entry)) {
                        dexBytes = readBounded(input, size);
                    }

                    if (dexBytes == null || dexBytes.length != size) {
                        scanComplete = false;
                        continue;
                    }

                    dexBytesScanned += dexBytes.length;
                    scannedDexFiles++;

                    String rawStrings = new String(dexBytes, StandardCharsets.ISO_8859_1);
                    found.addAll(findIndicators(rawStrings));
                } else if (lower.startsWith("lib/") && lower.endsWith(".so")) {
                    nativeLibraries++;
                } else if (lower.endsWith(".apk")
                        || lower.endsWith(".jar")
                        || lower.endsWith(".zip")) {
                    embeddedArchives++;
                }
            }
        } catch (IOException | RuntimeException error) {
            scanComplete = false;
        }

        return new ApkCodeAnalysisResult(
                dexFiles,
                scannedDexFiles,
                nativeLibraries,
                embeddedArchives,
                dexBytesScanned,
                scanComplete,
                new ArrayList<>(found));
    }

    static List<String> findIndicators(String rawDexStrings) {
        List<String> found = new ArrayList<>();
        if (rawDexStrings == null || rawDexStrings.isEmpty()) return found;

        for (Indicator indicator : INDICATORS) {
            if (rawDexStrings.contains(indicator.token)) {
                found.add(indicator.description);
            }
        }
        return found;
    }

    private boolean isDexEntry(String name) {
        return name.matches("classes([2-9][0-9]*)?\\.dex")
                || "classes.dex".equals(name);
    }

    private byte[] readBounded(InputStream input, long expectedSize) throws IOException {
        if (expectedSize < 0L || expectedSize > MAX_SINGLE_DEX_BYTES) return null;

        ByteArrayOutputStream output = new ByteArrayOutputStream((int) expectedSize);
        byte[] buffer = new byte[16 * 1024];
        long total = 0L;
        int read;

        while ((read = input.read(buffer)) != -1) {
            total += read;
            if (total > MAX_SINGLE_DEX_BYTES || total > expectedSize) {
                return null;
            }
            output.write(buffer, 0, read);
        }
        return output.toByteArray();
    }

    private static final class Indicator {
        private final String token;
        private final String description;

        private Indicator(String token, String description) {
            this.token = token;
            this.description = description;
        }
    }
}
