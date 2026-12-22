package com.sikida.security.engine;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.provider.OpenableColumns;

import com.sikida.security.model.ApkAnalysisResult;
import com.sikida.security.model.ApkCodeAnalysisResult;
import com.sikida.security.model.ApkManifestAssessment;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Performs bounded, static APK inspection entirely on-device.
 * The selected APK is copied to cache for PackageManager parsing and deleted
 * after analysis. It is never installed, executed, or uploaded.
 */
public final class ApkAnalyzer {
    public static final long MAX_APK_BYTES = 500L * 1024L * 1024L;
    private static final int BUFFER_SIZE = 32 * 1024;

    private final PermissionAnalyzer permissionAnalyzer = new PermissionAnalyzer();
    private final RiskScoringEngine riskScoringEngine = new RiskScoringEngine();
    private final ApkManifestAnalyzer manifestAnalyzer = new ApkManifestAnalyzer();
    private final ApkCryptographicVerifier cryptographicVerifier = new ApkCryptographicVerifier();
    private final ApkCodeAnalyzer codeAnalyzer = new ApkCodeAnalyzer();

    public ApkAnalysisResult analyze(Context context, Uri apkUri) throws IOException {
        if (context == null || apkUri == null) {
            throw new IllegalArgumentException("A valid APK file must be selected.");
        }

        String displayName = queryDisplayName(context, apkUri);
        File cachedApk = File.createTempFile("sikida-apk-", ".apk", context.getCacheDir());

        try {
            CopyResult copied = copyAndHash(context, apkUri, cachedApk);
            if (copied.bytesWritten == 0L) {
                throw new IOException("The selected file is empty.");
            }

            PackageInfo packageInfo = parsePackage(context.getPackageManager(),
                    cachedApk.getAbsolutePath());
            if (packageInfo == null || packageInfo.packageName == null) {
                throw new IOException("Android could not parse this file as a valid APK package.");
            }

            String appName = packageInfo.packageName;
            if (packageInfo.applicationInfo != null) {
                packageInfo.applicationInfo.sourceDir = cachedApk.getAbsolutePath();
                packageInfo.applicationInfo.publicSourceDir = cachedApk.getAbsolutePath();
                try {
                    CharSequence label = context.getPackageManager()
                            .getApplicationLabel(packageInfo.applicationInfo);
                    if (label != null && label.length() > 0) {
                        appName = label.toString();
                    }
                } catch (RuntimeException ignored) {
                    // Fall back to the package name when archive resources cannot be read.
                }
            }

            List<String> requested = toDisplayRequestedPermissions(packageInfo);
            List<String> reviewPermissions =
                    permissionAnalyzer.findRequestedReviewPermissions(packageInfo);
            List<String> reviewLabels =
                    permissionAnalyzer.toDisplayLabels(reviewPermissions);
            RiskScoringEngine.Assessment risk =
                    riskScoringEngine.evaluate(reviewPermissions);

            int minSdk = packageInfo.applicationInfo == null
                    ? 0 : packageInfo.applicationInfo.minSdkVersion;
            int targetSdk = packageInfo.applicationInfo == null
                    ? 0 : packageInfo.applicationInfo.targetSdkVersion;
            long versionCode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? packageInfo.getLongVersionCode()
                    : packageInfo.versionCode;

            List<String> fingerprints = extractSignerFingerprints(packageInfo);
            ApkCryptographicVerifier.VerificationReport cryptographicReport =
                    cryptographicVerifier.verify(cachedApk);
            ApkCodeAnalysisResult codeAnalysis = codeAnalyzer.analyze(cachedApk);
            String signatureStatus = fingerprints.isEmpty()
                    ? "SIGNER CERTIFICATE METADATA UNAVAILABLE"
                    : "SIGNER CERTIFICATE METADATA FOUND";
            String installedSignerComparison =
                    compareWithInstalledPackage(context, packageInfo);
            ApkManifestAssessment manifestAssessment = manifestAnalyzer.analyze(packageInfo);

            return new ApkAnalysisResult(
                    displayName,
                    appName,
                    packageInfo.packageName,
                    packageInfo.versionName == null ? "Unknown" : packageInfo.versionName,
                    versionCode,
                    minSdk,
                    targetSdk,
                    copied.bytesWritten,
                    copied.sha256,
                    requested,
                    reviewLabels,
                    risk.getScore(),
                    risk.getLevel(),
                    fingerprints,
                    signatureStatus,
                    cryptographicReport.getStatus(),
                    cryptographicReport.getDetails(),
                    installedSignerComparison,
                    manifestAssessment,
                    codeAnalysis);
        } finally {
            // The APK is retained only for the duration of this analysis.
            //noinspection ResultOfMethodCallIgnored
            cachedApk.delete();
        }
    }

    @SuppressWarnings("deprecation")
    private PackageInfo parsePackage(PackageManager packageManager, String apkPath) {
        int flags = PackageManager.GET_PERMISSIONS
                | PackageManager.GET_ACTIVITIES
                | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS
                | PackageManager.GET_PROVIDERS;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            flags |= PackageManager.GET_SIGNING_CERTIFICATES;
        } else {
            flags |= PackageManager.GET_SIGNATURES;
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return packageManager.getPackageArchiveInfo(
                    apkPath, PackageManager.PackageInfoFlags.of(flags));
        }
        return packageManager.getPackageArchiveInfo(apkPath, flags);
    }

    private List<String> toDisplayRequestedPermissions(PackageInfo packageInfo) {
        if (packageInfo.requestedPermissions == null
                || packageInfo.requestedPermissions.length == 0) {
            return Collections.emptyList();
        }

        List<String> requested = new ArrayList<>();
        for (String permission : packageInfo.requestedPermissions) {
            if (permission != null) {
                requested.add(permission);
            }
        }
        return permissionAnalyzer.toDisplayLabels(requested);
    }

    @SuppressWarnings("deprecation")
    private List<String> extractSignerFingerprints(PackageInfo packageInfo) throws IOException {
        Signature[] signatures = null;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            if (packageInfo.signingInfo != null) {
                signatures = packageInfo.signingInfo.getApkContentsSigners();
            }
        } else {
            signatures = packageInfo.signatures;
        }
        return fingerprintSignatures(signatures);
    }

    @SuppressWarnings("deprecation")
    private List<String> extractSigningHistoryFingerprints(PackageInfo packageInfo) throws IOException {
        Signature[] signatures = null;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            if (packageInfo.signingInfo != null) {
                signatures = packageInfo.signingInfo.getSigningCertificateHistory();
                if (signatures == null || signatures.length == 0) {
                    signatures = packageInfo.signingInfo.getApkContentsSigners();
                }
            }
        } else {
            signatures = packageInfo.signatures;
        }
        return fingerprintSignatures(signatures);
    }

    private List<String> fingerprintSignatures(Signature[] signatures) throws IOException {
        if (signatures == null || signatures.length == 0) {
            return Collections.emptyList();
        }

        List<String> fingerprints = new ArrayList<>();
        for (Signature signature : signatures) {
            if (signature == null) continue;
            try {
                byte[] digest = MessageDigest.getInstance("SHA-256")
                        .digest(signature.toByteArray());
                fingerprints.add(toHex(digest));
            } catch (NoSuchAlgorithmException error) {
                throw new IOException("SHA-256 is unavailable on this Android device.", error);
            }
        }
        return fingerprints;
    }

    @SuppressWarnings("deprecation")
    private String compareWithInstalledPackage(Context context, PackageInfo apkInfo) throws IOException {
        PackageInfo installedInfo;
        PackageManager packageManager = context.getPackageManager();
        try {
            int flags = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? PackageManager.GET_SIGNING_CERTIFICATES
                    : PackageManager.GET_SIGNATURES;

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                installedInfo = packageManager.getPackageInfo(
                        apkInfo.packageName, PackageManager.PackageInfoFlags.of(flags));
            } else {
                installedInfo = packageManager.getPackageInfo(apkInfo.packageName, flags);
            }
        } catch (PackageManager.NameNotFoundException notInstalled) {
            return SignerLineageComparator.compare(
                    Collections.emptyList(), Collections.emptyList(), false);
        } catch (RuntimeException unavailable) {
            return "UNAVAILABLE";
        }

        List<String> apkHistory = extractSigningHistoryFingerprints(apkInfo);
        List<String> installedHistory = extractSigningHistoryFingerprints(installedInfo);
        return SignerLineageComparator.compare(apkHistory, installedHistory, true);
    }

    private CopyResult copyAndHash(Context context, Uri uri, File destination) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IOException("SHA-256 is unavailable on this Android device.", error);
        }

        long total = 0L;
        byte[] buffer = new byte[BUFFER_SIZE];

        try (InputStream input = context.getContentResolver().openInputStream(uri)) {
            if (input == null) {
                throw new IOException("Android could not open the selected file.");
            }
            try (FileOutputStream output = new FileOutputStream(destination)) {
                int read;
                while ((read = input.read(buffer)) != -1) {
                    total += read;
                    if (total > MAX_APK_BYTES) {
                        throw new IOException("APK exceeds the 500 MB analysis limit.");
                    }
                    digest.update(buffer, 0, read);
                    output.write(buffer, 0, read);
                }
                output.flush();
            }
        }

        return new CopyResult(total, toHex(digest.digest()));
    }

    private String queryDisplayName(Context context, Uri uri) {
        try (Cursor cursor = context.getContentResolver().query(
                uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (column >= 0) {
                    String name = cursor.getString(column);
                    if (name != null && !name.trim().isEmpty()) return name;
                }
            }
        } catch (RuntimeException ignored) {
            // A display name is optional; it is not used to validate the package.
        }
        return "Selected APK";
    }

    private String toHex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            result.append(String.format(Locale.ROOT, "%02X", value & 0xFF));
        }
        return result.toString();
    }

    private static final class CopyResult {
        private final long bytesWritten;
        private final String sha256;

        private CopyResult(long bytesWritten, String sha256) {
            this.bytesWritten = bytesWritten;
            this.sha256 = sha256;
        }
    }
}
