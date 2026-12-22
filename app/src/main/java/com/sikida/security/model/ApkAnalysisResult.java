package com.sikida.security.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Immutable metadata produced by a local, static APK inspection. */
public final class ApkAnalysisResult {
    private final String displayName;
    private final String appName;
    private final String packageName;
    private final String versionName;
    private final long versionCode;
    private final int minSdk;
    private final int targetSdk;
    private final long fileSizeBytes;
    private final String sha256;
    private final List<String> requestedPermissions;
    private final List<String> reviewPermissionLabels;
    private final int reviewScore;
    private final String reviewLevel;
    private final List<String> signerSha256Fingerprints;
    private final String signatureStatus;
    private final String cryptographicSignatureStatus;
    private final String cryptographicSignatureDetails;
    private final String installedSignerComparison;
    private final ApkManifestAssessment manifestAssessment;
    private final ApkCodeAnalysisResult codeAnalysis;

    public ApkAnalysisResult(
            String displayName,
            String appName,
            String packageName,
            String versionName,
            long versionCode,
            int minSdk,
            int targetSdk,
            long fileSizeBytes,
            String sha256,
            List<String> requestedPermissions,
            List<String> reviewPermissionLabels,
            int reviewScore,
            String reviewLevel,
            List<String> signerSha256Fingerprints,
            String signatureStatus,
            String cryptographicSignatureStatus,
            String cryptographicSignatureDetails,
            String installedSignerComparison,
            ApkManifestAssessment manifestAssessment,
            ApkCodeAnalysisResult codeAnalysis) {
        this.displayName = displayName;
        this.appName = appName;
        this.packageName = packageName;
        this.versionName = versionName;
        this.versionCode = versionCode;
        this.minSdk = minSdk;
        this.targetSdk = targetSdk;
        this.fileSizeBytes = fileSizeBytes;
        this.sha256 = sha256;
        this.requestedPermissions = immutableCopy(requestedPermissions);
        this.reviewPermissionLabels = immutableCopy(reviewPermissionLabels);
        this.reviewScore = reviewScore;
        this.reviewLevel = reviewLevel;
        this.signerSha256Fingerprints = immutableCopy(signerSha256Fingerprints);
        this.signatureStatus = signatureStatus;
        this.cryptographicSignatureStatus = cryptographicSignatureStatus;
        this.cryptographicSignatureDetails = cryptographicSignatureDetails;
        this.installedSignerComparison = installedSignerComparison;
        this.manifestAssessment = manifestAssessment;
        this.codeAnalysis = codeAnalysis;
    }

    private static List<String> immutableCopy(List<String> source) {
        return Collections.unmodifiableList(new ArrayList<>(source));
    }

    public String getDisplayName() { return displayName; }
    public String getAppName() { return appName; }
    public String getPackageName() { return packageName; }
    public String getVersionName() { return versionName; }
    public long getVersionCode() { return versionCode; }
    public int getMinSdk() { return minSdk; }
    public int getTargetSdk() { return targetSdk; }
    public long getFileSizeBytes() { return fileSizeBytes; }
    public String getSha256() { return sha256; }
    public List<String> getRequestedPermissions() { return requestedPermissions; }
    public List<String> getReviewPermissionLabels() { return reviewPermissionLabels; }
    public int getReviewScore() { return reviewScore; }
    public String getReviewLevel() { return reviewLevel; }
    public List<String> getSignerSha256Fingerprints() { return signerSha256Fingerprints; }
    public String getSignatureStatus() { return signatureStatus; }
    public String getCryptographicSignatureStatus() { return cryptographicSignatureStatus; }
    public String getCryptographicSignatureDetails() { return cryptographicSignatureDetails; }
    public String getInstalledSignerComparison() { return installedSignerComparison; }
    public ApkManifestAssessment getManifestAssessment() { return manifestAssessment; }
    public ApkCodeAnalysisResult getCodeAnalysis() { return codeAnalysis; }
}
