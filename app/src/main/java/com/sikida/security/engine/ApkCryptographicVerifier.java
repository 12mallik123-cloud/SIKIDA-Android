package com.sikida.security.engine;

import com.android.apksig.ApkVerifier;

import java.io.File;

/**
 * Cryptographically verifies APK signing schemes with Android's apksig library.
 * A valid signature proves integrity under its signing key, not publisher trust
 * or that the app is benign.
 */
public final class ApkCryptographicVerifier {

    public VerificationReport verify(File apkFile) {
        if (apkFile == null || !apkFile.isFile()) {
            return new VerificationReport(
                    "UNAVAILABLE",
                    "The temporary APK file was not available for signature verification.");
        }

        try {
            ApkVerifier.Result result = new ApkVerifier.Builder(apkFile).build().verify();
            String status = result.isVerified() ? "VERIFIED" : "NOT VERIFIED";

            StringBuilder details = new StringBuilder();
            details.append("APK signature verification: ").append(status)
                    .append("\nVerified with v1 (JAR): ").append(result.isVerifiedUsingV1Scheme())
                    .append("\nVerified with v2: ").append(result.isVerifiedUsingV2Scheme())
                    .append("\nVerified with v3: ").append(result.isVerifiedUsingV3Scheme())
                    .append("\nVerified signers: ").append(result.getSignerCertificates().size())
                    .append("\nVerification errors: ").append(result.getErrors().size())
                    .append("; warnings: ").append(result.getWarnings().size())
                    .append("\nA valid signature confirms file integrity under the signing key; "
                            + "it does not prove publisher identity or app safety.");

            return new VerificationReport(status, details.toString());
        } catch (Exception error) {
            return new VerificationReport(
                    "UNAVAILABLE",
                    "Cryptographic verification could not complete ("
                            + error.getClass().getSimpleName() + "). "
                            + "This is not a verified or safe result.");
        }
    }

    public static final class VerificationReport {
        private final String status;
        private final String details;

        VerificationReport(String status, String details) {
            this.status = status;
            this.details = details;
        }

        public String getStatus() { return status; }
        public String getDetails() { return details; }
    }
}
