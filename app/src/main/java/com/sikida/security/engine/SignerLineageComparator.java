package com.sikida.security.engine;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Compares APK signing-certificate lineage with an installed package baseline. */
public final class SignerLineageComparator {
    private SignerLineageComparator() { }

    public static String compare(List<String> apkHistory,
                                 List<String> installedHistory,
                                 boolean installedPackageFound) {
        if (!installedPackageFound) {
            return "NOT_INSTALLED";
        }
        if (apkHistory == null || apkHistory.isEmpty()
                || installedHistory == null || installedHistory.isEmpty()) {
            return "UNAVAILABLE";
        }

        Set<String> installed = new HashSet<>(installedHistory);
        for (String certificate : apkHistory) {
            if (certificate != null && installed.contains(certificate)) {
                return "MATCH";
            }
        }
        return "MISMATCH";
    }
}
