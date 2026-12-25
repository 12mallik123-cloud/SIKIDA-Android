package com.sikida.security.engine;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Calculates a transparent permission-review priority from granted or APK-requested permissions.
 * This is not a malware detector or a malware probability.
 */
public final class RiskScoringEngine {

    public Assessment evaluate(List<String> permissionsToReview) {
        Set<String> permissions = new HashSet<>();
        if (permissionsToReview != null) {
            permissions.addAll(permissionsToReview);
        }

        int score = 0;

        if (containsAny(permissions,
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.SEND_SMS",
                "android.permission.READ_CALL_LOG",
                "android.permission.WRITE_CALL_LOG")) {
            score += 25;
        }

        boolean camera = permissions.contains("android.permission.CAMERA");
        boolean microphone = permissions.contains("android.permission.RECORD_AUDIO");
        if (camera && microphone) {
            score += 16;
        } else if (camera || microphone) {
            score += 10;
        }

        if (containsAny(permissions,
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_COARSE_LOCATION")) {
            score += 12;
        }

        if (permissions.contains("android.permission.ACCESS_BACKGROUND_LOCATION")) {
            score += 10;
        }

        if (containsAny(permissions,
                "android.permission.READ_CONTACTS",
                "android.permission.WRITE_CONTACTS")) {
            score += 10;
        }

        score = Math.min(score, 100);

        String level;
        if (score == 0) {
            level = "NO REVIEW SIGNAL";
        } else if (score < 20) {
            level = "LOW REVIEW";
        } else if (score < 40) {
            level = "MODERATE REVIEW";
        } else {
            level = "ELEVATED REVIEW";
        }

        return new Assessment(score, level);
    }

    private boolean containsAny(Set<String> permissions, String... candidates) {
        for (String candidate : candidates) {
            if (permissions.contains(candidate)) return true;
        }
        return false;
    }

    public static final class Assessment {
        private final int score;
        private final String level;

        Assessment(int score, String level) {
            this.score = score;
            this.level = level;
        }

        public int getScore() { return score; }
        public String getLevel() { return level; }
    }
}
