package com.sikida.security.intelligence;

import com.sikida.security.model.AppAssessment;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Explainable offline expert rules. This is not a generative or trained ML model.
 * Insights are derived from local device checks and, when consent is granted, selected app permission signals.
 */
public final class OfflineSecurityAdvisor {
    public Insight analyze(int visibleThirdPartyApps, List<AppAssessment> reviewApps,
                           boolean inventoryScanned, boolean secureScreenLock,
                           String patchAgeLabel) {
        List<AppAssessment> apps = reviewApps == null
                ? Collections.emptyList() : reviewApps;
        int elevated = 0;
        int moderate = 0;
        for (AppAssessment app : apps) {
            if (app.getReviewScore() >= 40) elevated++;
            else if (app.getReviewScore() >= 20) moderate++;
        }

        List<String> actions = new ArrayList<>();
        if (!secureScreenLock) {
            actions.add("Set a PIN, password or secure pattern in Android settings.");
        }
        if (!inventoryScanned) {
            if (patchAgeLabel != null && !patchAgeLabel.trim().isEmpty()) {
                actions.add(patchAgeLabel);
            }
            actions.add("Confirm local app inventory consent, then retry the app review if you want app-level permission insights.");
            actions.add("Open Android Privacy Dashboard or Permission Manager to inspect recent permission access.");
            String summary = secureScreenLock
                    ? "Device-level checks are complete. App inventory was not reviewed in this scan."
                    : "A secure screen lock is not configured. App inventory was also not reviewed in this scan.";
            return new Insight(summary, actions, 0, 0, 0, 0);
        }
        if (elevated > 0) {
            actions.add("Review the " + elevated
                    + " highest-priority app(s) first. Confirm why each one needs its sensitive permissions.");
        } else if (moderate > 0) {
            actions.add("Review apps with combinations of sensitive permissions and remove access they do not need.");
        } else if (!apps.isEmpty()) {
            actions.add("Check whether each listed app still needs camera, microphone, location, contacts or SMS access.");
        } else {
            actions.add("Keep Android and installed apps updated. A clean permission review is not proof of malware-free apps.");
        }

        if (patchAgeLabel != null && !patchAgeLabel.trim().isEmpty()) {
            actions.add(patchAgeLabel);
        }
        actions.add("Open Android Privacy Dashboard or Permission Manager to inspect recent permission access.");

        String summary;
        if (!secureScreenLock) {
            summary = "Your device has no secure screen lock. Fix this before treating the device as well protected.";
        } else if (elevated > 0) {
            summary = elevated + " app(s) have elevated permission-review priority among "
                    + visibleThirdPartyApps + " visible third-party apps.";
        } else if (moderate > 0) {
            summary = moderate + " app(s) need a closer permission review. No malware verdict is being made.";
        } else if (apps.isEmpty()) {
            summary = "No selected sensitive permission grants were flagged in the visible app inventory.";
        } else {
            summary = apps.size() + " app(s) have selected permissions worth checking. The signals are informational.";
        }

        return new Insight(summary, actions, elevated, moderate, apps.size(),
                visibleThirdPartyApps);
    }

    public static final class Insight {
        private final String summary;
        private final List<String> recommendations;
        private final int elevatedCount;
        private final int moderateCount;
        private final int flaggedApps;
        private final int visibleApps;

        Insight(String summary, List<String> recommendations, int elevatedCount,
                int moderateCount, int flaggedApps, int visibleApps) {
            this.summary = summary;
            this.recommendations = Collections.unmodifiableList(
                    new ArrayList<>(recommendations));
            this.elevatedCount = elevatedCount;
            this.moderateCount = moderateCount;
            this.flaggedApps = flaggedApps;
            this.visibleApps = visibleApps;
        }

        public String getSummary() { return summary; }
        public List<String> getRecommendations() { return recommendations; }
        public int getElevatedCount() { return elevatedCount; }
        public int getModerateCount() { return moderateCount; }
        public int getFlaggedApps() { return flaggedApps; }
        public int getVisibleApps() { return visibleApps; }
    }
}
