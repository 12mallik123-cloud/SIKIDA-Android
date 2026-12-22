package com.sikida.security.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A local assessment of an installed app's granted sensitive permissions.
 * The score is a review-priority heuristic, not a malware probability.
 */
public final class AppAssessment {
    private final String appName;
    private final String packageName;
    private final int reviewScore;
    private final String reviewLevel;
    private final List<String> grantedPermissionLabels;

    public AppAssessment(
            String appName,
            String packageName,
            int reviewScore,
            String reviewLevel,
            List<String> grantedPermissionLabels) {
        this.appName = appName == null || appName.trim().isEmpty()
                ? packageName : appName;
        this.packageName = packageName;
        this.reviewScore = reviewScore;
        this.reviewLevel = reviewLevel;
        this.grantedPermissionLabels = Collections.unmodifiableList(
                new ArrayList<>(grantedPermissionLabels));
    }

    public String getAppName() { return appName; }
    public String getPackageName() { return packageName; }
    public int getReviewScore() { return reviewScore; }
    public String getReviewLevel() { return reviewLevel; }
    public List<String> getGrantedPermissionLabels() { return grantedPermissionLabels; }
}
