package com.sikida.security.model;

import android.graphics.drawable.Drawable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Display-ready, on-device summary for one package visible to SIKIDA. */
public final class InstalledAppEntry {
    private final String appName;
    private final String packageName;
    private final boolean systemApp;
    private final Drawable icon;
    private final int reviewScore;
    private final String reviewLevel;
    private final List<String> grantedPermissionLabels;

    public InstalledAppEntry(String appName, String packageName, boolean systemApp,
                              Drawable icon, int reviewScore, String reviewLevel,
                              List<String> grantedPermissionLabels) {
        this.appName = appName == null || appName.trim().isEmpty()
                ? packageName : appName;
        this.packageName = packageName;
        this.systemApp = systemApp;
        this.icon = icon;
        this.reviewScore = reviewScore;
        this.reviewLevel = reviewLevel == null ? "NOT ASSESSED" : reviewLevel;
        this.grantedPermissionLabels = Collections.unmodifiableList(
                new ArrayList<>(grantedPermissionLabels == null
                        ? Collections.emptyList() : grantedPermissionLabels));
    }

    public String getAppName() { return appName; }
    public String getPackageName() { return packageName; }
    public boolean isSystemApp() { return systemApp; }
    public Drawable getIcon() { return icon; }
    public int getReviewScore() { return reviewScore; }
    public String getReviewLevel() { return reviewLevel; }
    public List<String> getGrantedPermissionLabels() { return grantedPermissionLabels; }
    public boolean needsReview() { return reviewScore >= 20; }
}
