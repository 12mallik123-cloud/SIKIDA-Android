package com.sikida.security.engine;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import com.sikida.security.model.AppAssessment;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * Inventories visible non-system apps and assesses their granted review
 * permissions. Call scan() from a worker thread, not the UI thread.
 */
public final class AppInventoryScanner {
    private final PermissionAnalyzer permissionAnalyzer = new PermissionAnalyzer();
    private final RiskScoringEngine riskScoringEngine = new RiskScoringEngine();

    @SuppressWarnings("deprecation")
    public ScanSnapshot scan(Context context) {
        PackageManager packageManager = context.getPackageManager();
        List<PackageInfo> packages;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packages = packageManager.getInstalledPackages(
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS));
        } else {
            packages = packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        }

        List<AppAssessment> reviewApps = new ArrayList<>();
        int thirdPartyApps = 0;

        for (PackageInfo packageInfo : packages) {
            if (packageInfo == null
                    || packageInfo.applicationInfo == null
                    || packageInfo.packageName == null
                    || context.getPackageName().equals(packageInfo.packageName)) {
                continue;
            }

            ApplicationInfo applicationInfo = packageInfo.applicationInfo;
            boolean isSystemApp = (applicationInfo.flags
                    & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            if (isSystemApp) continue;

            thirdPartyApps++;

            List<String> granted = permissionAnalyzer.findGrantedReviewPermissions(packageInfo);
            if (granted.isEmpty()) continue;

            RiskScoringEngine.Assessment assessment = riskScoringEngine.evaluate(granted);
            String appName;
            try {
                CharSequence label = packageManager.getApplicationLabel(applicationInfo);
                appName = label == null ? packageInfo.packageName : label.toString();
            } catch (RuntimeException error) {
                appName = packageInfo.packageName;
            }

            reviewApps.add(new AppAssessment(
                    appName,
                    packageInfo.packageName,
                    assessment.getScore(),
                    assessment.getLevel(),
                    permissionAnalyzer.toDisplayLabels(granted)));
        }

        Collections.sort(reviewApps,
                Comparator.comparingInt(AppAssessment::getReviewScore).reversed());

        return new ScanSnapshot(packages.size(), thirdPartyApps, reviewApps);
    }

    public static final class ScanSnapshot {
        private final int visiblePackageCount;
        private final int thirdPartyAppCount;
        private final List<AppAssessment> reviewApps;

        ScanSnapshot(int visiblePackageCount, int thirdPartyAppCount,
                     List<AppAssessment> reviewApps) {
            this.visiblePackageCount = visiblePackageCount;
            this.thirdPartyAppCount = thirdPartyAppCount;
            this.reviewApps = Collections.unmodifiableList(new ArrayList<>(reviewApps));
        }

        public int getVisiblePackageCount() { return visiblePackageCount; }
        public int getThirdPartyAppCount() { return thirdPartyAppCount; }
        public List<AppAssessment> getReviewApps() { return reviewApps; }
    }
}
