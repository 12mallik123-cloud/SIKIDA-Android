package com.sikida.security.engine;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import com.sikida.security.model.InstalledAppEntry;

import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * Reads app labels, icons and selected granted permission signals.
 * Call from a background thread. Data remains on-device.
 */
public final class InstalledAppCatalogScanner {
    private final PermissionAnalyzer permissionAnalyzer = new PermissionAnalyzer();
    private final RiskScoringEngine riskScoringEngine = new RiskScoringEngine();

    @SuppressWarnings("deprecation")
    public List<InstalledAppEntry> load(Context context) {
        PackageManager pm = context.getPackageManager();
        List<PackageInfo> packages;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packages = pm.getInstalledPackages(
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS));
        } else {
            packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        }

        List<InstalledAppEntry> entries = new ArrayList<>();
        for (PackageInfo info : packages) {
            if (info == null || info.applicationInfo == null
                    || info.packageName == null
                    || context.getPackageName().equals(info.packageName)) {
                continue;
            }

            ApplicationInfo appInfo = info.applicationInfo;
            boolean systemApp = (appInfo.flags & (ApplicationInfo.FLAG_SYSTEM
                    | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;

            String label;
            try {
                CharSequence value = pm.getApplicationLabel(appInfo);
                label = value == null ? info.packageName : value.toString();
            } catch (RuntimeException unavailable) {
                label = info.packageName;
            }

            android.graphics.drawable.Drawable icon;
            try {
                icon = pm.getApplicationIcon(appInfo);
            } catch (RuntimeException unavailable) {
                icon = pm.getDefaultActivityIcon();
            }

            List<String> granted = permissionAnalyzer.findGrantedReviewPermissions(info);
            RiskScoringEngine.Assessment score = riskScoringEngine.evaluate(granted);
            entries.add(new InstalledAppEntry(
                    label, info.packageName, systemApp, icon,
                    score.getScore(), score.getLevel(),
                    permissionAnalyzer.toDisplayLabels(granted)));
        }

        final Collator collator = Collator.getInstance();
        Collections.sort(entries, (left, right) -> {
            if (left.isSystemApp() != right.isSystemApp()) {
                return left.isSystemApp() ? 1 : -1;
            }
            int byName = collator.compare(left.getAppName(), right.getAppName());
            return byName != 0 ? byName
                    : left.getPackageName().compareTo(right.getPackageName());
        });
        return Collections.unmodifiableList(entries);
    }
}
