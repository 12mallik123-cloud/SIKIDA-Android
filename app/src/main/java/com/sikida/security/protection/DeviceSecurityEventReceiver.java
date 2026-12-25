package com.sikida.security.protection;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;

import com.sikida.security.MainActivity;
import com.sikida.security.data.ScanHistoryDatabase;
import com.sikida.security.engine.PermissionAnalyzer;
import com.sikida.security.engine.RiskScoringEngine;
import com.sikida.security.privacy.AppInventoryConsent;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Receives system package-install and removal broadcasts.
 * Exported=false prevents other apps from injecting forged package events.
 */
public final class DeviceSecurityEventReceiver extends BroadcastReceiver {
    private static final String CHANNEL_ID = "sikida_ultra_defense";
    private static final int NOTIFICATION_ID_BASE = 8400;
    private static final ExecutorService EVENT_EXECUTOR =
            Executors.newSingleThreadExecutor(runnable -> {
                Thread thread = new Thread(runnable, "SIKIDA-PackageEvents");
                thread.setDaemon(true);
                return thread;
            });

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !UltraDefensePreferences.isEnabled(context)
                || !AppInventoryConsent.hasConsent(context)) return;

        String action = intent.getAction();
        if (!Intent.ACTION_PACKAGE_ADDED.equals(action)
                && !Intent.ACTION_PACKAGE_REMOVED.equals(action)) return;

        PendingResult pending = goAsync();
        Context appContext = context.getApplicationContext();
        Intent eventIntent = new Intent(intent);
        try {
            EVENT_EXECUTOR.execute(() -> {
                try {
                    if (Intent.ACTION_PACKAGE_ADDED.equals(eventIntent.getAction())) {
                        handlePackageAdded(appContext, eventIntent);
                    } else {
                        handlePackageRemoved(appContext, eventIntent);
                    }
                } catch (RuntimeException ignored) {
                    // A failed review must not interfere with Android package operations.
                } finally {
                    pending.finish();
                }
            });
        } catch (RuntimeException rejected) {
            pending.finish();
        }
    }

    private void handlePackageRemoved(Context context, Intent intent) {
        Uri packageUri = intent.getData();
        if (packageUri == null || !"package".equals(packageUri.getScheme())) return;
        String packageName = packageUri.getSchemeSpecificPart();
        if (packageName == null || packageName.trim().isEmpty()
                || packageName.equals(context.getPackageName())) return;

        boolean replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false);
        String title = replacing ? "App update in progress" : "App removed: " + packageName;
        String details = replacing
                ? "Android reported package removal as part of an app replacement/update."
                : "Android reported that this app package was removed. SIKIDA did not uninstall it.";
        recordEvent(context, title, details + "\nPackage: " + packageName, 0, "INFO");
    }

    @SuppressWarnings("deprecation")
    private void handlePackageAdded(Context context, Intent intent) {
        Uri packageUri = intent.getData();
        if (packageUri == null || !"package".equals(packageUri.getScheme())) return;

        String packageName = packageUri.getSchemeSpecificPart();
        if (packageName == null || packageName.trim().isEmpty()
                || packageName.equals(context.getPackageName())) return;

        try {
            PackageManager pm = context.getPackageManager();
            PackageInfo info;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                info = pm.getPackageInfo(packageName,
                        PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS));
            } else {
                info = pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS);
            }

            String appName = packageName;
            if (info.applicationInfo != null) {
                try {
                    CharSequence label = pm.getApplicationLabel(info.applicationInfo);
                    if (label != null && label.length() > 0) appName = label.toString();
                } catch (RuntimeException ignored) {
                    // Package name remains a stable fallback label.
                }
            }

            PermissionAnalyzer analyzer = new PermissionAnalyzer();
            List<String> requested = analyzer.findRequestedReviewPermissions(info);
            List<String> labels = analyzer.toDisplayLabels(requested);
            RiskScoringEngine.Assessment assessment =
                    new RiskScoringEngine().evaluate(requested);

            boolean replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false);
            String title = replacing ? "App updated: " + appName
                    : "New app installed: " + appName;
            StringBuilder details = new StringBuilder();
            details.append(replacing ? "Android reported an app update."
                    : "Android reported a newly installed app.");
            details.append("\nPackage: ").append(packageName);
            details.append("\nSelected sensitive permissions requested: ");
            details.append(labels.isEmpty() ? "none detected"
                    : android.text.TextUtils.join(", ", labels));
            details.append("\nPermission review priority: ")
                    .append(assessment.getLevel()).append(" (")
                    .append(assessment.getScore()).append("/100).");
            details.append("\nThis is a permission-review heuristic, not a malware verdict. SIKIDA did not block or uninstall the app.");

            recordEvent(context, title, details.toString(),
                    assessment.getScore(), assessment.getLevel());

            if (assessment.getScore() >= 20) {
                String requestedLabels = labels.isEmpty()
                        ? "No selected sensitive permission"
                        : android.text.TextUtils.join(", ", labels);
                postNotification(context, "Review app permissions: " + appName,
                        requestedLabels + ". This is a review signal, not proof of malware.");
            }
        } catch (PackageManager.NameNotFoundException | SecurityException ignored) {
            recordEvent(context, "App install event",
                    "Android reported a package change, but SIKIDA could not read its permission metadata.",
                    0, "UNKNOWN");
        } catch (RuntimeException ignored) {
            recordEvent(context, "App install event",
                    "Android reported a package change, but the permission review could not be completed.",
                    0, "UNKNOWN");
        }
    }

    private void recordEvent(Context context, String title, String details,
                             int score, String level) {
        try (ScanHistoryDatabase database = new ScanHistoryDatabase(context)) {
            database.record("DEVICE EVENT", title, details, score, level, null);
        } catch (RuntimeException ignored) {
            // Event history must never interfere with Android package operations.
        }
    }

    private void postNotification(Context context, String title, String message) {
        if (Build.VERSION.SDK_INT >= 33
                && context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) return;

        NotificationManager manager = (NotificationManager)
                context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "SIKIDA Ultra Defense", NotificationManager.IMPORTANCE_DEFAULT);
            channel.setDescription("User-enabled device security event alerts.");
            manager.createNotificationChannel(channel);
        }

        Intent openApp = new Intent(context, MainActivity.class);
        openApp.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP
                | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent contentIntent = PendingIntent.getActivity(context,
                NOTIFICATION_ID_BASE + (int) (System.currentTimeMillis() % 1000L),
                openApp, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification notification = new Notification.Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(title).setContentText(message)
                .setStyle(new Notification.BigTextStyle().bigText(message))
                .setContentIntent(contentIntent).setAutoCancel(true).build();
        int notificationId = NOTIFICATION_ID_BASE
                + (int) (System.currentTimeMillis() % 1000L);
        manager.notify(notificationId, notification);
    }
}
