package com.sikida.security.protection;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.BluetoothDevice;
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
import com.sikida.security.model.AppAssessment;
import com.sikida.security.privacy.AppInventoryConsent;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Records a narrow set of system events after the user enables Ultra Defense:
 * package-added events and Bluetooth radio state changes.
 *
 * It does not inspect Bluetooth payloads, app-private data, or network packets.
 */
public final class DeviceSecurityEventReceiver extends BroadcastReceiver {
    private static final String CHANNEL_ID = "sikida_ultra_defense";
    private static final int NOTIFICATION_ID_BASE = 8400;
    private static final ExecutorService EVENT_EXECUTOR =
            Executors.newSingleThreadExecutor(runnable -> {
                Thread thread = new Thread(runnable, "SIKIDA-DeviceEvents");
                thread.setDaemon(true);
                return thread;
            });

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !UltraDefensePreferences.isEnabled(context)) return;

        PendingResult pending = goAsync();
        Context appContext = context.getApplicationContext();
        Intent eventIntent = new Intent(intent);
        try {
            EVENT_EXECUTOR.execute(() -> {
                try {
                    processEvent(appContext, eventIntent);
                } catch (RuntimeException ignored) {
                    // A failed event review must never interfere with Android system actions.
                } finally {
                    pending.finish();
                }
            });
        } catch (RuntimeException rejected) {
            pending.finish();
        }
    }

    private void processEvent(Context context, Intent intent) {
        String action = intent.getAction();
        if (BluetoothAdapter.ACTION_STATE_CHANGED.equals(action)) {
            handleBluetoothState(context, intent);
        } else if (BluetoothAdapter.ACTION_CONNECTION_STATE_CHANGED.equals(action)) {
            handleBluetoothConnection(context, intent);
        } else if (BluetoothDevice.ACTION_PAIRING_REQUEST.equals(action)) {
            handleBluetoothPairingRequest(context);
        } else if (BluetoothDevice.ACTION_BOND_STATE_CHANGED.equals(action)) {
            handleBluetoothBondState(context, intent);
        } else if (Intent.ACTION_PACKAGE_ADDED.equals(action)) {
            if (AppInventoryConsent.hasConsent(context)) {
                handlePackageAdded(context, intent);
            }
        } else if (Intent.ACTION_PACKAGE_REMOVED.equals(action)) {
            if (AppInventoryConsent.hasConsent(context)) {
                handlePackageRemoved(context, intent);
            }
        }
    }

    private void handleBluetoothState(Context context, Intent intent) {
        int state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE,
                BluetoothAdapter.ERROR);
        if (state != BluetoothAdapter.STATE_ON
                && state != BluetoothAdapter.STATE_OFF) {
            return;
        }

        boolean enabled = state == BluetoothAdapter.STATE_ON;
        String title = enabled ? "Bluetooth switched on" : "Bluetooth switched off";
        String details = enabled
                ? "Android reported that Bluetooth is now enabled. This does not prove a transfer or attack is occurring. Only accept pairing and file-transfer requests from devices you recognize. SIKIDA does not inspect or block Bluetooth payloads."
                : "Android reported that Bluetooth is now disabled.";

        recordEvent(context, title, details, 0, "INFO");
        if (enabled) {
            postNotification(context, "Bluetooth is on",
                    "Check pairing and transfer requests. Accept only devices you recognize.");
        }
    }

    private void handleBluetoothBondState(Context context, Intent intent) {
        int state = intent.getIntExtra(BluetoothDevice.EXTRA_BOND_STATE,
                BluetoothDevice.BOND_NONE);
        if (state != BluetoothDevice.BOND_BONDED) return;

        String details = "Android reported that a Bluetooth device pairing/bond completed. SIKIDA cannot judge whether the device is trusted. Review the paired-device list in Android settings and remove devices you do not recognize.";
        recordEvent(context, "Bluetooth pairing completed", details, 0, "REVIEW");
        postNotification(context, "Bluetooth pairing completed",
                "Review the paired-device list in Android settings. Remove devices you do not recognize.");
    }

    private void handleBluetoothPairingRequest(Context context) {
        String details = "Android reported an incoming Bluetooth pairing request. SIKIDA cannot authenticate the person or device from this event. Approve pairing only when you initiated it and can verify the device shown by Android.";
        recordEvent(context, "Bluetooth pairing request", details, 0, "REVIEW");
        postNotification(context, "Bluetooth pairing request",
                "A device is requesting pairing. Approve only if you started the request and recognize the device.");
    }

    private void handleBluetoothConnection(Context context, Intent intent) {
        int state = intent.getIntExtra(BluetoothAdapter.EXTRA_CONNECTION_STATE,
                BluetoothProfile.STATE_DISCONNECTED);
        if (state != BluetoothProfile.STATE_CONNECTED
                && state != BluetoothProfile.STATE_DISCONNECTED) {
            return;
        }

        boolean connected = state == BluetoothProfile.STATE_CONNECTED;
        String title = connected
                ? "Bluetooth device connected"
                : "Bluetooth profile disconnected";
        String details = connected
                ? "Android reported a Bluetooth profile connection. SIKIDA cannot determine whether a file is being transferred or inspect Bluetooth payloads. Do not approve unexpected pairing or transfer requests."
                : "Android reported that a Bluetooth profile connection ended.";
        recordEvent(context, title, details, 0, "INFO");
        if (connected) {
            postNotification(context, "Bluetooth connection changed",
                    "A Bluetooth profile connected. Review the device shown by Android and reject anything you do not recognize.");
        }
    }

    private void handlePackageRemoved(Context context, Intent intent) {
        Uri packageUri = intent.getData();
        if (packageUri == null || !"package".equals(packageUri.getScheme())) return;
        String packageName = packageUri.getSchemeSpecificPart();
        if (packageName == null || packageName.trim().isEmpty()
                || packageName.equals(context.getPackageName())) {
            return;
        }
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
                || packageName.equals(context.getPackageName())) {
            return;
        }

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
            details.append(replacing ? "Android reported an app update." :
                    "Android reported a newly installed app.");
            details.append("\nPackage: ").append(packageName);
            details.append("\nSelected sensitive permissions requested: ");
            details.append(labels.isEmpty() ? "none detected" : android.text.TextUtils.join(", ", labels));
            details.append("\nPermission review priority: ")
                    .append(assessment.getLevel())
                    .append(" (").append(assessment.getScore()).append("/100).");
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
            // Event history must never interfere with Android package or Bluetooth operations.
        }
    }

    private void postNotification(Context context, String title, String message) {
        if (Build.VERSION.SDK_INT >= 33
                && context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            return;
        }

        NotificationManager manager = (NotificationManager)
                context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "SIKIDA Ultra Defense",
                    NotificationManager.IMPORTANCE_DEFAULT);
            channel.setDescription("User-enabled device security event alerts.");
            manager.createNotificationChannel(channel);
        }

        Intent openApp = new Intent(context, MainActivity.class);
        openApp.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_CLEAR_TOP
                | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent contentIntent = PendingIntent.getActivity(
                context,
                NOTIFICATION_ID_BASE + (int) (System.currentTimeMillis() % 1000L),
                openApp,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification notification = new Notification.Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(title)
                .setContentText(message)
                .setStyle(new Notification.BigTextStyle().bigText(message))
                .setContentIntent(contentIntent)
                .setAutoCancel(true)
                .build();

        int notificationId = NOTIFICATION_ID_BASE
                + (int) (System.currentTimeMillis() % 1000L);
        manager.notify(notificationId, notification);
    }
}
