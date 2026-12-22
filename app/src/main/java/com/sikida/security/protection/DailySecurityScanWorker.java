package com.sikida.security.protection;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.work.Worker;
import androidx.work.WorkerParameters;

import com.sikida.security.data.ScanHistoryDatabase;
import com.sikida.security.engine.AppInventoryScanner;
import com.sikida.security.model.AppAssessment;
import com.sikida.security.privacy.AppInventoryConsent;

import java.util.List;

/**
 * Runs a scheduled, local-only permission review.
 * It does not inspect app-private data, execute apps, or upload device inventory.
 */
public final class DailySecurityScanWorker extends Worker {
    private static final String CHANNEL_ID = "sikida_security_review";
    private static final int NOTIFICATION_ID = 7301;

    public DailySecurityScanWorker(@NonNull Context context,
                                   @NonNull WorkerParameters parameters) {
        super(context, parameters);
    }

    @NonNull
    @Override
    public Result doWork() {
        Context context = getApplicationContext();

        if (!AppInventoryConsent.hasConsent(context)) {
            ScheduledProtectionScheduler.disable(context);
            return Result.success();
        }
        if (!ScheduledProtectionScheduler.isEnabled(context)) {
            return Result.success();
        }

        try {
            AppInventoryScanner.ScanSnapshot snapshot =
                    new AppInventoryScanner().scan(context);
            List<AppAssessment> reviewApps = snapshot.getReviewApps();

            int highestScore = 0;
            String highestLevel = "NO REVIEW SIGNAL";
            int appsToReview = 0;

            for (AppAssessment app : reviewApps) {
                if (app.getReviewScore() >= 20) {
                    appsToReview++;
                }
                if (app.getReviewScore() > highestScore) {
                    highestScore = app.getReviewScore();
                    highestLevel = app.getReviewLevel();
                }
            }

            String details = "Scheduled local scan: "
                    + snapshot.getThirdPartyAppCount()
                    + " non-system apps reviewed; "
                    + reviewApps.size()
                    + " apps had selected sensitive permissions; "
                    + appsToReview
                    + " reached moderate or elevated review priority.";

            try (ScanHistoryDatabase database = new ScanHistoryDatabase(context)) {
                database.record("SCHEDULED DEVICE", "Daily security scan",
                        details, highestScore, highestLevel, null);
            }

            if (appsToReview > 0) {
                showReviewNotification(context, appsToReview, highestLevel);
            }

            return Result.success();
        } catch (SecurityException accessError) {
            return Result.failure();
        } catch (Exception transientError) {
            return Result.retry();
        }
    }

    private void showReviewNotification(Context context, int appsToReview,
                                        String highestLevel) {
        NotificationManager manager =
                (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "SIKIDA Security Reviews",
                    NotificationManager.IMPORTANCE_DEFAULT);
            channel.setDescription("Local alerts when a scheduled scan finds app permissions to review.");
            manager.createNotificationChannel(channel);
        }

        if (Build.VERSION.SDK_INT >= 33
                && context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            return;
        }

        String message = appsToReview + " apps have permissions worth reviewing. "
                + "Highest review priority: " + highestLevel + ".";

        Notification notification = new Notification.Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle("SIKIDA found items to review")
                .setContentText(message)
                .setStyle(new Notification.BigTextStyle().bigText(
                        message + " Open SIKIDA and run a manual scan for details."))
                .setAutoCancel(true)
                .build();

        manager.notify(NOTIFICATION_ID, notification);
    }
}
