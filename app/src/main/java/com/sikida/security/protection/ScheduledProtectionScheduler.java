package com.sikida.security.protection;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.work.ExistingPeriodicWorkPolicy;
import androidx.work.PeriodicWorkRequest;
import androidx.work.WorkManager;

import java.util.concurrent.TimeUnit;

/** Controls one unique, optional daily local security scan. */
public final class ScheduledProtectionScheduler {
    public static final String UNIQUE_WORK_NAME = "sikida_daily_security_scan";
    public static final long REPEAT_INTERVAL_HOURS = 24L;

    private static final String PREFS_NAME = "sikida_protection_settings";
    private static final String KEY_ENABLED = "daily_scan_enabled";

    private ScheduledProtectionScheduler() { }

    public static void enable(Context context) {
        Context appContext = context.getApplicationContext();

        PeriodicWorkRequest request = new PeriodicWorkRequest.Builder(
                DailySecurityScanWorker.class,
                REPEAT_INTERVAL_HOURS,
                TimeUnit.HOURS)
                .build();

        WorkManager.getInstance(appContext).enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request);

        preferences(appContext).edit().putBoolean(KEY_ENABLED, true).apply();
    }

    public static void disable(Context context) {
        Context appContext = context.getApplicationContext();
        WorkManager.getInstance(appContext).cancelUniqueWork(UNIQUE_WORK_NAME);
        preferences(appContext).edit().putBoolean(KEY_ENABLED, false).apply();
    }

    public static boolean isEnabled(Context context) {
        return preferences(context.getApplicationContext())
                .getBoolean(KEY_ENABLED, false);
    }

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }
}
