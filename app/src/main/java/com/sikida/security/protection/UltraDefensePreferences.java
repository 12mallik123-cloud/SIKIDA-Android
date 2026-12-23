package com.sikida.security.protection;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * User-controlled switch for SIKIDA's limited device-event watch.
 * This does not grant Android permissions or bypass OS background limits.
 */
public final class UltraDefensePreferences {
    private static final String PREFS = "sikida_ultra_defense";
    private static final String KEY_ENABLED = "event_watch_enabled";

    private UltraDefensePreferences() { }

    public static boolean isEnabled(Context context) {
        return preferences(context).getBoolean(KEY_ENABLED, false);
    }

    public static void enable(Context context) {
        preferences(context).edit().putBoolean(KEY_ENABLED, true).apply();
    }

    public static void disable(Context context) {
        preferences(context).edit().putBoolean(KEY_ENABLED, false).apply();
    }

    private static SharedPreferences preferences(Context context) {
        return context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
