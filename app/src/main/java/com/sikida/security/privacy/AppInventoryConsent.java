package com.sikida.security.privacy;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Stores the user's explicit, versioned disclosure decision for installed-app
 * inventory review and icon catalogue. The preference is private to SIKIDA's app sandbox.
 */
public final class AppInventoryConsent {
    private static final String PREFERENCES = "sikida_privacy_settings";
    private static final String CONSENT_KEY = "app_inventory_disclosure_v2_accepted";

    private AppInventoryConsent() { }

    public static boolean hasConsent(Context context) {
        return preferences(context).getBoolean(CONSENT_KEY, false);
    }

    public static void grant(Context context) {
        preferences(context).edit().putBoolean(CONSENT_KEY, true).apply();
    }

    public static void revoke(Context context) {
        preferences(context).edit().remove(CONSENT_KEY).apply();
    }

    private static SharedPreferences preferences(Context context) {
        return context.getApplicationContext()
                .getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE);
    }
}
