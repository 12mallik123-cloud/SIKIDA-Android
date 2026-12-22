package com.sikida.security;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public final class MainActivity extends Activity {
    private static final int BG = Color.rgb(7, 11, 20);
    private static final int CARD = Color.rgb(17, 27, 42);
    private static final int TEXT = Color.rgb(238, 244, 250);
    private static final int MUTED = Color.rgb(157, 171, 190);
    private static final int GREEN = Color.rgb(80, 227, 178);
    private static final int AMBER = Color.rgb(255, 190, 92);
    private static final int RED = Color.rgb(255, 112, 112);

    private LinearLayout root;
    private TextView status;
    private TextView summary;
    private LinearLayout results;

    private static final List<String> REVIEW_PERMISSIONS = Arrays.asList(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.READ_CONTACTS"
    );

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        buildScreen();
        runScan();
    }

    private void buildScreen() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(BG);

        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(24), dp(20), dp(32));
        scroll.addView(root);

        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(LinearLayout.HORIZONTAL);
        brand.setGravity(Gravity.CENTER_VERTICAL);

        TextView shield = text("S", 24, GREEN, true);
        shield.setGravity(Gravity.CENTER);
        shield.setBackground(rounded(Color.rgb(16, 43, 52), 16));
        brand.addView(shield, new LinearLayout.LayoutParams(dp(52), dp(52)));

        LinearLayout brandCopy = new LinearLayout(this);
        brandCopy.setOrientation(LinearLayout.VERTICAL);
        brandCopy.setPadding(dp(12), 0, 0, 0);
        brandCopy.addView(text("SIKIDA", 24, TEXT, true));
        brandCopy.addView(text("MOBILE SECURITY  •  PREVIEW", 10, MUTED, true));
        brand.addView(brandCopy, new LinearLayout.LayoutParams(0, -2, 1));
        root.addView(brand, bottom(22));

        LinearLayout hero = card();
        hero.addView(text("Your phone. Your security.", 22, TEXT, true), bottom(8));
        hero.addView(text("A local-first security review for Android. SIKIDA checks selected device protections and app permissions. It does not upload your data.", 13, MUTED, false), bottom(15));

        Button scan = button("SCAN AGAIN");
        scan.setOnClickListener(v -> runScan());
        hero.addView(scan, new LinearLayout.LayoutParams(-1, dp(46)));
        root.addView(hero, bottom(14));

        LinearLayout stateCard = card();
        stateCard.addView(text("SCAN STATUS", 10, MUTED, true), bottom(6));
        status = text("Preparing scan…", 18, TEXT, true);
        stateCard.addView(status, bottom(5));
        summary = text("Reading device information.", 12, MUTED, false);
        stateCard.addView(summary);
        root.addView(stateCard, bottom(20));

        root.addView(text("FINDINGS", 12, TEXT, true), bottom(10));
        results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        root.addView(results, bottom(20));

        LinearLayout privacy = card();
        privacy.addView(text("PRIVACY & LIMITS", 12, GREEN, true), bottom(7));
        privacy.addView(text("This preview performs local checks only. A permission is a review signal, not proof of malware. Android prevents ordinary apps from inspecting private data inside other apps or repairing protected system vulnerabilities.", 12, MUTED, false));
        root.addView(privacy, bottom(12));

        Button settings = button("OPEN ANDROID SECURITY SETTINGS");
        settings.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
            } catch (Exception ignored) {
                new AlertDialog.Builder(this)
                        .setMessage("Security settings are not available on this device.")
                        .setPositiveButton("OK", null).show();
            }
        });
        root.addView(settings);

        setContentView(scroll);
    }

    private void runScan() {
        results.removeAllViews();
        addFinding("Device", Build.MANUFACTURER + " " + Build.MODEL
                + "\nAndroid " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT,
                "INFO", GREEN);

        checkScreenLock();
        checkPatchLevel();
        checkApps();

        status.setText("Scan complete");
        status.setTextColor(GREEN);
        summary.setText("Local checks finished. Review each item below; no settings or files were changed.");
    }

    private void checkScreenLock() {
        KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        boolean secure = manager != null && manager.isDeviceSecure();
        if (secure) {
            addFinding("Screen lock", "Android reports that a secure screen lock is configured.", "OK", GREEN);
        } else {
            addFinding("Screen lock", "No secure PIN, password, or pattern was detected. Set one in Android Settings.", "REVIEW", RED);
        }
    }

    private void checkPatchLevel() {
        String patch = Build.VERSION.SECURITY_PATCH;
        if (patch == null || patch.trim().isEmpty()) {
            addFinding("Android security patch", "The patch date was not exposed by the device.", "UNKNOWN", AMBER);
            return;
        }
        try {
            LocalDate date = LocalDate.parse(patch);
            long age = ChronoUnit.DAYS.between(date, LocalDate.now());
            if (age > 365) {
                addFinding("Android security patch", "Reported patch: " + patch + " (" + age + " days old). Check for an official Samsung update.", "HIGH", RED);
            } else if (age > 180) {
                addFinding("Android security patch", "Reported patch: " + patch + " (" + age + " days old). Check for an official Samsung update.", "REVIEW", AMBER);
            } else {
                addFinding("Android security patch", "Reported patch: " + patch + ". Keep checking for official updates.", "OK", GREEN);
            }
        } catch (Exception ignored) {
            addFinding("Android security patch", "Patch value reported by Android: " + patch, "INFO", MUTED);
        }
    }

    private void checkApps() {
        List<PackageInfo> packages;
        try {
            packages = getPackageManager().getInstalledPackages(PackageManager.GET_PERMISSIONS);
        } catch (Exception e) {
            addFinding("Installed apps", "Android did not provide the installed-app inventory to SIKIDA.", "UNKNOWN", AMBER);
            return;
        }

        int reviewed = 0;
        int thirdParty = 0;
        for (PackageInfo info : packages) {
            if (info.applicationInfo == null || getPackageName().equals(info.packageName)) continue;
            boolean system = (info.applicationInfo.flags &
                    (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            if (system) continue;
            thirdParty++;

            List<String> granted = new ArrayList<>();
            String[] requested = info.requestedPermissions;
            int[] flags = info.requestedPermissionsFlags;
            if (requested != null) {
                for (int i = 0; i < requested.length; i++) {
                    boolean isGranted = flags != null && i < flags.length
                            && (flags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
                    if (isGranted && REVIEW_PERMISSIONS.contains(requested[i])) {
                        granted.add(shortPermissionName(requested[i]));
                    }
                }
            }
            if (granted.isEmpty()) continue;

            CharSequence label;
            try {
                label = getPackageManager().getApplicationLabel(info.applicationInfo);
            } catch (Exception ignored) {
                label = info.packageName;
            }
            String appName = label == null ? info.packageName : label.toString();
            String details = "Granted access detected: " + join(granted)
                    + "\nThis access may be legitimate. Review whether it matches the app's purpose.";
            addFinding(appName, details, "CHECK APP", AMBER);
            reviewed++;
            if (reviewed >= 20) break;
        }

        addFinding("App inventory", thirdParty + " third-party apps were visible to the scanner. "
                + reviewed + " apps had at least one selected permission marked as granted.",
                "INFO", MUTED);

        if (reviewed == 0) {
            addFinding("App permissions", "No selected sensitive permission was found in the visible third-party apps. This is not proof that all apps are safe.", "INFO", GREEN);
        }
    }

    private String shortPermissionName(String permission) {
        String name = permission.substring(permission.lastIndexOf('.') + 1);
        return name.toLowerCase(Locale.ROOT).replace('_', ' ');
    }

    private String join(List<String> values) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) out.append(", ");
            out.append(values.get(i));
        }
        return out.toString();
    }

    private void addFinding(String title, String detail, String tag, int color) {
        LinearLayout item = card();
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView name = text(title, 14, TEXT, true);
        header.addView(name, new LinearLayout.LayoutParams(0, -2, 1));
        TextView badge = text(tag, 9, color, true);
        badge.setPadding(dp(8), dp(5), dp(8), dp(5));
        badge.setBackground(rounded(Color.argb(35, Color.red(color), Color.green(color), Color.blue(color)), 18));
        header.addView(badge);
        item.addView(header, bottom(7));
        item.addView(text(detail, 12, MUTED, false));
        results.addView(item, bottom(9));
    }

    private LinearLayout card() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(15), dp(14), dp(15), dp(14));
        layout.setBackground(rounded(CARD, 17));
        return layout;
    }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setLineSpacing(dp(2), 1.0f);
        if (bold) t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return t;
    }

    private Button button(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(11);
        b.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        b.setTextColor(BG);
        b.setBackground(rounded(GREEN, 12));
        return b;
    }

    private GradientDrawable rounded(int color, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radiusDp));
        return d;
    }

    private LinearLayout.LayoutParams bottom(int marginDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(marginDp);
        return lp;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
