package com.sikida.security;

import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.view.animation.LinearInterpolator;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public final class MainActivity extends Activity {
    private static final int BG = Color.rgb(6, 11, 21);
    private static final int SURFACE = Color.rgb(13, 24, 39);
    private static final int SURFACE_ALT = Color.rgb(16, 31, 49);
    private static final int TEXT = Color.rgb(239, 247, 255);
    private static final int MUTED = Color.rgb(144, 164, 185);
    private static final int CYAN = Color.rgb(69, 230, 242);
    private static final int BLUE = Color.rgb(48, 135, 255);
    private static final int GREEN = Color.rgb(81, 231, 180);
    private static final int AMBER = Color.rgb(255, 190, 92);
    private static final int RED = Color.rgb(255, 105, 125);

    private final Handler handler = new Handler(Looper.getMainLooper());
    private LinearLayout root;
    private LinearLayout results;
    private TextView scanStatus;
    private TextView scanDetail;
    private TextView signalsValue;
    private TextView appsValue;
    private TextView reviewValue;
    private Button scanButton;
    private boolean scanInProgress;
    private int thirdPartyApps;
    private int reviewFlags;
    private TextView apkSummary;
    private Button apkPickerButton;
    private static final int REQUEST_PICK_APK = 7401;
    private static final long MAX_LOCAL_APK_BYTES = 50L * 1024L * 1024L;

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
        getWindow().getDecorView().setSystemUiVisibility(0);
        buildScreen();
        runScan();
    }

    @SuppressWarnings("deprecation")
    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_PICK_APK || resultCode != RESULT_OK || data == null) {
            return;
        }
        Uri uri = data.getData();
        if (uri != null) {
            hashSelectedApk(uri);
        }
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    private void buildScreen() {
        ScrollView page = new ScrollView(this);
        page.setFillViewport(true);
        page.setClipToPadding(false);
        page.setVerticalScrollBarEnabled(false);
        page.setBackgroundColor(BG);

        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(19), dp(17), dp(19), dp(30));
        page.addView(root);

        buildTopBar();
        buildHero();
        buildStatusPanel();
        buildMetrics();
        addSectionHeading("SECURITY TELEMETRY", "Signals from this device");
        results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        root.addView(results, bottom(22));
        buildControlCenter();

        TextView footer = text("SIKIDA  /  LOCAL-FIRST SECURITY  /  PREVIEW 0.3.0", 9, MUTED, true);
        footer.setGravity(Gravity.CENTER);
        footer.setLetterSpacing(0.08f);
        footer.setPadding(0, dp(10), 0, dp(4));
        root.addView(footer);

        setContentView(page);
    }

    private void buildTopBar() {
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        ImageView logo = new ImageView(this);
        logo.setImageResource(com.sikida.security.R.drawable.sikida_mark);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        logo.setContentDescription("SIKIDA shield logo");
        logo.setPadding(dp(4), dp(4), dp(4), dp(4));
        logo.setBackground(rounded(Color.rgb(12, 29, 46), 15));
        top.addView(logo, new LinearLayout.LayoutParams(dp(50), dp(50)));

        LinearLayout identity = new LinearLayout(this);
        identity.setOrientation(LinearLayout.VERTICAL);
        identity.setPadding(dp(11), 0, 0, 0);
        TextView name = text("SIKIDA", 23, TEXT, true);
        name.setLetterSpacing(0.09f);
        identity.addView(name);
        TextView subtitle = text("MOBILE SECURITY SUITE", 9, MUTED, true);
        subtitle.setLetterSpacing(0.12f);
        identity.addView(subtitle);
        top.addView(identity, new LinearLayout.LayoutParams(0, -2, 1f));

        TextView live = text("●  LOCAL", 9, CYAN, true);
        live.setLetterSpacing(0.05f);
        live.setPadding(dp(10), dp(8), dp(10), dp(8));
        live.setBackground(rounded(Color.rgb(13, 43, 54), 18));
        top.addView(live);

        root.addView(top, bottom(22));
    }

    private void buildHero() {
        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setPadding(dp(17), dp(18), dp(17), dp(17));
        hero.setBackground(heroBackground());

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout copy = new LinearLayout(this);
        copy.setOrientation(LinearLayout.VERTICAL);
        copy.setPadding(0, 0, dp(5), 0);

        TextView eyebrow = text("CYBER DEFENSE CONSOLE", 9, CYAN, true);
        eyebrow.setLetterSpacing(0.12f);
        copy.addView(eyebrow, bottom(9));

        TextView headline = text("Your digital world,\nunder watch.", 23, TEXT, true);
        headline.setLineSpacing(dp(3), 1f);
        copy.addView(headline, bottom(8));

        TextView description = text(
                "A focused security review that runs on your phone. No account. No cloud upload.",
                11, MUTED, false);
        description.setLineSpacing(dp(3), 1f);
        copy.addView(description);
        top.addView(copy, new LinearLayout.LayoutParams(0, -2, 1f));

        RadarView radar = new RadarView(this);
        top.addView(radar, new LinearLayout.LayoutParams(dp(126), dp(126)));
        hero.addView(top, bottom(14));

        TextView localTag = text("◈  ON-DEVICE SCAN  •  USER CONTROLLED", 9, MUTED, true);
        localTag.setLetterSpacing(0.05f);
        localTag.setPadding(dp(2), 0, 0, dp(12));
        hero.addView(localTag);

        scanButton = primaryButton("RUN SECURITY SCAN");
        scanButton.setOnClickListener(v -> runScan());
        hero.addView(scanButton, new LinearLayout.LayoutParams(-1, dp(49)));

        root.addView(hero, bottom(15));
    }

    private void buildStatusPanel() {
        LinearLayout panel = card();
        LinearLayout heading = new LinearLayout(this);
        heading.setOrientation(LinearLayout.HORIZONTAL);
        heading.setGravity(Gravity.CENTER_VERTICAL);

        TextView label = text("SYSTEM STATUS", 9, MUTED, true);
        label.setLetterSpacing(0.12f);
        heading.addView(label, new LinearLayout.LayoutParams(0, -2, 1f));

        TextView mode = text("LOCAL ENGINE", 9, CYAN, true);
        mode.setLetterSpacing(0.06f);
        heading.addView(mode);
        panel.addView(heading, bottom(9));

        scanStatus = text("INITIALIZING", 17, TEXT, true);
        panel.addView(scanStatus, bottom(4));
        scanDetail = text("Preparing the local security checks.", 11, MUTED, false);
        scanDetail.setLineSpacing(dp(2), 1f);
        panel.addView(scanDetail);
        root.addView(panel, bottom(13));
    }

    private void buildMetrics() {
        LinearLayout metrics = new LinearLayout(this);
        metrics.setOrientation(LinearLayout.HORIZONTAL);

        LinearLayout signals = metricCard("SIGNALS", "—");
        signalsValue = (TextView) signals.getChildAt(1);
        LinearLayout apps = metricCard("APPS VISIBLE", "—");
        appsValue = (TextView) apps.getChildAt(1);
        LinearLayout review = metricCard("REVIEW FLAGS", "—");
        reviewValue = (TextView) review.getChildAt(1);

        LinearLayout.LayoutParams item = new LinearLayout.LayoutParams(0, -2, 1f);
        item.rightMargin = dp(6);
        metrics.addView(signals, item);
        LinearLayout.LayoutParams item2 = new LinearLayout.LayoutParams(0, -2, 1f);
        item2.leftMargin = dp(3);
        item2.rightMargin = dp(3);
        metrics.addView(apps, item2);
        LinearLayout.LayoutParams item3 = new LinearLayout.LayoutParams(0, -2, 1f);
        item3.leftMargin = dp(6);
        metrics.addView(review, item3);
        root.addView(metrics, bottom(23));
    }

    private LinearLayout metricCard(String label, String value) {
        LinearLayout metric = new LinearLayout(this);
        metric.setOrientation(LinearLayout.VERTICAL);
        metric.setPadding(dp(11), dp(12), dp(8), dp(12));
        metric.setBackground(rounded(SURFACE, 14));

        TextView top = text(label, 8, MUTED, true);
        top.setLetterSpacing(0.07f);
        metric.addView(top, bottom(7));

        TextView number = text(value, 23, CYAN, true);
        metric.addView(number);
        return metric;
    }

    private void buildControlCenter() {
        addSectionHeading("CONTROL CENTER", "Actions stay in your hands");
        buildApkAnalysisCard();

        Button settings = secondaryButton("OPEN DEVICE SECURITY SETTINGS");
        settings.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
            } catch (Exception ignored) {
                new AlertDialog.Builder(this)
                        .setMessage("Security settings are not available on this device.")
                        .setPositiveButton("OK", null)
                        .show();
            }
        });
        root.addView(settings, bottom(12));

        LinearLayout note = card();
        note.addView(text("PRIVACY & SCAN LIMITS", 9, CYAN, true), bottom(7));
        TextView details = text(
                "This preview checks selected device protections and visible app permission grants locally. A permission is a review signal, not proof of malware. Android does not let an ordinary app inspect other apps' private data or repair protected system vulnerabilities.",
                10, MUTED, false);
        details.setLineSpacing(dp(3), 1f);
        note.addView(details);
        root.addView(note, bottom(13));
    }


    private void buildApkAnalysisCard() {
        LinearLayout panel = card();
        panel.addView(text("APK ANALYSIS • PHASE 1", 9, CYAN, true), bottom(7));

        TextView description = text(
                "Choose an APK. SIKIDA calculates its SHA-256 locally. The file is not uploaded.",
                10, MUTED, false);
        description.setLineSpacing(dp(3), 1f);
        panel.addView(description, bottom(9));

        apkSummary = text(
                "NO FILE SELECTED\nANDROGUARD SERVICE: NOT CONNECTED",
                9, AMBER, true);
        apkSummary.setTypeface(Typeface.MONOSPACE);
        apkSummary.setLineSpacing(dp(4), 1f);
        apkSummary.setTextIsSelectable(true);
        panel.addView(apkSummary, bottom(10));

        apkPickerButton = primaryButton("SELECT APK • CALCULATE SHA-256");
        apkPickerButton.setOnClickListener(v -> openApkPicker());
        panel.addView(apkPickerButton, new LinearLayout.LayoutParams(-1, dp(48)));

        TextView limitation = text(
                "LOCAL HASH ONLY • NO MALWARE VERDICT • NO UPLOAD",
                8, MUTED, true);
        limitation.setLetterSpacing(0.035f);
        limitation.setPadding(0, dp(9), 0, 0);
        panel.addView(limitation);

        root.addView(panel, bottom(13));
    }

    private void openApkPicker() {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("*/*");
        picker.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivityForResult(picker, REQUEST_PICK_APK);
        } catch (Exception error) {
            apkSummary.setText("FILE PICKER UNAVAILABLE\nNo file was opened.");
            apkSummary.setTextColor(RED);
        }
    }

    private String getDisplayName(Uri uri) {
        try (Cursor cursor = getContentResolver().query(
                uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (column >= 0) {
                    String name = cursor.getString(column);
                    if (name != null && !name.trim().isEmpty()) {
                        return name.replace('\n', ' ').replace('\r', ' ');
                    }
                }
            }
        } catch (Exception ignored) {
            // A document provider may not expose a display name.
        }
        return "selected.apk";
    }

    private void hashSelectedApk(Uri uri) {
        final String fileName = getDisplayName(uri);
        if (!fileName.toLowerCase(Locale.ROOT).endsWith(".apk")) {
            apkSummary.setText("UNSUPPORTED FILE\nSelect an Android .apk package.");
            apkSummary.setTextColor(RED);
            return;
        }

        apkPickerButton.setEnabled(false);
        apkPickerButton.setText("CALCULATING SHA-256...");
        apkSummary.setText("READING SELECTED FILE LOCALLY...\nNo upload is taking place.");
        apkSummary.setTextColor(CYAN);

        new Thread(() -> {
            try (InputStream input = getContentResolver().openInputStream(uri)) {
                if (input == null) {
                    throw new IOException("Android could not open the selected file.");
                }

                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] buffer = new byte[32 * 1024];
                byte[] prefix = new byte[4];
                int prefixLength = 0;
                long totalBytes = 0L;
                int read;

                while ((read = input.read(buffer)) != -1) {
                    totalBytes += read;
                    if (totalBytes > MAX_LOCAL_APK_BYTES) {
                        throw new IOException("APK exceeds the 50 MiB local analysis limit.");
                    }
                    for (int i = 0; i < read && prefixLength < prefix.length; i++) {
                        prefix[prefixLength++] = buffer[i];
                    }
                    digest.update(buffer, 0, read);
                }

                if (totalBytes < 4 || prefixLength < 2
                        || prefix[0] != 'P' || prefix[1] != 'K') {
                    throw new IOException("The selected file is not a valid ZIP/APK container.");
                }

                StringBuilder hash = new StringBuilder(64);
                for (byte value : digest.digest()) {
                    hash.append(String.format(Locale.ROOT, "%02x", value & 0xff));
                }

                final long resultBytes = totalBytes;
                final String resultHash = hash.toString();
                runOnUiThread(() -> {
                    if (isFinishing()) return;
                    String safeName = fileName.length() > 100
                            ? fileName.substring(0, 100) : fileName;
                    String formattedHash = resultHash.substring(0, 32)
                            + "\n" + resultHash.substring(32);
                    apkSummary.setText(
                            "FILE: " + safeName
                                    + "\nSIZE: " + String.format(Locale.ROOT, "%,d bytes", resultBytes)
                                    + "\nSHA-256:\n" + formattedHash
                                    + "\n\nANDROGUARD: NOT CONNECTED"
                                    + "\nRESULT: LOCAL HASH ONLY — NOT A MALWARE VERDICT");
                    apkSummary.setTextColor(CYAN);
                    apkPickerButton.setEnabled(true);
                    apkPickerButton.setText("SELECT ANOTHER APK");
                });
            } catch (Exception error) {
                runOnUiThread(() -> {
                    if (isFinishing()) return;
                    String message = error.getMessage();
                    if (message == null || message.trim().isEmpty()) {
                        message = "The selected APK could not be read.";
                    }
                    apkSummary.setText("LOCAL APK CHECK FAILED\n" + message
                            + "\nNo file was uploaded.");
                    apkSummary.setTextColor(RED);
                    apkPickerButton.setEnabled(true);
                    apkPickerButton.setText("TRY ANOTHER APK");
                });
            }
        }, "sikida-apk-hash").start();
    }

    private void addSectionHeading(String title, String subtitle) {
        LinearLayout heading = new LinearLayout(this);
        heading.setOrientation(LinearLayout.VERTICAL);
        heading.addView(text(title, 9, CYAN, true), bottom(4));
        TextView sub = text(subtitle, 17, TEXT, true);
        heading.addView(sub);
        root.addView(heading, bottom(12));
    }

    private void runScan() {
        if (scanInProgress) return;
        scanInProgress = true;
        scanButton.setEnabled(false);
        scanButton.setText("SCANNING DEVICE...");
        scanButton.setAlpha(0.78f);
        scanStatus.setText("SCANNING • LOCAL CHECKS");
        scanStatus.setTextColor(CYAN);
        scanDetail.setText("Reviewing device protection and visible app permissions.");
        signalsValue.setText("…");
        appsValue.setText("…");
        reviewValue.setText("…");
        results.removeAllViews();

        handler.postDelayed(() -> {
            thirdPartyApps = 0;
            reviewFlags = 0;
            try {
                addFinding("DEVICE PROFILE",
                        Build.MANUFACTURER + " " + Build.MODEL
                                + "\nAndroid " + Build.VERSION.RELEASE + "  •  API " + Build.VERSION.SDK_INT,
                        "INFO", BLUE);
                checkScreenLock();
                checkPatchLevel();
                checkApps();
            } catch (Exception error) {
                addFinding("PARTIAL SCAN",
                        "Android limited access to part of the device inventory. Some checks may be unavailable.",
                        "REVIEW", AMBER);
            }

            signalsValue.setText(String.valueOf(results.getChildCount()));
            appsValue.setText(String.valueOf(thirdPartyApps));
            reviewValue.setText(String.valueOf(reviewFlags));
            scanStatus.setText("SCAN COMPLETE");
            scanStatus.setTextColor(GREEN);
            scanDetail.setText("Local checks finished. No settings, files, or app permissions were changed.");
            scanButton.setText("SCAN AGAIN");
            scanButton.setEnabled(true);
            scanButton.setAlpha(1f);
            scanInProgress = false;
        }, 1050);
    }

    private void checkScreenLock() {
        KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        boolean secure = manager != null && manager.isDeviceSecure();
        if (secure) {
            addFinding("SCREEN LOCK",
                    "Android reports that a secure PIN, password, or pattern is configured.",
                    "OK", GREEN);
        } else {
            addFinding("SCREEN LOCK",
                    "No secure screen lock was detected. Set a PIN, password, or pattern in device settings.",
                    "REVIEW", RED);
        }
    }

    private void checkPatchLevel() {
        String patch = Build.VERSION.SECURITY_PATCH;
        if (patch == null || patch.trim().isEmpty()) {
            addFinding("ANDROID SECURITY PATCH",
                    "The device did not expose a security patch date to SIKIDA.",
                    "UNKNOWN", AMBER);
            return;
        }

        try {
            LocalDate date = LocalDate.parse(patch);
            long age = ChronoUnit.DAYS.between(date, LocalDate.now());
            if (age > 365) {
                addFinding("ANDROID SECURITY PATCH",
                        "Reported patch: " + patch + " (" + age
                                + " days old). Check for an official Samsung update.",
                        "HIGH", RED);
            } else if (age > 180) {
                addFinding("ANDROID SECURITY PATCH",
                        "Reported patch: " + patch + " (" + age
                                + " days old). Check for an official Samsung update.",
                        "REVIEW", AMBER);
            } else if (age < 0) {
                addFinding("ANDROID SECURITY PATCH",
                        "Android reported " + patch
                                + ". Verify the device date and check official update settings.",
                        "INFO", BLUE);
            } else {
                addFinding("ANDROID SECURITY PATCH",
                        "Reported patch: " + patch
                                + ". Continue checking for official Samsung updates.",
                        "OK", GREEN);
            }
        } catch (Exception ignored) {
            addFinding("ANDROID SECURITY PATCH",
                    "Patch value reported by Android: " + patch,
                    "INFO", MUTED);
        }
    }

    @SuppressWarnings("deprecation")
    private void checkApps() {
        List<PackageInfo> packages;
        try {
            packages = getPackageManager().getInstalledPackages(PackageManager.GET_PERMISSIONS);
        } catch (Exception error) {
            addFinding("INSTALLED APPS",
                    "Android did not provide the visible app inventory to SIKIDA.",
                    "UNKNOWN", AMBER);
            return;
        }

        int flagged = 0;
        for (PackageInfo info : packages) {
            if (info.applicationInfo == null || getPackageName().equals(info.packageName)) {
                continue;
            }

            boolean system = (info.applicationInfo.flags
                    & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
            if (system) continue;
            thirdPartyApps++;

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
            flagged++;

            CharSequence label;
            try {
                label = getPackageManager().getApplicationLabel(info.applicationInfo);
            } catch (Exception ignored) {
                label = info.packageName;
            }
            String appName = label == null ? info.packageName : label.toString();
            if (flagged <= 12) {
                addFinding(appName,
                        "Granted access: " + join(granted)
                                + "\nThis access may be legitimate. Check whether it matches the app's purpose.",
                        "CHECK APP", AMBER);
            }
        }

        if (flagged > 12) {
            addFinding("MORE APPS TO REVIEW",
                    (flagged - 12) + " additional apps have selected permissions. Only the first 12 are listed above.",
                    "INFO", BLUE);
        }
        addFinding("APP INVENTORY",
                thirdPartyApps + " visible third-party apps reviewed. "
                        + flagged + " had at least one selected permission marked as granted.",
                "INFO", MUTED);

        if (flagged == 0) {
            addFinding("APP PERMISSIONS",
                    "No selected sensitive permission was found in the visible third-party apps. This does not prove that every app is safe.",
                    "INFO", GREEN);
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
        if ("HIGH".equals(tag) || "REVIEW".equals(tag) || "CHECK APP".equals(tag)) {
            reviewFlags++;
        }

        LinearLayout item = new LinearLayout(this);
        item.setOrientation(LinearLayout.VERTICAL);
        item.setPadding(dp(13), dp(12), dp(13), dp(12));
        item.setBackground(cardBackground());

        LinearLayout heading = new LinearLayout(this);
        heading.setOrientation(LinearLayout.HORIZONTAL);
        heading.setGravity(Gravity.CENTER_VERTICAL);

        TextView dot = text("●", 10, color, true);
        dot.setPadding(0, 0, dp(8), 0);
        heading.addView(dot);

        TextView name = text(title, 11, TEXT, true);
        name.setLetterSpacing(0.025f);
        heading.addView(name, new LinearLayout.LayoutParams(0, -2, 1f));

        TextView badge = text(tag, 8, color, true);
        badge.setLetterSpacing(0.04f);
        badge.setPadding(dp(8), dp(5), dp(8), dp(5));
        badge.setBackground(rounded(Color.argb(28,
                Color.red(color), Color.green(color), Color.blue(color)), 15));
        heading.addView(badge);
        item.addView(heading, bottom(7));

        TextView body = text(detail, 10, MUTED, false);
        body.setLineSpacing(dp(3), 1f);
        item.addView(body);

        int index = results.getChildCount();
        item.setAlpha(0f);
        item.setTranslationY(dp(10));
        results.addView(item, bottom(9));
        item.animate()
                .alpha(1f)
                .translationY(0f)
                .setStartDelay(Math.min(index * 45L, 360L))
                .setDuration(320)
                .start();
    }

    private LinearLayout card() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(14), dp(13), dp(14), dp(13));
        layout.setBackground(cardBackground());
        return layout;
    }

    private GradientDrawable cardBackground() {
        GradientDrawable d = new GradientDrawable();
        d.setColor(SURFACE);
        d.setCornerRadius(dp(16));
        d.setStroke(dp(1), Color.rgb(25, 47, 66));
        return d;
    }

    private GradientDrawable heroBackground() {
        GradientDrawable d = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.rgb(13, 39, 58), Color.rgb(10, 20, 37), Color.rgb(17, 23, 49)});
        d.setCornerRadius(dp(23));
        d.setStroke(dp(1), Color.rgb(30, 83, 105));
        return d;
    }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setIncludeFontPadding(false);
        t.setLineSpacing(dp(2), 1f);
        t.setTypeface(Typeface.create("sans-serif", bold ? Typeface.BOLD : Typeface.NORMAL));
        return t;
    }

    private Button primaryButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(12);
        b.setLetterSpacing(0.05f);
        b.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        b.setTextColor(BG);
        b.setMinHeight(dp(49));
        b.setPadding(dp(14), 0, dp(14), 0);
        b.setBackground(new RippleDrawable(
                ColorStateList.valueOf(Color.argb(55, 255, 255, 255)),
                rounded(CYAN, 13),
                rounded(Color.WHITE, 13)));
        return b;
    }

    private Button secondaryButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(10);
        b.setLetterSpacing(0.045f);
        b.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        b.setTextColor(CYAN);
        b.setMinHeight(dp(48));
        b.setPadding(dp(12), 0, dp(12), 0);
        GradientDrawable normal = rounded(Color.rgb(10, 25, 40), 13);
        normal.setStroke(dp(1), Color.rgb(38, 107, 131));
        b.setBackground(new RippleDrawable(
                ColorStateList.valueOf(Color.argb(45, 69, 230, 242)),
                normal,
                rounded(Color.WHITE, 13)));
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

    private static final class RadarView extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF bounds = new RectF();
        private ValueAnimator rotationAnimator;
        private float rotation;

        RadarView(Activity activity) {
            super(activity);
            setContentDescription("Animated SIKIDA security radar");
            setLayerType(View.LAYER_TYPE_SOFTWARE, null);
        }

        @Override
        protected void onAttachedToWindow() {
            super.onAttachedToWindow();
            rotationAnimator = ValueAnimator.ofFloat(0f, 360f);
            rotationAnimator.setDuration(5600);
            rotationAnimator.setRepeatCount(ValueAnimator.INFINITE);
            rotationAnimator.setInterpolator(new LinearInterpolator());
            rotationAnimator.addUpdateListener(animation -> {
                rotation = (float) animation.getAnimatedValue();
                invalidate();
            });
            rotationAnimator.start();
        }

        @Override
        protected void onDetachedFromWindow() {
            if (rotationAnimator != null) {
                rotationAnimator.cancel();
                rotationAnimator = null;
            }
            super.onDetachedFromWindow();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float cx = getWidth() / 2f;
            float cy = getHeight() / 2f;
            float radius = Math.min(getWidth(), getHeight()) * 0.43f;

            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(dp(1));
            paint.setColor(Color.argb(40, 84, 205, 235));
            canvas.drawCircle(cx, cy, radius, paint);
            canvas.drawCircle(cx, cy, radius * 0.72f, paint);
            canvas.drawCircle(cx, cy, radius * 0.43f, paint);

            paint.setColor(Color.argb(26, 110, 191, 220));
            paint.setStrokeWidth(dp(0.8f));
            canvas.drawLine(cx - radius, cy, cx + radius, cy, paint);
            canvas.drawLine(cx, cy - radius, cx, cy + radius, paint);

            canvas.save();
            canvas.rotate(rotation, cx, cy);
            bounds.set(cx - radius, cy - radius, cx + radius, cy + radius);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(dp(8));
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setColor(Color.argb(92, 69, 230, 242));
            canvas.drawArc(bounds, -47, 38, false, paint);

            paint.setStrokeWidth(dp(2));
            paint.setColor(Color.argb(210, 89, 244, 255));
            canvas.drawLine(cx, cy, cx + radius * 0.9f, cy, paint);
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(Color.argb(220, 78, 232, 244));
            canvas.drawCircle(cx + radius * 0.83f, cy, dp(3), paint);
            canvas.restore();

            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(dp(1.8f));
            paint.setColor(Color.argb(210, 83, 222, 245));
            Path shield = new Path();
            shield.moveTo(cx, cy - radius * 0.29f);
            shield.lineTo(cx + radius * 0.23f, cy - radius * 0.20f);
            shield.lineTo(cx + radius * 0.20f, cy + radius * 0.07f);
            shield.quadTo(cx + radius * 0.15f, cy + radius * 0.25f, cx, cy + radius * 0.31f);
            shield.quadTo(cx - radius * 0.15f, cy + radius * 0.25f, cx - radius * 0.20f, cy + radius * 0.07f);
            shield.lineTo(cx - radius * 0.23f, cy - radius * 0.20f);
            shield.close();
            canvas.drawPath(shield, paint);

            paint.setStrokeWidth(dp(3));
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setStrokeJoin(Paint.Join.ROUND);
            paint.setColor(Color.argb(240, 105, 240, 244));
            Path s = new Path();
            s.moveTo(cx + radius * 0.13f, cy - radius * 0.12f);
            s.lineTo(cx - radius * 0.08f, cy - radius * 0.12f);
            s.lineTo(cx - radius * 0.14f, cy - radius * 0.02f);
            s.lineTo(cx + radius * 0.07f, cy + radius * 0.02f);
            s.lineTo(cx + radius * 0.13f, cy + radius * 0.10f);
            s.lineTo(cx - radius * 0.10f, cy + radius * 0.14f);
            canvas.drawPath(s, paint);
        }

        private float dp(float value) {
            return value * getResources().getDisplayMetrics().density;
        }
    }
}
