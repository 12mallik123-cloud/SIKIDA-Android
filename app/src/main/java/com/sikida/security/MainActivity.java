package com.sikida.security;

import com.sikida.security.engine.AppInventoryScanner;
import com.sikida.security.model.AppAssessment;
import com.sikida.security.engine.ApkAnalyzer;
import com.sikida.security.model.ApkAnalysisResult;
import com.sikida.security.model.ApkCodeAnalysisResult;
import com.sikida.security.model.ApkManifestAssessment;
import com.sikida.security.model.ScanHistoryEntry;
import com.sikida.security.intelligence.CirclHashLookupClient;
import com.sikida.security.model.HashLookupResult;
import com.sikida.security.data.ScanHistoryDatabase;
import com.sikida.security.protection.ScheduledProtectionScheduler;
import com.sikida.security.protection.UltraDefensePreferences;
import com.sikida.security.privacy.AppInventoryConsent;
import com.sikida.security.engine.InstalledAppCatalogScanner;
import com.sikida.security.engine.SharedFileAnalyzer;
import com.sikida.security.intelligence.OfflineSecurityAdvisor;
import com.sikida.security.intelligence.SharedLinkAnalyzer;
import com.sikida.security.model.InstalledAppEntry;
import com.sikida.security.ui.AppCatalogDialog;

import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.Uri;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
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
import android.view.WindowInsets;
import android.view.animation.LinearInterpolator;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.InputStream;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.text.DateFormat;
import java.util.Date;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int BG = Color.rgb(7, 11, 16);
    private static final int SURFACE = Color.rgb(13, 21, 28);
    private static final int SURFACE_ALT = Color.rgb(18, 29, 37);
    private static final int TEXT = Color.rgb(242, 246, 241);
    private static final int MUTED = Color.rgb(134, 149, 155);
    private static final int CYAN = Color.rgb(184, 255, 90);
    private static final int BLUE = Color.rgb(88, 215, 232);
    private static final int GREEN = Color.rgb(184, 255, 90);
    private static final int AMBER = Color.rgb(255, 190, 92);
    private static final int RED = Color.rgb(255, 105, 125);
    private static final int REQUEST_APK_FILE = 4201;
    private static final int REQUEST_DAILY_SCAN_NOTIFICATIONS = 4202;
    private static final int REQUEST_ULTRA_DEFENSE_BLUETOOTH = 4203;
    private static final int REQUEST_ULTRA_DEFENSE_NOTIFICATIONS = 4204;
    private static final int REQUEST_SHARED_FILE = 4205;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService scanExecutor = Executors.newSingleThreadExecutor();
    private LinearLayout root;
    private LinearLayout results;
    private ScrollView pageScroll;
    private LinearLayout bottomNavigation;
    private View scanSection;
    private View settingsSection;
    private int selectedNavigation = 0;
    private TextView scanStatus;
    private TextView scanDetail;
    private TextView signalsValue;
    private TextView appsValue;
    private TextView reviewValue;
    private Button scanButton;
    private Button apkButton;
    private Button historyButton;
    private Button clearHistoryButton;
    private Button scheduledProtectionButton;
    private Button ultraDefenseButton;
    private TextView ultraDefenseStatusLabel;
    private Button sharedContentButton;
    private Button hashLookupButton;
    private Button inventoryPrivacyButton;
    private Button appsButton;
    private TextView connectionStatus;
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback connectivityCallback;
    private boolean appCatalogLoading;
    private com.sikida.security.protection.DeviceSecurityEventReceiver packageEventReceiver;
    private boolean secureScreenLockDetected;
    private String patchRecommendation = "Check for Android security updates in device settings.";
    private String lastAnalyzedFileSha256;
    private Intent pendingSharedIntent;
    private boolean scanInProgress;
    private boolean apkAnalysisInProgress;
    private boolean historyLoading;
    private boolean onlineLookupInProgress;
    private int thirdPartyApps;
    private int reviewFlags;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        if (Build.VERSION.SDK_INT >= 28) getWindow().setNavigationBarDividerColor(Color.rgb(34, 47, 48));
        getWindow().getDecorView().setSystemUiVisibility(0);
        if (Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);
        buildScreen();
        if (!AppInventoryConsent.hasConsent(this)) {
            if (ScheduledProtectionScheduler.isEnabled(this)) {
                ScheduledProtectionScheduler.disable(this);
                updateScheduledProtectionButton();
            }
        }
        updateUltraDefenseButton();
        if (isSupportedShareIntent(getIntent())) pendingSharedIntent = getIntent();
        runScan();
    }

    @Override
    protected void onStart() {
        super.onStart();
        registerConnectivityMonitor();
        registerPackageEventReceiver();
    }

    @Override
    protected void onStop() {
        unregisterConnectivityMonitor();
        unregisterPackageEventReceiver();
        super.onStop();
    }

    private void registerPackageEventReceiver() {
        if (packageEventReceiver != null
                || !UltraDefensePreferences.isEnabled(this)
                || !AppInventoryConsent.hasConsent(this)) return;

        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_PACKAGE_ADDED);
        filter.addAction(Intent.ACTION_PACKAGE_REMOVED);
        filter.addDataScheme("package");
        packageEventReceiver = new com.sikida.security.protection.DeviceSecurityEventReceiver();
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(packageEventReceiver, filter, RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(packageEventReceiver, filter);
            }
        } catch (RuntimeException error) {
            packageEventReceiver = null;
        }
    }

    private void unregisterPackageEventReceiver() {
        if (packageEventReceiver == null) return;
        try {
            unregisterReceiver(packageEventReceiver);
        } catch (IllegalArgumentException ignored) {
            // Already unregistered by lifecycle transition.
        } finally {
            packageEventReceiver = null;
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (isSupportedShareIntent(intent)) {
            pendingSharedIntent = intent;
            processPendingSharedIntent();
        }
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        scanExecutor.shutdownNow();
        super.onDestroy();
    }

    private void buildScreen() {
        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(LinearLayout.VERTICAL);
        shell.setBackgroundColor(BG);

        pageScroll = new ScrollView(this);
        pageScroll.setFillViewport(false);
        pageScroll.setClipToPadding(false);
        pageScroll.setVerticalScrollBarEnabled(false);
        pageScroll.setBackgroundColor(BG);
        if (Build.VERSION.SDK_INT >= 30) {
            pageScroll.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
                view.setPadding(bars.left, bars.top, bars.right, 0);
                return insets;
            });
        }

        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(17), dp(20), dp(24));
        root.setClipToPadding(false);
        pageScroll.addView(root, new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT,
                ScrollView.LayoutParams.WRAP_CONTENT));

        buildTopBar();
        buildHero();
        buildStatusPanel();
        buildMetrics();

        addSectionHeading("LATEST SECURITY SIGNALS", "What SIKIDA found on this device");
        results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        root.addView(results, bottom(24));

        buildControlCenter();

        TextView footer = text("SIKIDA  /  PRIVATE BY DESIGN  /  VERSION 0.8.0", 8, MUTED, true);
        footer.setGravity(Gravity.CENTER);
        footer.setLetterSpacing(0.09f);
        footer.setPadding(0, dp(12), 0, dp(8));
        root.addView(footer);

        shell.addView(pageScroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        buildBottomNavigation(shell);
        setContentView(shell);
    }

    private void buildBottomNavigation(LinearLayout shell) {
        bottomNavigation = new LinearLayout(this);
        bottomNavigation.setOrientation(LinearLayout.HORIZONTAL);
        bottomNavigation.setGravity(Gravity.CENTER);
        bottomNavigation.setPadding(dp(9), dp(8), dp(9), dp(8));
        GradientDrawable navBackground = rounded(SURFACE, 18);
        navBackground.setStroke(dp(1), Color.rgb(42, 58, 53));
        bottomNavigation.setBackground(navBackground);
        bottomNavigation.setElevation(dp(12));

        String[] labels = {"Home", "Scan", "Apps", "Activity", "Settings"};
        int[] icons = {
                com.sikida.security.R.drawable.sikida_ic_shield,
                com.sikida.security.R.drawable.sikida_ic_file,
                com.sikida.security.R.drawable.sikida_ic_apps,
                com.sikida.security.R.drawable.sikida_ic_history,
                com.sikida.security.R.drawable.sikida_ic_settings
        };

        for (int i = 0; i < labels.length; i++) {
            final int tab = i;
            LinearLayout item = new LinearLayout(this);
            item.setOrientation(LinearLayout.VERTICAL);
            item.setGravity(Gravity.CENTER);
            item.setPadding(dp(3), dp(4), dp(3), dp(3));
            item.setClickable(true);
            item.setFocusable(true);
            item.setContentDescription(labels[i]);

            View indicator = new View(this);
            indicator.setBackground(rounded(Color.TRANSPARENT, 2));
            item.addView(indicator, new LinearLayout.LayoutParams(dp(18), dp(2)));

            ImageView icon = new ImageView(this);
            icon.setImageResource(icons[i]);
            icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
            LinearLayout.LayoutParams iconParams = new LinearLayout.LayoutParams(dp(20), dp(20));
            iconParams.topMargin = dp(4);
            item.addView(icon, iconParams);

            TextView label = text(labels[i], 8, MUTED, true);
            label.setLetterSpacing(0.005f);
            label.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams labelParams = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            labelParams.topMargin = dp(4);
            item.addView(label, labelParams);

            item.setOnClickListener(v -> navigateToBottomTab(tab));
            bottomNavigation.addView(item, new LinearLayout.LayoutParams(0, dp(56), 1f));
        }

        if (Build.VERSION.SDK_INT >= 30) {
            bottomNavigation.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
                view.setPadding(dp(8), dp(7), dp(8), dp(7) + bars.bottom);
                return insets;
            });
        }
        shell.addView(bottomNavigation, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        updateBottomNavigationSelection(0);
    }

    private void navigateToBottomTab(int tab) {
        selectedNavigation = tab;
        updateBottomNavigationSelection(tab);
        if (tab == 0) {
            pageScroll.smoothScrollTo(0, 0);
        } else if (tab == 1) {
            scrollToSection(scanSection);
        } else if (tab == 2) {
            if (AppInventoryConsent.hasConsent(this)) {
                openAppCatalog();
            } else {
                showInventoryConsentDialog();
            }
        } else if (tab == 3) {
            showScanHistory();
        } else if (tab == 4) {
            scrollToSection(settingsSection);
        }
    }

    private void scrollToSection(View section) {
        if (section == null || pageScroll == null) return;
        pageScroll.post(() -> pageScroll.smoothScrollTo(
                0, Math.max(0, section.getTop() - dp(14))));
    }

    private void updateBottomNavigationSelection(int selected) {
        if (bottomNavigation == null) return;
        for (int i = 0; i < bottomNavigation.getChildCount(); i++) {
            LinearLayout item = (LinearLayout) bottomNavigation.getChildAt(i);
            boolean active = i == selected;
            View indicator = item.getChildAt(0);
            ImageView icon = (ImageView) item.getChildAt(1);
            TextView label = (TextView) item.getChildAt(2);
            indicator.setBackground(rounded(active ? CYAN : Color.TRANSPARENT, 2));
            icon.setColorFilter(active ? CYAN : MUTED);
            label.setTextColor(active ? TEXT : MUTED);
            item.setBackground(rounded(active ? Color.rgb(26, 43, 26) : Color.TRANSPARENT, 11));
        }
    }

    private void buildTopBar() {
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        ImageView logo = new ImageView(this);
        logo.setImageResource(com.sikida.security.R.drawable.sikida_mark);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        logo.setContentDescription("SIKIDA geometric shield mark");
        logo.setPadding(dp(5), dp(5), dp(5), dp(5));
        GradientDrawable logoTile = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.rgb(29, 47, 28), Color.rgb(12, 24, 25)});
        logoTile.setCornerRadius(dp(15));
        logoTile.setStroke(dp(1), Color.rgb(65, 94, 48));
        logo.setBackground(logoTile);
        logo.setElevation(dp(3));
        top.addView(logo, new LinearLayout.LayoutParams(dp(47), dp(47)));

        LinearLayout identity = new LinearLayout(this);
        identity.setOrientation(LinearLayout.VERTICAL);
        identity.setPadding(dp(11), 0, 0, 0);

        TextView name = text("SIKIDA", 22, TEXT, true);
        name.setLetterSpacing(0.115f);
        identity.addView(name);

        TextView subtitle = text("MOBILE DEFENSE  /  LOCAL-FIRST", 7, MUTED, true);
        subtitle.setLetterSpacing(0.095f);
        LinearLayout.LayoutParams subtitleLayout = bottom(0);
        subtitleLayout.topMargin = dp(4);
        identity.addView(subtitle, subtitleLayout);

        top.addView(identity, new LinearLayout.LayoutParams(0, -2, 1f));

        connectionStatus = text("●  CHECKING", 7, BLUE, true);
        connectionStatus.setLetterSpacing(0.02f);
        connectionStatus.setGravity(Gravity.CENTER);
        connectionStatus.setPadding(dp(9), dp(8), dp(9), dp(8));
        GradientDrawable connectionPill = rounded(Color.rgb(16, 31, 34), 16);
        connectionPill.setStroke(dp(1), Color.rgb(39, 79, 78));
        connectionStatus.setBackground(connectionPill);
        connectionStatus.setMaxWidth(dp(105));
        top.addView(connectionStatus);
        updateConnectivityStatus();

        root.addView(top, bottom(23));

        View divider = new View(this);
        GradientDrawable dividerLine = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{Color.TRANSPARENT, Color.rgb(55, 77, 57), Color.TRANSPARENT});
        dividerLine.setSize(-1, dp(1));
        divider.setBackground(dividerLine);
        root.addView(divider, bottom(18));
    }

    private void buildHero() {
        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setPadding(dp(18), dp(20), dp(18), dp(18));
        hero.setBackground(heroBackground());
        hero.setElevation(dp(5));
        scanSection = hero;

        LinearLayout eyebrowRow = new LinearLayout(this);
        eyebrowRow.setOrientation(LinearLayout.HORIZONTAL);
        eyebrowRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView eyebrow = text("SIKIDA  /  DEVICE SECURITY", 8, CYAN, true);
        eyebrow.setLetterSpacing(0.12f);
        eyebrowRow.addView(eyebrow, new LinearLayout.LayoutParams(0, -2, 1f));

        TextView index = text("01  —  05", 7, MUTED, true);
        index.setLetterSpacing(0.07f);
        eyebrowRow.addView(index);
        hero.addView(eyebrowRow, bottom(15));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout copy = new LinearLayout(this);
        copy.setOrientation(LinearLayout.VERTICAL);
        copy.setPadding(0, 0, dp(4), 0);

        TextView headline = text("Security,\nconsidered.", 28, TEXT, true);
        headline.setLetterSpacing(-0.035f);
        headline.setLineSpacing(dp(3), 1f);
        copy.addView(headline, bottom(11));

        TextView description = text(
                "A clearer view of your device.\nPractical checks. Your control.",
                10, MUTED, false);
        description.setLineSpacing(dp(4), 1f);
        copy.addView(description);
        top.addView(copy, new LinearLayout.LayoutParams(0, -2, 1f));

        RadarView radar = new RadarView(this);
        top.addView(radar, new LinearLayout.LayoutParams(dp(126), dp(126)));
        hero.addView(top, bottom(15));

        LinearLayout signalRow = new LinearLayout(this);
        signalRow.setOrientation(LinearLayout.HORIZONTAL);
        signalRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView localTag = text("●  ON-DEVICE CHECKS", 7, CYAN, true);
        localTag.setLetterSpacing(0.075f);
        signalRow.addView(localTag, new LinearLayout.LayoutParams(0, -2, 1f));
        TextView privacyTag = text("NO APP DATA UPLOAD", 7, MUTED, true);
        privacyTag.setLetterSpacing(0.045f);
        signalRow.addView(privacyTag);
        hero.addView(signalRow, bottom(14));

        View rule = new View(this);
        GradientDrawable ruleBackground = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{Color.rgb(184, 255, 90), Color.rgb(88, 215, 232), Color.TRANSPARENT});
        ruleBackground.setSize(-1, dp(1));
        rule.setBackground(ruleBackground);
        hero.addView(rule, bottom(14));

        scanButton = primaryButton("RUN DEVICE CHECK");
        setButtonIcon(scanButton, com.sikida.security.R.drawable.sikida_ic_shield);
        scanButton.setOnClickListener(v -> runScan());
        hero.addView(scanButton, new LinearLayout.LayoutParams(-1, dp(52)));

        root.addView(hero, bottom(17));
    }

    private void buildStatusPanel() {
        LinearLayout panel = card();
        panel.setElevation(dp(2));

        LinearLayout heading = new LinearLayout(this);
        heading.setOrientation(LinearLayout.HORIZONTAL);
        heading.setGravity(Gravity.CENTER_VERTICAL);

        TextView label = text("DEVICE CHECK  /  CURRENT STATE", 7, MUTED, true);
        label.setLetterSpacing(0.10f);
        heading.addView(label, new LinearLayout.LayoutParams(0, -2, 1f));

        TextView mode = text("LOCAL ENGINE", 7, CYAN, true);
        mode.setLetterSpacing(0.07f);
        mode.setPadding(dp(8), dp(6), dp(8), dp(6));
        GradientDrawable modeBg = rounded(Color.rgb(24, 39, 27), 10);
        modeBg.setStroke(dp(1), Color.rgb(51, 79, 42));
        mode.setBackground(modeBg);
        heading.addView(mode);
        panel.addView(heading, bottom(12));

        scanStatus = text("READY TO REVIEW", 17, TEXT, true);
        scanStatus.setLetterSpacing(-0.01f);
        panel.addView(scanStatus, bottom(5));

        scanDetail = text(
                "Run a local check to inspect the security signals Android makes available.",
                10, MUTED, false);
        scanDetail.setLineSpacing(dp(3), 1f);
        panel.addView(scanDetail, bottom(14));

        LinearLayout signalStrip = new LinearLayout(this);
        signalStrip.setOrientation(LinearLayout.HORIZONTAL);
        signalStrip.setGravity(Gravity.CENTER_VERTICAL);
        TextView local = text("●  PROCESSED ON THIS DEVICE", 7, GREEN, true);
        local.setLetterSpacing(0.045f);
        signalStrip.addView(local, new LinearLayout.LayoutParams(0, -2, 1f));
        TextView details = text("NO AUTO-REMEDIATION", 6, MUTED, true);
        details.setLetterSpacing(0.025f);
        signalStrip.addView(details);
        panel.addView(signalStrip);

        root.addView(panel, bottom(14));
    }

    private void buildMetrics() {
        LinearLayout metrics = new LinearLayout(this);
        metrics.setOrientation(LinearLayout.HORIZONTAL);

        LinearLayout signals = metricCard("SIGNALS", "—");
        signalsValue = (TextView) signals.getChildAt(1);
        LinearLayout apps = metricCard("APPS REVIEWED", "—");
        appsValue = (TextView) apps.getChildAt(1);
        LinearLayout review = metricCard("NEED REVIEW", "—");
        reviewValue = (TextView) review.getChildAt(1);

        LinearLayout.LayoutParams first = new LinearLayout.LayoutParams(0, -2, 1f);
        first.rightMargin = dp(5);
        metrics.addView(signals, first);
        LinearLayout.LayoutParams second = new LinearLayout.LayoutParams(0, -2, 1f);
        second.leftMargin = dp(3);
        second.rightMargin = dp(3);
        metrics.addView(apps, second);
        LinearLayout.LayoutParams third = new LinearLayout.LayoutParams(0, -2, 1f);
        third.leftMargin = dp(5);
        metrics.addView(review, third);
        root.addView(metrics, bottom(25));
    }

    private LinearLayout metricCard(String label, String value) {
        LinearLayout metric = new LinearLayout(this);
        metric.setOrientation(LinearLayout.VERTICAL);
        metric.setPadding(dp(10), dp(12), dp(8), dp(11));

        GradientDrawable background = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.rgb(22, 32, 35), Color.rgb(12, 19, 24)});
        background.setCornerRadius(dp(13));
        background.setStroke(dp(1), Color.rgb(37, 52, 51));
        metric.setBackground(background);

        TextView top = text(label, 7, MUTED, true);
        top.setLetterSpacing(0.065f);
        metric.addView(top, bottom(8));

        TextView number = text(value, 23, CYAN, true);
        number.setLetterSpacing(-0.025f);
        metric.addView(number, bottom(8));

        View accent = new View(this);
        GradientDrawable accentBg = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{CYAN, BLUE});
        accentBg.setCornerRadius(dp(2));
        accentBg.setSize(-1, dp(2));
        accent.setBackground(accentBg);
        metric.addView(accent);
        return metric;
    }

    private void buildControlCenter() {
        addSectionHeading("PROTECTION", "Choose what SIKIDA watches");

        LinearLayout ultraCard = card();
        GradientDrawable ultraBackground = heroBackground();
        ultraBackground.setStroke(dp(1), Color.rgb(71, 103, 49));
        ultraCard.setBackground(ultraBackground);
        settingsSection = ultraCard;

        LinearLayout ultraHeading = new LinearLayout(this);
        ultraHeading.setOrientation(LinearLayout.HORIZONTAL);
        ultraHeading.setGravity(Gravity.CENTER_VERTICAL);

        TextView ultraTitle = text("ULTRA DEFENSE", 10, CYAN, true);
        ultraTitle.setLetterSpacing(0.07f);
        ultraHeading.addView(ultraTitle, new LinearLayout.LayoutParams(0, -2, 1f));

        ultraDefenseStatusLabel = text("●  MONITORING OFF", 8, MUTED, true);
        ultraDefenseStatusLabel.setPadding(dp(8), dp(6), dp(8), dp(6));
        ultraDefenseStatusLabel.setBackground(rounded(SURFACE_ALT, 14));
        ultraHeading.addView(ultraDefenseStatusLabel);
        ultraCard.addView(ultraHeading, bottom(12));

        TextView ultraDescription = text(
                "Records Bluetooth state events Android exposes. App install and removal reviews run only while SIKIDA is open and app-inventory consent is active. This does not inspect file transfers or guarantee continuous monitoring.",
                10, MUTED, false);
        ultraDescription.setLineSpacing(dp(3), 1f);
        ultraCard.addView(ultraDescription, bottom(13));

        ultraDefenseButton = primaryButton("ENABLE ULTRA DEFENSE");
        setButtonIcon(ultraDefenseButton, com.sikida.security.R.drawable.sikida_ic_shield);
        ultraDefenseButton.setOnClickListener(v -> toggleUltraDefense());
        ultraCard.addView(ultraDefenseButton, new LinearLayout.LayoutParams(-1, dp(48)));
        root.addView(ultraCard, bottom(23));
        updateUltraDefenseButton();

        addSectionHeading("QUICK TOOLS", "Review files, apps, and activity");

        sharedContentButton = iconButton(
                com.sikida.security.R.drawable.sikida_ic_file,
                "SCAN A FILE OR CHECK A LINK");
        sharedContentButton.setOnClickListener(v -> openSharedContentOptions());
        root.addView(sharedContentButton, bottom(9));

        inventoryPrivacyButton = iconButton(
                com.sikida.security.R.drawable.sikida_ic_shield,
                AppInventoryConsent.hasConsent(this)
                        ? "REVOKE APP INVENTORY CONSENT" : "REVIEW APP INVENTORY PRIVACY");
        inventoryPrivacyButton.setOnClickListener(v -> manageInventoryConsent());
        root.addView(inventoryPrivacyButton, bottom(9));

        Button deviceSettings = iconButton(
                com.sikida.security.R.drawable.sikida_ic_settings,
                "OPEN ANDROID SECURITY SETTINGS");
        deviceSettings.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
            } catch (Exception ignored) {
                new AlertDialog.Builder(this)
                        .setMessage("Security settings are not available on this device.")
                        .setPositiveButton("OK", null)
                        .show();
            }
        });
        root.addView(deviceSettings, bottom(9));

        appsButton = iconButton(com.sikida.security.R.drawable.sikida_ic_apps,
                "VIEW INSTALLED APPS");
        appsButton.setOnClickListener(v -> openAppCatalog());
        root.addView(appsButton, bottom(9));

        apkButton = iconButton(com.sikida.security.R.drawable.sikida_ic_file,
                "ANALYZE APK FILE");
        apkButton.setOnClickListener(v -> openApkPicker());
        root.addView(apkButton, bottom(9));

        hashLookupButton = iconButton(com.sikida.security.R.drawable.sikida_ic_cloud,
                "CHECK LAST FILE HASH ONLINE");
        hashLookupButton.setEnabled(false);
        hashLookupButton.setAlpha(0.45f);
        hashLookupButton.setOnClickListener(v -> confirmOnlineHashLookup());
        root.addView(hashLookupButton, bottom(9));

        addSectionHeading("LOCAL ACTIVITY", "Your recent checks stay on this phone");

        historyButton = iconButton(com.sikida.security.R.drawable.sikida_ic_history,
                "VIEW SECURITY ACTIVITY");
        historyButton.setOnClickListener(v -> showScanHistory());
        root.addView(historyButton, bottom(9));

        clearHistoryButton = iconButton(
                com.sikida.security.R.drawable.sikida_ic_trash,
                "CLEAR SECURITY ACTIVITY");
        clearHistoryButton.setOnClickListener(v -> confirmClearScanHistory());
        root.addView(clearHistoryButton, bottom(21));

        addSectionHeading("SCHEDULED CHECKS", "Android may delay background work");

        scheduledProtectionButton = iconButton(com.sikida.security.R.drawable.sikida_ic_clock,
                "ENABLE DAILY SECURITY SCANS");
        scheduledProtectionButton.setOnClickListener(v -> toggleScheduledProtection());
        root.addView(scheduledProtectionButton, bottom(20));
        updateScheduledProtectionButton();

        addSectionHeading("PRIVACY", "Clear limits, no hidden activity");

        LinearLayout note = card();
        note.addView(text("LOCAL BY DEFAULT", 9, CYAN, true), bottom(8));
        TextView details = text(
                "Installed-app inventory is optional and requires your explicit consent. SIKIDA reads visible app names, icons, package names and selected granted permissions locally; it does not read other apps' private data or upload the catalogue. You can revoke consent at any time, which also disables scheduled inventory scans. APK analysis does not install or execute files. Optional CIRCL lookup sends only a SHA-256 hash after confirmation. Permission signals are not proof of malware.",
                10, MUTED, false);
        details.setLineSpacing(dp(3), 1f);
        note.addView(details);
        root.addView(note, bottom(13));
    }

    private void addSectionHeading(String title, String subtitle) {
        LinearLayout heading = new LinearLayout(this);
        heading.setOrientation(LinearLayout.VERTICAL);
        heading.setPadding(dp(1), 0, 0, 0);

        TextView eyebrow = text(title, 7, CYAN, true);
        eyebrow.setLetterSpacing(0.145f);
        heading.addView(eyebrow, bottom(6));

        TextView sub = text(subtitle, 17, TEXT, true);
        sub.setLetterSpacing(-0.018f);
        sub.setLineSpacing(dp(2), 1f);
        heading.addView(sub);

        root.addView(heading, bottom(14));
    }

    private void openAppCatalog() {
        if (scanInProgress || apkAnalysisInProgress || historyLoading
                || onlineLookupInProgress || appCatalogLoading) return;

        appCatalogLoading = true;
        appsButton.setEnabled(false);
        appsButton.setText("LOADING APP LIBRARY...");
        scanStatus.setText("LOADING APP LIBRARY");
        scanStatus.setTextColor(CYAN);
        scanDetail.setText("Reading visible app names, icons and selected permission signals locally.");
        scanExecutor.execute(() -> {
            List<InstalledAppEntry> apps = null;
            String failure = null;
            try {
                apps = new InstalledAppCatalogScanner().load(getApplicationContext());
            } catch (Exception error) {
                failure = error.getMessage() == null
                        ? "Android could not load the visible app library." : error.getMessage();
            }
            List<InstalledAppEntry> result = apps;
            String errorMessage = failure;
            handler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                appCatalogLoading = false;
                appsButton.setEnabled(true);
                appsButton.setText("VIEW INSTALLED APPS");
                if (!AppInventoryConsent.hasConsent(this)) {
                    scanStatus.setText("APP INVENTORY CONSENT REVOKED");
                    scanStatus.setTextColor(AMBER);
                    scanDetail.setText("The app list was not displayed because consent is no longer active.");
                    return;
                }
                if (errorMessage != null) {
                    new AlertDialog.Builder(this)
                            .setTitle("App library unavailable")
                            .setMessage(errorMessage)
                            .setPositiveButton("OK", null)
                            .show();
                    scanStatus.setText("APP LIBRARY UNAVAILABLE");
                    scanStatus.setTextColor(AMBER);
                    return;
                }
                scanStatus.setText("APP LIBRARY READY");
                scanStatus.setTextColor(GREEN);
                scanDetail.setText(result.size()
                        + " visible apps loaded with their icons. All processing stayed on this device.");
                AppCatalogDialog.show(this, result);
            });
        });
    }

    private void registerConnectivityMonitor() {
        if (connectivityCallback != null) return;
        connectivityManager = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (connectivityManager == null) {
            updateConnectivityStatus();
            return;
        }
        connectivityCallback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) {
                handler.post(MainActivity.this::updateConnectivityStatus);
            }
            @Override public void onLost(Network network) {
                handler.post(MainActivity.this::updateConnectivityStatus);
            }
            @Override public void onCapabilitiesChanged(Network network,
                    NetworkCapabilities capabilities) {
                handler.post(MainActivity.this::updateConnectivityStatus);
            }
        };
        try {
            connectivityManager.registerDefaultNetworkCallback(connectivityCallback);
        } catch (RuntimeException unavailable) {
            connectivityCallback = null;
        }
        updateConnectivityStatus();
    }

    private void unregisterConnectivityMonitor() {
        if (connectivityManager != null && connectivityCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(connectivityCallback);
            } catch (RuntimeException ignored) {
                // Android may already have unregistered this callback.
            }
        }
        connectivityCallback = null;
    }

    private void updateConnectivityStatus() {
        if (connectionStatus == null) return;
        NetworkCapabilities caps = null;
        try {
            if (connectivityManager == null) {
                connectivityManager = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            }
            if (connectivityManager != null) {
                Network active = connectivityManager.getActiveNetwork();
                caps = active == null ? null : connectivityManager.getNetworkCapabilities(active);
            }
        } catch (SecurityException ignored) {
            caps = null;
        }
        boolean online = caps != null
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        boolean captivePortal = caps != null
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL);
        String transport = getNetworkTransportLabel(caps);
        String state = caps == null ? "OFFLINE"
                : captivePortal ? "SIGN IN" : online ? "ONLINE" : "LIMITED";
        connectionStatus.setText("● " + transport + "  " + state);
        connectionStatus.setTextColor(online ? BLUE : AMBER);
        connectionStatus.setBackground(rounded(
                online ? Color.rgb(27, 43, 24) : Color.rgb(53, 38, 23), 18));
        connectionStatus.setContentDescription(currentNetworkSummary());
    }

    private String getNetworkTransportLabel(NetworkCapabilities caps) {
        if (caps == null) return "NO NETWORK";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return "VPN";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "WI-FI";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "MOBILE";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return "ETHERNET";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) return "BT";
        return "NETWORK";
    }

    private String currentNetworkSummary() {
        try {
            if (connectivityManager == null) {
                connectivityManager = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            }
            Network active = connectivityManager == null
                    ? null : connectivityManager.getActiveNetwork();
            NetworkCapabilities caps = active == null || connectivityManager == null
                    ? null : connectivityManager.getNetworkCapabilities(active);
            if (caps == null) {
                return "No active default network is currently available. Local APK and app checks remain usable.";
            }
            boolean validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            boolean portal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL);
            boolean metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
            boolean vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            return "Transport: " + getNetworkTransportLabel(caps)
                    + "\\nInternet validated by Android: " + (validated ? "yes" : "no")
                    + "\\nCaptive portal detected: " + (portal ? "yes" : "no")
                    + "\\nMetered network: " + (metered ? "yes" : "no")
                    + "\\nVPN transport reported: " + (vpn ? "yes" : "no")
                    + "\\nThis is connection metadata only; SIKIDA does not read encrypted web traffic.";
        } catch (RuntimeException unavailable) {
            return "Android did not expose current network details. No network traffic was inspected.";
        }
    }

    private Button iconButton(int iconRes, String label) {
        Button button = secondaryButton(label);
        setButtonIcon(button, iconRes);
        return button;
    }

    private void setButtonIcon(Button button, int iconRes) {
        try {
            android.graphics.drawable.Drawable icon = getDrawable(iconRes);
            if (icon != null) {
                icon.setTint(CYAN);
                int size = dp(19);
                icon.setBounds(0, 0, size, size);
                button.setCompoundDrawables(icon, null, null, null);
                button.setCompoundDrawablePadding(dp(9));
            }
        } catch (RuntimeException ignored) {
            // The text action remains usable if an optional icon cannot be loaded.
        }
    }

    private void manageInventoryConsent() {
        if (AppInventoryConsent.hasConsent(this)) {
            new AlertDialog.Builder(this)
                    .setTitle("Revoke app inventory consent?")
                    .setMessage("SIKIDA will stop reading the visible installed-app list and disable scheduled inventory scans. APK file analysis and local scan history remain available.")
                    .setNegativeButton("KEEP ENABLED", null)
                    .setPositiveButton("REVOKE", (dialog, which) -> {
                        AppInventoryConsent.revoke(this);
                        unregisterPackageEventReceiver();
                        ScheduledProtectionScheduler.disable(this);
                        updateScheduledProtectionButton();
                        updateUltraDefenseButton();
                        inventoryPrivacyButton.setText("REVIEW APP INVENTORY PRIVACY");
                        scanStatus.setText("APP INVENTORY CONSENT REVOKED");
                        scanStatus.setTextColor(AMBER);
                        scanDetail.setText("Installed-app inventory and scheduled inventory scans are disabled. APK analysis remains available.");
                        results.removeAllViews();
                        addFinding("PRIVACY CHOICE SAVED",
                                "SIKIDA will no longer inspect the visible installed-app inventory until you grant consent again.",
                                "LOCAL", GREEN);
                    })
                    .show();
            return;
        }
        showInventoryConsentDialog();
    }

    private void showInventoryConsentDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Allow installed-app security review?")
                .setMessage("SIKIDA can display app names and icons and review package names and selected granted permissions of apps Android makes visible to it. This expanded catalogue is processed locally and is not uploaded. This information is processed locally on this phone and is not uploaded. Android may limit which apps are visible. SIKIDA cannot inspect other apps' private data or prove that an app is safe. You can revoke this choice at any time. Allowing this is optional; APK file analysis remains available if you decline.")
                .setNegativeButton("NOT NOW", (dialog, which) -> {
                    scanStatus.setText("APP INVENTORY NOT ENABLED");
                    scanStatus.setTextColor(MUTED);
                    scanDetail.setText("No installed-app inventory was read. You can still analyze APK files.");
                })
                .setPositiveButton("ALLOW LOCAL REVIEW", (dialog, which) -> {
                    AppInventoryConsent.grant(this);
                    inventoryPrivacyButton.setText("REVOKE APP INVENTORY CONSENT");
                    registerPackageEventReceiver();
                    updateUltraDefenseButton();
                    runScan();
                })
                .show();
    }

    private void runScan() {
        if (scanInProgress || apkAnalysisInProgress || historyLoading
                || onlineLookupInProgress || appCatalogLoading) return;
        scanInProgress = true;
        scanButton.setEnabled(false);
        apkButton.setEnabled(false);
        hashLookupButton.setEnabled(false);
        scheduledProtectionButton.setEnabled(false);
        if (appsButton != null) appsButton.setEnabled(false);
        historyButton.setEnabled(false);
        clearHistoryButton.setEnabled(false);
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
                addFinding("NETWORK CONNECTION", currentNetworkSummary(), "INFO", BLUE);
            } catch (Exception error) {
                addFinding("PARTIAL DEVICE CHECK",
                        "Android limited access to one or more device protection settings.",
                        "UNKNOWN", AMBER);
            }

            if (!AppInventoryConsent.hasConsent(this)) {
                addFinding("APP INVENTORY SKIPPED",
                        "You have not allowed installed-app review. Device protection checks are still available. "
                                + "Use REVIEW APP INVENTORY PRIVACY to enable the optional app library.",
                        "OPTIONAL", MUTED);
                renderOfflineAdvisor(0, java.util.Collections.emptyList(), false);
                completeScan();
                return;
            }

            // Package inventory may be slow on devices with many installed apps.
            // Keep PackageManager enumeration and permission analysis off the UI thread.
            scanExecutor.execute(() -> {
                try {
                    AppInventoryScanner.ScanSnapshot snapshot =
                            new AppInventoryScanner().scan(getApplicationContext());
                    if (AppInventoryConsent.hasConsent(getApplicationContext())) {
                        saveDeviceScanHistory(snapshot);
                    }
                    handler.post(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (AppInventoryConsent.hasConsent(this)) {
                            renderAppScan(snapshot);
                        } else {
                            addFinding("INVENTORY REVIEW STOPPED",
                                    "Consent was revoked before results were displayed. No app list is shown.",
                                    "PRIVACY", AMBER);
                            renderOfflineAdvisor(0, java.util.Collections.emptyList(), false);
                        }
                        completeScan();
                    });
                } catch (Exception error) {
                    handler.post(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        addFinding("APP INVENTORY",
                                "Android did not provide a complete visible app inventory. "
                                        + "Some app checks may be unavailable.",
                                "UNKNOWN", AMBER);
                        renderOfflineAdvisor(0, java.util.Collections.emptyList(), false);
                        completeScan();
                    });
                }
            });
        }, 350);
    }

    private void renderAppScan(AppInventoryScanner.ScanSnapshot snapshot) {
        thirdPartyApps = snapshot.getThirdPartyAppCount();
        List<AppAssessment> reviewApps = snapshot.getReviewApps();

        int displayed = Math.min(reviewApps.size(), 12);
        for (int i = 0; i < displayed; i++) {
            AppAssessment app = reviewApps.get(i);
            int color = app.getReviewScore() >= 40 ? RED
                    : app.getReviewScore() >= 20 ? AMBER : BLUE;

            addFinding(app.getAppName(),
                    "Review priority: " + app.getReviewLevel()
                            + " (" + app.getReviewScore() + "/100)"
                            + "\nGranted sensitive permissions: "
                            + String.join(", ", app.getGrantedPermissionLabels())
                            + "\nThis score prioritizes permission review. It is not a malware probability.",
                    "REVIEW", color);
        }

        if (reviewApps.size() > displayed) {
            addFinding("MORE APPS TO REVIEW",
                    (reviewApps.size() - displayed)
                            + " additional apps have selected sensitive permissions. "
                            + "The list is sorted by review priority.",
                    "INFO", BLUE);
        }

        addFinding("APP INVENTORY",
                snapshot.getVisiblePackageCount() + " visible packages returned by Android. "
                        + thirdPartyApps + " non-system apps reviewed; "
                        + reviewApps.size() + " apps have selected granted permissions to review.",
                "INFO", MUTED);

        if (reviewApps.isEmpty()) {
            addFinding("APP PERMISSIONS",
                    "No selected sensitive permission was found among the visible third-party apps. "
                            + "This does not prove that every app is safe.",
                    "INFO", GREEN);
        }

        renderOfflineAdvisor(snapshot.getThirdPartyAppCount(), reviewApps, true);
    }

    private void renderOfflineAdvisor(int visibleThirdPartyApps,
                                      List<AppAssessment> reviewApps,
                                      boolean inventoryScanned) {
        OfflineSecurityAdvisor.Insight insight = new OfflineSecurityAdvisor().analyze(
                visibleThirdPartyApps, reviewApps, inventoryScanned,
                secureScreenLockDetected, patchRecommendation);
        StringBuilder advice = new StringBuilder(insight.getSummary());
        advice.append("\n\nRecommended next steps:");
        int adviceCount = Math.min(4, insight.getRecommendations().size());
        for (int i = 0; i < adviceCount; i++) {
            advice.append("\n").append(i + 1).append(". ")
                    .append(insight.getRecommendations().get(i));
        }
        advice.append("\n\nEngine: explainable on-device expert rules. "
                + "Works offline; no app inventory is sent to an AI service. "
                + "It is not a generative model or a malware verdict.");
        addFinding("SIKIDA INTELLIGENCE • OFFLINE",
                advice.toString(), "EXPERT SYSTEM",
                insight.getElevatedCount() > 0 ? AMBER : CYAN);
    }

    private void completeScan() {
        boolean inventoryAllowed = AppInventoryConsent.hasConsent(this);
        signalsValue.setText(String.valueOf(results.getChildCount()));
        appsValue.setText(inventoryAllowed ? String.valueOf(thirdPartyApps) : "—");
        reviewValue.setText(String.valueOf(reviewFlags));
        scanStatus.setText(inventoryAllowed ? "SCAN COMPLETE" : "DEVICE CHECKS COMPLETE");
        scanStatus.setTextColor(GREEN);
        scanDetail.setText(inventoryAllowed
                ? "Local checks finished. No settings, files, or app permissions were changed."
                : "Device checks finished locally. Installed-app inventory was skipped because consent was not granted.");
        scanButton.setText("SCAN AGAIN");
        scanButton.setEnabled(true);
        scanButton.setAlpha(1f);
        apkButton.setEnabled(true);
        historyButton.setEnabled(true);
        clearHistoryButton.setEnabled(true);
        if (appsButton != null) appsButton.setEnabled(AppInventoryConsent.hasConsent(this));
        if (sharedContentButton != null) sharedContentButton.setEnabled(true);
        scanInProgress = false;
        processPendingSharedIntent();
    }

    private void checkScreenLock() {
        secureScreenLockDetected = false;
        KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        boolean secure = manager != null && manager.isDeviceSecure();
        secureScreenLockDetected = secure;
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
                patchRecommendation = "Android security patch is older than 12 months. Check Samsung system updates.";
                addFinding("ANDROID SECURITY PATCH",
                        "Reported patch: " + patch + " (" + age
                                + " days old). Check for an official Samsung update.",
                        "HIGH", RED);
            } else if (age > 180) {
                patchRecommendation = "Android security patch is over 6 months old. Check Samsung system updates.";
                addFinding("ANDROID SECURITY PATCH",
                        "Reported patch: " + patch + " (" + age
                                + " days old). Check for an official Samsung update.",
                        "REVIEW", AMBER);
            } else if (age < 0) {
                patchRecommendation = "Device date and reported Android patch date do not align. Verify the device clock.";
                addFinding("ANDROID SECURITY PATCH",
                        "Android reported " + patch
                                + ". Verify the device date and check official update settings.",
                        "INFO", BLUE);
            } else {
                patchRecommendation = "The reported patch date is recent. Keep automatic system updates enabled.";
                addFinding("ANDROID SECURITY PATCH",
                        "Reported patch: " + patch
                                + ". Continue checking for official Samsung updates.",
                        "OK", GREEN);
            }
        } catch (Exception ignored) {
            patchRecommendation = "The patch date could not be interpreted. Check Android update settings manually.";
            addFinding("ANDROID SECURITY PATCH",
                    "Patch value reported by Android: " + patch,
                    "INFO", MUTED);
        }
    }

    private void toggleUltraDefense() {
        if (UltraDefensePreferences.isEnabled(this)) {
            new AlertDialog.Builder(this)
                    .setTitle("Disable Ultra Defense?")
                    .setMessage("SIKIDA will stop recording app-install and Bluetooth state events. Existing local history will remain.")
                    .setNegativeButton("KEEP ENABLED", null)
                    .setPositiveButton("DISABLE", (dialog, which) -> {
                        UltraDefensePreferences.disable(this);
                        unregisterPackageEventReceiver();
                        updateUltraDefenseButton();
                        scanStatus.setText("ULTRA DEFENSE DISABLED");
                        scanStatus.setTextColor(MUTED);
                        scanDetail.setText("Device event monitoring is off. Network status is still shown while SIKIDA is open.");
                    })
                    .show();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Enable Ultra Defense?")
                .setMessage("With your approval, SIKIDA records Bluetooth radio state, profile connections, incoming pairing requests and completed pairings when Android delivers those events. App install, update and removal reviews run only while SIKIDA is open and only if app-inventory consent is separately active. Network type, internet validation, captive-portal and metered status are monitored while SIKIDA is open. Event summaries stay on this phone. This does not block installations, identify Bluetooth file-transfer contents, inspect messages, or read other apps’ private data. Android may defer or omit some background events; this is not guaranteed continuous monitoring. Bluetooth and notification permissions are requested separately when needed.")
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("CONTINUE", (dialog, which) -> requestBluetoothPermissionForUltraDefense())
                .show();
    }

    private void requestBluetoothPermissionForUltraDefense() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
                && checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[]{android.Manifest.permission.BLUETOOTH_CONNECT},
                    REQUEST_ULTRA_DEFENSE_BLUETOOTH);
            return;
        }
        requestNotificationsAndEnableUltraDefense();
    }

    private void requestNotificationsAndEnableUltraDefense() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[]{android.Manifest.permission.POST_NOTIFICATIONS},
                    REQUEST_ULTRA_DEFENSE_NOTIFICATIONS);
            return;
        }
        enableUltraDefense();
    }

    private void enableUltraDefense() {
        UltraDefensePreferences.enable(this);
        registerPackageEventReceiver();
        updateUltraDefenseButton();
        boolean bluetoothAllowed = Build.VERSION.SDK_INT < Build.VERSION_CODES.S
                || checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT)
                == PackageManager.PERMISSION_GRANTED;
        boolean notificationsAllowed = Build.VERSION.SDK_INT < 33
                || checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED;
        scanStatus.setText("ULTRA DEFENSE ACTIVE");
        scanStatus.setTextColor(GREEN);
        String detail = AppInventoryConsent.hasConsent(this)
                ? "App install, update and removal permission reviews are recorded locally while SIKIDA is open. "
                : "Bluetooth event watch is active. App install review is paused until app-inventory consent is separately granted. ";
        detail += bluetoothAllowed ? "Bluetooth state alerts are enabled. " :
                "Bluetooth monitoring may be limited because Nearby devices permission was not granted. ";
        detail += notificationsAllowed ? "Notifications are allowed." :
                "Event history is still stored, but Android notifications are off.";
        scanDetail.setText(detail);
    }

    private void updateUltraDefenseButton() {
        boolean enabled = UltraDefensePreferences.isEnabled(this);
        if (ultraDefenseButton != null) {
            ultraDefenseButton.setText(enabled
                    ? "DISABLE ULTRA DEFENSE" : "ENABLE ULTRA DEFENSE");
        }
        if (ultraDefenseStatusLabel != null) {
            ultraDefenseStatusLabel.setText(enabled
                    ? "● EVENT WATCH ACTIVE" : "● MONITORING OFF");
            ultraDefenseStatusLabel.setTextColor(enabled ? GREEN : MUTED);
            ultraDefenseStatusLabel.setBackground(rounded(
                    enabled ? Color.rgb(16, 51, 43) : SURFACE_ALT, 18));
        }
    }

    private void toggleScheduledProtection() {
        if (!ScheduledProtectionScheduler.isEnabled(this)
                && !AppInventoryConsent.hasConsent(this)) {
            showInventoryConsentDialog();
            return;
        }
        if (ScheduledProtectionScheduler.isEnabled(this)) {
            new AlertDialog.Builder(this)
                    .setTitle("Disable daily scans?")
                    .setMessage("SIKIDA will stop scheduling automatic local app-permission reviews. "
                            + "Existing scan history will remain on this device.")
                    .setNegativeButton("KEEP ENABLED", null)
                    .setPositiveButton("DISABLE", (dialog, which) -> {
                        ScheduledProtectionScheduler.disable(this);
                        updateScheduledProtectionButton();
                        scanStatus.setText("DAILY SCANS DISABLED");
                        scanStatus.setTextColor(MUTED);
                        scanDetail.setText("Automatic background scans are off.");
                    })
                    .show();
            return;
        }

        new AlertDialog.Builder(this)
                .setTitle("Enable daily security scans?")
                .setMessage("SIKIDA will review visible app permissions locally about once every 24 hours. "
                        + "Android may delay the exact run time to protect battery life. "
                        + "Only local notifications are used; no app list is uploaded.")
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("ENABLE", (dialog, which) -> requestNotificationsAndEnableDailyScans())
                .show();
    }

    private void requestNotificationsAndEnableDailyScans() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[]{"android.permission.POST_NOTIFICATIONS"},
                    REQUEST_DAILY_SCAN_NOTIFICATIONS);
            return;
        }
        enableDailyScans(true);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
                                           int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQUEST_DAILY_SCAN_NOTIFICATIONS) {
            boolean notificationsGranted = grantResults.length > 0
                    && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            enableDailyScans(notificationsGranted);
            return;
        }
        if (requestCode == REQUEST_ULTRA_DEFENSE_BLUETOOTH) {
            requestNotificationsAndEnableUltraDefense();
            return;
        }
        if (requestCode == REQUEST_ULTRA_DEFENSE_NOTIFICATIONS) {
            enableUltraDefense();
        }
    }

    private void enableDailyScans(boolean notificationsGranted) {
        try {
            ScheduledProtectionScheduler.enable(this);
            updateScheduledProtectionButton();
            scanStatus.setText("DAILY SCANS ENABLED");
            scanStatus.setTextColor(GREEN);
            scanDetail.setText(notificationsGranted
                    ? "Local app-permission reviews are scheduled about every 24 hours."
                    : "Daily local scans are scheduled, but Android notifications are not permitted.");
            if (!notificationsGranted && Build.VERSION.SDK_INT >= 33) {
                new AlertDialog.Builder(this)
                        .setTitle("Notifications are off")
                        .setMessage("Daily scans are enabled. SIKIDA cannot show scan alerts until "
                                + "you allow notifications in Android settings.")
                        .setPositiveButton("OK", null)
                        .show();
            }
        } catch (Exception error) {
            new AlertDialog.Builder(this)
                    .setTitle("Could not enable daily scans")
                    .setMessage("Android could not schedule the background scan. "
                            + "Try again after restarting SIKIDA.")
                    .setPositiveButton("OK", null)
                    .show();
        }
    }

    private void updateScheduledProtectionButton() {
        if (scheduledProtectionButton == null) return;
        scheduledProtectionButton.setText(ScheduledProtectionScheduler.isEnabled(this)
                ? "DISABLE DAILY SECURITY SCANS"
                : "ENABLE DAILY SECURITY SCANS");
    }

    private void saveDeviceScanHistory(AppInventoryScanner.ScanSnapshot snapshot) {
        try (ScanHistoryDatabase database = new ScanHistoryDatabase(getApplicationContext())) {
            int highestScore = 0;
            String highestLevel = "NO REVIEW SIGNAL";
            for (AppAssessment app : snapshot.getReviewApps()) {
                if (app.getReviewScore() > highestScore) {
                    highestScore = app.getReviewScore();
                    highestLevel = app.getReviewLevel();
                }
            }
            String details = snapshot.getThirdPartyAppCount()
                    + " non-system apps reviewed; "
                    + snapshot.getReviewApps().size()
                    + " had selected granted permissions to review.";
            database.record("DEVICE", "Device security scan", details,
                    highestScore, highestLevel, null);
        } catch (Exception ignored) {
            // History is optional and must never cause a security scan to fail.
        }
    }

    private void saveApkHistory(ApkAnalysisResult report) {
        try (ScanHistoryDatabase database = new ScanHistoryDatabase(getApplicationContext())) {
            String details = "Package: " + report.getPackageName()
                    + "; requested permissions: " + report.getRequestedPermissions().size()
                    + "; selected sensitive permissions: "
                    + report.getReviewPermissionLabels().size();
            database.record("APK", report.getDisplayName(), details,
                    report.getReviewScore(), report.getReviewLevel(), report.getSha256());
        } catch (Exception ignored) {
            // History is optional and must never invalidate a completed APK analysis.
        }
    }

    private void showScanHistory() {
        if (scanInProgress || apkAnalysisInProgress || historyLoading
                || onlineLookupInProgress || appCatalogLoading) return;
        historyLoading = true;
        scanButton.setEnabled(false);
        apkButton.setEnabled(false);
        historyButton.setEnabled(false);
        clearHistoryButton.setEnabled(false);
        scanStatus.setText("LOADING SECURITY ACTIVITY");
        scanStatus.setTextColor(CYAN);
        scanDetail.setText("Reading recent scan summaries from this device.");
        results.removeAllViews();

        scanExecutor.execute(() -> {
            List<ScanHistoryEntry> entries = null;
            String failure = null;
            try (ScanHistoryDatabase database = new ScanHistoryDatabase(getApplicationContext())) {
                entries = database.getRecent(25);
            } catch (Exception error) {
                failure = error.getMessage() == null
                        ? "Local scan history could not be opened." : error.getMessage();
            }

            List<ScanHistoryEntry> result = entries;
            String errorMessage = failure;
            handler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                historyLoading = false;
                if (errorMessage != null) {
                    addFinding("HISTORY UNAVAILABLE", errorMessage, "UNKNOWN", AMBER);
                } else if (result == null || result.isEmpty()) {
                    addFinding("NO SAVED SCANS",
                            "Device scans, app events, Bluetooth events and shared-file reviews appear here. "
                                    + "History stays on this device.",
                            "INFO", BLUE);
                } else {
                    DateFormat dateFormat = DateFormat.getDateTimeInstance(
                            DateFormat.MEDIUM, DateFormat.SHORT);
                    for (ScanHistoryEntry entry : result) {
                        int color = entry.getReviewScore() >= 40 ? RED
                                : entry.getReviewScore() >= 20 ? AMBER : BLUE;
                        StringBuilder details = new StringBuilder();
                        details.append(entry.getScanType())
                                .append(" • ")
                                .append(dateFormat.format(new Date(entry.getCreatedAtMillis())))
                                .append("\n")
                                .append(entry.getDetails())
                                .append("\nReview: ")
                                .append(entry.getReviewLevel())
                                .append(" (")
                                .append(entry.getReviewScore())
                                .append("/100)");
                        if (entry.getSha256() != null) {
                            details.append("\nSHA-256: ").append(entry.getSha256());
                        }
                        addFinding(entry.getTitle(), details.toString(), "HISTORY", color);
                    }
                }

                scanStatus.setText("SECURITY ACTIVITY");
                scanStatus.setTextColor(GREEN);
                scanDetail.setText("Showing up to 25 recent security records. Up to 100 are retained locally.");
                signalsValue.setText(String.valueOf(results.getChildCount()));
                appsValue.setText("—");
                reviewValue.setText("—");
                scanButton.setEnabled(true);
                apkButton.setEnabled(true);
                historyButton.setEnabled(true);
                clearHistoryButton.setEnabled(true);
            });
        });
    }

    private void confirmClearScanHistory() {
        if (scanInProgress || apkAnalysisInProgress || historyLoading || appCatalogLoading) return;
        new AlertDialog.Builder(this)
                .setTitle("Clear scan history?")
                .setMessage("This deletes saved scan summaries and APK hashes from this device. "
                        + "It does not change installed apps, files, or device settings.")
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("CLEAR", (dialog, which) -> clearScanHistory())
                .show();
    }

    private void clearScanHistory() {
        if (historyLoading || onlineLookupInProgress || appCatalogLoading) return;
        historyLoading = true;
        scanButton.setEnabled(false);
        apkButton.setEnabled(false);
        historyButton.setEnabled(false);
        clearHistoryButton.setEnabled(false);
        scanStatus.setText("CLEARING LOCAL HISTORY");
        scanStatus.setTextColor(CYAN);

        scanExecutor.execute(() -> {
            String failure = null;
            try (ScanHistoryDatabase database = new ScanHistoryDatabase(getApplicationContext())) {
                database.clearAll();
            } catch (Exception error) {
                failure = error.getMessage() == null
                        ? "Local scan history could not be cleared." : error.getMessage();
            }
            String errorMessage = failure;
            handler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                historyLoading = false;
                if (errorMessage != null) {
                    addFinding("HISTORY NOT CLEARED", errorMessage, "UNKNOWN", AMBER);
                    scanStatus.setText("HISTORY CLEAR FAILED");
                    scanStatus.setTextColor(AMBER);
                    scanButton.setEnabled(true);
                    apkButton.setEnabled(true);
                    historyButton.setEnabled(true);
                    clearHistoryButton.setEnabled(true);
                } else {
                    showScanHistory();
                }
            });
        });
    }

    private void confirmOnlineHashLookup() {
        if (onlineLookupInProgress || scanInProgress || apkAnalysisInProgress
                || historyLoading || appCatalogLoading || lastAnalyzedFileSha256 == null) {
            return;
        }

        new AlertDialog.Builder(this)
                .setTitle("Check file hash online?")
                .setMessage("SIKIDA will send only the file's SHA-256 hash to CIRCL hashlookup over HTTPS. "
                        + "The file itself is not uploaded. CIRCL receives the hash query and normal "
                        + "connection metadata such as your IP address. Its database lists known files; "
                        + "a match does not prove the file is safe, and no match does not prove it is malicious. "
                        + "Source: CIRCL hashlookup (CC-BY).")
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("SEND HASH ONLY", (dialog, which) -> performOnlineHashLookup())
                .show();
    }

    private void performOnlineHashLookup() {
        if (onlineLookupInProgress || scanInProgress || apkAnalysisInProgress
                || historyLoading || appCatalogLoading || lastAnalyzedFileSha256 == null) {
            return;
        }

        final String hashToQuery = lastAnalyzedFileSha256;
        onlineLookupInProgress = true;
        scanButton.setEnabled(false);
        apkButton.setEnabled(false);
        hashLookupButton.setEnabled(false);
        historyButton.setEnabled(false);
        clearHistoryButton.setEnabled(false);
        scheduledProtectionButton.setEnabled(false);
        hashLookupButton.setText("CHECKING HASHLOOKUP...");
        scanStatus.setText("ONLINE HASH CONTEXT");
        scanStatus.setTextColor(CYAN);
        scanDetail.setText("Sending only the selected file's SHA-256 hash to CIRCL after your approval.");

        scanExecutor.execute(() -> {
            HashLookupResult lookupResult =
                    new CirclHashLookupClient().lookup(hashToQuery);
            handler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                renderHashLookupResult(lookupResult);
                completeOnlineHashLookup();
            });
        });
    }

    private void renderHashLookupResult(HashLookupResult result) {
        if (HashLookupResult.FOUND.equals(result.getStatus())) {
            StringBuilder details = new StringBuilder();
            details.append("File name: ").append(result.getFileName())
                    .append("\nSource: ").append(result.getSource())
                    .append("\nDataset: ").append(result.getDatabase())
                    .append("\nRecorded file size: ").append(result.getFileSize());
            if (result.getTrust() >= 0) {
                details.append("\nCIRCL trust context: ").append(result.getTrust()).append("/100");
                if (result.getTrust() > 50) {
                    details.append(" (appears in multiple sources)");
                } else if (result.getTrust() == 50) {
                    details.append(" (no opinion)");
                } else {
                    details.append(" (lower confidence that the file is legitimate)");
                }
            } else {
                details.append("\nCIRCL trust context: not supplied");
            }
            details.append("\n").append(result.getMessage())
                    .append("\nSource attribution: CIRCL hashlookup (CC-BY).");

            addFinding("CIRCL KNOWN-FILE MATCH",
                    details.toString(), "KNOWN FILE", BLUE);
        } else if (HashLookupResult.NOT_FOUND.equals(result.getStatus())) {
            addFinding("CIRCL HASH NOT FOUND",
                    result.getMessage()
                            + "\nThe database has incomplete coverage; this is not a threat verdict.",
                    "UNKNOWN", AMBER);
        } else if (HashLookupResult.RATE_LIMITED.equals(result.getStatus())) {
            addFinding("CIRCL LOOKUP RATE-LIMITED",
                    result.getMessage(),
                    "RETRY LATER", AMBER);
        } else {
            addFinding("CIRCL LOOKUP UNAVAILABLE",
                    result.getMessage()
                            + "\nThe offline APK analysis remains available.",
                    "UNAVAILABLE", AMBER);
        }
    }

    private void completeOnlineHashLookup() {
        onlineLookupInProgress = false;
        scanStatus.setText("ONLINE LOOKUP COMPLETE");
        scanStatus.setTextColor(GREEN);
        scanDetail.setText("Only the SHA-256 hash was queried. No APK bytes were uploaded.");
        scanButton.setEnabled(true);
        apkButton.setEnabled(true);
        hashLookupButton.setText("CHECK LAST FILE HASH ONLINE");
        hashLookupButton.setEnabled(lastAnalyzedFileSha256 != null);
        hashLookupButton.setAlpha(lastAnalyzedFileSha256 == null ? 0.45f : 1f);
        historyButton.setEnabled(true);
        clearHistoryButton.setEnabled(true);
        scheduledProtectionButton.setEnabled(true);
    }

    private void openSharedContentOptions() {
        if (scanInProgress || apkAnalysisInProgress || historyLoading
                || onlineLookupInProgress || appCatalogLoading) return;
        new AlertDialog.Builder(this)
                .setTitle("Scan shared content")
                .setItems(new String[]{"CHECK A LINK", "CHOOSE A FILE"}, (dialog, which) -> {
                    if (which == 0) showSharedLinkDialog();
                    else openSharedFilePicker();
                })
                .setNegativeButton("CLOSE", null)
                .show();
    }

    private void showSharedLinkDialog() {
        android.widget.EditText input = new android.widget.EditText(this);
        input.setTextColor(TEXT);
        input.setHintTextColor(MUTED);
        input.setHint("Paste a web address (https://...)");
        input.setSingleLine(false);
        input.setMinLines(2);
        input.setPadding(dp(13), dp(10), dp(13), dp(10));
        input.setBackground(rounded(SURFACE, 12));
        new AlertDialog.Builder(this)
                .setTitle("Check a link")
                .setMessage("SIKIDA checks the URL structure locally. It will not open the page or contact the website.")
                .setView(input)
                .setNegativeButton("CANCEL", null)
                .setPositiveButton("CHECK LINK", (dialog, which) ->
                        analyzeSharedLink(input.getText() == null ? "" : input.getText().toString()))
                .show();
    }

    private void openSharedFilePicker() {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("*/*");
        try {
            startActivityForResult(picker, REQUEST_SHARED_FILE);
        } catch (RuntimeException unavailable) {
            new AlertDialog.Builder(this)
                    .setMessage("Android could not open a file picker on this device.")
                    .setPositiveButton("OK", null)
                    .show();
        }
    }

    private boolean isSupportedShareIntent(Intent intent) {
        return intent != null && Intent.ACTION_SEND.equals(intent.getAction());
    }

    @SuppressWarnings("deprecation")
    private void processPendingSharedIntent() {
        if (pendingSharedIntent == null || scanInProgress || apkAnalysisInProgress
                || historyLoading || onlineLookupInProgress || appCatalogLoading) return;

        Intent shared = pendingSharedIntent;
        pendingSharedIntent = null;

        Uri streamUri = null;
        try {
            streamUri = shared.getParcelableExtra(Intent.EXTRA_STREAM);
        } catch (RuntimeException ignored) {
            // ClipData is used as a fallback for providers that share through it.
        }
        if (streamUri == null && shared.getClipData() != null
                && shared.getClipData().getItemCount() > 0) {
            streamUri = shared.getClipData().getItemAt(0).getUri();
        }

        if (streamUri != null) {
            String displayName = querySharedDisplayName(streamUri);
            String mime = shared.getType();
            if ((mime != null && mime.equalsIgnoreCase(
                    "application/vnd.android.package-archive"))
                    || displayName.toLowerCase(java.util.Locale.ROOT).endsWith(".apk")) {
                analyzeSelectedApk(streamUri);
            } else {
                analyzeSharedUri(streamUri);
            }
            return;
        }

        CharSequence text = shared.getCharSequenceExtra(Intent.EXTRA_TEXT);
        if (text != null) {
            analyzeSharedLink(text.toString());
        } else {
            analyzeSharedLink("");
        }
    }

    private String querySharedDisplayName(Uri uri) {
        try (Cursor cursor = getContentResolver().query(
                uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (index >= 0) {
                    String value = cursor.getString(index);
                    if (value != null && !value.trim().isEmpty()) return value;
                }
            }
        } catch (RuntimeException ignored) {
            // Provider display names are optional and never trusted as file signatures.
        }
        String lastSegment = uri.getLastPathSegment();
        return lastSegment == null ? "Shared file" : lastSegment;
    }

    private void beginSharedContentScan(String detail) {
        scanInProgress = true;
        reviewFlags = 0;
        scanButton.setEnabled(false);
        apkButton.setEnabled(false);
        if (appsButton != null) appsButton.setEnabled(false);
        if (sharedContentButton != null) sharedContentButton.setEnabled(false);
        historyButton.setEnabled(false);
        clearHistoryButton.setEnabled(false);
        scanButton.setText("CHECKING SHARED CONTENT...");
        scanStatus.setText("SHARED CONTENT • LOCAL REVIEW");
        scanStatus.setTextColor(CYAN);
        scanDetail.setText(detail);
        signalsValue.setText("…");
        appsValue.setText("—");
        reviewValue.setText("…");
        results.removeAllViews();
    }

    private void finishSharedContentScan(boolean successful) {
        signalsValue.setText(String.valueOf(results.getChildCount()));
        reviewValue.setText(String.valueOf(reviewFlags));
        scanStatus.setText(successful ? "SHARED CONTENT REVIEW COMPLETE" : "SHARED CONTENT REVIEW INCOMPLETE");
        scanStatus.setTextColor(successful ? GREEN : AMBER);
        scanDetail.setText(successful
                ? "The shared item was reviewed locally. No file was executed, no page was opened, and no file bytes were uploaded. This is not a full malware verdict."
                : "The shared item could not be fully read. No file was executed or uploaded.");
        scanButton.setText("RUN SECURITY SCAN");
        scanButton.setEnabled(true);
        scanButton.setAlpha(1f);
        apkButton.setText("ANALYZE APK FILE");
        apkButton.setEnabled(true);
        apkButton.setAlpha(1f);
        if (appsButton != null) appsButton.setEnabled(AppInventoryConsent.hasConsent(this));
        if (sharedContentButton != null) sharedContentButton.setEnabled(true);
        hashLookupButton.setEnabled(lastAnalyzedFileSha256 != null);
        hashLookupButton.setAlpha(lastAnalyzedFileSha256 == null ? 0.45f : 1f);
        scheduledProtectionButton.setEnabled(true);
        historyButton.setEnabled(true);
        clearHistoryButton.setEnabled(true);
        scanInProgress = false;
        processPendingSharedIntent();
    }

    private void analyzeSharedLink(String rawText) {
        if (scanInProgress || apkAnalysisInProgress || historyLoading
                || onlineLookupInProgress || appCatalogLoading) return;
        beginSharedContentScan("Checking the link format and visible URL signals locally. The link will not be opened.");
        SharedLinkAnalyzer.Report report = new SharedLinkAnalyzer().analyze(rawText);
        int color = report.getReviewScore() >= 60 ? RED
                : report.getReviewScore() > 0 ? AMBER : GREEN;
        StringBuilder details = new StringBuilder();
        if (!report.getHost().isEmpty()) details.append("Host: ").append(report.getHost()).append("\n");
        details.append("Review priority: ").append(report.getReviewLevel())
                .append(" (").append(report.getReviewScore()).append("/100)");
        addFinding("SHARED LINK", report.getUrl().isEmpty()
                ? "No valid web address was extracted from the shared text." : report.getUrl(),
                report.getReviewScore() > 0 ? "REVIEW" : "INFO", color);
        for (String signal : report.getSignals()) {
            addFinding("LINK REVIEW SIGNAL", signal,
                    report.getReviewScore() > 0 ? "REVIEW" : "INFO", color);
        }
        addFinding("LINK ANALYSIS LIMITS",
                details + "\n" + report.getLimitation(),
                "INFO", MUTED);

        scanExecutor.execute(() -> {
            try (ScanHistoryDatabase database = new ScanHistoryDatabase(getApplicationContext())) {
                database.record("LINK", report.getHost().isEmpty()
                                ? "Shared link" : report.getHost(),
                        details + "\n" + report.getLimitation(),
                        report.getReviewScore(), report.getReviewLevel(), null);
            } catch (RuntimeException ignored) {
                // Scan history is optional; it must not change the URL assessment.
            }
            handler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                finishSharedContentScan(true);
            });
        });
    }

    private void analyzeSharedUri(Uri uri) {
        if (uri == null || scanInProgress || apkAnalysisInProgress || historyLoading
                || onlineLookupInProgress || appCatalogLoading) return;

        String displayName = querySharedDisplayName(uri);
        String mimeType = getContentResolver().getType(uri);
        if ((mimeType != null && mimeType.equalsIgnoreCase(
                "application/vnd.android.package-archive"))
                || displayName.toLowerCase(java.util.Locale.ROOT).endsWith(".apk")) {
            analyzeSelectedApk(uri);
            return;
        }
        beginSharedContentScan("Reading the shared file as a stream. SIKIDA will not execute it, extract archives, or upload it.");

        scanExecutor.execute(() -> {
            SharedFileAnalyzer.Report report = null;
            String failure = null;
            try (InputStream input = getContentResolver().openInputStream(uri)) {
                report = new SharedFileAnalyzer().analyze(input, displayName, mimeType);
            } catch (Exception error) {
                failure = error.getMessage() == null
                        ? "Android could not read the shared file." : error.getMessage();
            }

            SharedFileAnalyzer.Report finalReport = report;
            String finalFailure = failure;
            if (finalReport != null) {
                String summary = "Detected type: " + finalReport.getDetectedType()
                        + "; size: " + formatBytes(finalReport.getSizeBytes())
                        + "; signals: " + finalReport.getSignals().size();
                try (ScanHistoryDatabase database =
                             new ScanHistoryDatabase(getApplicationContext())) {
                    database.record("SHARED FILE", finalReport.getDisplayName(),
                            summary, finalReport.getReviewScore(),
                            finalReport.getReviewLevel(), finalReport.getSha256());
                } catch (RuntimeException ignored) {
                    // File analysis remains valid when optional history cannot be saved.
                }
            }

            handler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                if (finalFailure != null) {
                    addFinding("FILE REVIEW FAILED", finalFailure, "UNKNOWN", AMBER);
                    addFinding("FILE NOT EXECUTED",
                            "SIKIDA did not launch or install the shared file.", "INFO", BLUE);
                    finishSharedContentScan(false);
                } else {
                    lastAnalyzedFileSha256 = finalReport.getSha256();
                    hashLookupButton.setEnabled(true);
                    hashLookupButton.setAlpha(1f);
                    renderSharedFileReport(finalReport);
                    finishSharedContentScan(true);
                }
            });
        });
    }

    private void renderSharedFileReport(SharedFileAnalyzer.Report report) {
        int color = report.getReviewScore() >= 70 ? RED
                : report.getReviewScore() >= 20 ? AMBER : GREEN;
        addFinding("SHARED FILE",
                report.getDisplayName() + "\nDetected type: " + report.getDetectedType()
                        + "\nMIME reported by Android: " + report.getDeclaredMimeType()
                        + "\nSize: " + formatBytes(report.getSizeBytes())
                        + "\nReview priority: " + report.getReviewLevel()
                        + " (" + report.getReviewScore() + "/100)",
                report.getReviewScore() >= 70 ? "HIGH"
                        : report.getReviewScore() > 0 ? "REVIEW" : "INFO", color);
        addFinding("FILE SHA-256", report.getSha256(), "INFO", CYAN);
        for (String signal : report.getSignals()) {
            addFinding("FILE REVIEW SIGNAL", signal,
                    report.getReviewScore() >= 70 ? "HIGH"
                            : report.getReviewScore() > 0 ? "REVIEW" : "INFO", color);
        }
        addFinding("FILE ANALYSIS LIMITS", report.getLimitation(), "INFO", MUTED);
    }

    private void openApkPicker() {
        if (apkAnalysisInProgress || scanInProgress || historyLoading
                || onlineLookupInProgress || appCatalogLoading) return;

        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("*/*");
        picker.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                "application/vnd.android.package-archive",
                "application/octet-stream"
        });

        try {
            startActivityForResult(picker, REQUEST_APK_FILE);
        } catch (Exception error) {
            new AlertDialog.Builder(this)
                    .setMessage("A file picker is not available on this device.")
                    .setPositiveButton("OK", null)
                    .show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
        if (requestCode == REQUEST_APK_FILE) {
            analyzeSelectedApk(data.getData());
        } else if (requestCode == REQUEST_SHARED_FILE) {
            analyzeSharedUri(data.getData());
        }
    }

    private void analyzeSelectedApk(Uri apkUri) {
        if (apkAnalysisInProgress || scanInProgress || historyLoading || onlineLookupInProgress) return;

        apkAnalysisInProgress = true;
        lastAnalyzedFileSha256 = null;
        hashLookupButton.setEnabled(false);
        hashLookupButton.setAlpha(0.45f);
        scanButton.setEnabled(false);
        scanButton.setAlpha(0.78f);
        apkButton.setEnabled(false);
        historyButton.setEnabled(false);
        clearHistoryButton.setEnabled(false);
        apkButton.setText("ANALYZING APK...");
        apkButton.setAlpha(0.78f);
        scanStatus.setText("ANALYZING • LOCAL APK");
        scanStatus.setTextColor(CYAN);
        scanDetail.setText("Reading the selected APK locally. The file will not be installed or uploaded.");
        signalsValue.setText("…");
        appsValue.setText("1");
        reviewValue.setText("…");
        reviewFlags = 0;
        results.removeAllViews();
        addFinding("STATIC APK ANALYSIS",
                "The file is being inspected locally. SIKIDA does not execute or install selected APK files.",
                "INFO", BLUE);

        scanExecutor.execute(() -> {
            try {
                ApkAnalysisResult report = new ApkAnalyzer().analyze(getApplicationContext(), apkUri);
                saveApkHistory(report);
                handler.post(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    renderApkReport(report);
                    completeApkAnalysis(true);
                });
            } catch (Exception error) {
                String message = error.getMessage();
                if (message == null || message.trim().isEmpty()) {
                    message = "The selected file could not be analyzed.";
                }
                final String failure = message;
                handler.post(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    addFinding("APK ANALYSIS FAILED", failure,
                            "UNKNOWN", AMBER);
                    completeApkAnalysis(false);
                });
            }
        });
    }

    private void renderApkReport(ApkAnalysisResult report) {
        addFinding("SELECTED FILE",
                report.getDisplayName() + " · " + formatBytes(report.getFileSizeBytes()),
                "INFO", MUTED);

        addFinding("APPLICATION",
                report.getAppName()
                        + "\nPackage: " + report.getPackageName()
                        + "\nVersion: " + report.getVersionName()
                        + " (code " + report.getVersionCode() + ")",
                "INFO", BLUE);

        addFinding("ANDROID COMPATIBILITY",
                "Minimum SDK: " + report.getMinSdk()
                        + "\nTarget SDK: " + report.getTargetSdk()
                        + "\nFile size: " + formatBytes(report.getFileSizeBytes()),
                "INFO", MUTED);

        addFinding("APK SHA-256",
                report.getSha256(),
                "INFO", CYAN);
        lastAnalyzedFileSha256 = report.getSha256();
        hashLookupButton.setEnabled(true);
        hashLookupButton.setAlpha(1f);

        int signatureColor = report.getSignerSha256Fingerprints().isEmpty() ? AMBER : BLUE;
        StringBuilder signatures = new StringBuilder(report.getSignatureStatus());
        for (String fingerprint : report.getSignerSha256Fingerprints()) {
            signatures.append("\nCertificate SHA-256: ").append(fingerprint);
        }
        signatures.append("\nA certificate fingerprint identifies signing material; it does not establish publisher trust or prove the APK is safe.");
        addFinding("SIGNATURE METADATA", signatures.toString(),
                report.getSignerSha256Fingerprints().isEmpty() ? "UNKNOWN" : "INFO",
                signatureColor);

        String cryptoStatus = report.getCryptographicSignatureStatus();
        int cryptoColor = "VERIFIED".equals(cryptoStatus) ? GREEN
                : "NOT VERIFIED".equals(cryptoStatus) ? RED : AMBER;
        String cryptoTag = "VERIFIED".equals(cryptoStatus) ? "OK"
                : "NOT VERIFIED".equals(cryptoStatus) ? "REVIEW" : "UNKNOWN";
        addFinding("CRYPTOGRAPHIC APK SIGNATURE",
                report.getCryptographicSignatureDetails(),
                cryptoTag, cryptoColor);

        String signerComparison = report.getInstalledSignerComparison();
        if ("MATCH".equals(signerComparison)) {
            addFinding("INSTALLED APP SIGNER CHECK",
                    "The APK signing-certificate history overlaps the currently installed package. "
                            + "This is a local compatibility check, not a safety verdict.",
                    "INFO", GREEN);
        } else if ("MISMATCH".equals(signerComparison)) {
            addFinding("INSTALLED APP SIGNER CHECK",
                    "No matching certificate was found between this APK and the installed package. "
                            + "Do not treat it as a trusted update; verify its source and signing history.",
                    "REVIEW", RED);
        } else if ("NOT_INSTALLED".equals(signerComparison)) {
            addFinding("INSTALLED APP SIGNER CHECK",
                    "No installed app with this package name was found, so there is no local signer baseline.",
                    "INFO", MUTED);
        } else {
            addFinding("INSTALLED APP SIGNER CHECK",
                    "Android could not provide enough signer history to compare this APK with an installed package.",
                    "UNKNOWN", AMBER);
        }

        ApkManifestAssessment manifest = report.getManifestAssessment();
        boolean manifestReview = manifest.getExportedWithoutPermissionCount() > 0
                || manifest.isDebuggable()
                || manifest.isTestOnly()
                || manifest.allowsCleartextTraffic();
        StringBuilder manifestDetails = new StringBuilder();
        manifestDetails.append("Exported components: ")
                .append(manifest.getExportedComponentCount())
                .append("\nExported components without complete permission protection: ")
                .append(manifest.getExportedWithoutPermissionCount())
                .append("\nDebuggable build: ").append(manifest.isDebuggable())
                .append("\nTest-only package: ").append(manifest.isTestOnly())
                .append("\nCleartext network traffic allowed: ")
                .append(manifest.allowsCleartextTraffic())
                .append("\nApplication backup enabled: ").append(manifest.allowsBackup())
                .append("\nExported components can be legitimate; inspect their input validation and access controls.");
        addFinding("MANIFEST ATTACK SURFACE",
                manifestDetails.toString(),
                manifestReview ? "REVIEW" : "INFO",
                manifestReview ? AMBER : BLUE);

        ApkCodeAnalysisResult codeAnalysis = report.getCodeAnalysis();
        StringBuilder structure = new StringBuilder();
        structure.append("DEX files: ").append(codeAnalysis.getDexFileCount())
                .append(" (scanned ").append(codeAnalysis.getScannedDexFileCount()).append(")")
                .append("\nNative libraries: ").append(codeAnalysis.getNativeLibraryCount())
                .append("\nEmbedded APK/JAR/ZIP archives: ")
                .append(codeAnalysis.getEmbeddedArchiveCount())
                .append("\nDEX bytes inspected: ")
                .append(formatBytes(codeAnalysis.getDexBytesScanned()))
                .append("\nDEX scan complete: ").append(codeAnalysis.isScanComplete());
        addFinding("APK CODE STRUCTURE", structure.toString(),
                codeAnalysis.isScanComplete() ? "INFO" : "PARTIAL",
                codeAnalysis.isScanComplete() ? BLUE : AMBER);

        if (codeAnalysis.getIndicators().isEmpty()) {
            addFinding("DEX API INDICATORS",
                    "No selected API references were found in the DEX data inspected. "
                            + "This does not prove that the APK is safe.",
                    "INFO", BLUE);
        } else {
            StringBuilder indicators = new StringBuilder();
            int displayedIndicators = Math.min(codeAnalysis.getIndicators().size(), 8);
            for (int i = 0; i < displayedIndicators; i++) {
                if (i > 0) indicators.append(", ");
                indicators.append(codeAnalysis.getIndicators().get(i));
            }
            if (codeAnalysis.getIndicators().size() > displayedIndicators) {
                indicators.append(" and ")
                        .append(codeAnalysis.getIndicators().size() - displayedIndicators)
                        .append(" more");
            }
            addFinding("DEX API INDICATORS",
                    indicators + "\nThese APIs have legitimate uses. Their presence is a code-review signal, not proof of malicious behavior.",
                    "REVIEW", AMBER);
        }

        if (report.getRequestedPermissions().isEmpty()) {
            addFinding("REQUESTED PERMISSIONS",
                    "No requested permissions were returned by Android's package parser.",
                    "INFO", MUTED);
        } else {
            int displayed = Math.min(report.getRequestedPermissions().size(), 12);
            StringBuilder permissions = new StringBuilder();
            for (int i = 0; i < displayed; i++) {
                if (i > 0) permissions.append(", ");
                permissions.append(report.getRequestedPermissions().get(i));
            }
            if (report.getRequestedPermissions().size() > displayed) {
                permissions.append(" and ")
                        .append(report.getRequestedPermissions().size() - displayed)
                        .append(" more");
            }
            addFinding("REQUESTED PERMISSIONS",
                    report.getRequestedPermissions().size() + " permissions declared: "
                            + permissions,
                    "INFO", MUTED);
        }

        if (report.getReviewPermissionLabels().isEmpty()) {
            addFinding("PERMISSION REVIEW",
                    "No selected sensitive permissions were found in the APK manifest. "
                            + "This does not prove that the APK is safe.",
                    "INFO", GREEN);
        } else {
            int color = report.getReviewScore() >= 40 ? RED
                    : report.getReviewScore() >= 20 ? AMBER : BLUE;
            addFinding("PERMISSIONS TO REVIEW",
                    report.getReviewLevel() + " (" + report.getReviewScore() + "/100)"
                            + "\nRequested sensitive permissions: "
                            + String.join(", ", report.getReviewPermissionLabels())
                            + "\nThis is a review-priority heuristic, not a malware probability.",
                    "REVIEW", color);
        }

        addFinding("ANALYSIS LIMIT",
                "This is static metadata and permission analysis. It does not inspect runtime behavior, "
                        + "DEX logic, native code behavior, network traffic, or prove that a file is benign.",
                "INFO", MUTED);
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024L) return bytes + " B";
        if (bytes < 1024L * 1024L) return String.format(java.util.Locale.ROOT, "%.1f KB", bytes / 1024.0);
        return String.format(java.util.Locale.ROOT, "%.1f MB", bytes / (1024.0 * 1024.0));
    }

    private void completeApkAnalysis(boolean succeeded) {
        signalsValue.setText(String.valueOf(results.getChildCount()));
        reviewValue.setText(String.valueOf(reviewFlags));
        scanStatus.setText(succeeded ? "APK REVIEW COMPLETE" : "APK ANALYSIS INCOMPLETE");
        scanStatus.setTextColor(succeeded ? GREEN : AMBER);
        scanDetail.setText(succeeded
                ? "Local static analysis finished. The selected APK was not installed or uploaded."
                : "No safety verdict was produced. The selected APK was not installed or uploaded.");
        scanButton.setText("RUN SECURITY SCAN");
        scanButton.setEnabled(true);
        scanButton.setAlpha(1f);
        apkButton.setText("ANALYZE ANOTHER APK");
        apkButton.setEnabled(true);
        apkButton.setAlpha(1f);
        historyButton.setEnabled(true);
        clearHistoryButton.setEnabled(true);
        apkAnalysisInProgress = false;
        processPendingSharedIntent();
    }

    private void addFinding(String title, String detail, String tag, int color) {
        if ("HIGH".equals(tag) || "REVIEW".equals(tag) || "CHECK APP".equals(tag)
                || "MODERATE".equals(tag) || "ELEVATED".equals(tag) || "LOW REVIEW".equals(tag)) {
            reviewFlags++;
        }

        LinearLayout item = new LinearLayout(this);
        item.setOrientation(LinearLayout.VERTICAL);
        item.setPadding(dp(13), dp(12), dp(13), dp(12));
        item.setBackground(cardBackground());

        LinearLayout heading = new LinearLayout(this);
        heading.setOrientation(LinearLayout.HORIZONTAL);
        heading.setGravity(Gravity.CENTER_VERTICAL);

        if (title.startsWith("SIKIDA INTELLIGENCE")) {
            ImageView intelligenceIcon = new ImageView(this);
            intelligenceIcon.setImageResource(com.sikida.security.R.drawable.sikida_ic_brain);
            intelligenceIcon.setContentDescription("Offline expert system icon");
            LinearLayout.LayoutParams iconParams = new LinearLayout.LayoutParams(dp(21), dp(21));
            iconParams.rightMargin = dp(8);
            heading.addView(intelligenceIcon, iconParams);
        } else {
            TextView dot = text("●", 10, color, true);
            dot.setPadding(0, 0, dp(8), 0);
            heading.addView(dot);
        }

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
        layout.setPadding(dp(14), dp(14), dp(14), dp(14));
        layout.setBackground(cardBackground());
        return layout;
    }

    private GradientDrawable cardBackground() {
        GradientDrawable d = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.rgb(20, 30, 34), Color.rgb(11, 18, 23)});
        d.setCornerRadius(dp(16));
        d.setStroke(dp(1), Color.rgb(37, 52, 51));
        return d;
    }

    private GradientDrawable heroBackground() {
        GradientDrawable d = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{
                        Color.rgb(26, 43, 27),
                        Color.rgb(15, 29, 27),
                        Color.rgb(11, 21, 27)
                });
        d.setCornerRadius(dp(22));
        d.setStroke(dp(1), Color.rgb(67, 96, 49));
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
        b.setTextSize(11);
        b.setLetterSpacing(0.06f);
        b.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        b.setTextColor(BG);
        b.setMinHeight(dp(52));
        b.setPadding(dp(15), 0, dp(15), 0);

        GradientDrawable fill = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{Color.rgb(184, 255, 90), Color.rgb(162, 242, 104)});
        fill.setCornerRadius(dp(13));
        fill.setStroke(dp(1), Color.rgb(211, 255, 159));

        b.setBackground(new RippleDrawable(
                ColorStateList.valueOf(Color.argb(48, 7, 11, 16)),
                fill,
                rounded(Color.WHITE, 13)));
        b.setElevation(dp(2));
        return b;
    }

    private Button secondaryButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(9);
        b.setLetterSpacing(0.04f);
        b.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        b.setTextColor(TEXT);
        b.setMinHeight(dp(48));
        b.setPadding(dp(13), 0, dp(13), 0);

        GradientDrawable normal = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.rgb(22, 33, 37), Color.rgb(12, 20, 25)});
        normal.setCornerRadius(dp(12));
        normal.setStroke(dp(1), Color.rgb(43, 60, 57));

        b.setBackground(new RippleDrawable(
                ColorStateList.valueOf(Color.argb(30, 184, 255, 90)),
                normal,
                rounded(Color.rgb(29, 44, 34), 12)));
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
        private final Path sweepPath = new Path();
        private final Path shieldPath = new Path();
        private final Path monogramPath = new Path();
        private ValueAnimator rotationAnimator;
        private float rotation;

        RadarView(Activity activity) {
            super(activity);
            setContentDescription("SIKIDA animated local security radar");
            setLayerType(View.LAYER_TYPE_HARDWARE, null);
        }

        @Override
        protected void onAttachedToWindow() {
            super.onAttachedToWindow();
            if (Build.VERSION.SDK_INT >= 26 && !ValueAnimator.areAnimatorsEnabled()) return;

            rotationAnimator = ValueAnimator.ofFloat(0f, 360f);
            rotationAnimator.setDuration(16000);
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

            paint.setStyle(Paint.Style.FILL);
            paint.setShader(new android.graphics.RadialGradient(
                    cx, cy, radius * 1.15f,
                    new int[]{
                            Color.argb(34, 184, 255, 90),
                            Color.argb(16, 88, 215, 232),
                            Color.TRANSPARENT
                    },
                    new float[]{0f, 0.58f, 1f},
                    android.graphics.Shader.TileMode.CLAMP));
            canvas.drawCircle(cx, cy, radius * 1.15f, paint);
            paint.setShader(null);

            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeCap(Paint.Cap.BUTT);
            paint.setStrokeWidth(dp(0.8f));
            paint.setColor(Color.argb(44, 88, 215, 232));
            canvas.drawCircle(cx, cy, radius, paint);
            canvas.drawCircle(cx, cy, radius * 0.82f, paint);
            canvas.drawCircle(cx, cy, radius * 0.58f, paint);
            canvas.drawCircle(cx, cy, radius * 0.35f, paint);

            paint.setStrokeWidth(dp(0.65f));
            paint.setColor(Color.argb(38, 184, 255, 90));
            canvas.drawLine(cx - radius, cy, cx + radius, cy, paint);
            canvas.drawLine(cx, cy - radius, cx, cy + radius, paint);

            canvas.save();
            for (int i = 0; i < 72; i++) {
                canvas.rotate(5f, cx, cy);
                boolean major = i % 6 == 0;
                paint.setStrokeWidth(dp(major ? 1.1f : 0.55f));
                paint.setColor(Color.argb(major ? 150 : 62, 184, 255, 90));
                float inner = radius * (major ? 0.89f : 0.94f);
                canvas.drawLine(cx, cy - inner, cx, cy - radius * 0.985f, paint);
            }
            canvas.restore();

            canvas.save();
            canvas.rotate(rotation, cx, cy);
            sweepPath.reset();
            sweepPath.moveTo(cx, cy);
            sweepPath.arcTo(
                    cx - radius * 0.94f,
                    cy - radius * 0.94f,
                    cx + radius * 0.94f,
                    cy + radius * 0.94f,
                    -12f,
                    56f,
                    false);
            sweepPath.close();

            paint.setStyle(Paint.Style.FILL);
            paint.setShader(new android.graphics.SweepGradient(
                    cx, cy,
                    new int[]{
                            Color.TRANSPARENT,
                            Color.argb(4, 184, 255, 90),
                            Color.argb(35, 184, 255, 90),
                            Color.TRANSPARENT
                    },
                    new float[]{0f, 0.18f, 0.86f, 1f}));
            canvas.drawPath(sweepPath, paint);
            paint.setShader(null);

            bounds.set(
                    cx - radius * 0.94f, cy - radius * 0.94f,
                    cx + radius * 0.94f, cy + radius * 0.94f);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(dp(4));
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setColor(Color.argb(196, 184, 255, 90));
            canvas.drawArc(bounds, -12f, 56f, false, paint);

            paint.setStrokeWidth(dp(1.2f));
            paint.setColor(Color.argb(220, 88, 215, 232));
            canvas.drawLine(cx, cy, cx + radius * 0.78f, cy - radius * 0.37f, paint);
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(Color.rgb(184, 255, 90));
            canvas.drawCircle(cx + radius * 0.78f, cy - radius * 0.37f, dp(2.6f), paint);
            canvas.restore();

            paint.setStyle(Paint.Style.FILL);
            paint.setColor(Color.argb(224, 11, 20, 23));
            canvas.drawCircle(cx, cy, radius * 0.31f, paint);

            shieldPath.reset();
            shieldPath.moveTo(cx, cy - radius * 0.34f);
            shieldPath.lineTo(cx + radius * 0.25f, cy - radius * 0.23f);
            shieldPath.lineTo(cx + radius * 0.22f, cy + radius * 0.08f);
            shieldPath.quadTo(
                    cx + radius * 0.17f, cy + radius * 0.29f,
                    cx, cy + radius * 0.35f);
            shieldPath.quadTo(
                    cx - radius * 0.17f, cy + radius * 0.29f,
                    cx - radius * 0.22f, cy + radius * 0.08f);
            shieldPath.lineTo(cx - radius * 0.25f, cy - radius * 0.23f);
            shieldPath.close();

            paint.setStyle(Paint.Style.FILL);
            paint.setColor(Color.argb(34, 184, 255, 90));
            canvas.drawPath(shieldPath, paint);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(dp(1.3f));
            paint.setStrokeJoin(Paint.Join.ROUND);
            paint.setColor(Color.argb(238, 184, 255, 90));
            canvas.drawPath(shieldPath, paint);

            monogramPath.reset();
            monogramPath.moveTo(cx + radius * 0.13f, cy - radius * 0.13f);
            monogramPath.lineTo(cx - radius * 0.09f, cy - radius * 0.13f);
            monogramPath.lineTo(cx - radius * 0.16f, cy - radius * 0.025f);
            monogramPath.lineTo(cx + radius * 0.08f, cy + radius * 0.02f);
            monogramPath.lineTo(cx + radius * 0.13f, cy + radius * 0.105f);
            monogramPath.lineTo(cx - radius * 0.11f, cy + radius * 0.15f);
            paint.setStrokeWidth(dp(2.25f));
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setColor(Color.rgb(88, 215, 232));
            canvas.drawPath(monogramPath, paint);

            paint.setStyle(Paint.Style.FILL);
            paint.setColor(Color.argb(175, 184, 255, 90));
            canvas.drawCircle(cx - radius * 0.82f, cy - radius * 0.45f, dp(1.9f), paint);
            canvas.drawCircle(cx + radius * 0.84f, cy + radius * 0.42f, dp(1.6f), paint);
        }

        private float dp(float value) {
            return value * getResources().getDisplayMetrics().density;
        }
    }
}
