package com.sikida.security.ui;

import android.app.Activity;
import android.app.AlertDialog;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.content.Intent;
import android.net.Uri;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import com.sikida.security.model.InstalledAppEntry;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** Searchable installed-app library with real launcher icons and safe app actions. */
public final class AppCatalogDialog {
    private static final int BG = Color.rgb(6, 11, 21);
    private static final int SURFACE = Color.rgb(13, 24, 39);
    private static final int TEXT = Color.rgb(239, 247, 255);
    private static final int MUTED = Color.rgb(144, 164, 185);
    private static final int CYAN = Color.rgb(69, 230, 242);
    private static final int AMBER = Color.rgb(255, 190, 92);
    private static final int RED = Color.rgb(255, 105, 125);

    private AppCatalogDialog() { }

    public static void show(Activity activity, List<InstalledAppEntry> apps) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;

        LinearLayout content = new LinearLayout(activity);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(activity, 18), dp(activity, 18),
                dp(activity, 18), dp(activity, 8));
        content.setBackgroundColor(BG);

        TextView title = text(activity, "APP LIBRARY", 12, CYAN, true);
        title.setLetterSpacing(0.12f);
        content.addView(title, bottom(activity, 4));

        TextView subtitle = text(activity,
                "Visible apps on this device · icons and permission signals stay local",
                11, MUTED, false);
        content.addView(subtitle, bottom(activity, 14));

        EditText search = new EditText(activity);
        search.setSingleLine(true);
        search.setTextSize(14);
        search.setTextColor(TEXT);
        search.setHintTextColor(MUTED);
        search.setHint("Search app name or package");
        search.setPadding(dp(activity, 13), 0, dp(activity, 13), 0);
        search.setBackground(background(activity, SURFACE, 13, Color.rgb(35, 63, 83)));
        content.addView(search, new LinearLayout.LayoutParams(-1, dp(activity, 48)));

        LinearLayout filters = new LinearLayout(activity);
        filters.setOrientation(LinearLayout.HORIZONTAL);
        filters.setGravity(Gravity.CENTER_VERTICAL);
        filters.setPadding(0, dp(activity, 10), 0, dp(activity, 10));
        content.addView(filters);

        ListView list = new ListView(activity);
        list.setDividerHeight(dp(activity, 1));
        list.setDivider(new android.graphics.drawable.ColorDrawable(Color.rgb(26, 43, 60)));
        list.setCacheColorHint(Color.TRANSPARENT);
        list.setBackground(background(activity, SURFACE, 14, Color.rgb(25, 47, 66)));

        AppAdapter adapter = new AppAdapter(activity, apps);
        list.setAdapter(adapter);
        LinearLayout.LayoutParams listParams = new LinearLayout.LayoutParams(
                -1, dp(activity, 430));
        content.addView(list, listParams);

        TextView footer = text(activity,
                "Tap an app to open it or view its Android app settings. Review priority is not a malware verdict.",
                10, MUTED, false);
        footer.setPadding(dp(activity, 2), dp(activity, 12), dp(activity, 2), 0);
        content.addView(footer);

        Button all = filterButton(activity, "ALL");
        Button user = filterButton(activity, "USER");
        Button review = filterButton(activity, "REVIEW");
        addFilter(filters, all);
        addFilter(filters, user);
        addFilter(filters, review);
        all.setOnClickListener(v -> adapter.setMode(0));
        user.setOnClickListener(v -> adapter.setMode(1));
        review.setOnClickListener(v -> adapter.setMode(2));
        search.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                adapter.setQuery(s == null ? "" : s.toString());
            }
            @Override public void afterTextChanged(android.text.Editable s) { }
        });

        AlertDialog dialog = new AlertDialog.Builder(activity)
                .setView(content)
                .setNegativeButton("CLOSE", null)
                .create();

        list.setOnItemClickListener((parent, view, position, id) -> {
            InstalledAppEntry app = adapter.getItem(position);
            showAppDetails(activity, app);
        });

        dialog.show();
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
            dialog.getWindow().setLayout(
                    activity.getResources().getDisplayMetrics().widthPixels - dp(activity, 28),
                    -2);
        }
    }

    private static void showAppDetails(Activity activity, InstalledAppEntry app) {
        StringBuilder message = new StringBuilder();
        message.append("Package: ").append(app.getPackageName())
                .append("\nType: ").append(app.isSystemApp() ? "System app" : "Installed app")
                .append("\nReview priority: ").append(app.getReviewLevel())
                .append(" (").append(app.getReviewScore()).append("/100)");
        if (app.getGrantedPermissionLabels().isEmpty()) {
            message.append("\nSelected sensitive grants: none observed");
        } else {
            message.append("\nSelected sensitive grants: ")
                    .append(android.text.TextUtils.join(", ", app.getGrantedPermissionLabels()));
        }
        message.append("\n\nThis is a local permission review, not malware detection.");

        Intent launchIntent = activity.getPackageManager()
                .getLaunchIntentForPackage(app.getPackageName());
        AlertDialog.Builder builder = new AlertDialog.Builder(activity)
                .setTitle(app.getAppName())
                .setIcon(app.getIcon())
                .setMessage(message.toString())
                .setNegativeButton("CLOSE", null)
                .setNeutralButton("APP SETTINGS", (dialog, which) -> {
                    try {
                        Intent settings = new Intent(
                                android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.parse("package:" + app.getPackageName()));
                        activity.startActivity(settings);
                    } catch (RuntimeException ignored) {
                        // The package details screen may not be available on some devices.
                    }
                });

        if (launchIntent != null) {
            builder.setPositiveButton("OPEN APP", (dialog, which) -> {
                try {
                    activity.startActivity(launchIntent);
                } catch (RuntimeException ignored) {
                    // The package may have been removed or disabled since the catalog loaded.
                }
            });
        }
        builder.show();
    }

    private static void addFilter(LinearLayout parent, Button button) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, -2, 1f);
        params.rightMargin = 6;
        parent.addView(button, params);
    }

    private static Button filterButton(Activity activity, String label) {
        Button button = new Button(activity);
        button.setText(label);
        button.setAllCaps(false);
        button.setTextSize(10);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        button.setTextColor(CYAN);
        button.setMinHeight(dp(activity, 38));
        button.setPadding(4, 0, 4, 0);
        button.setBackground(background(activity, Color.rgb(10, 25, 40),
                11, Color.rgb(38, 85, 110)));
        return button;
    }

    private static final class AppAdapter extends BaseAdapter {
        private final Activity activity;
        private final List<InstalledAppEntry> all;
        private final List<InstalledAppEntry> filtered = new ArrayList<>();
        private String query = "";
        private int mode;

        AppAdapter(Activity activity, List<InstalledAppEntry> apps) {
            this.activity = activity;
            this.all = new ArrayList<>(apps == null
                    ? Collections.emptyList() : apps);
            applyFilter();
        }

        void setQuery(String value) {
            query = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
            applyFilter();
        }

        void setMode(int value) {
            mode = value;
            applyFilter();
        }

        private void applyFilter() {
            filtered.clear();
            for (InstalledAppEntry app : all) {
                if (mode == 1 && app.isSystemApp()) continue;
                if (mode == 2 && !app.needsReview()) continue;
                if (!query.isEmpty()
                        && !app.getAppName().toLowerCase(Locale.ROOT).contains(query)
                        && !app.getPackageName().toLowerCase(Locale.ROOT).contains(query)) {
                    continue;
                }
                filtered.add(app);
            }
            notifyDataSetChanged();
        }

        @Override public int getCount() { return filtered.size(); }
        @Override public InstalledAppEntry getItem(int position) { return filtered.get(position); }
        @Override public long getItemId(int position) { return position; }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            RowHolder holder;
            LinearLayout row;
            if (convertView instanceof LinearLayout && convertView.getTag() instanceof RowHolder) {
                row = (LinearLayout) convertView;
                holder = (RowHolder) row.getTag();
            } else {
                row = new LinearLayout(activity);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(dp(activity, 11), dp(activity, 10),
                        dp(activity, 11), dp(activity, 10));

                ImageView icon = new ImageView(activity);
                icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
                LinearLayout.LayoutParams iconParams = new LinearLayout.LayoutParams(
                        dp(activity, 46), dp(activity, 46));
                iconParams.rightMargin = dp(activity, 11);
                row.addView(icon, iconParams);

                LinearLayout copy = new LinearLayout(activity);
                copy.setOrientation(LinearLayout.VERTICAL);
                row.addView(copy, new LinearLayout.LayoutParams(0, -2, 1f));

                TextView name = text(activity, "", 13, TEXT, true);
                TextView pkg = text(activity, "", 9, MUTED, false);
                TextView status = text(activity, "", 9, CYAN, true);
                status.setPadding(0, dp(activity, 4), 0, 0);
                copy.addView(name, bottom(activity, 3));
                copy.addView(pkg, bottom(activity, 2));
                copy.addView(status);

                TextView chevron = text(activity, "›", 24, MUTED, false);
                row.addView(chevron);

                holder = new RowHolder(icon, name, pkg, status);
                row.setTag(holder);
            }

            InstalledAppEntry item = getItem(position);
            holder.icon.setImageDrawable(item.getIcon());
            holder.icon.setContentDescription(item.getAppName() + " icon");
            holder.name.setText(item.getAppName());
            holder.packageName.setText(item.getPackageName());
            String kind = item.isSystemApp() ? "SYSTEM" : "INSTALLED";
            if (item.getReviewScore() >= 40) {
                holder.status.setText(kind + "  •  ELEVATED REVIEW");
                holder.status.setTextColor(RED);
            } else if (item.getReviewScore() >= 20) {
                holder.status.setText(kind + "  •  PERMISSIONS TO REVIEW");
                holder.status.setTextColor(AMBER);
            } else if (!item.getGrantedPermissionLabels().isEmpty()) {
                holder.status.setText(kind + "  •  LOW REVIEW PRIORITY");
                holder.status.setTextColor(CYAN);
            } else {
                holder.status.setText(kind + "  •  NO SELECTED SIGNAL");
                holder.status.setTextColor(MUTED);
            }
            return row;
        }
    }

    private static final class RowHolder {
        final ImageView icon;
        final TextView name;
        final TextView packageName;
        final TextView status;
        RowHolder(ImageView icon, TextView name, TextView packageName, TextView status) {
            this.icon = icon;
            this.name = name;
            this.packageName = packageName;
            this.status = status;
        }
    }

    private static TextView text(Activity activity, String value, int size,
                                 int color, boolean bold) {
        TextView view = new TextView(activity);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setIncludeFontPadding(false);
        view.setTypeface(Typeface.create("sans-serif",
                bold ? Typeface.BOLD : Typeface.NORMAL));
        return view;
    }

    private static GradientDrawable background(Activity activity, int color,
                                               int radiusDp, int strokeColor) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(activity, radiusDp));
        drawable.setStroke(dp(activity, 1), strokeColor);
        return drawable;
    }

    private static LinearLayout.LayoutParams bottom(Activity activity, int margin) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.bottomMargin = dp(activity, margin);
        return params;
    }

    private static int dp(Activity activity, int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
