package com.sikida.security.engine;

import android.content.pm.PackageInfo;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Finds selected sensitive permissions that an installed app has actually
 * been granted. A match is a reason to review app behavior, not proof of malware.
 */
public final class PermissionAnalyzer {
    private static final Set<String> REVIEW_PERMISSIONS;

    static {
        Set<String> permissions = new LinkedHashSet<>();
        permissions.add("android.permission.READ_SMS");
        permissions.add("android.permission.RECEIVE_SMS");
        permissions.add("android.permission.SEND_SMS");
        permissions.add("android.permission.READ_CALL_LOG");
        permissions.add("android.permission.WRITE_CALL_LOG");
        permissions.add("android.permission.READ_CONTACTS");
        permissions.add("android.permission.WRITE_CONTACTS");
        permissions.add("android.permission.CAMERA");
        permissions.add("android.permission.RECORD_AUDIO");
        permissions.add("android.permission.ACCESS_FINE_LOCATION");
        permissions.add("android.permission.ACCESS_COARSE_LOCATION");
        permissions.add("android.permission.ACCESS_BACKGROUND_LOCATION");
        REVIEW_PERMISSIONS = Collections.unmodifiableSet(permissions);
    }

    public List<String> findGrantedReviewPermissions(PackageInfo packageInfo) {
        if (packageInfo == null || packageInfo.requestedPermissions == null) {
            return Collections.emptyList();
        }

        String[] requested = packageInfo.requestedPermissions;
        int[] flags = packageInfo.requestedPermissionsFlags;
        List<String> granted = new ArrayList<>();

        for (int i = 0; i < requested.length; i++) {
            boolean isGranted = flags != null
                    && i < flags.length
                    && (flags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;

            if (isGranted && REVIEW_PERMISSIONS.contains(requested[i])) {
                granted.add(requested[i]);
            }
        }

        return Collections.unmodifiableList(granted);
    }

    /** Returns selected sensitive permissions declared by an APK, whether or not granted. */
    public List<String> findRequestedReviewPermissions(PackageInfo packageInfo) {
        if (packageInfo == null || packageInfo.requestedPermissions == null) {
            return Collections.emptyList();
        }

        List<String> requested = new ArrayList<>();
        for (String permission : packageInfo.requestedPermissions) {
            if (permission != null && REVIEW_PERMISSIONS.contains(permission)) {
                requested.add(permission);
            }
        }
        return Collections.unmodifiableList(requested);
    }

    public List<String> toDisplayLabels(List<String> permissions) {
        if (permissions == null || permissions.isEmpty()) {
            return Collections.emptyList();
        }

        List<String> labels = new ArrayList<>();
        for (String permission : permissions) {
            labels.add(toDisplayLabel(permission));
        }
        return Collections.unmodifiableList(labels);
    }

    private String toDisplayLabel(String permission) {
        switch (permission) {
            case "android.permission.READ_SMS": return "Read SMS";
            case "android.permission.RECEIVE_SMS": return "Receive SMS";
            case "android.permission.SEND_SMS": return "Send SMS";
            case "android.permission.READ_CALL_LOG": return "Read call log";
            case "android.permission.WRITE_CALL_LOG": return "Write call log";
            case "android.permission.READ_CONTACTS": return "Read contacts";
            case "android.permission.WRITE_CONTACTS": return "Write contacts";
            case "android.permission.CAMERA": return "Camera";
            case "android.permission.RECORD_AUDIO": return "Microphone";
            case "android.permission.ACCESS_FINE_LOCATION": return "Precise location";
            case "android.permission.ACCESS_COARSE_LOCATION": return "Approximate location";
            case "android.permission.ACCESS_BACKGROUND_LOCATION": return "Background location";
            default: return permission;
        }
    }
}
