package com.sikida.security.engine;

import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;

import com.sikida.security.model.ApkManifestAssessment;

/**
 * Reviews manifest exposure metadata. Exported components are not inherently
 * vulnerable; they are entry points that may require additional review.
 */
public final class ApkManifestAnalyzer {

    public ApkManifestAssessment analyze(PackageInfo packageInfo) {
        if (packageInfo == null || packageInfo.applicationInfo == null) {
            return new ApkManifestAssessment(0, 0, false, false, false, false);
        }

        ApplicationInfo application = packageInfo.applicationInfo;
        ComponentCounts counts = new ComponentCounts();

        inspect(packageInfo.activities, application, counts);
        inspect(packageInfo.services, application, counts);
        inspect(packageInfo.receivers, application, counts);
        inspectProviders(packageInfo.providers, application, counts);

        int flags = application.flags;
        return new ApkManifestAssessment(
                counts.exported,
                counts.exportedWithoutPermission,
                (flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0,
                (flags & ApplicationInfo.FLAG_TEST_ONLY) != 0,
                (flags & ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0,
                (flags & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0);
    }

    private void inspect(ActivityInfo[] components,
                         ApplicationInfo application,
                         ComponentCounts counts) {
        if (components == null) return;
        for (ActivityInfo component : components) {
            if (component == null || !component.exported) continue;
            recordExportedComponent(component.permission, application, counts);
        }
    }

    private void inspect(ServiceInfo[] components,
                         ApplicationInfo application,
                         ComponentCounts counts) {
        if (components == null) return;
        for (ServiceInfo component : components) {
            if (component == null || !component.exported) continue;
            recordExportedComponent(component.permission, application, counts);
        }
    }

    private void recordExportedComponent(String componentPermission,
                                         ApplicationInfo application,
                                         ComponentCounts counts) {
        counts.exported++;
        if (!hasPermission(componentPermission)
                && !hasPermission(application.permission)) {
            counts.exportedWithoutPermission++;
        }
    }

    private void inspectProviders(ProviderInfo[] providers,
                                  ApplicationInfo application,
                                  ComponentCounts counts) {
        if (providers == null) return;
        for (ProviderInfo provider : providers) {
            if (provider == null || !provider.exported) continue;
            counts.exported++;

            boolean applicationProtected = hasPermission(application.permission);
            boolean readProtected = applicationProtected || hasPermission(provider.readPermission);
            boolean writeProtected = applicationProtected || hasPermission(provider.writePermission);
            if (!readProtected || !writeProtected) {
                counts.exportedWithoutPermission++;
            }
        }
    }

    private boolean hasPermission(String permission) {
        return permission != null && !permission.trim().isEmpty();
    }

    private static final class ComponentCounts {
        private int exported;
        private int exportedWithoutPermission;
    }
}
