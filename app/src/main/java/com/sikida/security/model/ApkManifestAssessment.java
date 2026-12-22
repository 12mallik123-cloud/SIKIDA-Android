package com.sikida.security.model;

/** Static manifest exposure and application-flag summary for one APK. */
public final class ApkManifestAssessment {
    private final int exportedComponentCount;
    private final int exportedWithoutPermissionCount;
    private final boolean debuggable;
    private final boolean testOnly;
    private final boolean allowsCleartextTraffic;
    private final boolean allowsBackup;

    public ApkManifestAssessment(
            int exportedComponentCount,
            int exportedWithoutPermissionCount,
            boolean debuggable,
            boolean testOnly,
            boolean allowsCleartextTraffic,
            boolean allowsBackup) {
        this.exportedComponentCount = exportedComponentCount;
        this.exportedWithoutPermissionCount = exportedWithoutPermissionCount;
        this.debuggable = debuggable;
        this.testOnly = testOnly;
        this.allowsCleartextTraffic = allowsCleartextTraffic;
        this.allowsBackup = allowsBackup;
    }

    public int getExportedComponentCount() { return exportedComponentCount; }
    public int getExportedWithoutPermissionCount() { return exportedWithoutPermissionCount; }
    public boolean isDebuggable() { return debuggable; }
    public boolean isTestOnly() { return testOnly; }
    public boolean allowsCleartextTraffic() { return allowsCleartextTraffic; }
    public boolean allowsBackup() { return allowsBackup; }
}
