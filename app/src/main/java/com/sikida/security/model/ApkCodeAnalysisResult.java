package com.sikida.security.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Bounded structural and DEX string-indicator report for one APK. */
public final class ApkCodeAnalysisResult {
    private final int dexFileCount;
    private final int scannedDexFileCount;
    private final int nativeLibraryCount;
    private final int embeddedArchiveCount;
    private final long dexBytesScanned;
    private final boolean scanComplete;
    private final List<String> indicators;

    public ApkCodeAnalysisResult(int dexFileCount,
                                 int scannedDexFileCount,
                                 int nativeLibraryCount,
                                 int embeddedArchiveCount,
                                 long dexBytesScanned,
                                 boolean scanComplete,
                                 List<String> indicators) {
        this.dexFileCount = dexFileCount;
        this.scannedDexFileCount = scannedDexFileCount;
        this.nativeLibraryCount = nativeLibraryCount;
        this.embeddedArchiveCount = embeddedArchiveCount;
        this.dexBytesScanned = dexBytesScanned;
        this.scanComplete = scanComplete;
        this.indicators = Collections.unmodifiableList(new ArrayList<>(indicators));
    }

    public int getDexFileCount() { return dexFileCount; }
    public int getScannedDexFileCount() { return scannedDexFileCount; }
    public int getNativeLibraryCount() { return nativeLibraryCount; }
    public int getEmbeddedArchiveCount() { return embeddedArchiveCount; }
    public long getDexBytesScanned() { return dexBytesScanned; }
    public boolean isScanComplete() { return scanComplete; }
    public List<String> getIndicators() { return indicators; }
}
