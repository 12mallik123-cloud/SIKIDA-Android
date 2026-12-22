package com.sikida.security.model;

/** One privacy-minimized local scan-history record. */
public final class ScanHistoryEntry {
    private final long id;
    private final long createdAtMillis;
    private final String scanType;
    private final String title;
    private final String details;
    private final int reviewScore;
    private final String reviewLevel;
    private final String sha256;

    public ScanHistoryEntry(long id, long createdAtMillis, String scanType,
                            String title, String details, int reviewScore,
                            String reviewLevel, String sha256) {
        this.id = id;
        this.createdAtMillis = createdAtMillis;
        this.scanType = scanType;
        this.title = title;
        this.details = details;
        this.reviewScore = reviewScore;
        this.reviewLevel = reviewLevel;
        this.sha256 = sha256;
    }

    public long getId() { return id; }
    public long getCreatedAtMillis() { return createdAtMillis; }
    public String getScanType() { return scanType; }
    public String getTitle() { return title; }
    public String getDetails() { return details; }
    public int getReviewScore() { return reviewScore; }
    public String getReviewLevel() { return reviewLevel; }
    public String getSha256() { return sha256; }
}
