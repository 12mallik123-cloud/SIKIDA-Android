package com.sikida.security.model;

/** Result of an optional CIRCL known-file hash lookup. */
public final class HashLookupResult {
    public static final String FOUND = "FOUND";
    public static final String NOT_FOUND = "NOT_FOUND";
    public static final String RATE_LIMITED = "RATE_LIMITED";
    public static final String UNAVAILABLE = "UNAVAILABLE";

    private final String status;
    private final String queriedSha256;
    private final String fileName;
    private final String source;
    private final String database;
    private final String fileSize;
    private final int trust;
    private final String message;

    public HashLookupResult(String status, String queriedSha256,
                            String fileName, String source, String database,
                            String fileSize, int trust, String message) {
        this.status = status;
        this.queriedSha256 = queriedSha256;
        this.fileName = fileName;
        this.source = source;
        this.database = database;
        this.fileSize = fileSize;
        this.trust = trust;
        this.message = message;
    }

    public String getStatus() { return status; }
    public String getQueriedSha256() { return queriedSha256; }
    public String getFileName() { return fileName; }
    public String getSource() { return source; }
    public String getDatabase() { return database; }
    public String getFileSize() { return fileSize; }
    public int getTrust() { return trust; }
    public String getMessage() { return message; }
}
