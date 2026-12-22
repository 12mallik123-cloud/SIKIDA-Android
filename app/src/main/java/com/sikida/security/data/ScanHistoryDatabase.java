package com.sikida.security.data;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import com.sikida.security.model.ScanHistoryEntry;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Private on-device history store. It keeps summaries and APK hashes only;
 * it never stores APK bytes or the full installed-app inventory.
 */
public final class ScanHistoryDatabase extends SQLiteOpenHelper {
    private static final String DATABASE_NAME = "sikida_history.db";
    private static final int DATABASE_VERSION = 1;
    private static final String TABLE = "scan_history";
    private static final int MAX_RECORDS = 100;

    public ScanHistoryDatabase(Context context) {
        super(context.getApplicationContext(), DATABASE_NAME, null, DATABASE_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE " + TABLE + " ("
                + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                + "created_at INTEGER NOT NULL, "
                + "scan_type TEXT NOT NULL, "
                + "title TEXT NOT NULL, "
                + "details TEXT NOT NULL, "
                + "review_score INTEGER NOT NULL DEFAULT 0, "
                + "review_level TEXT NOT NULL, "
                + "sha256 TEXT"
                + ")");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        // Future schema upgrades must preserve existing local history.
    }

    public long record(String scanType, String title, String details,
                       int reviewScore, String reviewLevel, String sha256) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put("created_at", System.currentTimeMillis());
        values.put("scan_type", scanType);
        values.put("title", title);
        values.put("details", details);
        values.put("review_score", reviewScore);
        values.put("review_level", reviewLevel);
        if (sha256 == null || sha256.trim().isEmpty()) {
            values.putNull("sha256");
        } else {
            values.put("sha256", sha256);
        }

        long id = db.insertOrThrow(TABLE, null, values);
        db.execSQL("DELETE FROM " + TABLE
                + " WHERE id NOT IN (SELECT id FROM " + TABLE
                + " ORDER BY created_at DESC LIMIT " + MAX_RECORDS + ")");
        return id;
    }

    public List<ScanHistoryEntry> getRecent(int limit) {
        int safeLimit = Math.max(1, Math.min(limit, MAX_RECORDS));
        List<ScanHistoryEntry> entries = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();

        try (Cursor cursor = db.query(
                TABLE,
                new String[]{"id", "created_at", "scan_type", "title",
                        "details", "review_score", "review_level", "sha256"},
                null, null, null, null,
                "created_at DESC, id DESC",
                String.valueOf(safeLimit))) {
            while (cursor.moveToNext()) {
                entries.add(new ScanHistoryEntry(
                        cursor.getLong(0),
                        cursor.getLong(1),
                        cursor.getString(2),
                        cursor.getString(3),
                        cursor.getString(4),
                        cursor.getInt(5),
                        cursor.getString(6),
                        cursor.isNull(7) ? null : cursor.getString(7)));
            }
        }
        return Collections.unmodifiableList(entries);
    }

    public void clearAll() {
        getWritableDatabase().delete(TABLE, null, null);
    }
}
