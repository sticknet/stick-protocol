/*
 *  Copyright © 2018-2026 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.database;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.stiiick.stickprotocol.util.Base64;

import net.sqlcipher.database.SQLiteDatabase;

import org.whispersystems.libsignal.groups.SenderKeyName;
import org.whispersystems.libsignal.groups.state.SenderKeyRecord;

import java.io.IOException;

/**
 * Sender-key records, keyed by the full {@link SenderKeyName} ({@code stickId::sender::deviceId}).
 *
 * Until schema version 2 the key was {@code SenderKeyName.hashCode()}, a 32-bit value under which two different
 * sessions could collide and overwrite each other. The version-1 rows cannot be re-keyed in bulk, because the hash
 * cannot be inverted, so they stay in {@link #LEGACY_TABLE_NAME} and are resolved by hash the first time each is
 * asked for, at which point the row moves to this table under its name. Writes always go to this table.
 */
public class SenderKeyDatabase extends Database {

    public static final String TABLE_NAME        = "sender_keys";
    public static final String LEGACY_TABLE_NAME = "sender_keys_v1";

    private static final String ID            = "_id";
    public  static final String NAME          = "name";
    public  static final String KEY           = "key";
    private static final String LEGACY_KEY_ID = "key_id";

    public static final String CREATE_TABLE = "CREATE TABLE " + TABLE_NAME +
            " (" + ID + " INTEGER PRIMARY KEY, " +
            NAME + " TEXT UNIQUE NOT NULL, " +
            KEY + " TEXT NOT NULL);";

    public static final String DROP_TABLE = "DROP TABLE " + TABLE_NAME + ";";

    private volatile Boolean legacyTablePresent;

    SenderKeyDatabase(Context context, SQLCipherOpenHelper databaseHelper) {
        super(context, databaseHelper);
    }

    public @Nullable SenderKeyRecord getSenderKey(@NonNull SenderKeyName senderKeyName) {
        SQLiteDatabase database = databaseHelper.fetchWritableDatabase();
        SenderKeyRecord record = query(database, TABLE_NAME, NAME + " = ?", senderKeyName.serialize());
        if (record != null) {
            return record;
        }
        if (hasLegacyTable(database)) {
            String hash = String.valueOf(senderKeyName.hashCode());
            record = query(database, LEGACY_TABLE_NAME, LEGACY_KEY_ID + " = ?", hash);
            if (record != null) {
                // Move the row under its full name. Two names sharing a hash shared this row already; the second
                // of them starts a fresh session, which is what happens today when the hash collides.
                insertSenderKey(senderKeyName, record);
                database.delete(LEGACY_TABLE_NAME, LEGACY_KEY_ID + " = ?", new String[]{hash});
                return record;
            }
            dropLegacyTableIfEmpty(database);
        }
        return null;
    }

    public void insertSenderKey(@NonNull SenderKeyName senderKeyName, @NonNull SenderKeyRecord record) {
        SQLiteDatabase database = databaseHelper.fetchWritableDatabase();
        ContentValues contentValues = new ContentValues();
        contentValues.put(NAME, senderKeyName.serialize());
        contentValues.put(KEY, Base64.encodeBytes(record.serialize()));
        database.replace(TABLE_NAME, null, contentValues);
    }

    /** Called after the tables were dropped and recreated (logout), so the cached answer is not reused. */
    void legacyTableMayHaveChanged() {
        legacyTablePresent = null;
    }

    private static @Nullable SenderKeyRecord query(SQLiteDatabase database, String table, String selection, String argument) {
        try (Cursor cursor = database.query(table, new String[]{KEY}, selection, new String[]{argument}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                return new SenderKeyRecord(Base64.decode(cursor.getString(0)));
            }
        } catch (IOException e) {
            return null;
        }
        return null;
    }

    private boolean hasLegacyTable(SQLiteDatabase database) {
        Boolean present = legacyTablePresent;
        if (present == null) {
            try (Cursor cursor = database.rawQuery("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                                                   new String[]{LEGACY_TABLE_NAME})) {
                present = cursor != null && cursor.moveToFirst();
            }
            legacyTablePresent = present;
        }
        return present;
    }

    /** Once every legacy row has been resolved there is nothing left to look up; stop paying for the extra query. */
    private void dropLegacyTableIfEmpty(SQLiteDatabase database) {
        try (Cursor cursor = database.rawQuery("SELECT count(*) FROM " + LEGACY_TABLE_NAME, null)) {
            if (cursor != null && cursor.moveToFirst() && cursor.getInt(0) == 0) {
                database.execSQL("DROP TABLE IF EXISTS " + LEGACY_TABLE_NAME + ";");
                legacyTablePresent = false;
            }
        }
    }
}
