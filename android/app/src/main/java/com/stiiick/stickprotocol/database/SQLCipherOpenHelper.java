/*
 *  Copyright © 2018-2026 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.database;

import android.content.Context;

import androidx.annotation.NonNull;

import net.sqlcipher.database.SQLiteDatabase;
import net.sqlcipher.database.SQLiteOpenHelper;

/**
 * Opens the SQLCipher database that holds every key, session and sender key of the user, and migrates it between
 * schema versions.
 *
 * Version 1 was the original schema. Version 2 keys sender keys by their full name instead of a 32-bit hash and
 * stores stick ids as text. Migrations are additive and preserve every row; the only place that drops tables is
 * {@link #resetAllTables(SQLiteDatabase)}, which the integrator calls on logout.
 */
public class SQLCipherOpenHelper extends SQLiteOpenHelper {

    static final int    DATABASE_VERSION = 3;
    static final String DATABASE_NAME    = "stick_protocol.db";

    private final DatabaseSecret databaseSecret;

    public SQLCipherOpenHelper(@NonNull Context context, @NonNull DatabaseSecret databaseSecret) {
        this(context, databaseSecret, DATABASE_NAME);
    }

    SQLCipherOpenHelper(@NonNull Context context, @NonNull DatabaseSecret databaseSecret, @NonNull String name) {
        super(context.getApplicationContext(), name, null, DATABASE_VERSION);
        this.databaseSecret = databaseSecret;
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        createAllTables(db);
    }

    /**
     * Runs every migration between the stored version and {@link #DATABASE_VERSION}. The framework wraps this in a
     * transaction, so a failed migration leaves the database at its previous version.
     */
    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        if (oldVersion < 2) {
            migrateToVersion2(db);
        }
        if (oldVersion < 3) {
            migrateToVersion3(db);
        }
    }

    /**
     * Trust on first use (1.4.0): a contact's identity record keeps the root key the account was first met with
     * beside the key last seen, and a key that arrived in a message but is not yet verified against the chain.
     * Existing rows become their own root: the key on record is the one the device trusted so far.
     */
    private static void migrateToVersion3(SQLiteDatabase db) {
        db.execSQL("ALTER TABLE " + IdentityDatabase.TABLE_NAME + " ADD COLUMN " + IdentityDatabase.ROOT_KEY + " TEXT;");
        db.execSQL("ALTER TABLE " + IdentityDatabase.TABLE_NAME + " ADD COLUMN " + IdentityDatabase.PENDING_KEY + " TEXT;");
        db.execSQL("ALTER TABLE " + IdentityDatabase.TABLE_NAME + " ADD COLUMN " + IdentityDatabase.KEY_ID + " INTEGER;");
        db.execSQL("UPDATE " + IdentityDatabase.TABLE_NAME + " SET " + IdentityDatabase.ROOT_KEY + " = " + IdentityDatabase.IDENTITY_KEY + ";");
    }

    /**
     * Sender keys were keyed by {@code SenderKeyName.hashCode()}, which cannot be inverted, so the old rows are kept
     * under a legacy name and {@link SenderKeyDatabase} resolves them by hash the first time each is needed, moving
     * the row to the new table under its full name. Sticky keys were declared INTEGER while holding text; the table
     * is rebuilt as TEXT with its rows copied.
     */
    private static void migrateToVersion2(SQLiteDatabase db) {
        db.execSQL("ALTER TABLE " + SenderKeyDatabase.TABLE_NAME + " RENAME TO " + SenderKeyDatabase.LEGACY_TABLE_NAME + ";");
        db.execSQL(SenderKeyDatabase.CREATE_TABLE);

        db.execSQL("CREATE TABLE sticky_keys_v2 (_id INTEGER PRIMARY KEY, stick_id TEXT UNIQUE, key TEXT NOT NULL);");
        db.execSQL("INSERT INTO sticky_keys_v2 (_id, stick_id, key) SELECT _id, stick_id, key FROM " + StickyKeyDatabase.TABLE_NAME + ";");
        db.execSQL("DROP TABLE " + StickyKeyDatabase.TABLE_NAME + ";");
        db.execSQL("ALTER TABLE sticky_keys_v2 RENAME TO " + StickyKeyDatabase.TABLE_NAME + ";");
    }

    /** Drops every table, including the legacy sender-key table if present, and recreates the current schema. */
    public void resetAllTables(SQLiteDatabase db) {
        db.beginTransaction();
        try {
            db.execSQL("DROP TABLE IF EXISTS " + IdentityDatabase.TABLE_NAME + ";");
            db.execSQL("DROP TABLE IF EXISTS " + OneTimePreKeyDatabase.TABLE_NAME + ";");
            db.execSQL("DROP TABLE IF EXISTS " + SignedPreKeyDatabase.TABLE_NAME + ";");
            db.execSQL("DROP TABLE IF EXISTS " + IdentityKeyDatabase.TABLE_NAME + ";");
            db.execSQL("DROP TABLE IF EXISTS " + SessionDatabase.TABLE_NAME + ";");
            db.execSQL("DROP TABLE IF EXISTS " + RecipientDatabase.TABLE_NAME + ";");
            db.execSQL("DROP TABLE IF EXISTS " + SenderKeyDatabase.TABLE_NAME + ";");
            db.execSQL("DROP TABLE IF EXISTS " + SenderKeyDatabase.LEGACY_TABLE_NAME + ";");
            db.execSQL("DROP TABLE IF EXISTS " + StickyKeyDatabase.TABLE_NAME + ";");
            createAllTables(db);
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    private static void createAllTables(SQLiteDatabase db) {
        db.execSQL(IdentityDatabase.CREATE_TABLE);
        db.execSQL(OneTimePreKeyDatabase.CREATE_TABLE);
        db.execSQL(SignedPreKeyDatabase.CREATE_TABLE);
        db.execSQL(IdentityKeyDatabase.CREATE_TABLE);
        db.execSQL(SessionDatabase.CREATE_TABLE);
        db.execSQL(RecipientDatabase.CREATE_TABLE);
        db.execSQL(SenderKeyDatabase.CREATE_TABLE);
        db.execSQL(StickyKeyDatabase.CREATE_TABLE);
    }

    public SQLiteDatabase fetchReadableDatabase() {
        return getReadableDatabase(databaseSecret.asString());
    }

    public SQLiteDatabase fetchWritableDatabase() {
        return getWritableDatabase(databaseSecret.asString());
    }
}
