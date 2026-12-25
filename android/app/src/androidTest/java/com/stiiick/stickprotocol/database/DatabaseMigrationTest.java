package com.stiiick.stickprotocol.database;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.util.Base64;

import net.sqlcipher.database.SQLiteDatabase;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.whispersystems.libsignal.SignalProtocolAddress;
import org.whispersystems.libsignal.ecc.Curve;
import org.whispersystems.libsignal.ecc.ECKeyPair;
import org.whispersystems.libsignal.groups.SenderKeyName;
import org.whispersystems.libsignal.groups.state.SenderKeyRecord;

import java.io.File;
import java.security.SecureRandom;

/**
 * Opens a database written with the version-1 schema, as every install before 1.3.0 has it, through the current
 * helper and checks that every row survives and that sender keys stored under the old hash key are still found.
 */
@RunWith(AndroidJUnit4.class)
public class DatabaseMigrationTest {

    private static final String DB_NAME = "stick_protocol_migration_test.db";

    // The version-1 schema. Five tables are unchanged since version 1, so their current CREATE statements are the
    // version-1 ones; the three that changed are spelled out as they were.
    private static final String[] V1_SCHEMA = {
            "CREATE TABLE identities (_id INTEGER PRIMARY KEY, address INTEGER UNIQUE, key TEXT, first_use INTEGER DEFAULT 0, " +
                    "timestamp INTEGER DEFAULT 0, verified INTEGER DEFAULT 0, nonblocking_approval INTEGER DEFAULT 0);",
            OneTimePreKeyDatabase.CREATE_TABLE,
            SignedPreKeyDatabase.CREATE_TABLE,
            IdentityKeyDatabase.CREATE_TABLE,
            SessionDatabase.CREATE_TABLE,
            RecipientDatabase.CREATE_TABLE,
            "CREATE TABLE sender_keys (_id INTEGER PRIMARY KEY, key_id INTEGER UNIQUE, key TEXT NOT NULL);",
            "CREATE TABLE sticky_keys (_id INTEGER PRIMARY KEY, stick_id INTEGER UNIQUE, key TEXT NOT NULL);",
    };

    private Context context;
    private DatabaseSecret secret;
    private SenderKeyName legacyName;
    private byte[] legacyRecordBytes;

    @Before
    public void setUp() {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SQLiteDatabase.loadLibs(context);
        context.deleteDatabase(DB_NAME);
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        secret = new DatabaseSecret(key);
        legacyName = new SenderKeyName("5a71cdda-77d0-40ab-b232-2898880625620", new SignalProtocolAddress("alice", 1));
        SenderKeyRecord record = new SenderKeyRecord();
        record.setSenderKeyState(7, 3, new byte[]{1, 2, 3}, Curve.generateKeyPair());
        legacyRecordBytes = record.serialize();
    }

    @After
    public void tearDown() {
        context.deleteDatabase(DB_NAME);
    }

    private void writeVersion1Database() {
        File file = context.getDatabasePath(DB_NAME);
        file.getParentFile().mkdirs();
        SQLiteDatabase db = SQLiteDatabase.openOrCreateDatabase(file, secret.asString(), null);
        for (String statement : V1_SCHEMA) db.execSQL(statement);
        ECKeyPair pair = Curve.generateKeyPair();
        String pub = Base64.encodeBytes(pair.getPublicKey().serialize());
        String priv = Base64.encodeBytes(pair.getPrivateKey().serialize());
        db.execSQL("INSERT INTO identity_prekeys (key_id, public_key, private_key, timestamp) VALUES (1, ?, ?, 5)", new Object[]{pub, priv});
        db.execSQL("INSERT INTO one_time_prekeys (key_id, public_key, private_key) VALUES (54, ?, ?)", new Object[]{pub, priv});
        db.execSQL("INSERT INTO signed_prekeys (key_id, public_key, private_key, signature, timestamp) VALUES (3, ?, ?, 'sig', 9)", new Object[]{pub, priv});
        db.execSQL("INSERT INTO sessions (address, device, record) VALUES (1, 1, x'0102')");
        db.execSQL("INSERT INTO identities (address, key) VALUES (1, 'ik')");
        db.execSQL("INSERT INTO recipient (uuid) VALUES ('u-1')");
        ContentValues senderKey = new ContentValues();
        senderKey.put("key_id", legacyName.hashCode());
        senderKey.put("key", Base64.encodeBytes(legacyRecordBytes));
        db.insert("sender_keys", null, senderKey);
        db.execSQL("INSERT INTO sticky_keys (stick_id, key) VALUES ('5a71cdda-77d0-40ab-b232-2898880625620', 'sticky')");
        db.setVersion(1);
        db.close();
    }

    private static int count(SQLiteDatabase db, String table) {
        try (Cursor cursor = db.rawQuery("SELECT count(*) FROM " + table, null)) {
            cursor.moveToFirst();
            return cursor.getInt(0);
        }
    }

    @Test
    public void version1DatabaseUpgradesWithEveryRowIntact() {
        writeVersion1Database();
        SQLCipherOpenHelper helper = new SQLCipherOpenHelper(context, secret, DB_NAME);
        SQLiteDatabase db = helper.fetchWritableDatabase();

        assertEquals(3, db.getVersion());
        assertEquals(1, count(db, "identity_prekeys"));
        assertEquals(1, count(db, "one_time_prekeys"));
        assertEquals(1, count(db, "signed_prekeys"));
        assertEquals(1, count(db, "sessions"));
        assertEquals(1, count(db, "identities"));
        // Version 3: the key already on record becomes the contact's root, with nothing pending.
        try (Cursor cursor = db.rawQuery("SELECT key, root_key, pending_key FROM identities", null)) {
            assertTrue(cursor.moveToFirst());
            assertEquals("ik", cursor.getString(0));
            assertEquals("ik", cursor.getString(1));
            assertTrue(cursor.isNull(2));
        }
        assertEquals(1, count(db, "recipient"));
        assertEquals(1, count(db, "sticky_keys"));
        assertEquals(1, count(db, SenderKeyDatabase.LEGACY_TABLE_NAME));
        assertEquals(0, count(db, SenderKeyDatabase.TABLE_NAME));

        StickyKeyDatabase stickyKeys = new StickyKeyDatabase(context, helper);
        assertEquals("sticky", stickyKeys.getStickyKey("5a71cdda-77d0-40ab-b232-2898880625620"));

        // The legacy sender key is found by its old hash, moved to the new table under its full name, and found by
        // name afterwards.
        SenderKeyDatabase senderKeys = new SenderKeyDatabase(context, helper);
        SenderKeyRecord found = senderKeys.getSenderKey(legacyName);
        assertNotNull(found);
        assertArrayEquals(legacyRecordBytes, found.serialize());
        assertEquals(1, count(db, SenderKeyDatabase.TABLE_NAME));
        assertEquals(0, count(db, SenderKeyDatabase.LEGACY_TABLE_NAME));
        assertNotNull(senderKeys.getSenderKey(legacyName));
        assertNull(senderKeys.getSenderKey(new SenderKeyName("other", new SignalProtocolAddress("alice", 1))));
        helper.close();

        // Reopening is a no-op at version 3.
        SQLCipherOpenHelper again = new SQLCipherOpenHelper(context, secret, DB_NAME);
        assertEquals(3, again.fetchReadableDatabase().getVersion());
        again.close();
    }

    @Test
    public void freshDatabaseStoresSenderKeysByName() {
        SQLCipherOpenHelper helper = new SQLCipherOpenHelper(context, secret, DB_NAME);
        SenderKeyDatabase senderKeys = new SenderKeyDatabase(context, helper);
        SenderKeyName a = new SenderKeyName("group-a", new SignalProtocolAddress("alice", 1));
        SenderKeyName b = new SenderKeyName("group-b", new SignalProtocolAddress("alice", 1));
        SenderKeyRecord recordA = new SenderKeyRecord();
        recordA.setSenderKeyState(1, 0, new byte[]{9}, Curve.generateKeyPair());
        SenderKeyRecord recordB = new SenderKeyRecord();
        recordB.setSenderKeyState(2, 0, new byte[]{8}, Curve.generateKeyPair());
        senderKeys.insertSenderKey(a, recordA);
        senderKeys.insertSenderKey(b, recordB);
        assertArrayEquals(recordA.serialize(), senderKeys.getSenderKey(a).serialize());
        assertArrayEquals(recordB.serialize(), senderKeys.getSenderKey(b).serialize());
        assertNull(senderKeys.getSenderKey(new SenderKeyName("group-c", new SignalProtocolAddress("alice", 1))));
        assertFalse(tableExists(helper.fetchReadableDatabase(), SenderKeyDatabase.LEGACY_TABLE_NAME));
        helper.close();
    }

    @Test
    public void resetAllTablesClearsEverythingIncludingLegacy() {
        writeVersion1Database();
        SQLCipherOpenHelper helper = new SQLCipherOpenHelper(context, secret, DB_NAME);
        SQLiteDatabase db = helper.fetchWritableDatabase();
        helper.resetAllTables(db);
        assertEquals(0, count(db, "identity_prekeys"));
        assertEquals(0, count(db, "sticky_keys"));
        assertEquals(0, count(db, SenderKeyDatabase.TABLE_NAME));
        assertFalse(tableExists(db, SenderKeyDatabase.LEGACY_TABLE_NAME));
        assertTrue(tableExists(db, "sessions"));
        helper.close();
    }

    @Test
    public void senderKeysKeepWorkingAfterResetDropsTheLegacyTable() {
        writeVersion1Database();
        SQLCipherOpenHelper helper = new SQLCipherOpenHelper(context, secret, DB_NAME);
        SenderKeyDatabase senderKeys = new SenderKeyDatabase(context, helper);
        assertNotNull(senderKeys.getSenderKey(legacyName));          // caches "legacy table present"

        helper.resetAllTables(helper.fetchWritableDatabase());
        senderKeys.legacyTableMayHaveChanged();

        SenderKeyName fresh = new SenderKeyName("group-x", new SignalProtocolAddress("bob", 1));
        assertNull(senderKeys.getSenderKey(fresh));                   // must not query the dropped table
        SenderKeyRecord record = new SenderKeyRecord();
        record.setSenderKeyState(3, 0, new byte[]{5}, Curve.generateKeyPair());
        senderKeys.insertSenderKey(fresh, record);
        assertArrayEquals(record.serialize(), senderKeys.getSenderKey(fresh).serialize());
        helper.close();
    }

    @Test
    public void legacyTableIsDroppedOnceEmpty() {
        writeVersion1Database();
        SQLCipherOpenHelper helper = new SQLCipherOpenHelper(context, secret, DB_NAME);
        SenderKeyDatabase senderKeys = new SenderKeyDatabase(context, helper);
        assertNotNull(senderKeys.getSenderKey(legacyName));          // the only legacy row moves over
        assertNull(senderKeys.getSenderKey(new SenderKeyName("none", new SignalProtocolAddress("x", 1))));
        assertFalse(tableExists(helper.fetchReadableDatabase(), SenderKeyDatabase.LEGACY_TABLE_NAME));
        helper.close();
    }

    private static boolean tableExists(SQLiteDatabase db, String name) {
        try (Cursor cursor = db.rawQuery("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", new String[]{name})) {
            return cursor.moveToFirst();
        }
    }
}
