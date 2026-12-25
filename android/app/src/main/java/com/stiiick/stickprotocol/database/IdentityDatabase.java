/*
 *  Copyright © 2018-2022 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.database;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import net.sqlcipher.database.SQLiteDatabase;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import java.util.List;
import java.util.ArrayList;

import com.stiiick.stickprotocol.util.Base64;
import com.stiiick.stickprotocol.recipient.RecipientId;

import org.greenrobot.eventbus.EventBus;
import org.whispersystems.libsignal.IdentityKey;
import org.whispersystems.libsignal.InvalidKeyException;
import org.whispersystems.libsignal.util.guava.Optional;

import java.io.IOException;

public class IdentityDatabase extends Database {

    static final String TABLE_NAME           = "identities";
    private static final String ID                   = "_id";
    static final String RECIPIENT_ID         = "address";
    static final String IDENTITY_KEY         = "key";
    private static final String TIMESTAMP            = "timestamp";
    private static final String FIRST_USE            = "first_use";
    private static final String NONBLOCKING_APPROVAL = "nonblocking_approval";
    static final String VERIFIED             = "verified";
    /** The identity key the contact was first met with (or the user accepted); every later key must chain to it. */
    static final String ROOT_KEY             = "root_key";
    /** A key that arrived in a message and differs from the last seen one, not yet checked against the chain. */
    static final String PENDING_KEY          = "pending_key";
    /** The server's id of the key last seen, once a chain named it; null when it was only met in a message. */
    static final String KEY_ID               = "key_id";

    public static final String CREATE_TABLE = "CREATE TABLE " + TABLE_NAME +
            " (" + ID + " INTEGER PRIMARY KEY, " +
            RECIPIENT_ID + " INTEGER UNIQUE, " +
            IDENTITY_KEY + " TEXT, " +
            FIRST_USE + " INTEGER DEFAULT 0, " +
            TIMESTAMP + " INTEGER DEFAULT 0, " +
            VERIFIED + " INTEGER DEFAULT 0, " +
            NONBLOCKING_APPROVAL + " INTEGER DEFAULT 0, " +
            ROOT_KEY + " TEXT, " +
            PENDING_KEY + " TEXT, " +
            KEY_ID + " INTEGER);";

    public static final String DROP_TABLE = "DROP TABLE " + TABLE_NAME + ";";

    public enum VerifiedStatus {
        DEFAULT, VERIFIED, UNVERIFIED;

        public int toInt() {
            if      (this == DEFAULT)    return 0;
            else if (this == VERIFIED)   return 1;
            else if (this == UNVERIFIED) return 2;
            else throw new AssertionError();
        }

        public static VerifiedStatus forState(int state) {
            if      (state == 0) return DEFAULT;
            else if (state == 1) return VERIFIED;
            else if (state == 2) return UNVERIFIED;
            else throw new AssertionError("No such state: " + state);
        }
    }

    IdentityDatabase(Context context, SQLCipherOpenHelper databaseHelper) {
        super(context, databaseHelper);
    }

    public Optional<IdentityRecord> getIdentity(@NonNull RecipientId recipientId) {
        SQLiteDatabase database = databaseHelper.fetchReadableDatabase();

        try (Cursor cursor = database.query(TABLE_NAME, null, RECIPIENT_ID + " = ?",
                new String[]{recipientId.serialize()}, null, null, null)) {

            if (cursor != null && cursor.moveToFirst()) {
                return Optional.of(getIdentityRecord(cursor));
            }
        } catch (InvalidKeyException | IOException e) {
            throw new AssertionError(e);
        }

        return Optional.absent();
    }

    public void saveIdentity(@NonNull RecipientId recipientId, IdentityKey identityKey, VerifiedStatus verifiedStatus,
                             boolean firstUse, long timestamp, boolean nonBlockingApproval)
    {
        saveIdentityInternal(recipientId, identityKey, verifiedStatus, firstUse, timestamp, nonBlockingApproval);
    }

    /**
     * Pins a contact: `rootKey` is what every later key must chain to, `lastSeen` the key in use now. Used on first
     * contact and when the user accepts a changed identity. Clears any pending key.
     */
    public void pinIdentity(@NonNull RecipientId recipientId, @NonNull IdentityKey rootKey, @NonNull IdentityKey lastSeen, @Nullable Integer lastSeenId, VerifiedStatus verifiedStatus) {
        SQLiteDatabase database = databaseHelper.fetchWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(RECIPIENT_ID, recipientId.serialize());
        values.put(IDENTITY_KEY, Base64.encodeBytes(lastSeen.serialize()));
        values.put(ROOT_KEY, Base64.encodeBytes(rootKey.serialize()));
        values.putNull(PENDING_KEY);
        if (lastSeenId == null) values.putNull(KEY_ID); else values.put(KEY_ID, lastSeenId);
        values.put(TIMESTAMP, System.currentTimeMillis());
        values.put(VERIFIED, verifiedStatus.toInt());
        values.put(NONBLOCKING_APPROVAL, 0);
        values.put(FIRST_USE, 1);
        database.replace(TABLE_NAME, null, values);
    }

    /** Records that the contact's current key is `lastSeen`, a key that chains to the root. Clears any pending key. */
    public void updateLastSeen(@NonNull RecipientId recipientId, @NonNull IdentityKey lastSeen, int lastSeenId) {
        SQLiteDatabase database = databaseHelper.fetchWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(IDENTITY_KEY, Base64.encodeBytes(lastSeen.serialize()));
        values.put(KEY_ID, lastSeenId);
        values.putNull(PENDING_KEY);
        values.put(TIMESTAMP, System.currentTimeMillis());
        database.update(TABLE_NAME, values, RECIPIENT_ID + " = ?", new String[]{recipientId.serialize()});
    }

    /** Records a key met in a message that is not the last seen one, until the chain says what it is. */
    public void setPendingKey(@NonNull RecipientId recipientId, @Nullable IdentityKey pending) {
        SQLiteDatabase database = databaseHelper.fetchWritableDatabase();
        ContentValues values = new ContentValues();
        if (pending == null) values.putNull(PENDING_KEY); else values.put(PENDING_KEY, Base64.encodeBytes(pending.serialize()));
        database.update(TABLE_NAME, values, RECIPIENT_ID + " = ?", new String[]{recipientId.serialize()});
    }

    public void setVerified(@NonNull RecipientId recipientId, VerifiedStatus verifiedStatus) {
        SQLiteDatabase database = databaseHelper.fetchWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(VERIFIED, verifiedStatus.toInt());
        database.update(TABLE_NAME, values, RECIPIENT_ID + " = ?", new String[]{recipientId.serialize()});
    }

    /** Every record with a pending key: contacts whose identity changed in a message and is not yet checked. */
    public @NonNull List<IdentityRecord> getPendingIdentities() {
        SQLiteDatabase database = databaseHelper.fetchReadableDatabase();
        List<IdentityRecord> records = new ArrayList<>();
        try (Cursor cursor = database.query(TABLE_NAME, null, PENDING_KEY + " IS NOT NULL", null, null, null, null)) {
            while (cursor != null && cursor.moveToNext()) {
                records.add(getIdentityRecord(cursor));
            }
        } catch (InvalidKeyException | IOException e) {
            throw new AssertionError(e);
        }
        return records;
    }

    public void setApproval(@NonNull RecipientId recipientId, boolean nonBlockingApproval) {
        SQLiteDatabase database = databaseHelper.fetchWritableDatabase();

        ContentValues contentValues = new ContentValues(2);
        contentValues.put(NONBLOCKING_APPROVAL, nonBlockingApproval);

        database.update(TABLE_NAME, contentValues, RECIPIENT_ID + " = ?", new String[] {recipientId.serialize()});

    }

    private IdentityRecord getIdentityRecord(@NonNull Cursor cursor) throws IOException, InvalidKeyException {
        long        recipientId         = cursor.getLong(cursor.getColumnIndexOrThrow(RECIPIENT_ID));
        String      serializedIdentity  = cursor.getString(cursor.getColumnIndexOrThrow(IDENTITY_KEY));
        long        timestamp           = cursor.getLong(cursor.getColumnIndexOrThrow(TIMESTAMP));
        int         verifiedStatus      = cursor.getInt(cursor.getColumnIndexOrThrow(VERIFIED));
        boolean     nonblockingApproval = cursor.getInt(cursor.getColumnIndexOrThrow(NONBLOCKING_APPROVAL)) == 1;
        boolean     firstUse            = cursor.getInt(cursor.getColumnIndexOrThrow(FIRST_USE))            == 1;
        IdentityKey identity            = new IdentityKey(Base64.decode(serializedIdentity), 0);
        String      rootSerialized      = cursor.getString(cursor.getColumnIndexOrThrow(ROOT_KEY));
        String      pendingSerialized   = cursor.getString(cursor.getColumnIndexOrThrow(PENDING_KEY));
        // A row from before 1.4.0 has no root: the key on record is the one trusted so far.
        IdentityKey root                = rootSerialized == null ? identity : new IdentityKey(Base64.decode(rootSerialized), 0);
        IdentityKey pending             = pendingSerialized == null ? null : new IdentityKey(Base64.decode(pendingSerialized), 0);
        int         keyIdColumn         = cursor.getColumnIndexOrThrow(KEY_ID);
        Integer     keyId               = cursor.isNull(keyIdColumn) ? null : cursor.getInt(keyIdColumn);

        return new IdentityRecord(RecipientId.from(recipientId), identity, VerifiedStatus.forState(verifiedStatus), firstUse, timestamp, nonblockingApproval, root, pending, keyId);
    }

    private void saveIdentityInternal(@NonNull RecipientId recipientId, IdentityKey identityKey, VerifiedStatus verifiedStatus,
                                      boolean firstUse, long timestamp, boolean nonBlockingApproval)
    {
        SQLiteDatabase database          = databaseHelper.fetchWritableDatabase();
        String         identityKeyString = Base64.encodeBytes(identityKey.serialize());

        ContentValues contentValues = new ContentValues();
        contentValues.put(RECIPIENT_ID, recipientId.serialize());
        contentValues.put(IDENTITY_KEY, identityKeyString);
        contentValues.put(TIMESTAMP, timestamp);
        contentValues.put(VERIFIED, verifiedStatus.toInt());
        contentValues.put(NONBLOCKING_APPROVAL, nonBlockingApproval ? 1 : 0);
        contentValues.put(FIRST_USE, firstUse ? 1 : 0);
        contentValues.put(ROOT_KEY, identityKeyString);  // a key saved this way is its own root
        contentValues.putNull(PENDING_KEY);
        contentValues.putNull(KEY_ID);

        database.replace(TABLE_NAME, null, contentValues);

        EventBus.getDefault().post(new IdentityRecord(recipientId, identityKey, verifiedStatus,
                firstUse, timestamp, nonBlockingApproval, identityKey, null, null));
    }

    public static class IdentityRecord {

        private final RecipientId    recipientId;
        private final IdentityKey    identitykey;
        private final VerifiedStatus verifiedStatus;
        private final boolean        firstUse;
        private final long           timestamp;
        private final boolean        nonblockingApproval;
        private final IdentityKey    rootKey;
        private final IdentityKey    pendingKey;
        private final Integer        keyId;

        private IdentityRecord(@NonNull RecipientId recipientId,
                               IdentityKey identitykey, VerifiedStatus verifiedStatus,
                               boolean firstUse, long timestamp, boolean nonblockingApproval,
                               IdentityKey rootKey, @Nullable IdentityKey pendingKey, @Nullable Integer keyId)
        {
            this.recipientId         = recipientId;
            this.identitykey         = identitykey;
            this.verifiedStatus      = verifiedStatus;
            this.firstUse            = firstUse;
            this.timestamp           = timestamp;
            this.nonblockingApproval = nonblockingApproval;
            this.rootKey             = rootKey;
            this.pendingKey          = pendingKey;
            this.keyId               = keyId;
        }

        /** The server's id of the key last seen, or null when no chain has named it yet. */
        public @Nullable Integer getKeyId() {
            return keyId;
        }

        /** The key last seen in use, which every chain the contact presents must end at or extend. */
        public IdentityKey getIdentityKey() {
            return identitykey;
        }

        /** The key the contact was first met with, or the user accepted; the anchor of the chain. */
        public IdentityKey getRootKey() {
            return rootKey;
        }

        /** A key met in a message that is not the last seen one and not yet checked against the chain, or null. */
        public @Nullable IdentityKey getPendingKey() {
            return pendingKey;
        }

        public @NonNull RecipientId getRecipientId() {
            return recipientId;
        }

        public long getTimestamp() {
            return timestamp;
        }

        public VerifiedStatus getVerifiedStatus() {
            return verifiedStatus;
        }

        public boolean isApprovedNonBlocking() {
            return nonblockingApproval;
        }

        public boolean isFirstUse() {
            return firstUse;
        }

        @Override
        public @NonNull String toString() {
            return "{recipientId: " + recipientId + ", identityKey: " + identitykey + ", verifiedStatus: " + verifiedStatus + ", firstUse: " + firstUse + "}";
        }

    }
}
