/*
 *  Copyright © 2018-2026 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.util;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.stiiick.stickprotocol.database.DatabaseFactory;
import com.stiiick.stickprotocol.database.IdentityKeyDatabase;
import com.stiiick.stickprotocol.database.IdentityKeyRecord;

import org.whispersystems.libsignal.IdentityKey;
import org.whispersystems.libsignal.IdentityKeyPair;
import org.whispersystems.libsignal.InvalidKeyException;
import org.whispersystems.libsignal.ecc.Curve;
import org.whispersystems.libsignal.ecc.ECKeyPair;
import org.whispersystems.libsignal.ecc.ECPrivateKey;

import java.io.IOException;
import java.util.Arrays;

/**
 * The user's own identity key pair.
 *
 * The key material lives only in the SQLCipher database ({@link IdentityKeyDatabase}); preferences hold ids.
 * Until 1.3.0 the active pair was also copied into plain SharedPreferences, readable by anything with the app's
 * data; {@link #migrateLegacyPreferences(Context)} removes that copy on the first use after the upgrade.
 *
 * Two ids are involved: the account's active identity key ({@link Preferences#getActiveIdentityKeyId(Context)}),
 * persisted, and an optional in-memory "in use" id set while a sticky key encrypted to an older identity key is
 * being decrypted.
 */
public class IdentityKeyUtil {

    static final String PREFERENCES_NAME        = "StickProtocol-Preferences";
    static final String LEGACY_PUBLIC_KEY_PREF  = "pref_identity_public";
    static final String LEGACY_PRIVATE_KEY_PREF = "pref_identity_private";

    /**
     * Id of the identity key temporarily in use while a sticky key encrypted to an older identity key is being
     * decrypted, or null. Kept in memory on purpose: the swap is only meaningful within one call, and persisting
     * it meant a crash mid-swap left the app encrypting new sessions with an old key after the next launch.
     */
    private static volatile Integer inUseKeyId;

    public static boolean hasIdentityKey(@NonNull Context context) {
        return currentRecord(context) != null;
    }

    public static @NonNull IdentityKey getIdentityKey(@NonNull Context context) {
        return new IdentityKey(requireRecord(context).getKeyPair().getPublicKey());
    }

    public static @NonNull IdentityKeyPair getIdentityKeyPair(@NonNull Context context) {
        ECKeyPair keyPair = requireRecord(context).getKeyPair();
        return new IdentityKeyPair(new IdentityKey(keyPair.getPublicKey()), keyPair.getPrivateKey());
    }

    /** Generates a new identity key, stores it in the database and makes it the active one. */
    public static void generateIdentityKeys(@NonNull Context context) {
        // Settle the pre-1.3.0 copy first: a rotation that runs before the first read must not retire a key the
        // database has not got yet, and a stale copy from a logged-out account must never become the new key.
        migrateLegacyPreferences(context);
        ECKeyPair keyPair = Curve.generateKeyPair();
        int identityKeyId = Preferences.getNextIdentityKeyId(context);
        long now = System.currentTimeMillis();
        DatabaseFactory.getIdentityKeyDatabase(context).insertIdentityKey(identityKeyId, new IdentityKeyRecord(identityKeyId, now, keyPair));
        Preferences.setNextIdentityKeyId(context, identityKeyId + 1);
        Preferences.setActiveIdentityKeyId(context, identityKeyId);
        Preferences.setActiveIdentityKeyTimestamp(context, now);
        useActiveIdentityKey(context);
    }

    /**
     * Makes the identity key {@code keyId} the one returned by {@link #getIdentityKeyPair(Context)} until
     * {@link #useActiveIdentityKey(Context)} is called. Used while decrypting a sticky key that was encrypted to an
     * older identity key of this account. Returns false when no such key is stored.
     */
    public static boolean useIdentityKey(@NonNull Context context, int keyId) {
        if (DatabaseFactory.getIdentityKeyDatabase(context).getIdentityKey(keyId) == null) {
            return false;
        }
        inUseKeyId = keyId;
        return true;
    }

    public static void useActiveIdentityKey(@NonNull Context context) {
        inUseKeyId = null;
    }

    private static @NonNull IdentityKeyRecord requireRecord(@NonNull Context context) {
        IdentityKeyRecord record = currentRecord(context);
        if (record == null) throw new AssertionError("There isn't one!");
        return record;
    }

    private static @Nullable IdentityKeyRecord currentRecord(@NonNull Context context) {
        migrateLegacyPreferences(context);
        Integer inUse = inUseKeyId;
        int keyId = inUse != null ? inUse : Preferences.getActiveIdentityKeyId(context);
        if (keyId < 0) return null;
        return DatabaseFactory.getIdentityKeyDatabase(context).getIdentityKey(keyId);
    }

    /**
     * Removes the pre-1.3.0 plaintext copy of the identity key pair from SharedPreferences.
     *
     * The database already holds every identity key the account ever had, so normally there is nothing to carry
     * over, and the copy is deleted. The copy is used only when the preferences name an active identity key that the
     * database does not have: then it is the last remaining source and is stored first, under the active id, or the
     * id of the record holding the same public key. When no account is active the copy is a leftover of a logout
     * (logout never removed it before 1.3.0) and is deleted without being read. If storing it fails, the copy stays
     * for the next attempt.
     *
     * "An account is active" is read from the registration id, not from the active identity-key id: the pre-1.3.0
     * logout wrote 0 into the active id, the same value a never-logged-out device has for its first key, while the
     * registration id is zero after any logout and non-zero after any initialisation.
     */
    static void migrateLegacyPreferences(@NonNull Context context) {
        SharedPreferences preferences = preferences(context);
        if (!preferences.contains(LEGACY_PUBLIC_KEY_PREF) && !preferences.contains(LEGACY_PRIVATE_KEY_PREF)) {
            return;
        }
        try {
            IdentityKeyDatabase database = DatabaseFactory.getIdentityKeyDatabase(context);
            int activeId = Preferences.getActiveIdentityKeyId(context);
            boolean initialised = Preferences.getLocalRegistrationId(context) != 0;
            if (initialised && activeId >= 0 && database.getIdentityKey(activeId) == null) {
                String publicValue  = preferences.getString(LEGACY_PUBLIC_KEY_PREF, null);
                String privateValue = preferences.getString(LEGACY_PRIVATE_KEY_PREF, null);
                if (publicValue != null && privateValue != null) {
                    byte[] publicBytes = Base64.decode(publicValue);
                    IdentityKeyRecord match = null;
                    for (IdentityKeyRecord record : database.getAllIdentityKeys()) {
                        if (Arrays.equals(new IdentityKey(record.getKeyPair().getPublicKey()).serialize(), publicBytes)) {
                            match = record;
                            break;
                        }
                    }
                    if (match != null) {
                        Preferences.setActiveIdentityKeyId(context, match.getId());
                    } else {
                        IdentityKey  publicKey  = new IdentityKey(publicBytes, 0);
                        ECPrivateKey privateKey = Curve.decodePrivatePoint(Base64.decode(privateValue));
                        long timestamp = Preferences.getActiveIdentityKeyTimestamp(context);
                        database.insertIdentityKey(activeId, new IdentityKeyRecord(activeId, timestamp, new ECKeyPair(publicKey.getPublicKey(), privateKey)));
                    }
                }
            }
            advanceNextIdPastStoredKeys(context, database);
        } catch (IOException | InvalidKeyException e) {
            // The copy is unreadable; there is nothing in it worth keeping.
        } catch (RuntimeException e) {
            // The database write failed; keep the copy so the next read tries again.
            return;
        }
        preferences.edit().remove(LEGACY_PUBLIC_KEY_PREF).remove(LEGACY_PRIVATE_KEY_PREF).commit();
    }

    /** The next-id counter is the only guard against overwriting a stored key; keep it ahead of every record. */
    private static void advanceNextIdPastStoredKeys(@NonNull Context context, @NonNull IdentityKeyDatabase database) {
        int next = Preferences.getNextIdentityKeyId(context);
        for (IdentityKeyRecord record : database.getAllIdentityKeys()) {
            if (record.getId() >= next) next = record.getId() + 1;
        }
        Preferences.setNextIdentityKeyId(context, next);
    }

    private static SharedPreferences preferences(@NonNull Context context) {
        return context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE);
    }
}
