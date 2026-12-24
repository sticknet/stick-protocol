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
     * Removes the pre-1.3.0 plaintext copy of the identity key pair from SharedPreferences. The database already
     * holds every identity key the account ever had, so normally there is nothing to carry over. If the database
     * has no record for the active id, the copy is the only remaining source and is stored in the database first,
     * under the active id, or under the id of the record holding the same public key.
     */
    static void migrateLegacyPreferences(@NonNull Context context) {
        SharedPreferences preferences = preferences(context);
        if (!preferences.contains(LEGACY_PUBLIC_KEY_PREF) && !preferences.contains(LEGACY_PRIVATE_KEY_PREF)) {
            return;
        }
        try {
            IdentityKeyDatabase database = DatabaseFactory.getIdentityKeyDatabase(context);
            int activeId = Preferences.getActiveIdentityKeyId(context);
            if (activeId < 0 || database.getIdentityKey(activeId) == null) {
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
                        int keyId = activeId >= 0 ? activeId : Preferences.getNextIdentityKeyId(context);
                        IdentityKey  publicKey  = new IdentityKey(publicBytes, 0);
                        ECPrivateKey privateKey = Curve.decodePrivatePoint(Base64.decode(privateValue));
                        long timestamp = Preferences.getActiveIdentityKeyTimestamp(context);
                        database.insertIdentityKey(keyId, new IdentityKeyRecord(keyId, timestamp, new ECKeyPair(publicKey.getPublicKey(), privateKey)));
                        Preferences.setActiveIdentityKeyId(context, keyId);
                        if (keyId >= Preferences.getNextIdentityKeyId(context)) {
                            Preferences.setNextIdentityKeyId(context, keyId + 1);
                        }
                    }
                }
            }
        } catch (IOException | InvalidKeyException e) {
            // The copy is unreadable; there is nothing in it worth keeping.
        }
        preferences.edit().remove(LEGACY_PUBLIC_KEY_PREF).remove(LEGACY_PRIVATE_KEY_PREF).commit();
    }

    private static SharedPreferences preferences(@NonNull Context context) {
        return context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE);
    }
}
