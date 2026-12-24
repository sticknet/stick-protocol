/*
 *  Copyright © 2018-2022 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.database;



import android.content.Context;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.stiiick.stickprotocol.store.KeyStoreHelper;
import com.stiiick.stickprotocol.util.Preferences;

import java.io.IOException;
import java.security.SecureRandom;

public class DatabaseSecretProvider {

    private final Context context;
    private final String  databaseName;

    public DatabaseSecretProvider(@NonNull Context context) {
        this(context, SQLCipherOpenHelper.DATABASE_NAME);
    }

    DatabaseSecretProvider(@NonNull Context context, @NonNull String databaseName) {
        this.context      = context.getApplicationContext();
        this.databaseName = databaseName;
    }

    public DatabaseSecret getOrCreateDatabaseSecret() {
        String unencryptedSecret = Preferences.getDatabaseUnencryptedSecret(context);
        String encryptedSecret   = Preferences.getDatabaseEncryptedSecret(context);

        if (unencryptedSecret != null) return getUnencryptedDatabaseSecret(context, unencryptedSecret);
        if (encryptedSecret != null) {
            DatabaseSecret secret = getEncryptedDatabaseSecret(encryptedSecret);
            if (secret != null) return secret;
            // The sealed secret cannot be opened on this device: the preferences were restored or transferred from
            // another device or install (the database itself is excluded from both), or the Keystore entry is gone.
            // Nothing the secret protected is readable, so start over instead of failing at every launch; the
            // account's keys are recovered from the server at the next login.
            discardUnreadableDatabase(context, databaseName);
        }
        return createAndStoreDatabaseSecret(context);
    }

    private static void discardUnreadableDatabase(@NonNull Context context, @NonNull String databaseName) {
        java.io.File database = context.getDatabasePath(databaseName);
        for (String suffix : new String[]{"", "-journal", "-wal", "-shm"}) {
            //noinspection ResultOfMethodCallIgnored
            new java.io.File(database.getPath() + suffix).delete();
        }
        Preferences.resetPreferences(context);
    }

    /**
     * A secret stored in the clear by a version that ran below API 23. The library now requires API 23, so it is
     * sealed with the Keystore key and the plaintext copy removed.
     */
    private DatabaseSecret getUnencryptedDatabaseSecret(@NonNull Context context, @NonNull String unencryptedSecret)
    {
        try {
            DatabaseSecret databaseSecret = new DatabaseSecret(unencryptedSecret);
            KeyStoreHelper.SealedData encryptedSecret = KeyStoreHelper.seal(databaseSecret.asBytes());
            Preferences.setDatabaseEncryptedSecret(context, encryptedSecret.serialize());
            Preferences.setDatabaseUnencryptedSecret(context, null);
            return databaseSecret;
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    private @Nullable DatabaseSecret getEncryptedDatabaseSecret(@NonNull String serializedEncryptedSecret) {
        KeyStoreHelper.SealedData encryptedSecret = KeyStoreHelper.SealedData.fromString(serializedEncryptedSecret);
        byte[] secret = KeyStoreHelper.tryUnseal(encryptedSecret);
        return secret == null ? null : new DatabaseSecret(secret);
    }

    private DatabaseSecret createAndStoreDatabaseSecret(@NonNull Context context) {
        SecureRandom random = new SecureRandom();
        byte[]       secret = new byte[32];
        random.nextBytes(secret);

        DatabaseSecret databaseSecret = new DatabaseSecret(secret);
        KeyStoreHelper.SealedData encryptedSecret = KeyStoreHelper.seal(databaseSecret.asBytes());
        Preferences.setDatabaseEncryptedSecret(context, encryptedSecret.serialize());
        return databaseSecret;
    }
}
