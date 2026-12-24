/*
 *  Copyright © 2018-2022 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.database;



import android.content.Context;

import androidx.annotation.NonNull;

import com.stiiick.stickprotocol.store.KeyStoreHelper;
import com.stiiick.stickprotocol.util.Preferences;

import java.io.IOException;
import java.security.SecureRandom;

public class DatabaseSecretProvider {

    private final Context context;

    public DatabaseSecretProvider(@NonNull Context context) {
        this.context = context.getApplicationContext();
    }

    public DatabaseSecret getOrCreateDatabaseSecret() {
        String unencryptedSecret = Preferences.getDatabaseUnencryptedSecret(context);
        String encryptedSecret   = Preferences.getDatabaseEncryptedSecret(context);

        if      (unencryptedSecret != null) return getUnencryptedDatabaseSecret(context, unencryptedSecret);
        else if (encryptedSecret != null)   return getEncryptedDatabaseSecret(encryptedSecret);
        else                                return createAndStoreDatabaseSecret(context);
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

    private DatabaseSecret getEncryptedDatabaseSecret(@NonNull String serializedEncryptedSecret) {
        KeyStoreHelper.SealedData encryptedSecret = KeyStoreHelper.SealedData.fromString(serializedEncryptedSecret);
        return new DatabaseSecret(KeyStoreHelper.unseal(encryptedSecret));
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
