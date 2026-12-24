package com.stiiick.stickprotocol.database;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.preference.PreferenceManager;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.store.KeyStoreHelper;
import com.stiiick.stickprotocol.util.Preferences;

import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.nio.file.Files;
import java.security.SecureRandom;

@RunWith(AndroidJUnit4.class)
public class DatabaseSecretRecoveryTest {

    @Test
    public void sealedDataFromAnotherDeviceDoesNotUnseal() throws Exception {
        byte[] plain = new byte[32];
        new SecureRandom().nextBytes(plain);
        assertArrayEquals(plain, KeyStoreHelper.tryUnseal(KeyStoreHelper.seal(plain)));

        byte[] iv = new byte[12], data = new byte[48];
        new SecureRandom().nextBytes(iv);
        new SecureRandom().nextBytes(data);
        KeyStoreHelper.SealedData foreign = KeyStoreHelper.SealedData.fromString(new JSONObject()
                .put("iv", android.util.Base64.encodeToString(iv, android.util.Base64.NO_WRAP))
                .put("data", android.util.Base64.encodeToString(data, android.util.Base64.NO_WRAP)).toString());
        assertNull(KeyStoreHelper.tryUnseal(foreign));
    }

    @Test
    public void unreadableSecretDiscardsTheDatabaseAndStartsOver() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String savedEncrypted = Preferences.getDatabaseEncryptedSecret(context);
        String savedUnencrypted = Preferences.getDatabaseUnencryptedSecret(context);
        String databaseName = "secret_recovery_test.db";
        File database = context.getDatabasePath(databaseName);
        try {
            // A sealed secret the Keystore of this device cannot open, as left by a restored preferences file.
            byte[] iv = new byte[12], data = new byte[48];
            new SecureRandom().nextBytes(iv);
            new SecureRandom().nextBytes(data);
            String foreign = new JSONObject()
                    .put("iv", android.util.Base64.encodeToString(iv, android.util.Base64.NO_WRAP))
                    .put("data", android.util.Base64.encodeToString(data, android.util.Base64.NO_WRAP)).toString();
            Preferences.setDatabaseEncryptedSecret(context, foreign);
            Preferences.setDatabaseUnencryptedSecret(context, null);
            Preferences.setLocalRegistrationId(context, 4242);
            //noinspection ResultOfMethodCallIgnored
            database.getParentFile().mkdirs();
            Files.write(database.toPath(), new byte[]{1, 2, 3});
            Files.write(new File(database.getPath() + "-wal").toPath(), new byte[]{4});

            DatabaseSecret secret = new DatabaseSecretProvider(context, databaseName).getOrCreateDatabaseSecret();

            assertNotNull(secret);
            assertFalse("unreadable database removed", database.exists());
            assertFalse(new File(database.getPath() + "-wal").exists());
            assertEquals("library state reset so the app sees a logged-out device", 0, Preferences.getLocalRegistrationId(context));
            String stored = Preferences.getDatabaseEncryptedSecret(context);
            assertNotEquals(foreign, stored);
            assertEquals(secret.asString(), new DatabaseSecretProvider(context, databaseName).getOrCreateDatabaseSecret().asString());
            assertTrue(stored != null && !stored.isEmpty());
        } finally {
            PreferenceManager.getDefaultSharedPreferences(context).edit()
                    .remove("pref_database_encrypted_secret").remove("pref_database_unencrypted_secret").commit();
            if (savedEncrypted != null) Preferences.setDatabaseEncryptedSecret(context, savedEncrypted);
            if (savedUnencrypted != null) Preferences.setDatabaseUnencryptedSecret(context, savedUnencrypted);
            //noinspection ResultOfMethodCallIgnored
            database.delete();
        }
    }
}
