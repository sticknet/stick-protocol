package com.stiiick.stickprotocol.store;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import android.content.Context;

import android.preference.PreferenceManager;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.database.DatabaseSecret;
import com.stiiick.stickprotocol.database.DatabaseSecretProvider;
import com.stiiick.stickprotocol.util.Preferences;

import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class SealedDataTest {

    @Test
    public void roundTripThroughTheKeystore() {
        byte[] secret = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};
        KeyStoreHelper.SealedData sealed = KeyStoreHelper.seal(secret);
        String serialized = sealed.serialize();
        assertArrayEquals(secret, KeyStoreHelper.unseal(KeyStoreHelper.SealedData.fromString(serialized)));
    }

    @Test
    public void serializedFormMatchesWhatTheJacksonSerializerWrote() throws Exception {
        // Jackson wrote {"iv":"<unpadded base64>","data":"<unpadded base64>"}; stored secrets must still parse.
        String legacy = "{\"iv\":\"AAEC\",\"data\":\"AwQF\"}";
        KeyStoreHelper.SealedData parsed = KeyStoreHelper.SealedData.fromString(legacy);
        assertEquals(legacy, parsed.serialize());
        JSONObject json = new JSONObject(new KeyStoreHelper.SealedData(new byte[]{0, 1, 2}, new byte[]{3, 4, 5}).serialize());
        assertEquals("AAEC", json.getString("iv"));
        assertEquals("AwQF", json.getString("data"));
    }

    @Test
    public void databaseSecretIsStableAndAnUnsealedLegacySecretGetsSealed() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        // Other tests open the real database with the secret stored here; put it back exactly as found.
        String savedEncrypted = Preferences.getDatabaseEncryptedSecret(context);
        String savedUnencrypted = Preferences.getDatabaseUnencryptedSecret(context);
        PreferenceManager.getDefaultSharedPreferences(context).edit()
                .remove("pref_database_encrypted_secret").remove("pref_database_unencrypted_secret").commit();
        try {
        DatabaseSecretProvider provider = new DatabaseSecretProvider(context);
        DatabaseSecret first = provider.getOrCreateDatabaseSecret();
        assertEquals(first.asString(), provider.getOrCreateDatabaseSecret().asString());

        // A secret stored in the clear by a pre-API-23 install is sealed on first use and the clear copy removed.
        PreferenceManager.getDefaultSharedPreferences(context).edit().remove("pref_database_encrypted_secret").commit();
        Preferences.setDatabaseUnencryptedSecret(context, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        DatabaseSecret migrated = provider.getOrCreateDatabaseSecret();
        assertEquals("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", migrated.asString());
        assertNull(Preferences.getDatabaseUnencryptedSecret(context));
        assertNotNull(Preferences.getDatabaseEncryptedSecret(context));
        assertEquals(migrated.asString(), provider.getOrCreateDatabaseSecret().asString());
        } finally {
            PreferenceManager.getDefaultSharedPreferences(context).edit()
                    .remove("pref_database_encrypted_secret").remove("pref_database_unencrypted_secret").commit();
            if (savedEncrypted != null) Preferences.setDatabaseEncryptedSecret(context, savedEncrypted);
            if (savedUnencrypted != null) Preferences.setDatabaseUnencryptedSecret(context, savedUnencrypted);
        }
    }
}
