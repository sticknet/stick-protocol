package com.stiiick.stickprotocol.util;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.database.DatabaseFactory;
import com.stiiick.stickprotocol.database.IdentityKeyRecord;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.whispersystems.libsignal.IdentityKey;
import org.whispersystems.libsignal.ecc.Curve;
import org.whispersystems.libsignal.ecc.ECKeyPair;

@RunWith(AndroidJUnit4.class)
public class IdentityKeyUtilTest {

    private Context context;
    private SharedPreferences legacyPreferences;

    @Before
    public void setUp() {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        DatabaseFactory.getInstance(context).resetDatabase(context);
        legacyPreferences = context.getSharedPreferences(IdentityKeyUtil.PREFERENCES_NAME, Context.MODE_PRIVATE);
        legacyPreferences.edit().clear().commit();
        Preferences.setActiveIdentityKeyId(context, -1);
        Preferences.setNextIdentityKeyId(context, 0);
    }

    @Test
    public void generatedKeyLivesOnlyInTheDatabase() {
        assertFalse(IdentityKeyUtil.hasIdentityKey(context));
        IdentityKeyUtil.generateIdentityKeys(context);
        assertTrue(IdentityKeyUtil.hasIdentityKey(context));
        int activeId = Preferences.getActiveIdentityKeyId(context);
        IdentityKeyRecord record = DatabaseFactory.getIdentityKeyDatabase(context).getIdentityKey(activeId);
        assertArrayEquals(record.getKeyPair().getPublicKey().serialize(),
                          IdentityKeyUtil.getIdentityKeyPair(context).getPublicKey().getPublicKey().serialize());
        assertFalse(legacyPreferences.contains(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF));
        assertFalse(legacyPreferences.contains(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF));
    }

    @Test
    public void legacyPreferenceCopyIsRemovedAndActiveRecordWins() {
        IdentityKeyUtil.generateIdentityKeys(context);
        byte[] activePublic = IdentityKeyUtil.getIdentityKey(context).serialize();
        // A pre-1.3.0 install left the pair in plain preferences; here the copy even points at a different key.
        ECKeyPair stale = Curve.generateKeyPair();
        legacyPreferences.edit()
                .putString(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF, Base64.encodeBytes(new IdentityKey(stale.getPublicKey()).serialize()))
                .putString(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF, Base64.encodeBytes(stale.getPrivateKey().serialize()))
                .commit();

        assertArrayEquals(activePublic, IdentityKeyUtil.getIdentityKey(context).serialize());
        assertFalse(legacyPreferences.contains(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF));
        assertFalse(legacyPreferences.contains(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF));
    }

    @Test
    public void legacyCopyIsTheOnlySourceWhenTheDatabaseHasNoActiveRecord() {
        ECKeyPair pair = Curve.generateKeyPair();
        legacyPreferences.edit()
                .putString(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF, Base64.encodeBytes(new IdentityKey(pair.getPublicKey()).serialize()))
                .putString(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF, Base64.encodeBytes(pair.getPrivateKey().serialize()))
                .commit();
        Preferences.setActiveIdentityKeyId(context, 4);
        Preferences.setNextIdentityKeyId(context, 5);

        assertTrue(IdentityKeyUtil.hasIdentityKey(context));
        assertArrayEquals(new IdentityKey(pair.getPublicKey()).serialize(), IdentityKeyUtil.getIdentityKey(context).serialize());
        assertEquals(4, Preferences.getActiveIdentityKeyId(context));
        assertEquals(4, DatabaseFactory.getIdentityKeyDatabase(context).getIdentityKey(4).getId());
        assertFalse(legacyPreferences.contains(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF));
    }

    @Test
    public void temporaryUseOfAnOlderKeyAndBack() {
        IdentityKeyUtil.generateIdentityKeys(context);
        int first = Preferences.getActiveIdentityKeyId(context);
        byte[] firstPublic = IdentityKeyUtil.getIdentityKey(context).serialize();
        IdentityKeyUtil.generateIdentityKeys(context);
        byte[] secondPublic = IdentityKeyUtil.getIdentityKey(context).serialize();

        assertTrue(IdentityKeyUtil.useIdentityKey(context, first));
        assertArrayEquals(firstPublic, IdentityKeyUtil.getIdentityKey(context).serialize());
        IdentityKeyUtil.useActiveIdentityKey(context);
        assertArrayEquals(secondPublic, IdentityKeyUtil.getIdentityKey(context).serialize());
        assertFalse(IdentityKeyUtil.useIdentityKey(context, 999));
    }
}
