package com.stiiick.stickprotocol.util;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.database.DatabaseFactory;
import com.stiiick.stickprotocol.database.IdentityKeyRecord;

import org.junit.Before;
import java.util.Arrays;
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
        Preferences.setLocalRegistrationId(context, 4242);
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
    public void anOlderKeyIsReadByIdWhileTheActiveOneStaysActive() {
        IdentityKeyUtil.generateIdentityKeys(context);
        int first = Preferences.getActiveIdentityKeyId(context);
        byte[] firstPublic = IdentityKeyUtil.getIdentityKey(context).serialize();
        IdentityKeyUtil.generateIdentityKeys(context);
        byte[] secondPublic = IdentityKeyUtil.getIdentityKey(context).serialize();

        // Since 1.4.0 an older key is selected by id for the store that needs it; nothing global changes.
        assertArrayEquals(firstPublic, IdentityKeyUtil.getIdentityKeyPair(context, first).getPublicKey().serialize());
        assertArrayEquals(secondPublic, IdentityKeyUtil.getIdentityKey(context).serialize());
        assertEquals(Preferences.getActiveIdentityKeyId(context), first + 1);
        assertNull(IdentityKeyUtil.getIdentityKeyPair(context, 999));
    }

    @Test
    public void staleCopyWithNoActiveAccountIsDeletedNotResurrected() {
        // Logout never removed the copy before 1.3.0, so an upgraded device that logged out still carries the
        // previous account's pair. With no active account it must vanish, not become the next account's key.
        ECKeyPair stale = Curve.generateKeyPair();
        legacyPreferences.edit()
                .putString(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF, Base64.encodeBytes(new IdentityKey(stale.getPublicKey()).serialize()))
                .putString(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF, Base64.encodeBytes(stale.getPrivateKey().serialize()))
                .commit();
        assertFalse(IdentityKeyUtil.hasIdentityKey(context));
        assertFalse(legacyPreferences.contains(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF));

        IdentityKeyUtil.generateIdentityKeys(context);
        assertFalse(Arrays.equals(stale.getPublicKey().serialize(),
                IdentityKeyUtil.getIdentityKeyPair(context).getPublicKey().getPublicKey().serialize()));
    }

    @Test
    public void rotationBeforeTheFirstReadKeepsTheCopyOnlyKey() {
        ECKeyPair old = Curve.generateKeyPair();
        legacyPreferences.edit()
                .putString(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF, Base64.encodeBytes(new IdentityKey(old.getPublicKey()).serialize()))
                .putString(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF, Base64.encodeBytes(old.getPrivateKey().serialize()))
                .commit();
        Preferences.setActiveIdentityKeyId(context, 7);
        Preferences.setNextIdentityKeyId(context, 8);
        DatabaseFactory.getIdentityKeyDatabase(context).removeIdentityKey(7);

        // No read in between: refreshIdentityKey goes straight to generateIdentityKeys.
        IdentityKeyUtil.generateIdentityKeys(context);

        assertEquals(8, Preferences.getActiveIdentityKeyId(context));
        assertArrayEquals(old.getPublicKey().serialize(),
                DatabaseFactory.getIdentityKeyDatabase(context).getIdentityKey(7).getKeyPair().getPublicKey().serialize());
        assertFalse(legacyPreferences.contains(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF));
    }

    @Test
    public void nextIdNeverPointsAtAStoredKey() {
        IdentityKeyUtil.generateIdentityKeys(context);
        IdentityKeyUtil.generateIdentityKeys(context);
        int highest = Preferences.getActiveIdentityKeyId(context);
        // Stale counter, as after preferences restored from an older state; the copy triggers the migration pass.
        Preferences.setNextIdentityKeyId(context, 0);
        legacyPreferences.edit().putString(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF, "x").putString(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF, "y").commit();

        IdentityKeyUtil.getIdentityKey(context);

        assertEquals(highest + 1, Preferences.getNextIdentityKeyId(context));
    }

    @Test
    public void deviceLoggedOutBeforeThisVersionLooksLikeFirstKeyActiveButIsNot() {
        // The old logout wrote 0 into the active id and next id, zeroed the registration id, dropped every table
        // and left the copy behind. 0 is also what a live device has as its first key id; only the registration id
        // tells the two apart.
        ECKeyPair stale = Curve.generateKeyPair();
        legacyPreferences.edit()
                .putString(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF, Base64.encodeBytes(new IdentityKey(stale.getPublicKey()).serialize()))
                .putString(IdentityKeyUtil.LEGACY_PRIVATE_KEY_PREF, Base64.encodeBytes(stale.getPrivateKey().serialize()))
                .commit();
        Preferences.setActiveIdentityKeyId(context, 0);
        Preferences.setNextIdentityKeyId(context, 0);
        Preferences.setLocalRegistrationId(context, 0);
        DatabaseFactory.getIdentityKeyDatabase(context).removeIdentityKey(0);

        assertFalse(IdentityKeyUtil.hasIdentityKey(context));

        assertNull(DatabaseFactory.getIdentityKeyDatabase(context).getIdentityKey(0));
        assertFalse(legacyPreferences.contains(IdentityKeyUtil.LEGACY_PUBLIC_KEY_PREF));
    }
}
