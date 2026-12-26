package com.stiiick.stickprotocol.main;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.database.DatabaseFactory;
import com.stiiick.stickprotocol.store.MyProtocolStore;
import com.stiiick.stickprotocol.util.Base64;
import com.stiiick.stickprotocol.util.Preferences;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.whispersystems.libsignal.ecc.Curve;
import org.whispersystems.libsignal.ecc.ECKeyPair;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HashMap;

/**
 * Backup format v2 (server/KEY_BACKUP.md) on Android: the primitives against the shared test vectors, the format
 * dispatch, the staged verified restore, the upgrade body and the password change.
 */
@RunWith(AndroidJUnit4.class)
public class KeyBackupTest {

    private Context context;
    private StickProtocol stickProtocol;

    @Before
    public void setUp() {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        stickProtocol = new StickProtocol(context, "org.sticknet.test");
        stickProtocol.resetDatabase();
    }

    private JSONObject vectors() throws Exception {
        InputStream in = InstrumentationRegistry.getInstrumentation().getContext().getAssets().open("key_backup_vectors.json");
        byte[] bytes = new byte[in.available()];
        int read = in.read(bytes);
        in.close();
        return new JSONObject(new String(bytes, 0, read, StandardCharsets.UTF_8));
    }

    private static byte[] b64(String s) throws Exception {
        return Base64.decode(s);
    }

    @Test
    public void vectorsDeriveSealAndOpenToTheSharedBytes() throws Exception {
        JSONArray vectors = vectors().getJSONArray("vectors");
        int checked = 0;
        for (int i = 0; i < vectors.length(); i++) {
            JSONObject v = vectors.getJSONObject(i);
            if (v.getInt("format") != 2) continue;
            byte[] salt = b64(v.getString("backup_salt"));
            int set = v.getInt("parameter_set");
            byte[] master = KeyBackup.master(v.getString("password"), salt, set);
            assertArrayEquals(v.getString("name"), b64(v.getString("master")), master);
            byte[] kek = KeyBackup.kek(master);
            assertArrayEquals(v.getString("name"), b64(v.getString("kek")), kek);
            byte[] aad = KeyBackup.keyAad(v.getString("user_id"), v.getString("key_type"), v.getInt("key_id"));
            assertEquals(v.getString("aad"), new String(aad, StandardCharsets.UTF_8));
            byte[] sealed = KeyBackup.seal(kek, set, b64(v.getString("plaintext")), aad, b64(v.getString("nonce")));
            assertEquals(v.getString("name"), v.getString("cipher"), Base64.encodeBytes(sealed));
            assertArrayEquals(b64(v.getString("plaintext")), KeyBackup.open(kek, sealed, aad));
            assertEquals(2, KeyBackup.formatOf(v.getString("cipher")));
            assertEquals(set, KeyBackup.parameterSetOf(v.getString("cipher")));
            // The tampered variants: the same bytes under another slot's associated data, and one flipped bit.
            JSONObject tampered = v.getJSONObject("tampered");
            try {
                KeyBackup.open(kek, sealed, tampered.getString("other_key_id_aad").getBytes(StandardCharsets.UTF_8));
                fail(v.getString("name") + ": opened under another slot");
            } catch (GeneralSecurityException expected) {
            }
            try {
                KeyBackup.open(kek, b64(tampered.getString("bit_flipped_cipher")), aad);
                fail(v.getString("name") + ": a flipped bit opened");
            } catch (GeneralSecurityException expected) {
            }
            checked++;
        }
        assertEquals(3, checked);
    }

    @Test
    public void theV1VectorStillDecryptsThroughTheOldPath() throws Exception {
        JSONArray vectors = vectors().getJSONArray("vectors");
        for (int i = 0; i < vectors.length(); i++) {
            JSONObject v = vectors.getJSONObject(i);
            if (v.getInt("format") != 1) continue;
            assertEquals(1, KeyBackup.formatOf(v.getString("cipher")));
            assertArrayEquals(b64(v.getString("plaintext")), stickProtocol.pbDecrypt(v.getString("cipher"), v.getString("salt"), v.getString("password")));
        }
    }

    @Test
    public void formatsAreToldApartByLengthAndMarker() throws Exception {
        byte[] v1 = new byte[64];
        v1[0] = 0x02;  // a v1 cipher whose IV happens to start with the marker
        assertEquals(1, KeyBackup.formatOf(Base64.encodeBytes(v1)));
        byte[] v2 = new byte[62];
        v2[0] = 0x02; v2[1] = 0x01;
        assertEquals(2, KeyBackup.formatOf(Base64.encodeBytes(v2)));
        v2[1] = 0x09;
        assertEquals(0, KeyBackup.formatOf(Base64.encodeBytes(v2)));
        assertEquals(0, KeyBackup.formatOf(Base64.encodeBytes(new byte[61])));
        assertEquals(0, KeyBackup.formatOf("not base64"));
        assertEquals(0, KeyBackup.formatOf(null));
    }

    @Test
    public void aSealedKeyOpensOnlyUnderItsSlotAndKey() throws Exception {
        byte[] kek = KeyBackup.randomBytes(32);
        byte[] key = KeyBackup.randomBytes(32);
        byte[] sealed = KeyBackup.seal(kek, KeyBackup.PARAMETER_SET_64MIB, key, KeyBackup.keyAad("u", "pk", 7));
        assertEquals(KeyBackup.V2_KEY_CIPHER_LENGTH, sealed.length);
        assertArrayEquals(key, KeyBackup.open(kek, sealed, KeyBackup.keyAad("u", "pk", 7)));
        for (byte[] wrongAad : new byte[][]{KeyBackup.keyAad("u", "pk", 8), KeyBackup.keyAad("u", "ik", 7), KeyBackup.keyAad("v", "pk", 7)}) {
            try {
                KeyBackup.open(kek, sealed, wrongAad);
                fail("opened under another slot");
            } catch (GeneralSecurityException expected) {
            }
        }
        try {
            KeyBackup.open(KeyBackup.randomBytes(32), sealed, KeyBackup.keyAad("u", "pk", 7));
            fail("opened under another key");
        } catch (GeneralSecurityException expected) {
        }
        assertTrue(KeyBackup.isKnownParameterSet(KeyBackup.chooseParameterSet()));
    }

    // ---- restore, upgrade and password change through the library ----

    private static JSONObject entry(ECKeyPair pair, int id, String cipher, String salt, boolean active, boolean signed) throws Exception {
        JSONObject e = new JSONObject();
        e.put("id", id);
        e.put("public", Base64.encodeBytes(pair.getPublicKey().serialize()));
        e.put("cipher", cipher);
        e.put("salt", salt);
        e.put("active", active);
        e.put("timestamp", "1700000000000");
        if (signed) e.put("signature", Base64.encodeBytes(Curve.calculateSignature(pair.getPrivateKey(), pair.getPublicKey().serialize())));
        return e;
    }

    private JSONObject v1Entry(ECKeyPair pair, int id, String password, boolean active, boolean signed) throws Exception {
        HashMap<String, String> c = stickProtocol.pbEncrypt(pair.getPrivateKey().serialize(), password);
        return entry(pair, id, c.get("cipher"), c.get("salt"), active, signed);
    }

    private JSONObject v2Entry(ECKeyPair pair, int id, String keyType, byte[] kek, byte[] salt, String userId, boolean active, boolean signed) throws Exception {
        byte[] sealed = KeyBackup.seal(kek, KeyBackup.PARAMETER_SET_32MIB, pair.getPrivateKey().serialize(), KeyBackup.keyAad(userId, keyType, id));
        return entry(pair, id, Base64.encodeBytes(sealed), Base64.encodeBytes(salt), active, signed);
    }

    private JSONObject bundle(JSONArray iks, JSONArray spks, JSONArray pks) throws Exception {
        JSONObject b = new JSONObject();
        b.put("localId", 1234);
        b.put("identityKeys", iks);
        b.put("signedPreKeys", spks);
        b.put("preKeys", pks);
        b.put("senderKeys", new JSONArray());
        return b;
    }

    @Test
    public void aMixedBundleRestoresAndMarksTheAccountForUpgrade() throws Exception {
        String password = "correct horse", userId = "user-1";
        byte[] salt = KeyBackup.randomBytes(32);
        byte[] kek = KeyBackup.deriveKek(password, salt, KeyBackup.PARAMETER_SET_32MIB);
        ECKeyPair ik = Curve.generateKeyPair(), spk = Curve.generateKeyPair(), pk1 = Curve.generateKeyPair(), pk2 = Curve.generateKeyPair();
        JSONObject bundle = bundle(
                new JSONArray().put(v1Entry(ik, 1, password, true, false)),
                new JSONArray().put(v2Entry(spk, 1, "spk", kek, salt, userId, true, true)),
                new JSONArray().put(v1Entry(pk1, 1, password, false, false)).put(v2Entry(pk2, 2, "pk", kek, salt, userId, false, false)));
        assertTrue(stickProtocol.reInitialize(bundle, password, userId, null));
        MyProtocolStore store = new MyProtocolStore(context);
        assertArrayEquals(pk2.getPrivateKey().serialize(), store.loadPreKey(2).getKeyPair().getPrivateKey().serialize());
        assertArrayEquals(spk.getPrivateKey().serialize(), store.loadSignedPreKey(1).getKeyPair().getPrivateKey().serialize());
        assertEquals(1, Preferences.getActiveIdentityKeyId(context));
        assertTrue("a v1 row was seen", stickProtocol.needsBackupUpgrade());
        assertEquals(Base64.encodeBytes(salt), Preferences.getBackupSalt(context));
        assertEquals(KeyBackup.PARAMETER_SET_32MIB, Preferences.getBackupParameterSet(context));

        // The upgrade body: every row v2 under the account's salt, each decryptable and bound to its slot. The flag
        // stays until the app reports the server accepted the upload.
        JSONObject upgrade = stickProtocol.upgradeKeyCiphers(bundle, password, null);
        assertTrue(stickProtocol.needsBackupUpgrade());
        stickProtocol.backupUpgradeDone();
        assertFalse(stickProtocol.needsBackupUpgrade());
        for (String group : new String[]{"preKeys", "signedPreKeys", "identityKeys"}) {
            JSONArray rows = upgrade.getJSONArray(group);
            for (int i = 0; i < rows.length(); i++) {
                JSONObject row = rows.getJSONObject(i);
                assertEquals(2, KeyBackup.formatOf(row.getString("cipher")));
                assertEquals(Base64.encodeBytes(salt), row.getString("salt"));
            }
        }
        JSONObject ikRow = upgrade.getJSONArray("identityKeys").getJSONObject(0);
        assertArrayEquals(ik.getPrivateKey().serialize(),
                KeyBackup.open(kek, b64(ikRow.getString("cipher")), KeyBackup.keyAad(userId, "ik", 1)));
        assertEquals(2, upgrade.getJSONArray("preKeys").length());
    }

    @Test
    public void aTamperedOrForeignRowRefusesTheWholeRestoreAndNothingIsKept() throws Exception {
        String password = "correct horse", userId = "user-1";
        ECKeyPair ik = Curve.generateKeyPair(), spk = Curve.generateKeyPair(), pk = Curve.generateKeyPair(), other = Curve.generateKeyPair();
        // A v1 prekey row whose cipher belongs to another key pair: decrypts, but does not pair with its public key.
        HashMap<String, String> foreign = stickProtocol.pbEncrypt(other.getPrivateKey().serialize(), password);
        JSONObject bundle = bundle(
                new JSONArray().put(v1Entry(ik, 1, password, true, false)),
                new JSONArray().put(v1Entry(spk, 1, password, true, true)),
                new JSONArray().put(entry(pk, 1, foreign.get("cipher"), foreign.get("salt"), false, false)));
        assertFalse(stickProtocol.reInitialize(bundle, password, userId, null));
        assertEquals(0, DatabaseFactory.getIdentityKeyDatabase(context).getAllIdentityKeys().size());
        assertNull(Preferences.getBackupSalt(context));
        // A wrong password on an all-v1 bundle is refused the same way.
        JSONObject good = bundle(
                new JSONArray().put(v1Entry(ik, 1, password, true, false)),
                new JSONArray().put(v1Entry(spk, 1, password, true, true)),
                new JSONArray().put(v1Entry(pk, 1, password, false, false)));
        assertFalse(stickProtocol.reInitialize(good, "wrong password", userId, null));
        assertTrue(stickProtocol.reInitialize(good, password, userId, null));
        // A refused bundle leaves an existing account exactly as it was.
        assertFalse(stickProtocol.reInitialize(bundle, password, userId, null));
        assertEquals(1, DatabaseFactory.getIdentityKeyDatabase(context).getAllIdentityKeys().size());
        assertEquals(userId, android.preference.PreferenceManager.getDefaultSharedPreferences(context).getString("userId", null));
        // A malformed public key on a row is a refusal too, not a row without one.
        JSONObject damaged = bundle(
                new JSONArray().put(v1Entry(ik, 1, password, true, false)),
                new JSONArray().put(v1Entry(spk, 1, password, true, true)),
                new JSONArray().put(v1Entry(pk, 1, password, false, false).put("public", "not base64!")));
        assertFalse(stickProtocol.reInitialize(damaged, password, userId, null));
        try {
            stickProtocol.reEncryptKeys(damaged, password, "new", null);
            fail("re-encrypted a row whose public key is malformed");
        } catch (Exception expected) {
        }
    }

    @Test
    public void aPasswordChangeResealsTheBundleUnderAFreshSaltInV2() throws Exception {
        String current = "old password", next = "new password", userId = "user-1";
        ECKeyPair ik = Curve.generateKeyPair(), spk = Curve.generateKeyPair(), pk = Curve.generateKeyPair();
        JSONObject bundle = bundle(
                new JSONArray().put(v1Entry(ik, 1, current, true, false)),
                new JSONArray().put(v1Entry(spk, 1, current, true, true)),
                new JSONArray().put(v1Entry(pk, 5, current, false, false)));
        assertTrue(stickProtocol.reInitialize(bundle, current, userId, null));
        JSONObject result = stickProtocol.reEncryptKeys(bundle, current, next, null);
        JSONObject pkRow = result.getJSONArray("preKeys").getJSONObject(0);
        assertEquals(5, pkRow.getInt("id"));
        assertEquals(2, KeyBackup.formatOf(pkRow.getString("cipher")));
        String newSalt = pkRow.getString("salt");
        assertEquals(newSalt, result.getJSONArray("identityKeys").getJSONObject(0).getString("salt"));
        byte[] kek = KeyBackup.deriveKek(next, b64(newSalt), KeyBackup.parameterSetOf(pkRow.getString("cipher")));
        assertArrayEquals(pk.getPrivateKey().serialize(), KeyBackup.open(kek, b64(pkRow.getString("cipher")), KeyBackup.keyAad(userId, "pk", 5)));
        // A wrong current password produces nothing.
        try {
            stickProtocol.reEncryptKeys(bundle, "wrong", next, null);
            fail("re-encrypted under a wrong current password");
        } catch (Exception expected) {
        }
        // Until the server accepts the change nothing is in force: keys this device writes meanwhile are sealed
        // under the password it still holds and not under the fresh salt, and the stored password is the old one.
        JSONArray fresh = stickProtocol.generatePreKeys(100, 2);
        assertEquals(2, KeyBackup.formatOf(fresh.getJSONObject(0).getString("cipher")));
        assertNotEquals("the fresh salt is not the account's yet", newSalt, fresh.getJSONObject(0).getString("salt"));
        assertNotEquals(fresh.getJSONObject(0).getString("cipher"), fresh.getJSONObject(1).getString("cipher"));
        byte[] oldKek = KeyBackup.deriveKek(current, b64(fresh.getJSONObject(0).getString("salt")), KeyBackup.parameterSetOf(fresh.getJSONObject(0).getString("cipher")));
        MyProtocolStore store = new MyProtocolStore(context);
        assertArrayEquals(store.loadPreKey(100).getKeyPair().getPrivateKey().serialize(),
                KeyBackup.open(oldKek, b64(fresh.getJSONObject(0).getString("cipher")), KeyBackup.keyAad(userId, "pk", 100)));
        assertEquals(current, stickProtocol.recoverPassword(userId));
        // The integrator's data re-sealed for the same change lands under the same fresh salt, opened with the
        // stored (current) password, whether it was v1 or v2 before.
        byte[] secret = "vault secret".getBytes(StandardCharsets.UTF_8);
        HashMap<String, String> v1Data = stickProtocol.pbEncrypt(secret, current);
        HashMap<String, String> v2Data = stickProtocol.encryptData(secret, "vault");
        HashMap<String, String> movedV1 = stickProtocol.reEncryptData(v1Data.get("cipher"), v1Data.get("salt"), "vault", current, next);
        HashMap<String, String> movedV2 = stickProtocol.reEncryptData(v2Data.get("cipher"), v2Data.get("salt"), "vault", current, next);
        assertEquals(newSalt, movedV1.get("salt"));
        assertEquals(newSalt, movedV2.get("salt"));
        assertArrayEquals(secret, KeyBackup.open(kek, b64(movedV1.get("cipher")), KeyBackup.dataAad(userId, "vault")));
        assertArrayEquals(secret, KeyBackup.open(kek, b64(movedV2.get("cipher")), KeyBackup.dataAad(userId, "vault")));
        try {
            stickProtocol.reEncryptData(v2Data.get("cipher"), v2Data.get("salt"), "note", current, next);
            fail("re-sealed data under another purpose");
        } catch (Exception expected) {
        }
        try {
            stickProtocol.reEncryptData(v2Data.get("cipher"), v2Data.get("salt"), "vault", "wrong", next);
            fail("re-sealed data under a wrong current password");
        } catch (Exception expected) {
        }
        // A commit for a password that was never prepared changes nothing; abandoning drops the target, so the
        // next change starts a new salt.
        assertFalse(stickProtocol.commitPasswordChange("another"));
        assertEquals(current, stickProtocol.recoverPassword(userId));
        stickProtocol.abandonPasswordChange();
        assertFalse("abandoned", stickProtocol.commitPasswordChange(next));
        // A new password the Keychain refuses to store (an empty one) is not committed: the old password and the
        // old backup salt stay in force, and nothing is remembered on the strength of the attempt.
        String saltBeforeRefusal = Preferences.getBackupSalt(context);
        stickProtocol.reEncryptKeys(bundle, current, "", null);
        assertFalse("a password the Keychain did not store", stickProtocol.commitPasswordChange(""));
        assertEquals(current, stickProtocol.recoverPassword(userId));
        assertEquals(saltBeforeRefusal, Preferences.getBackupSalt(context));
        String secondSalt = stickProtocol.reEncryptKeys(bundle, current, next, null).getJSONArray("preKeys").getJSONObject(0).getString("salt");
        assertNotEquals(newSalt, secondSalt);
        // The server accepted: the new password is the stored one, the fresh salt the account's, and the re-sealed
        // data reads back through the ordinary path.
        HashMap<String, String> moved = stickProtocol.reEncryptData(v2Data.get("cipher"), v2Data.get("salt"), "vault", current, next);
        assertTrue(stickProtocol.commitPasswordChange(next));
        assertEquals(next, stickProtocol.recoverPassword(userId));
        assertEquals(secondSalt, Preferences.getBackupSalt(context));
        assertArrayEquals(secret, stickProtocol.decryptData(moved.get("cipher"), moved.get("salt"), "vault"));
        JSONArray after = stickProtocol.generatePreKeys(200, 1);
        assertEquals(secondSalt, after.getJSONObject(0).getString("salt"));
        assertFalse("a commit is one-shot", stickProtocol.commitPasswordChange(next));
    }

    @Test
    public void dataOfTheIntegratorIsSealedUnderTheAccountKekAndOldDataStillReads() throws Exception {
        String password = "correct horse", userId = "user-1";
        ECKeyPair ik = Curve.generateKeyPair(), spk = Curve.generateKeyPair();
        JSONObject bundle = bundle(new JSONArray().put(v1Entry(ik, 1, password, true, false)),
                new JSONArray().put(v1Entry(spk, 1, password, true, true)), new JSONArray());
        assertTrue(stickProtocol.reInitialize(bundle, password, userId, null));
        byte[] secret = "vault secret".getBytes(StandardCharsets.UTF_8);
        HashMap<String, String> sealed = stickProtocol.encryptData(secret, "vault");
        assertArrayEquals(secret, stickProtocol.decryptData(sealed.get("cipher"), sealed.get("salt"), "vault"));
        try {
            stickProtocol.decryptData(sealed.get("cipher"), sealed.get("salt"), "note");
            fail("opened under another purpose");
        } catch (GeneralSecurityException expected) {
        }
        HashMap<String, String> old = stickProtocol.pbEncrypt(secret, password);
        assertArrayEquals(secret, stickProtocol.decryptData(old.get("cipher"), old.get("salt"), "vault"));
        // A 34-byte plaintext seals to exactly 64 bytes, the v1 length: still read as v2.
        byte[] sized = KeyBackup.randomBytes(34);
        HashMap<String, String> sized64 = stickProtocol.encryptData(sized, "vault");
        assertEquals(64, b64(sized64.get("cipher")).length);
        assertArrayEquals(sized, stickProtocol.decryptData(sized64.get("cipher"), sized64.get("salt"), "vault"));
        // A v1 cipher whose IV starts with the v2 marker and a known set falls through to the v1 path. The IV is
        // public, so forcing those two bytes only garbles the first plaintext block, which pbDecrypt still returns.
        byte[] forged = b64(old.get("cipher"));
        forged[0] = 0x02; forged[1] = 0x01;
        byte[] out = stickProtocol.decryptData(Base64.encodeBytes(forged), old.get("salt"), "vault");
        assertEquals(secret.length, out.length);
        assertTrue(stickProtocol.unlock());
    }
}
