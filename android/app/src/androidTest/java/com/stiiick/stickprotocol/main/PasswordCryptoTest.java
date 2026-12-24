package com.stiiick.stickprotocol.main;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.fail;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.security.SecureRandom;
import java.util.HashMap;

@RunWith(AndroidJUnit4.class)
public class PasswordCryptoTest {

    private StickProtocol stickProtocol;

    @Before
    public void setUp() {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        stickProtocol = new StickProtocol(context, "org.sticknet.test");
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }

    @Test
    public void passwordEncryptionRoundTripsAndRefusesShortInput() throws Exception {
        byte[] secret = random(32);
        HashMap<String, String> cipher = stickProtocol.pbEncrypt(secret, "correct horse");
        assertArrayEquals(secret, stickProtocol.pbDecrypt(cipher.get("cipher"), cipher.get("salt"), "correct horse"));

        for (String bad : new String[]{"", Base64.encodeBytes(random(16)), Base64.encodeBytes(random(20))}) {
            try {
                stickProtocol.pbDecrypt(bad, cipher.get("salt"), "correct horse");
                fail("accepted a ciphertext of length " + bad.length());
            } catch (IllegalArgumentException expected) {
                // right: refused before any slicing
            }
        }
    }

    @Test
    public void bundleIsReEncryptedUnderTheNewPasswordAndNothingElse() throws Exception {
        String current = "old password", next = "new password";
        byte[][] privateKeys = {random(32), random(32), random(32), random(32)};
        JSONObject bundle = new JSONObject();
        bundle.put("preKeys", new JSONArray().put(entry(1, privateKeys[0], current)).put(entry(2, privateKeys[1], current)));
        bundle.put("signedPreKeys", new JSONArray().put(entry(3, privateKeys[2], current)));
        bundle.put("identityKeys", new JSONArray().put(entry(4, privateKeys[3], current)));

        JSONObject result = stickProtocol.reEncryptKeys(bundle, current, next, null);
        assertEquals(2, result.getJSONArray("preKeys").length());
        assertEquals(1, result.getJSONArray("signedPreKeys").length());
        assertEquals(1, result.getJSONArray("identityKeys").length());
        JSONObject first = result.getJSONArray("preKeys").getJSONObject(0);
        assertEquals(1, first.getInt("id"));
        assertNotEquals(bundle.getJSONArray("preKeys").getJSONObject(0).getString("cipher"), first.getString("cipher"));
        assertArrayEquals(privateKeys[0], stickProtocol.pbDecrypt(first.getString("cipher"), first.getString("salt"), next));
        JSONObject identity = result.getJSONArray("identityKeys").getJSONObject(0);
        assertEquals(4, identity.getInt("id"));
        assertArrayEquals(privateKeys[3], stickProtocol.pbDecrypt(identity.getString("cipher"), identity.getString("salt"), next));
    }

    @Test
    public void wrongCurrentPasswordProducesNothing() throws Exception {
        JSONObject bundle = new JSONObject();
        bundle.put("preKeys", new JSONArray().put(entry(1, random(32), "right")));
        bundle.put("signedPreKeys", new JSONArray());
        bundle.put("identityKeys", new JSONArray());
        try {
            stickProtocol.reEncryptKeys(bundle, "wrong", "new", null);
            fail("re-encrypted with the wrong current password");
        } catch (Exception expected) {
            // decryption fails; the caller gets no partial result
        }
    }

    private JSONObject entry(int id, byte[] privateKey, String password) throws Exception {
        HashMap<String, String> cipher = stickProtocol.pbEncrypt(privateKey, password);
        return new JSONObject().put("id", id).put("cipher", cipher.get("cipher")).put("salt", cipher.get("salt"));
    }
}
