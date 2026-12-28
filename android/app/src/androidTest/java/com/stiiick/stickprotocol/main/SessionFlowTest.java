package com.stiiick.stickprotocol.main;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.UUID;

/**
 * The session paths an integrator runs right after registration and right after login, against the account's
 * own bundle: a pairwise session with oneself, a sticky session created on it, and the restore of both from the
 * server's login bundle. The register flow of the app builds exactly this sequence before its first upload.
 */
@RunWith(AndroidJUnit4.class)
public class SessionFlowTest {

    private Context context;
    private StickProtocol stickProtocol;

    @Before
    public void setUp() {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        stickProtocol = new StickProtocol(context, "org.sticknet.test");
        stickProtocol.resetDatabase();
    }

    /** The bundle the server hands out for the account from what initialize uploaded. */
    private static JSONObject ownBundle(JSONObject registration, String userId) throws Exception {
        JSONObject identityKey = registration.getJSONObject("identityKey");
        JSONObject signedPreKey = registration.getJSONObject("signedPreKey");
        JSONObject preKey = registration.getJSONArray("preKeys").getJSONObject(0);
        JSONObject bundle = new JSONObject();
        bundle.put("userId", userId);
        bundle.put("localId", registration.getInt("localId"));
        bundle.put("identityKey", identityKey.getString("public"));
        bundle.put("identityKeyId", identityKey.getInt("id"));
        bundle.put("signedPreKey", signedPreKey.getString("public"));
        bundle.put("signedPreKeyId", signedPreKey.getInt("id"));
        bundle.put("signature", signedPreKey.getString("signature"));
        bundle.put("preKey", preKey.getString("public"));
        bundle.put("preKeyId", preKey.getInt("id"));
        return bundle;
    }

    @Test
    public void registrationBuildsOwnPairwiseSessionAndStickySession() throws Exception {
        String userId = UUID.randomUUID().toString();
        JSONObject registration = stickProtocol.initialize(userId, "correct horse", null);
        assertNotNull(registration);

        stickProtocol.initPairwiseSession(ownBundle(registration, userId));
        assertTrue(stickProtocol.pairwiseSessionExists(userId));

        String stickId = UUID.randomUUID() + "0";
        JSONObject senderKey = stickProtocol.createStickySession(userId, stickId);
        assertNotNull(senderKey);
        assertTrue(senderKey.getInt("id") >= 0);
        assertNotNull(senderKey.getString("key"));
        assertTrue(stickProtocol.sessionExists(userId, stickId));

        String cipher = stickProtocol.encryptText(userId, stickId, "hello", true);
        assertNotNull(cipher);
        assertEquals("hello", stickProtocol.decryptText(userId, stickId, cipher, true));
        assertEquals(1, stickProtocol.getChainStep(userId, stickId));
    }

    @Test
    public void loginRestoresKeysAndOwnStickySession() throws Exception {
        String userId = UUID.randomUUID().toString();
        String password = "correct horse";
        JSONObject registration = stickProtocol.initialize(userId, password, null);
        stickProtocol.initPairwiseSession(ownBundle(registration, userId));
        String stickId = UUID.randomUUID() + "0";
        JSONObject senderKey = stickProtocol.createStickySession(userId, stickId);
        String cipher = stickProtocol.encryptText(userId, stickId, "hello", true);

        // The login bundle: every key as uploaded, flagged active, plus the account's own sender key.
        JSONObject identityKey = registration.getJSONObject("identityKey").put("active", true);
        JSONObject signedPreKey = registration.getJSONObject("signedPreKey").put("active", true);
        JSONObject ownKey = new JSONObject()
                .put("stickId", stickId)
                .put("id", senderKey.getInt("id"))
                .put("step", 1)
                .put("key", senderKey.getString("key"))
                .put("identityKeyId", identityKey.getInt("id"))
                .put("preKeyId", registration.getJSONArray("preKeys").getJSONObject(0).getInt("id"));
        JSONObject bundle = new JSONObject()
                .put("localId", registration.getInt("localId"))
                .put("identityKeys", new JSONArray().put(identityKey))
                .put("signedPreKeys", new JSONArray().put(signedPreKey))
                .put("preKeys", registration.getJSONArray("preKeys"))
                .put("senderKeys", new JSONArray().put(ownKey));

        stickProtocol.resetDatabase();
        assertTrue(stickProtocol.reInitialize(bundle, password, userId, null));
        assertTrue(stickProtocol.sessionExists(userId, stickId));
        assertEquals("hello", stickProtocol.decryptText(userId, stickId, cipher, true));
        assertEquals(0, stickProtocol.pendingIdentityChanges().length());
        assertEquals(1, stickProtocol.getChainStep(userId, stickId));
    }
}
