package com.stiiick.stickprotocol.main;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.stiiick.stickprotocol.util.Base64;
import com.stiiick.stickprotocol.util.IdentityKeyUtil;
import com.stiiick.stickprotocol.util.Preferences;

import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.whispersystems.libsignal.IdentityKey;
import org.whispersystems.libsignal.IdentityKeyPair;
import org.whispersystems.libsignal.InvalidKeyIdException;
import org.whispersystems.libsignal.SessionBuilder;
import org.whispersystems.libsignal.SessionCipher;
import org.whispersystems.libsignal.SignalProtocolAddress;
import org.whispersystems.libsignal.ecc.Curve;
import org.whispersystems.libsignal.ecc.ECKeyPair;
import org.whispersystems.libsignal.ecc.ECPublicKey;
import org.whispersystems.libsignal.groups.GroupSessionBuilder;
import org.whispersystems.libsignal.groups.SenderKeyName;
import org.whispersystems.libsignal.groups.state.SenderKeyRecord;
import org.whispersystems.libsignal.groups.state.SenderKeyStore;
import org.whispersystems.libsignal.protocol.CiphertextMessage;
import org.whispersystems.libsignal.state.PreKeyBundle;
import org.whispersystems.libsignal.state.PreKeyRecord;
import org.whispersystems.libsignal.state.SessionRecord;
import org.whispersystems.libsignal.state.SignalProtocolStore;
import org.whispersystems.libsignal.state.SignedPreKeyRecord;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Identity keys selected by id instead of a process-wide swap: a message a peer encrypted to an older identity key
 * of this account opens with that key while the active one stays active, a rotation returns the signed prekey it
 * signed, and the pairwise session reports the identity key it was built against. The peer is an in-memory
 * libsignal store, so both ends of the session are real.
 */
@RunWith(AndroidJUnit4.class)
public class IdentityKeyBindingTest {

    private static final String USER = "5a71cdda-77d0-40ab-b232-289888062562";
    private static final String PEER = "9b8a7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    private static final String PASSWORD = "correct horse";
    private Context context;
    private StickProtocol stickProtocol;

    @Before
    public void setUp() {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        stickProtocol = new StickProtocol(context, "org.sticknet.test");
        stickProtocol.resetDatabase();
    }

    /** A peer: its own identity, sessions and sender keys in memory, building a session from this account's bundle. */
    private static final class Peer implements SignalProtocolStore, SenderKeyStore {
        final IdentityKeyPair identity;
        final Map<String, SessionRecord> sessions = new HashMap<>();
        final Map<String, SenderKeyRecord> senderKeys = new HashMap<>();

        Peer() {
            ECKeyPair pair = Curve.generateKeyPair();
            identity = new IdentityKeyPair(new IdentityKey(pair.getPublicKey()), pair.getPrivateKey());
        }

        /** Seals `text` to the account over a fresh session built from its registration bundle. */
        String seal(JSONObject registration, String text) throws Exception {
            JSONObject ik = registration.getJSONObject("identityKey"), spk = registration.getJSONObject("signedPreKey");
            JSONObject pk = registration.getJSONArray("preKeys").getJSONObject(0);
            PreKeyBundle bundle = new PreKeyBundle(registration.getInt("localId"), 0, pk.getInt("id"),
                    Curve.decodePoint(Base64.decode(pk.getString("public")), 0), spk.getInt("id"),
                    Curve.decodePoint(Base64.decode(spk.getString("public")), 0), Base64.decode(spk.getString("signature")),
                    new IdentityKey(Base64.decode(ik.getString("public")), 0));
            SignalProtocolAddress account = new SignalProtocolAddress(USER, 0);
            new SessionBuilder(this, account).process(bundle);
            CiphertextMessage message = new SessionCipher(this, account).encrypt(text.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeBytes(message.serialize());
        }

        public IdentityKeyPair getIdentityKeyPair() { return identity; }
        public int getLocalRegistrationId() { return 4242; }
        public boolean saveIdentity(SignalProtocolAddress a, IdentityKey k) { return false; }
        public boolean isTrustedIdentity(SignalProtocolAddress a, IdentityKey k, Direction d) { return true; }
        public IdentityKey getIdentity(SignalProtocolAddress a) { return null; }
        public PreKeyRecord loadPreKey(int id) throws InvalidKeyIdException { throw new InvalidKeyIdException("none"); }
        public void storePreKey(int id, PreKeyRecord r) {}
        public boolean containsPreKey(int id) { return false; }
        public void removePreKey(int id) {}
        public SessionRecord loadSession(SignalProtocolAddress a) { SessionRecord r = sessions.get(a.toString()); return r == null ? new SessionRecord() : r; }
        public List<Integer> getSubDeviceSessions(String name) { return new ArrayList<>(); }
        public void storeSession(SignalProtocolAddress a, SessionRecord r) { sessions.put(a.toString(), r); }
        public boolean containsSession(SignalProtocolAddress a) { return sessions.containsKey(a.toString()); }
        public void deleteSession(SignalProtocolAddress a) { sessions.remove(a.toString()); }
        public void deleteAllSessions(String name) { sessions.clear(); }
        public SignedPreKeyRecord loadSignedPreKey(int id) throws InvalidKeyIdException { throw new InvalidKeyIdException("none"); }
        public List<SignedPreKeyRecord> loadSignedPreKeys() { return new ArrayList<>(); }
        public void storeSignedPreKey(int id, SignedPreKeyRecord r) {}
        public boolean containsSignedPreKey(int id) { return false; }
        public void removeSignedPreKey(int id) {}
        public void storeSenderKey(SenderKeyName name, SenderKeyRecord record) { senderKeys.put(name.serialize(), record); }
        public SenderKeyRecord loadSenderKey(SenderKeyName name) { SenderKeyRecord r = senderKeys.get(name.serialize()); return r == null ? new SenderKeyRecord() : r; }
    }

    @Test
    public void aKeyEncryptedToARetiredIdentityKeyOpensWithoutTouchingTheActiveOne() throws Exception {
        JSONObject registration = stickProtocol.initialize(USER, PASSWORD, null);
        int firstId = Preferences.getActiveIdentityKeyId(context);
        Peer peer = new Peer();
        String sealed = peer.seal(registration, "chain key material");

        // The account rotates: a new identity key with the signed prekey it signed, returned together, but nothing
        // is active until the server accepted the upload and the rotation is committed.
        int firstSpkId = Preferences.getActiveSignedPreKeyId(context);
        JSONObject rotation = stickProtocol.refreshIdentityKey(0);
        assertNotNull(rotation);
        assertEquals("still the old identity key until the server accepts", firstId, Preferences.getActiveIdentityKeyId(context));
        assertEquals(firstSpkId, Preferences.getActiveSignedPreKeyId(context));
        assertNotEquals(firstId, rotation.getInt("id"));
        // A second attempt before any commit (the upload failed) discards the first pair and prepares a fresh one.
        JSONObject retry = stickProtocol.refreshIdentityKey(0);
        assertNotNull(retry);
        assertNotEquals(rotation.getInt("id"), retry.getInt("id"));
        assertNull("the discarded key is gone", IdentityKeyUtil.getIdentityKeyPair(context, rotation.getInt("id")));
        rotation = retry;
        assertTrue(stickProtocol.commitIdentityKeyRotation());
        assertFalse("a commit is one-shot", stickProtocol.commitIdentityKeyRotation());
        int secondId = Preferences.getActiveIdentityKeyId(context);
        assertNotEquals(firstId, secondId);
        assertEquals(secondId, rotation.getInt("id"));
        JSONObject signedPreKey = rotation.getJSONObject("signedPreKey");
        assertEquals(Preferences.getActiveSignedPreKeyId(context), signedPreKey.getInt("id"));
        ECPublicKey newIdentity = Curve.decodePoint(Base64.decode(rotation.getString("public")), 0);
        assertTrue("the embedded signed prekey is signed by the new identity key",
                Curve.verifySignature(newIdentity, Base64.decode(signedPreKey.getString("public")), Base64.decode(signedPreKey.getString("signature"))));
        assertEquals(2, KeyBackup.formatOf(signedPreKey.getString("cipher")));

        // The sealed key names the retired identity key: it opens with it, and the active key stays the new one.
        assertNull("the active (new) key cannot open a message sealed to the old one", stickProtocol.decryptStickyKey(PEER, sealed, secondId));
        assertEquals("chain key material", stickProtocol.decryptStickyKey(PEER, sealed, firstId));
        assertEquals(secondId, Preferences.getActiveIdentityKeyId(context));
        assertNull("a key the account never had", stickProtocol.decryptStickyKey(PEER, sealed, 9999));
        assertEquals(secondId, Preferences.getActiveIdentityKeyId(context));
        // The session that was built records the peer's identity, which a standard-key upload to the peer would name.
        assertEquals(Base64.encodeBytes(peer.identity.getPublicKey().serialize()), stickProtocol.getRemoteIdentityKey(PEER));
        assertNull("no session with an unknown one-time id", stickProtocol.getRemoteIdentityKey("00000000-0000-4000-8000-000000000000"));
        assertNull("not a session key at all", stickProtocol.getRemoteIdentityKey("nobody"));
    }

    @Test
    public void aStandardKeyOpensOnlyWithTheIdentityKeyTheSenderNamed() throws Exception {
        JSONObject registration = stickProtocol.initialize(USER, PASSWORD, null);
        int firstId = Preferences.getActiveIdentityKeyId(context);
        Peer peer = new Peer();
        // The peer's standard-session sender key for the group, sealed to this account before the rotation.
        SenderKeyName name = new SenderKeyName("group-1", new SignalProtocolAddress(PEER, 0));
        String distribution = Base64.encodeBytes(new GroupSessionBuilder(peer).create(name).serialize());
        String sealed = peer.seal(registration, distribution);
        stickProtocol.refreshIdentityKey(0);
        assertTrue(stickProtocol.commitIdentityKeyRotation());

        // Without the id the active key is tried and the key does not open: no group session.
        stickProtocol.initStandardGroupSession(PEER, "group-1", sealed);
        assertFalse(stickProtocol.sessionExists(PEER, "group-1"));
        // Named by the sender's upload (the server's identityKeyIds), it opens with the retired key.
        stickProtocol.initStandardGroupSession(PEER, "group-1", sealed, firstId);
        assertTrue(stickProtocol.sessionExists(PEER, "group-1"));
    }
}
