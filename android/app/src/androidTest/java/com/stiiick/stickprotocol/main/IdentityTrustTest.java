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

import org.json.JSONArray;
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
import org.whispersystems.libsignal.groups.state.SenderKeyRecord;
import org.whispersystems.libsignal.groups.SenderKeyName;
import org.whispersystems.libsignal.groups.state.SenderKeyStore;
import org.whispersystems.libsignal.protocol.CiphertextMessage;
import org.whispersystems.libsignal.protocol.SignalMessage;
import org.whispersystems.libsignal.state.PreKeyBundle;
import org.whispersystems.libsignal.state.PreKeyRecord;
import org.whispersystems.libsignal.state.SessionRecord;
import org.whispersystems.libsignal.state.SignalProtocolStore;
import org.whispersystems.libsignal.state.SignedPreKeyRecord;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Identity key chains and trust on first use: the rotation signature, the chain decision, what the store records
 * when a contact's key changes in a message, and the typed pairwise ciphertexts.
 */
@RunWith(AndroidJUnit4.class)
public class IdentityTrustTest {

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

    /** A peer with its own identity and in-memory stores, sealing to this account's registration bundle. */
    private static final class Peer implements SignalProtocolStore, SenderKeyStore {
        final IdentityKeyPair identity;
        final Map<String, SessionRecord> sessions = new HashMap<>();
        final Map<String, SenderKeyRecord> senderKeys = new HashMap<>();

        Peer() {
            ECKeyPair pair = Curve.generateKeyPair();
            identity = new IdentityKeyPair(new IdentityKey(pair.getPublicKey()), pair.getPrivateKey());
        }

        void buildSession(JSONObject registration, int preKeyIndex) throws Exception {
            JSONObject ik = registration.getJSONObject("identityKey"), spk = registration.getJSONObject("signedPreKey");
            JSONObject pk = registration.getJSONArray("preKeys").getJSONObject(preKeyIndex);
            PreKeyBundle bundle = new PreKeyBundle(registration.getInt("localId"), 0, pk.getInt("id"),
                    Curve.decodePoint(Base64.decode(pk.getString("public")), 0), spk.getInt("id"),
                    Curve.decodePoint(Base64.decode(spk.getString("public")), 0), Base64.decode(spk.getString("signature")),
                    new IdentityKey(Base64.decode(ik.getString("public")), 0));
            new SessionBuilder(this, new SignalProtocolAddress(USER, 0)).process(bundle);
        }

        CiphertextMessage encrypt(String text) throws Exception {
            return new SessionCipher(this, new SignalProtocolAddress(USER, 0)).encrypt(text.getBytes(StandardCharsets.UTF_8));
        }

        String seal(JSONObject registration, int preKeyIndex, String text) throws Exception {
            buildSession(registration, preKeyIndex);
            return Base64.encodeBytes(encrypt(text).serialize());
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

    /** A chain link signed by `signer` (null for a root), as the server would serve it. */
    private static IdentityChain.Entry link(int id, ECKeyPair key, Integer prevId, ECKeyPair signer, String timestamp) throws Exception {
        byte[] publicKey = new IdentityKey(key.getPublicKey()).serialize();
        byte[] signature = signer == null ? null : IdentityChain.sign(signer.getPrivateKey(), id, publicKey, timestamp);
        return new IdentityChain.Entry(id, publicKey, prevId, signature, timestamp);
    }

    private static JSONArray json(List<IdentityChain.Entry> chain) throws Exception {
        JSONArray out = new JSONArray();
        for (IdentityChain.Entry entry : chain) {
            JSONObject link = new JSONObject();
            link.put("id", entry.id);
            link.put("public", Base64.encodeBytes(entry.publicKey));
            link.put("prevKeyId", entry.prevKeyId == null ? JSONObject.NULL : entry.prevKeyId);
            link.put("signature", entry.signature == null ? JSONObject.NULL : Base64.encodeBytes(entry.signature));
            link.put("timestamp", entry.timestamp);
            out.put(link);
        }
        return out;
    }

    private static JSONArray chainOf(IdentityKeyPair... identities) throws Exception {
        JSONArray out = new JSONArray();
        for (IdentityKeyPair identity : identities) {
            JSONObject link = new JSONObject();
            link.put("id", out.length() + 1);
            link.put("public", Base64.encodeBytes(identity.getPublicKey().serialize()));
            link.put("prevKeyId", JSONObject.NULL);
            link.put("signature", JSONObject.NULL);
            link.put("timestamp", "1700000000000");
            out.put(link);
        }
        return out;
    }

    @Test
    public void aRotationIsSignedByTheKeyItReplaces() throws Exception {
        stickProtocol.initialize(USER, PASSWORD, null);
        int firstId = Preferences.getActiveIdentityKeyId(context);
        IdentityKeyPair first = IdentityKeyUtil.getIdentityKeyPair(context, firstId);
        JSONObject rotation = stickProtocol.refreshIdentityKey(0);
        assertNotNull(rotation);
        assertEquals(firstId, rotation.getInt("prevKeyId"));
        byte[] newPublic = Base64.decode(rotation.getString("public"));
        byte[] message = IdentityChain.rotationMessage(rotation.getInt("id"), newPublic, rotation.getString("timestamp"));
        assertTrue("the previous identity key signed the new one", Curve.verifySignature(first.getPublicKey().getPublicKey(), message, Base64.decode(rotation.getString("signature"))));
        assertFalse("not by the new key itself", Curve.verifySignature(Curve.decodePoint(newPublic, 0), message, Base64.decode(rotation.getString("signature"))));
        // The message is the spec's: prefix, id, the public key base64 and the timestamp digits as stored, pipe-separated.
        assertEquals("stick-ik-rotation|" + rotation.getInt("id") + "|" + rotation.getString("public") + "|" + rotation.getString("timestamp"),
                new String(message, StandardCharsets.UTF_8));
        assertTrue(stickProtocol.commitIdentityKeyRotation());
        // The next rotation is signed by the key just activated.
        JSONObject second = stickProtocol.refreshIdentityKey(0);
        assertEquals(rotation.getInt("id"), second.getInt("prevKeyId"));
        assertTrue(Curve.verifySignature(Curve.decodePoint(newPublic, 0),
                IdentityChain.rotationMessage(second.getInt("id"), Base64.decode(second.getString("public")), second.getString("timestamp")),
                Base64.decode(second.getString("signature"))));
    }

    @Test
    public void theChainDecisionFollowsTheSignatures() throws Exception {
        ECKeyPair k0 = Curve.generateKeyPair(), k1 = Curve.generateKeyPair(), k2 = Curve.generateKeyPair(), stranger = Curve.generateKeyPair();
        IdentityChain.Entry e0 = link(1, k0, null, null, "1700000000000");
        IdentityChain.Entry e1 = link(2, k1, 1, k0, "1700000001000");
        IdentityChain.Entry e2 = link(3, k2, 2, k1, "1700000002000");
        byte[] p0 = e0.publicKey, p1 = e1.publicKey, p2 = e2.publicKey;
        List<IdentityChain.Entry> full = Arrays.asList(e0, e1, e2);

        assertTrue(IdentityChain.verify(full));
        assertEquals(IdentityChain.Status.PINNED, IdentityChain.evaluate(null, null, null, null, Arrays.asList(e0)));
        assertEquals("unchanged key", IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p0, 1, null, Arrays.asList(e0)));
        assertEquals("two rotations since the key was pinned", IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p0, 1, null, full));
        assertEquals("pinned at a later key than the root", IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p1, 2, null, full));
        assertEquals("a rotation whose key already arrived in a message", IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p1, 2, p2, full));
        assertEquals("a chain that no longer reaches the root nor the key last seen", IdentityChain.Status.CHANGED, IdentityChain.evaluate(p0, p0, 1, null, Arrays.asList(e2)));
        assertEquals("a chain served from the key last seen is enough", IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p1, 2, null, Arrays.asList(e1, e2)));
        assertEquals("another account's chain", IdentityChain.Status.CHANGED, IdentityChain.evaluate(p0, p0, 1, null, Arrays.asList(link(1, stranger, null, null, "1"))));
        assertEquals("a key used in a message that the chain does not list", IdentityChain.Status.CHANGED,
                IdentityChain.evaluate(p0, p0, 1, new IdentityKey(stranger.getPublicKey()).serialize(), full));

        // A chain ending at the key in use is trusted as it is, whatever its history says: the key is already
        // trusted, and a damaged signature in the server's copy must not alarm about an unchanged contact.
        IdentityChain.Entry wrongSigner = link(3, k2, 2, stranger, "1700000002000");
        assertEquals(IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p2, 3, null, Arrays.asList(e0, e1, wrongSigner)));
        assertEquals("but a pending key needs the links to be judged", IdentityChain.Status.INVALID, IdentityChain.evaluate(p0, p2, 3, p1, Arrays.asList(e0, e1, wrongSigner)));
        // A chain from the root that bypasses the key in use (another device rotated from an earlier key) is a
        // rotation only forward in key id; one ending at a lower id points back to a retired key.
        ECKeyPair branch = Curve.generateKeyPair();
        IdentityChain.Entry forward = link(4, branch, 1, k0, "1700000003000"), backward = link(1, branch, 1, k0, "1700000003000");
        assertEquals(IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p1, 2, null, Arrays.asList(e0, forward)));
        assertEquals("a key id not above the one in use", IdentityChain.Status.CHANGED, IdentityChain.evaluate(p0, p1, 2, null, Arrays.asList(e0, backward)));
        assertEquals("a rollback: the chain stops before the key in use", IdentityChain.Status.CHANGED, IdentityChain.evaluate(p0, p2, 3, null, Arrays.asList(e0, e1)));
        assertEquals("with the id unknown (pinned from a message) a branch from the root is accepted", IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p1, null, null, Arrays.asList(e0, backward)));

        // Links that do not verify make the whole chain invalid: a wrong signer, a tampered key, a broken predecessor.
        assertEquals(IdentityChain.Status.INVALID, IdentityChain.evaluate(p0, p0, 1, null, Arrays.asList(e0, e1, wrongSigner)));
        assertEquals("a new contact's chain must verify to be pinned", IdentityChain.Status.INVALID, IdentityChain.evaluate(null, null, null, null, Arrays.asList(e0, e1, wrongSigner)));
        byte[] tampered = p2.clone(); tampered[5] ^= 1;
        assertEquals(IdentityChain.Status.INVALID, IdentityChain.evaluate(p0, p0, 1, null, Arrays.asList(e0, e1, new IdentityChain.Entry(3, tampered, 2, e2.signature, e2.timestamp))));
        assertEquals("predecessor id does not match", IdentityChain.Status.INVALID, IdentityChain.evaluate(p0, p0, 1, null, Arrays.asList(e0, link(2, k1, 7, k0, "1700000001000"))));
        assertEquals("a changed timestamp breaks the signature", IdentityChain.Status.INVALID, IdentityChain.evaluate(p0, p0, 1, null, Arrays.asList(e0, new IdentityChain.Entry(2, p1, 1, e1.signature, "1700000001001"))));
        assertEquals("missing signature", IdentityChain.Status.INVALID, IdentityChain.evaluate(p0, p0, 1, null, Arrays.asList(e0, new IdentityChain.Entry(2, p1, 1, null, e1.timestamp))));
        assertEquals(IdentityChain.Status.INVALID, IdentityChain.evaluate(p0, p0, 1, null, new ArrayList<>()));

        // Parsing: both spellings of the predecessor, a numeric timestamp, and refusal of a key of the wrong length.
        List<IdentityChain.Entry> parsed = IdentityChain.parse(json(full));
        assertEquals(3, parsed.size());
        assertTrue(IdentityChain.verify(parsed));
        JSONArray snake = json(full);
        JSONObject second = snake.getJSONObject(1);
        second.put("prev_key_id", second.remove("prevKeyId"));
        second.put("timestamp", 1700000001000L);
        assertTrue(IdentityChain.verify(IdentityChain.parse(snake)));
        JSONArray broken = json(full);
        broken.getJSONObject(0).put("public", Base64.encodeBytes(new byte[32]));
        try { IdentityChain.parse(broken); throw new AssertionError("a 32-byte public key is not a serialized identity key"); } catch (java.io.IOException expected) {}
    }

    @Test
    public void aContactIsPinnedOnFirstUseAndAChangedKeyWaitsForTheChain() throws Exception {
        JSONObject registration = stickProtocol.initialize(USER, PASSWORD, null);
        Peer peer = new Peer();
        String sealed = peer.seal(registration, 0, "first key");
        assertEquals("first key", stickProtocol.decryptStickyKey(PEER, sealed, Preferences.getActiveIdentityKeyId(context)));
        JSONObject trusted = stickProtocol.trustedIdentity(PEER);
        String peerPublic = Base64.encodeBytes(peer.identity.getPublicKey().serialize());
        assertEquals(peerPublic, trusted.getString("root"));
        assertEquals(peerPublic, trusted.getString("lastSeen"));
        assertFalse(trusted.has("pending"));
        assertEquals(0, stickProtocol.pendingIdentityChanges().length());

        // The same chain served again: trusted, nothing changes.
        assertEquals("trusted", stickProtocol.trustIdentity(PEER, chainOf(peer.identity)));

        // A message under another identity is still decrypted (the mode decides what the app does), the key is
        // recorded as pending and the record keeps its root and last seen key.
        Peer impostor = new Peer();
        String sealedByImpostor = impostor.seal(registration, 1, "second key");
        assertEquals("second key", stickProtocol.decryptStickyKey(PEER, sealedByImpostor, Preferences.getActiveIdentityKeyId(context)));
        trusted = stickProtocol.trustedIdentity(PEER);
        String impostorPublic = Base64.encodeBytes(impostor.identity.getPublicKey().serialize());
        assertEquals(peerPublic, trusted.getString("root"));
        assertEquals(peerPublic, trusted.getString("lastSeen"));
        assertEquals(impostorPublic, trusted.getString("pending"));
        JSONArray pending = stickProtocol.pendingIdentityChanges();
        assertEquals(1, pending.length());
        assertEquals(PEER, pending.getJSONObject(0).getString("userId"));
        assertEquals(impostorPublic, pending.getJSONObject(0).getString("key"));

        // The server's chain for the contact does not list that key: a change, and the pending key stays until judged.
        assertEquals("changed", stickProtocol.trustIdentity(PEER, chainOf(peer.identity)));
        assertEquals(impostorPublic, stickProtocol.trustedIdentity(PEER).getString("pending"));
        // A chain the contact never signed, ending at the new key: a change too (a reinstall, or an attack).
        assertEquals("changed", stickProtocol.trustIdentity(PEER, chainOf(impostor.identity)));
        assertEquals("nothing can be judged by an empty chain", "invalid", stickProtocol.trustIdentity(PEER, new JSONArray()));

        // The user accepts the new identity: it becomes the root, the pending key is cleared, verification resets.
        stickProtocol.setIdentityVerified(PEER, true);
        assertTrue(stickProtocol.trustedIdentity(PEER).getBoolean("verified"));
        assertTrue(stickProtocol.acceptIdentity(PEER, chainOf(impostor.identity)));
        trusted = stickProtocol.trustedIdentity(PEER);
        assertEquals(impostorPublic, trusted.getString("root"));
        assertEquals(impostorPublic, trusted.getString("lastSeen"));
        assertFalse(trusted.has("pending"));
        assertFalse("a new root is not verified", trusted.getBoolean("verified"));
        assertEquals(0, stickProtocol.pendingIdentityChanges().length());
        assertFalse("a malformed chain is not accepted", stickProtocol.acceptIdentity(PEER, new JSONArray()));
        assertNull(stickProtocol.trustedIdentity("00000000-0000-4000-8000-000000000000"));
    }

    /** The keys the server serves beside a chain as the contact's keys before it (`prior_identity_keys`). */
    private static JSONArray priorOf(IdentityKeyPair... identities) throws Exception {
        JSONArray out = new JSONArray();
        for (IdentityKeyPair identity : identities) {
            JSONObject key = new JSONObject();
            key.put("id", out.length() + 100);
            key.put("public", Base64.encodeBytes(identity.getPublicKey().serialize()));
            key.put("timestamp", "1600000000000");
            out.put(key);
        }
        return out;
    }

    @Test
    public void keysBeforeTheChainVouchForIncomingMaterialAndForRecordsPinnedBeforeIt() throws Exception {
        ECKeyPair k0 = Curve.generateKeyPair(), k1 = Curve.generateKeyPair(), old = Curve.generateKeyPair(), stranger = Curve.generateKeyPair();
        IdentityChain.Entry e0 = link(1, k0, null, null, "1700000000000"), e1 = link(2, k1, 1, k0, "1700000001000");
        List<IdentityChain.Entry> chain = Arrays.asList(e0, e1);
        byte[] p0 = e0.publicKey, p1 = e1.publicKey;
        byte[] pOld = new IdentityKey(old.getPublicKey()).serialize(), pStranger = new IdentityKey(stranger.getPublicKey()).serialize();
        List<byte[]> prior = Arrays.asList(pOld), none = new ArrayList<>();

        // A pending key the chain does not list is a change, unless the server lists it as a key from before the chain.
        assertEquals(IdentityChain.Status.CHANGED, IdentityChain.evaluate(p0, p1, 2, pOld, chain, none));
        assertEquals(IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p1, 2, pOld, chain, prior));
        assertEquals("a pending key the list does not name either", IdentityChain.Status.CHANGED, IdentityChain.evaluate(p0, p1, 2, pStranger, chain, prior));
        assertEquals("the links are still judged", IdentityChain.Status.INVALID, IdentityChain.evaluate(p0, p1, 2, pOld, Arrays.asList(e0, link(2, k1, 1, stranger, "1700000001000")), prior));
        // A record pinned to a key from before the chain: the chain is the contact's continuation when the list
        // names the root or the key in use, else a change as before.
        assertEquals(IdentityChain.Status.CHANGED, IdentityChain.evaluate(pOld, pOld, null, null, chain, none));
        assertEquals(IdentityChain.Status.TRUSTED, IdentityChain.evaluate(pOld, pOld, null, null, chain, prior));
        assertTrue(IdentityChain.continuesFromPrior(pOld, pOld, null, chain, prior));
        assertFalse(IdentityChain.continuesFromPrior(pOld, pOld, null, chain, none));
        assertFalse(IdentityChain.continuesFromPrior(pOld, pOld, null, chain, null));
        assertFalse("a chain that reaches the key in use needs no continuation", IdentityChain.continuesFromPrior(pOld, p1, null, chain, Arrays.asList(pOld)));
        // A record a chain has confirmed (its key id known) is anchored to that chain: a list naming its root is a
        // change, else a server could re-root any contact by calling the pinned root a key from before the chain.
        assertEquals(IdentityChain.Status.CHANGED, IdentityChain.evaluate(pOld, pOld, 5, null, chain, prior));
        assertFalse(IdentityChain.continuesFromPrior(pOld, pOld, 5, chain, prior));
        assertEquals("the pending-key case does not depend on the id", IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p1, 2, pOld, chain, prior));
        assertTrue(IdentityChain.pendingVouchedByPriorOnly(pOld, chain, prior));
        assertFalse("a key the chain lists is the chain's word", IdentityChain.pendingVouchedByPriorOnly(p1, chain, Arrays.asList(p1)));
        assertFalse(IdentityChain.pendingVouchedByPriorOnly(pStranger, chain, prior));
        assertFalse(IdentityChain.pendingVouchedByPriorOnly(null, chain, prior));
        assertEquals("a list naming another key is not the record's", IdentityChain.Status.CHANGED, IdentityChain.evaluate(pOld, pOld, null, null, chain, Arrays.asList(pStranger)));
        assertEquals("a continuation must verify too", IdentityChain.Status.INVALID, IdentityChain.evaluate(pOld, pOld, null, null, Arrays.asList(e0, link(2, k1, 1, stranger, "1700000001000")), prior));
        assertFalse(IdentityChain.continuesFromPrior(pOld, pOld, null, Arrays.asList(e0, link(2, k1, 1, stranger, "1700000001000")), prior));
        // Without a list the decision is what it was.
        assertEquals(IdentityChain.Status.TRUSTED, IdentityChain.evaluate(p0, p0, 1, null, chain));
        // Parsing: the public key alone is read, and it must be a serialized identity key.
        assertEquals(1, IdentityChain.parsePrior(priorOf(new IdentityKeyPair(new IdentityKey(old.getPublicKey()), old.getPrivateKey()))).size());
        assertEquals(0, IdentityChain.parsePrior(null).size());
        JSONArray broken = new JSONArray();
        broken.put(new JSONObject().put("id", 1).put("public", Base64.encodeBytes(new byte[32])).put("timestamp", "1"));
        try { IdentityChain.parsePrior(broken); throw new AssertionError("a 32-byte key is not a serialized identity key"); } catch (java.io.IOException expected) {}

        // Through the store: a contact met in a message under a key from before its chain. The first bundle after
        // the release serves a chain that does not reach that key, and names it beside the chain.
        JSONObject registration = stickProtocol.initialize(USER, PASSWORD, null);
        Peer before = new Peer();
        assertEquals("hello", stickProtocol.decryptStickyKey(PEER, before.seal(registration, 0, "hello"), Preferences.getActiveIdentityKeyId(context)));
        String beforePublic = Base64.encodeBytes(before.identity.getPublicKey().serialize());
        assertEquals(beforePublic, stickProtocol.trustedIdentity(PEER).getString("root"));
        assertEquals("without the list, a change", "changed", stickProtocol.trustIdentity(PEER, json(chain)));
        assertEquals("the record is untouched by a change", beforePublic, stickProtocol.trustedIdentity(PEER).getString("root"));
        // The user compared the safety number over that root: the server's word does not replace it.
        stickProtocol.setIdentityVerified(PEER, true);
        assertEquals("changed", stickProtocol.trustIdentity(PEER, json(chain), priorOf(before.identity)));
        JSONObject trusted = stickProtocol.trustedIdentity(PEER);
        assertEquals(beforePublic, trusted.getString("root"));
        assertTrue(trusted.getBoolean("verified"));
        stickProtocol.setIdentityVerified(PEER, false);
        assertEquals("trusted", stickProtocol.trustIdentity(PEER, json(chain), priorOf(before.identity)));
        trusted = stickProtocol.trustedIdentity(PEER);
        assertEquals("the chain's start is the root now", Base64.encodeBytes(p0), trusted.getString("root"));
        assertEquals("its end the key in use", Base64.encodeBytes(p1), trusted.getString("lastSeen"));
        assertFalse(trusted.has("pending"));
        assertFalse(trusted.getBoolean("verified"));
        assertEquals("the same chain again: trusted, and nothing to re-pin", "trusted", stickProtocol.trustIdentity(PEER, json(chain), priorOf(before.identity)));
        assertEquals(Base64.encodeBytes(p0), stickProtocol.trustedIdentity(PEER).getString("root"));
        // The record is anchored to the chain now (its key id known): another chain claiming its root as a key
        // from before the chain is a change, however the list reads.
        ECKeyPair forger = Curve.generateKeyPair();
        JSONArray forged = json(Arrays.asList(link(9, forger, null, null, "1700000009000")));
        JSONArray rootAsPrior = new JSONArray().put(new JSONObject().put("id", 1).put("public", Base64.encodeBytes(p0)).put("timestamp", "1"));
        assertEquals("changed", stickProtocol.trustIdentity(PEER, forged, rootAsPrior));
        assertEquals(Base64.encodeBytes(p0), stickProtocol.trustedIdentity(PEER).getString("root"));
        assertEquals(Base64.encodeBytes(p1), stickProtocol.trustedIdentity(PEER).getString("lastSeen"));
        // A later message under the old key (a sender key sealed before the release, fetched again): pending, then
        // cleared by the list; the list cannot move the root or the key in use.
        assertEquals("again", stickProtocol.decryptStickyKey(PEER, before.seal(registration, 1, "again"), Preferences.getActiveIdentityKeyId(context)));
        assertEquals(beforePublic, stickProtocol.trustedIdentity(PEER).getString("pending"));
        assertEquals("changed", stickProtocol.trustIdentity(PEER, json(chain)));
        // For a verified contact a key only the list vouches for stays a change: the server's word does not add
        // to a compared safety number. Unverified, the list clears it.
        stickProtocol.setIdentityVerified(PEER, true);
        assertEquals("changed", stickProtocol.trustIdentity(PEER, json(chain), priorOf(before.identity)));
        assertEquals(beforePublic, stickProtocol.trustedIdentity(PEER).getString("pending"));
        assertTrue(stickProtocol.trustedIdentity(PEER).getBoolean("verified"));
        stickProtocol.setIdentityVerified(PEER, false);
        assertEquals("trusted", stickProtocol.trustIdentity(PEER, json(chain), priorOf(before.identity)));
        trusted = stickProtocol.trustedIdentity(PEER);
        assertFalse(trusted.has("pending"));
        assertEquals(Base64.encodeBytes(p0), trusted.getString("root"));
        assertEquals(Base64.encodeBytes(p1), trusted.getString("lastSeen"));
        // A key the list names that is neither pending nor pinned changes nothing; a malformed list is refused whole.
        Peer other = new Peer();
        assertEquals("trusted", stickProtocol.trustIdentity(PEER, json(chain), priorOf(other.identity)));
        assertEquals("invalid", stickProtocol.trustIdentity(PEER, json(chain), broken));
        assertEquals(Base64.encodeBytes(p1), stickProtocol.trustedIdentity(PEER).getString("lastSeen"));
    }

    @Test
    public void aRotationTheChainVouchesForMovesTheKeyInUse() throws Exception {
        stickProtocol.initialize(USER, PASSWORD, null);
        ECKeyPair k0 = Curve.generateKeyPair(), k1 = Curve.generateKeyPair();
        IdentityChain.Entry e0 = link(1, k0, null, null, "1700000000000"), e1 = link(2, k1, 1, k0, "1700000001000");
        assertEquals("pinned", stickProtocol.trustIdentity(PEER, json(Arrays.asList(e0))));
        assertEquals(Base64.encodeBytes(e0.publicKey), stickProtocol.trustedIdentity(PEER).getString("root"));
        assertEquals("trusted", stickProtocol.trustIdentity(PEER, json(Arrays.asList(e0, e1))));
        JSONObject trusted = stickProtocol.trustedIdentity(PEER);
        assertEquals(Base64.encodeBytes(e0.publicKey), trusted.getString("root"));
        assertEquals("the key in use moved to the chain's end", Base64.encodeBytes(e1.publicKey), trusted.getString("lastSeen"));
        // The safety number: this account's own chain, as the server serves it, must start at a key this device
        // holds under that id, else the server could put a root of its choosing in front of the account's keys.
        int ownId = Preferences.getActiveIdentityKeyId(context);
        byte[] ownPublic = IdentityKeyUtil.getIdentityKeyPair(context, ownId).getPublicKey().serialize();
        JSONArray ownChain = json(Arrays.asList(new IdentityChain.Entry(ownId, ownPublic, null, null, "1")));
        String number = stickProtocol.safetyNumber(ownChain, PEER);
        assertEquals(60, number.length());
        assertTrue(number.matches("[0-9]{60}"));
        assertEquals("the root stays the anchor, so a rotation does not change it", number, stickProtocol.safetyNumber(ownChain, PEER));
        assertEquals("the same number from the other side", number, IdentityChain.safetyNumber(e0.publicKey, PEER, ownPublic, USER));
        assertNotEquals(number, IdentityChain.safetyNumber(e1.publicKey, PEER, ownPublic, USER));
        // The device's rotation extends its own chain: still the same root, still the same number.
        JSONObject rotation = stickProtocol.refreshIdentityKey(0);
        assertTrue(stickProtocol.commitIdentityKeyRotation());
        JSONArray ownChainAfter = json(Arrays.asList(new IdentityChain.Entry(ownId, ownPublic, null, null, "1"),
                new IdentityChain.Entry(rotation.getInt("id"), Base64.decode(rotation.getString("public")), ownId, Base64.decode(rotation.getString("signature")), rotation.getString("timestamp"))));
        assertEquals(number, stickProtocol.safetyNumber(ownChainAfter, PEER));
        // A foreign root in front of the device's key, signed by that root: refused, the device does not hold it.
        ECKeyPair foreign = Curve.generateKeyPair();
        IdentityChain.Entry foreignRoot = link(1, foreign, null, null, "1");
        byte[] forged = IdentityChain.sign(foreign.getPrivateKey(), ownId + 7, ownPublic, "2");
        assertNull(stickProtocol.safetyNumber(json(Arrays.asList(foreignRoot, new IdentityChain.Entry(ownId + 7, ownPublic, 1, forged, "2"))), PEER));
        assertNull("a key the device holds under another id", stickProtocol.safetyNumber(json(Arrays.asList(new IdentityChain.Entry(ownId + 1, ownPublic, null, null, "1"))), PEER));
        assertNull(stickProtocol.safetyNumber(ownChain, "00000000-0000-4000-8000-000000000000"));
        assertNull(stickProtocol.safetyNumber(new JSONArray(), PEER));
        // A candidate root (the start of the chain the server serves after an identity change) gives the number
        // the user compares before accepting; it differs from the pinned one and matches the pure derivation.
        String candidate = stickProtocol.safetyNumber(ownChain, PEER, Base64.encodeBytes(e1.publicKey));
        assertNotEquals(number, candidate);
        assertEquals(IdentityChain.safetyNumber(e1.publicKey, PEER, ownPublic, USER), candidate);
        assertEquals("a null candidate is the pinned root", number, stickProtocol.safetyNumber(ownChain, PEER, null));
        assertNotNull("a contact not pinned yet still gets a candidate number", stickProtocol.safetyNumber(ownChain, "00000000-0000-4000-8000-000000000000", Base64.encodeBytes(e1.publicKey)));
        assertNull("a candidate that is not a serialized identity key", stickProtocol.safetyNumber(ownChain, PEER, Base64.encodeBytes(new byte[32])));
    }

    @Test
    public void pairwiseCiphertextsAreReadWithOrWithoutTheirTypeByte() throws Exception {
        JSONObject registration = stickProtocol.initialize(USER, PASSWORD, null);
        Peer peer = new Peer();
        peer.buildSession(registration, 0);
        CiphertextMessage first = peer.encrypt("prekey message");
        assertEquals(CiphertextMessage.PREKEY_TYPE, first.getType());
        byte[] typed = new byte[first.serialize().length + 1];
        typed[0] = (byte) first.getType();
        System.arraycopy(first.serialize(), 0, typed, 1, first.serialize().length);
        assertEquals("prekey message", stickProtocol.decryptStickyKey(PEER, Base64.encodeBytes(typed), Preferences.getActiveIdentityKeyId(context)));

        // Once the account has replied and the peer read it, the peer's next message is a whisper message, typed or not.
        String reply = stickProtocol.encryptTextPairwise(PEER, "reply");
        assertEquals("reply", new String(new SessionCipher(peer, new SignalProtocolAddress(USER, 0)).decrypt(new SignalMessage(Base64.decode(reply))), StandardCharsets.UTF_8));
        CiphertextMessage second = peer.encrypt("whisper message");
        assertEquals(CiphertextMessage.WHISPER_TYPE, second.getType());
        byte[] typedSecond = new byte[second.serialize().length + 1];
        typedSecond[0] = (byte) second.getType();
        System.arraycopy(second.serialize(), 0, typedSecond, 1, second.serialize().length);
        assertEquals("whisper message", stickProtocol.decryptStickyKey(PEER, Base64.encodeBytes(typedSecond), Preferences.getActiveIdentityKeyId(context)));
        // Untyped, the kind is inferred as before 1.4.0: a sticky key is always read as a prekey message (so a
        // whisper message there needs its type byte), a plain pairwise text by whether a session exists.
        CiphertextMessage third = peer.encrypt("untyped whisper");
        assertNull(stickProtocol.decryptStickyKey(PEER, Base64.encodeBytes(third.serialize()), Preferences.getActiveIdentityKeyId(context)));
        assertEquals("untyped whisper", stickProtocol.decryptTextPairwise(PEER, false, Base64.encodeBytes(third.serialize())));

        // A type byte that lies is not retried under the other reading.
        CiphertextMessage fourth = peer.encrypt("mislabelled");
        byte[] lying = new byte[fourth.serialize().length + 1];
        lying[0] = (byte) CiphertextMessage.PREKEY_TYPE;
        System.arraycopy(fourth.serialize(), 0, lying, 1, fourth.serialize().length);
        assertNull(stickProtocol.decryptStickyKey(PEER, Base64.encodeBytes(lying), Preferences.getActiveIdentityKeyId(context)));
        assertNull("not base64", stickProtocol.decryptStickyKey(PEER, "%%%", Preferences.getActiveIdentityKeyId(context)));
    }
}
