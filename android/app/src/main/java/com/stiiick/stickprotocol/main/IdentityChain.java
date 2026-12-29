package com.stiiick.stickprotocol.main;

import com.stiiick.stickprotocol.util.Base64;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.whispersystems.libsignal.InvalidKeyException;
import org.whispersystems.libsignal.ecc.Curve;
import org.whispersystems.libsignal.ecc.ECPrivateKey;
import org.whispersystems.libsignal.ecc.ECPublicKey;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * The identity key chain (server/IDENTITY_CHAIN.md): each rotated identity key carries the previous key's
 * signature over it, so a peer that pinned any key of the chain accepts later keys by checking the signatures.
 * Pure functions: parsing, the signed message, verification, the trust decision and the safety number.
 */
public final class IdentityChain {

    /** What a chain presented by the server means for a contact's pinned record. */
    public enum Status {
        /** First contact: the chain's start is pinned as the root and its end as the key in use. */
        PINNED,
        /** The chain ends at the key last seen, or extends it through valid links from the root: accepted. */
        TRUSTED,
        /** The chain does not reach the pinned root, or its links do not verify: an identity change. */
        CHANGED,
        /** The chain itself is malformed or inconsistent and nothing can be concluded from it. */
        INVALID;

        public String wire() { return name().toLowerCase(); }
    }

    public static final class Entry {
        public final int id;
        public final byte[] publicKey;
        public final Integer prevKeyId;
        public final byte[] signature;
        public final String timestamp;

        public Entry(int id, byte[] publicKey, Integer prevKeyId, byte[] signature, String timestamp) {
            this.id = id;
            this.publicKey = publicKey;
            this.prevKeyId = prevKeyId;
            this.signature = signature;
            this.timestamp = timestamp;
        }
    }

    private IdentityChain() {}

    /** The bytes the previous key signs over a rotated key: `stick-ik-rotation|<id>|<public base64>|<timestamp digits>`. */
    public static byte[] rotationMessage(int keyId, byte[] publicKey, String timestamp) {
        return ("stick-ik-rotation|" + keyId + "|" + Base64.encodeBytes(publicKey) + "|" + timestamp).getBytes(StandardCharsets.UTF_8);
    }

    /** Signs a rotated key with the private part of the key it replaces. */
    public static byte[] sign(ECPrivateKey previousPrivateKey, int keyId, byte[] publicKey, String timestamp) throws InvalidKeyException {
        return Curve.calculateSignature(previousPrivateKey, rotationMessage(keyId, publicKey, timestamp));
    }

    /**
     * Parses a chain as the handlers pass it on (`id`, `public`, `prevKeyId`, `signature`, `timestamp`; the server's
     * snake-case names are accepted too). Throws on a shape that is not a chain.
     */
    public static List<Entry> parse(JSONArray chain) throws JSONException, IOException {
        List<Entry> entries = new ArrayList<>();
        for (int i = 0; i < chain.length(); i++) {
            JSONObject entry = chain.getJSONObject(i);
            byte[] publicKey = Base64.decode(entry.getString("public"));
            if (publicKey.length != 33) throw new IOException("identity key chain: public key has unexpected length");
            String prevName = entry.has("prevKeyId") ? "prevKeyId" : "prev_key_id";
            Integer prev = entry.isNull(prevName) ? null : entry.getInt(prevName);
            byte[] signature = entry.isNull("signature") ? null : Base64.decode(entry.getString("signature"));
            if (signature != null && signature.length != 64) throw new IOException("identity key chain: signature has unexpected length");
            String timestamp = entry.isNull("timestamp") ? "" : String.valueOf(entry.get("timestamp"));
            entries.add(new Entry(entry.getInt("id"), publicKey, prev, signature, timestamp));
        }
        return entries;
    }

    /**
     * Whether every entry after `from` names the entry before it as predecessor and carries that key's signature
     * over itself. The first entry of a chain has no predecessor in it (a root, or a key rotated before chaining).
     */
    public static boolean linksVerify(List<Entry> chain, int from) {
        if (chain.isEmpty() || from < 0 || from >= chain.size()) return false;
        for (int i = from + 1; i < chain.size(); i++) {
            Entry previous = chain.get(i - 1), current = chain.get(i);
            if (current.prevKeyId == null || current.prevKeyId != previous.id || current.signature == null) return false;
            try {
                ECPublicKey signer = Curve.decodePoint(previous.publicKey, 0);
                if (!Curve.verifySignature(signer, rotationMessage(current.id, current.publicKey, current.timestamp), current.signature)) return false;
            } catch (InvalidKeyException e) {
                return false;
            }
        }
        return true;
    }

    public static boolean verify(List<Entry> chain) {
        return linksVerify(chain, 0);
    }

    /**
     * Parses the keys the server serves beside a chain as the contact's keys the chain does not reach
     * (`prior_identity_keys`, server library 1.4.1; the handlers pass them as `priorIdentityKeys`): entries
     * `{id, public, timestamp}`, of which only the public key is read. Null or absent is an empty list. Throws on
     * an entry whose key is not a serialized identity key.
     */
    public static List<byte[]> parsePrior(JSONArray prior) throws JSONException, IOException {
        List<byte[]> keys = new ArrayList<>();
        if (prior == null) return keys;
        for (int i = 0; i < prior.length(); i++) {
            byte[] publicKey = Base64.decode(prior.getJSONObject(i).getString("public"));
            if (publicKey.length != 33) throw new IOException("prior identity keys: public key has unexpected length");
            keys.add(publicKey);
        }
        return keys;
    }

    private static boolean contains(List<byte[]> keys, byte[] publicKey) {
        for (byte[] key : keys) if (Arrays.equals(key, publicKey)) return true;
        return false;
    }

    /**
     * Whether a pending key is accepted only on the server's word: the chain does not list it and the prior list
     * does. The caller refuses that for a record the user verified, so that a key the server merely claims as
     * the contact's never passes for a contact whose safety number was compared.
     */
    public static boolean pendingVouchedByPriorOnly(byte[] pending, List<Entry> chain, List<byte[]> prior) {
        return pending != null && indexOf(chain, pending) < 0 && prior != null && contains(prior, pending);
    }

    /**
     * Whether a verified chain that reaches neither the pinned root nor the key in use is still this contact's
     * continuation, because the root or the key in use is among the keys the server serves as the contact's keys
     * before the chain: a record pinned before chaining existed, or from a message sealed under a key from before
     * it. The caller then re-pins: the chain's start becomes the root, its end the key in use. The server's word,
     * as the root's own is at first contact (server/IDENTITY_CHAIN.md, "Keys before the chain").
     *
     * Only for a record no chain has confirmed, `lastSeenId` null: a record whose key in use a chain once named
     * is anchored to that chain, and a list naming its root is then a change like any other. Without this a
     * server could re-root any contact by calling its pinned root a key from before the chain. The caller also
     * refuses the continuation for a record the user verified, since the safety number follows the root.
     */
    public static boolean continuesFromPrior(byte[] root, byte[] lastSeen, Integer lastSeenId, List<Entry> chain, List<byte[]> prior) {
        if (root == null || lastSeen == null || lastSeenId != null || chain.isEmpty() || prior == null || prior.isEmpty()) return false;
        if (indexOf(chain, root) >= 0 || indexOf(chain, lastSeen) >= 0) return false;
        if (!contains(prior, root) && !contains(prior, lastSeen)) return false;
        return verify(chain);
    }

    private static int indexOf(List<Entry> chain, byte[] publicKey) {
        for (int i = 0; i < chain.size(); i++) if (Arrays.equals(chain.get(i).publicKey, publicKey)) return i;
        return -1;
    }

    /**
     * The trust decision for a contact. `root`, `lastSeen` and `lastSeenId` are the pinned record (root and last
     * seen null when the contact is new; the id null when the key in use was met in a message and no chain has
     * named it yet), `pending` a key that arrived in a message and is not `lastSeen` (or null); `chain` is what
     * the server presented, oldest first.
     *
     * - A chain ending at the key in use is trusted as it is: that key is already trusted, and its history is not
     *   needed (so a damaged signature in the server's copy cannot turn an unchanged contact into an alarm).
     * - Otherwise the links must verify. A chain through the key in use is a rotation. One from the pinned root
     *   that bypasses the key in use (another device of the account rotated from an earlier key) is accepted only
     *   when the new key's id is above the one in use: key ids grow per account, so a chain ending at a lower id
     *   points back to a retired key, which a rotation was meant to leave behind.
     * - A chain reaching neither is a change the user must judge.
     * - A pending key the chain does not list is a change too: something sent under a key the server does not
     *   attribute to the contact. One it lists, even a retired key, is a message sealed before a rotation.
     */
    public static Status evaluate(byte[] root, byte[] lastSeen, Integer lastSeenId, byte[] pending, List<Entry> chain) {
        return evaluate(root, lastSeen, lastSeenId, pending, chain, Collections.<byte[]>emptyList());
    }

    /**
     * As above, with `prior` the keys the server serves as the contact's keys the chain does not reach (empty
     * when it serves none). Two more cases are then accepted, on the server's word: a pending key found in
     * `prior` (incoming material sealed under a key from before the chain), which is cleared like one the chain
     * lists; and a record no chain has confirmed (`lastSeenId` null) whose root or key in use is in `prior`, for
     * which the chain is the contact's continuation (`continuesFromPrior`), so the caller re-pins. Neither
     * touches the key a session is built towards: that is still the chain's end.
     */
    public static Status evaluate(byte[] root, byte[] lastSeen, Integer lastSeenId, byte[] pending, List<Entry> chain, List<byte[]> prior) {
        if (prior == null) prior = Collections.<byte[]>emptyList();
        if (chain.isEmpty()) return Status.INVALID;
        if (root == null || lastSeen == null) return verify(chain) ? Status.PINNED : Status.INVALID;
        if (pending != null) {
            if (!verify(chain)) return Status.INVALID;
            if (indexOf(chain, pending) < 0 && !contains(prior, pending)) return Status.CHANGED;
        }
        Entry presented = chain.get(chain.size() - 1);
        if (Arrays.equals(presented.publicKey, lastSeen)) return Status.TRUSTED;
        if (!verify(chain)) return Status.INVALID;
        if (indexOf(chain, lastSeen) >= 0) return Status.TRUSTED;
        if (indexOf(chain, root) < 0) return continuesFromPrior(root, lastSeen, lastSeenId, chain, prior) ? Status.TRUSTED : Status.CHANGED;
        if (lastSeenId != null && presented.id <= lastSeenId) return Status.CHANGED;
        return Status.TRUSTED;
    }

    /**
     * This account's root identity key from the chain the server serves for it, or null when the chain does not
     * verify or does not start at a key this device holds under that id. The links tie every later key to the
     * first, and the first must be the device's own, so the server cannot put another root in front of the
     * account's keys to make the safety number lie.
     */
    public static byte[] ownRoot(List<Entry> ownChain, byte[] heldPublicKeyOfFirst) {
        if (ownChain.isEmpty() || !verify(ownChain)) return null;
        Entry first = ownChain.get(0);
        if (heldPublicKeyOfFirst == null || !Arrays.equals(first.publicKey, heldPublicKeyOfFirst)) return null;
        return first.publicKey;
    }

    /**
     * One party's half of a safety number: 30 decimal digits from SHA-512 of the party's root identity key and
     * user id (the first 30 bytes, six 5-byte groups each reduced mod 100000). The root is stable across rotations,
     * so one comparison covers every later key.
     */
    public static String fingerprint(byte[] rootPublicKey, String userId) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-512");
            digest.update(rootPublicKey);
            digest.update(userId.getBytes(StandardCharsets.UTF_8));
            byte[] hash = digest.digest();
            StringBuilder out = new StringBuilder();
            for (int group = 0; group < 6; group++) {
                long chunk = 0;
                for (int i = 0; i < 5; i++) chunk = (chunk << 8) | (hash[group * 5 + i] & 0xff);
                out.append(String.format("%05d", chunk % 100000));
            }
            return out.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    /** The two halves joined in lexical order, so both parties compute the same 60 digits. */
    public static String safetyNumber(byte[] myRoot, String myUserId, byte[] theirRoot, String theirUserId) {
        String mine = fingerprint(myRoot, myUserId), theirs = fingerprint(theirRoot, theirUserId);
        return mine.compareTo(theirs) <= 0 ? mine + theirs : theirs + mine;
    }
}
