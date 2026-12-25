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

    private static int indexOf(List<Entry> chain, byte[] publicKey) {
        for (int i = 0; i < chain.size(); i++) if (Arrays.equals(chain.get(i).publicKey, publicKey)) return i;
        return -1;
    }

    /**
     * The trust decision for a contact. `root` and `lastSeen` are the pinned record (both null when the contact
     * is new) and `pending` a key that arrived in a message and is not `lastSeen` (or null); `chain` is what the
     * server presented, oldest first. A chain that reaches the pinned root, or the key last seen, through valid
     * links is a rotation; one that reaches neither is a change the user must judge. A pending key the chain does
     * not list is a change too: something sent under a key the server does not attribute to the contact.
     */
    public static Status evaluate(byte[] root, byte[] lastSeen, byte[] pending, List<Entry> chain) {
        if (chain.isEmpty() || !verify(chain)) return Status.INVALID;
        if (root == null || lastSeen == null) return Status.PINNED;
        if (pending != null && indexOf(chain, pending) < 0) return Status.CHANGED;
        byte[] presented = chain.get(chain.size() - 1).publicKey;
        if (Arrays.equals(presented, lastSeen)) return Status.TRUSTED;
        int anchor = indexOf(chain, root);
        if (anchor < 0) anchor = indexOf(chain, lastSeen);
        return anchor >= 0 && linksVerify(chain, anchor) ? Status.TRUSTED : Status.CHANGED;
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
