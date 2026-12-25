package com.stiiick.stickprotocol.main;

import com.stiiick.stickprotocol.util.Base64;

import org.signal.argon2.Argon2;
import org.signal.argon2.Argon2Exception;
import org.signal.argon2.Type;
import org.signal.argon2.Version;
import org.whispersystems.libsignal.kdf.HKDFv3;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Key backup format v2 (server/KEY_BACKUP.md): one Argon2id derivation per account, HKDF-SHA256 to the key
 * encryption key, AES-256-GCM per key with the key's slot bound as associated data. The stored cipher is
 * {@code 0x02 ∥ parameter set ∥ nonce (12) ∥ ciphertext ∥ tag (16)}, 62 bytes for a 32-byte private key, and the
 * stored salt is the account's backup salt. The format is told from v1 (always 64 bytes) by length and marker.
 *
 * Everything here is pure: no password store, no preferences, no cache. {@link StickProtocol} owns those.
 */
public final class KeyBackup {

    public static final int VERSION_2 = 0x02;
    /** Argon2id 64 MiB, 3 passes, 4 lanes: RFC 9106's second recommendation. */
    public static final int PARAMETER_SET_64MIB = 0x01;
    /** Argon2id 32 MiB, 4 passes, 4 lanes: for devices on which the first set takes longer than the threshold. */
    public static final int PARAMETER_SET_32MIB = 0x02;
    public static final int SALT_LENGTH = 32;
    public static final int NONCE_LENGTH = 12;
    public static final int TAG_LENGTH = 16;
    public static final int KEY_LENGTH = 32;
    public static final int V1_CIPHER_LENGTH = 64;
    public static final int V2_KEY_CIPHER_LENGTH = 2 + NONCE_LENGTH + KEY_LENGTH + TAG_LENGTH;
    static final String KEK_INFO = "stick-kek-v2";
    static final String KEY_AAD_PREFIX = "stick-key-v2|";
    static final String DATA_AAD_PREFIX = "stick-data-v2|";
    /** Above this, the 64 MiB set is too slow for the device and the 32 MiB set is chosen (once per account). */
    static final long FALLBACK_THRESHOLD_MS = 1500;

    private KeyBackup() {}

    /** 1 for a v1 cipher, 2 for a v2 cipher naming a known parameter set, 0 for anything else. */
    public static int formatOf(String cipherBase64) {
        byte[] raw = decode(cipherBase64);
        if (raw == null) return 0;
        if (raw.length == V1_CIPHER_LENGTH) return 1;
        if (raw.length >= 2 + NONCE_LENGTH + TAG_LENGTH && raw[0] == VERSION_2 && isKnownParameterSet(raw[1])) return 2;
        return 0;
    }

    /** The parameter set a v2 cipher names, or 0 when the cipher is not v2. */
    public static int parameterSetOf(String cipherBase64) {
        byte[] raw = decode(cipherBase64);
        return raw != null && formatOf(cipherBase64) == 2 ? raw[1] : 0;
    }

    public static boolean isKnownParameterSet(int set) {
        return set == PARAMETER_SET_64MIB || set == PARAMETER_SET_32MIB;
    }

    public static byte[] randomBytes(int count) {
        byte[] bytes = new byte[count];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    /** {@code master = Argon2id(password, salt)} with the named set, 32 bytes. */
    public static byte[] master(String password, byte[] salt, int parameterSet) throws Argon2Exception {
        int memoryKiB, passes;
        if (parameterSet == PARAMETER_SET_64MIB) { memoryKiB = 64 * 1024; passes = 3; }
        else if (parameterSet == PARAMETER_SET_32MIB) { memoryKiB = 32 * 1024; passes = 4; }
        else throw new IllegalArgumentException("unknown parameter set " + parameterSet);
        return new Argon2.Builder(Version.V13)
                .type(Type.Argon2id)
                .memoryCostKiB(memoryKiB)
                .parallelism(4)
                .iterations(passes)
                .hashLength(KEY_LENGTH)
                .build()
                .hash(password.getBytes(StandardCharsets.UTF_8), salt)
                .getHash();
    }

    /** {@code kek = HKDF-SHA256(master, salt = empty, info = "stick-kek-v2", 32)} as in RFC 5869. */
    public static byte[] kek(byte[] master) {
        return new HKDFv3().deriveSecrets(master, KEK_INFO.getBytes(StandardCharsets.UTF_8), KEY_LENGTH);
    }

    public static byte[] deriveKek(String password, byte[] salt, int parameterSet) throws Argon2Exception {
        return kek(master(password, salt, parameterSet));
    }

    /** The associated data of a private key: the account, the key type ({@code ik}, {@code spk}, {@code pk}) and the id. */
    public static byte[] keyAad(String userId, String keyType, int keyId) {
        return (KEY_AAD_PREFIX + userId + "|" + keyType + "|" + keyId).getBytes(StandardCharsets.UTF_8);
    }

    /** The associated data of other data of the integrator, told apart from keys and from each other by a purpose string. */
    public static byte[] dataAad(String userId, String purpose) {
        return (DATA_AAD_PREFIX + userId + "|" + purpose).getBytes(StandardCharsets.UTF_8);
    }

    /** Seals {@code plaintext} with a fresh nonce; the result is the stored cipher's bytes. */
    public static byte[] seal(byte[] kek, int parameterSet, byte[] plaintext, byte[] aad) throws GeneralSecurityException {
        return seal(kek, parameterSet, plaintext, aad, randomBytes(NONCE_LENGTH));
    }

    static byte[] seal(byte[] kek, int parameterSet, byte[] plaintext, byte[] aad, byte[] nonce) throws GeneralSecurityException {
        if (!isKnownParameterSet(parameterSet)) throw new IllegalArgumentException("unknown parameter set " + parameterSet);
        if (nonce.length != NONCE_LENGTH) throw new IllegalArgumentException("nonce must be 12 bytes");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(TAG_LENGTH * 8, nonce));
        cipher.updateAAD(aad);
        byte[] sealed = cipher.doFinal(plaintext);
        byte[] out = new byte[2 + NONCE_LENGTH + sealed.length];
        out[0] = (byte) VERSION_2;
        out[1] = (byte) parameterSet;
        System.arraycopy(nonce, 0, out, 2, NONCE_LENGTH);
        System.arraycopy(sealed, 0, out, 2 + NONCE_LENGTH, sealed.length);
        return out;
    }

    /**
     * Opens a v2 cipher. Throws {@link GeneralSecurityException} (an {@code AEADBadTagException}) when the key, the
     * associated data or the bytes are not the ones it was sealed with, and {@link IllegalArgumentException} when
     * the bytes are not a v2 cipher at all.
     */
    public static byte[] open(byte[] kek, byte[] cipherBytes, byte[] aad) throws GeneralSecurityException {
        if (cipherBytes.length < 2 + NONCE_LENGTH + TAG_LENGTH || cipherBytes[0] != VERSION_2 || !isKnownParameterSet(cipherBytes[1])) {
            throw new IllegalArgumentException("not a v2 cipher");
        }
        byte[] nonce = Arrays.copyOfRange(cipherBytes, 2, 2 + NONCE_LENGTH);
        byte[] sealed = Arrays.copyOfRange(cipherBytes, 2 + NONCE_LENGTH, cipherBytes.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(TAG_LENGTH * 8, nonce));
        cipher.updateAAD(aad);
        return cipher.doFinal(sealed);
    }

    /**
     * The parameter set for a new account on this device: the 64 MiB set unless one derivation with it takes
     * longer than {@link #FALLBACK_THRESHOLD_MS}, then the 32 MiB set. Measured once, when the account moves to
     * v2 or registers; every later write uses the set the account's rows carry.
     */
    public static int chooseParameterSet() {
        try {
            long start = System.nanoTime();
            master("timing probe", new byte[SALT_LENGTH], PARAMETER_SET_64MIB);
            long millis = (System.nanoTime() - start) / 1_000_000;
            return millis > FALLBACK_THRESHOLD_MS ? PARAMETER_SET_32MIB : PARAMETER_SET_64MIB;
        } catch (Argon2Exception | OutOfMemoryError e) {
            return PARAMETER_SET_32MIB;
        }
    }

    static byte[] decode(String base64) {
        if (base64 == null) return null;
        try {
            return Base64.decode(base64);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    /** The cache key of a derived kek: one entry per distinct salt and parameter set an account's rows carry. */
    static String cacheKey(String password, byte[] salt, int parameterSet) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(password.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeBytes(digest) + ":" + Base64.encodeBytes(salt) + ":" + parameterSet;
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
