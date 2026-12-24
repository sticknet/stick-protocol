/*
 *  Copyright © 2018-2022 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.store;


import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.UnrecoverableEntryException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class KeyStoreHelper {

    private static final String ANDROID_KEY_STORE = "AndroidKeyStore";
    private static final String KEY_ALIAS         = "SignalSecret";

    public static SealedData seal(@NonNull byte[] input) {
        SecretKey secretKey = getOrCreateKeyStoreEntry();

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, secretKey);

            byte[] iv   = cipher.getIV();
            byte[] data = cipher.doFinal(input);

            return new SealedData(iv, data);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | InvalidKeyException | IllegalBlockSizeException | BadPaddingException e) {
            throw new AssertionError(e);
        }
    }

    /**
     * Like {@link #unseal}, but returns null when the Keystore cannot open the data: the entry is missing (the
     * preferences came from another device or install) or the data does not authenticate.
     */
    public static @Nullable byte[] tryUnseal(@NonNull SealedData sealedData) {
        if (!hasKeyStoreEntry()) return null;
        try {
            return unseal(sealedData);
        } catch (AssertionError | RuntimeException e) {
            return null;
        }
    }

    public static byte[] unseal(@NonNull SealedData sealedData) {
        SecretKey secretKey = getKeyStoreEntry();

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(128, sealedData.iv));

            return cipher.doFinal(sealedData.data);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | InvalidKeyException | InvalidAlgorithmParameterException | IllegalBlockSizeException | BadPaddingException e) {
            throw new AssertionError(e);
        }
    }

    private static SecretKey getOrCreateKeyStoreEntry() {
        if (hasKeyStoreEntry()) return getKeyStoreEntry();
        else                    return createKeyStoreEntry();
    }

    private static SecretKey createKeyStoreEntry() {
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEY_STORE);
            KeyGenParameterSpec keyGenParameterSpec = new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build();

            keyGenerator.init(keyGenParameterSpec);

            return keyGenerator.generateKey();
        } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidAlgorithmParameterException e) {
            throw new AssertionError(e);
        }
    }

    private static SecretKey getKeyStoreEntry() {
        KeyStore keyStore = getKeyStore();

        try {
            // Attempt 1
            return getSecretKey(keyStore);
        } catch (UnrecoverableKeyException e) {
            try {
                // Attempt 2
                return getSecretKey(keyStore);
            } catch (UnrecoverableKeyException e2) {
                throw new AssertionError(e2);
            }
        }
    }

    private static SecretKey getSecretKey(KeyStore keyStore) throws UnrecoverableKeyException {
        try {
            KeyStore.SecretKeyEntry entry = (KeyStore.SecretKeyEntry) keyStore.getEntry(KEY_ALIAS, null);
            return entry.getSecretKey();
        } catch (UnrecoverableKeyException e) {
            throw e;
        } catch (KeyStoreException | NoSuchAlgorithmException | UnrecoverableEntryException e) {
            throw new AssertionError(e);
        }
    }

    private static KeyStore getKeyStore() {
        try {
            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEY_STORE);
            keyStore.load(null);
            return keyStore;
        } catch (KeyStoreException | CertificateException | IOException | NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static boolean hasKeyStoreEntry() {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEY_STORE);
            ks.load(null);

            return ks.containsAlias(KEY_ALIAS) && ks.entryInstanceOf(KEY_ALIAS, KeyStore.SecretKeyEntry.class);
        } catch (KeyStoreException | IOException | NoSuchAlgorithmException | CertificateException e) {
            throw new AssertionError(e);
        }
    }

    /**
     * The database secret sealed by the Android Keystore key, serialised as {@code {"iv": ..., "data": ...}} with
     * unpadded Base64 values. The format is the one the Jackson-based serialiser wrote, so secrets stored by
     * earlier versions still parse.
     */
    public static class SealedData {

        private static final int BASE64_FLAGS = Base64.NO_WRAP | Base64.NO_PADDING;

        private final byte[] iv;
        private final byte[] data;

        SealedData(@NonNull byte[] iv, @NonNull byte[] data) {
            this.iv   = iv;
            this.data = data;
        }

        public String serialize() {
            try {
                return new JSONObject()
                        .put("iv", Base64.encodeToString(iv, BASE64_FLAGS))
                        .put("data", Base64.encodeToString(data, BASE64_FLAGS))
                        .toString();
            } catch (JSONException e) {
                throw new AssertionError(e);
            }
        }

        public static SealedData fromString(@NonNull String value) {
            try {
                JSONObject json = new JSONObject(value);
                return new SealedData(Base64.decode(json.getString("iv"), BASE64_FLAGS),
                                      Base64.decode(json.getString("data"), BASE64_FLAGS));
            } catch (JSONException | IllegalArgumentException e) {
                throw new AssertionError(e);
            }
        }
    }
}
