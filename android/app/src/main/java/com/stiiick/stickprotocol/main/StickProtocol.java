/*
 *  Copyright © 2018-2022 Sticknet.
 *
 *  This source code is licensed under the GPLv3 license found in the
 *  LICENSE file in the root directory of this source tree.
 */

package com.stiiick.stickprotocol.main;

import android.content.Context;
import android.preference.PreferenceManager;
import com.stiiick.stickprotocol.util.Log;

import androidx.annotation.NonNull;

import com.stiiick.stickprotocol.cipherstream.CipherFile;
import com.stiiick.stickprotocol.cipherstream.CipherFileStream;
import com.stiiick.stickprotocol.cipherstream.CipherInputStream;
import com.stiiick.stickprotocol.cipherstream.CipherOutputStreamFactory;
import com.stiiick.stickprotocol.cipherstream.DigestingOutputStream;
import com.stiiick.stickprotocol.cipherstream.PaddingInputStream;
import com.stiiick.stickprotocol.database.DatabaseFactory;
import com.stiiick.stickprotocol.database.IdentityKeyDatabase;
import com.stiiick.stickprotocol.database.RecipientDatabase;
import java.util.Arrays;
import org.whispersystems.libsignal.util.guava.Optional;
import com.stiiick.stickprotocol.recipient.RecipientId;
import com.stiiick.stickprotocol.recipient.Recipient;
import com.stiiick.stickprotocol.database.IdentityDatabase;
import com.stiiick.stickprotocol.database.IdentityKeyRecord;
import com.stiiick.stickprotocol.keychain.Keychain;
import com.stiiick.stickprotocol.recipient.LiveRecipientCache;
import com.stiiick.stickprotocol.store.MySenderKeyStore;
import com.stiiick.stickprotocol.store.MySessionStore;
import com.stiiick.stickprotocol.store.MyProtocolStore;
import com.stiiick.stickprotocol.store.MyPreKeyStore;
import com.stiiick.stickprotocol.util.Base64;
import com.stiiick.stickprotocol.util.IdentityKeyUtil;
import com.stiiick.stickprotocol.util.PreKeyUtil;
import com.stiiick.stickprotocol.util.Preferences;
import com.stiiick.stickprotocol.util.UuidUtil;
import com.stiiick.stickprotocol.util.Util;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.signal.argon2.Argon2;
import org.signal.argon2.Argon2Exception;
import org.signal.argon2.Type;
import org.signal.argon2.Version;
import org.whispersystems.libsignal.DuplicateMessageException;
import org.whispersystems.libsignal.IdentityKey;
import org.whispersystems.libsignal.IdentityKeyPair;
import org.whispersystems.libsignal.InvalidKeyException;
import org.whispersystems.libsignal.InvalidKeyIdException;
import org.whispersystems.libsignal.InvalidMessageException;
import org.whispersystems.libsignal.InvalidVersionException;
import org.whispersystems.libsignal.LegacyMessageException;
import org.whispersystems.libsignal.NoSessionException;
import org.whispersystems.libsignal.SessionBuilder;
import org.whispersystems.libsignal.SessionCipher;
import org.whispersystems.libsignal.SignalProtocolAddress;
import org.whispersystems.libsignal.UntrustedIdentityException;
import org.whispersystems.libsignal.ecc.Curve;
import org.whispersystems.libsignal.ecc.ECKeyPair;
import org.whispersystems.libsignal.ecc.ECPrivateKey;
import org.whispersystems.libsignal.ecc.ECPublicKey;
import org.whispersystems.libsignal.groups.GroupCipher;
import org.whispersystems.libsignal.groups.GroupSessionBuilder;
import org.whispersystems.libsignal.groups.SenderKeyName;
import org.whispersystems.libsignal.groups.state.SenderKeyRecord;
import org.whispersystems.libsignal.groups.state.SenderKeyState;
import org.whispersystems.libsignal.groups.state.SenderKeyStore;
import org.whispersystems.libsignal.protocol.CiphertextMessage;
import org.whispersystems.libsignal.protocol.PreKeySignalMessage;
import org.whispersystems.libsignal.protocol.SenderKeyDistributionMessage;
import org.whispersystems.libsignal.protocol.SignalMessage;
import org.whispersystems.libsignal.state.PreKeyBundle;
import org.whispersystems.libsignal.state.PreKeyRecord;
import org.whispersystems.libsignal.state.SignalProtocolStore;
import org.whispersystems.libsignal.state.SessionRecord;
import org.whispersystems.libsignal.state.SignedPreKeyRecord;
import org.whispersystems.libsignal.util.KeyHelper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import static java.lang.Long.parseLong;

/*
    This is the main StickProtocol class.
    Using this class, you have access to all of the StickProtocol methods you would need.

    @author Omar Basem
 */

public class StickProtocol {

    private static final String TAG = "StickProtocol";

    /**
     * Serialises every operation that advances or replaces one of this account's own sender-key chains:
     * encryption, explicit ratcheting, session creation and re-establishment. libsignal's own lock covers each
     * encrypt call, but re-establishment reads the chain, decides, then writes it, and an encryption between those
     * steps would be undone by the write.
     */
    private static final Object CHAIN_LOCK = new Object();

    private final Context context;
    private final String path;
    private final Keychain keychain;
    private final String passwordKey;

    // One recipient cache per process, on the application context. Recipient.java reaches it statically because
    // the Signal stores have no handle on the StickProtocol instance; it exists as soon as one has been constructed.
    private static volatile LiveRecipientCache recipientCache;
    /**
     * Key encryption keys of backup format v2 (server/KEY_BACKUP.md), one per password, salt and Argon2id
     * parameter set met in this process (a password change derives the new password's key for a fresh salt, and a
     * write under the old password must not find it), derived once and kept in memory only: Argon2id at 64 MiB is paid once per
     * unlock, not once per key. Cleared on {@link #resetDatabase()}.
     */
    private static final Map<String, byte[]> KEK_CACHE = new ConcurrentHashMap<>();
    /** The fresh backup target of a password change in progress, until it is committed or abandoned. */
    private BackupTarget pendingPasswordChange;
    private String pendingPasswordChangeDigest;

    /***
     * The StickProtocol constructor takes 2 arguments, the application context, and the application
     * package name as a string ("com.myOrg.myApp")
     */
    public StickProtocol(Context context, String service) {
        this.context = context.getApplicationContext();
        this.path = this.context.getFilesDir().getPath();
        this.keychain = new Keychain(this.context);
        this.passwordKey = service + ".password";
        Log.configure(this.context);
        synchronized (StickProtocol.class) {
            if (recipientCache == null) {
                recipientCache = new LiveRecipientCache(this.context);
            }
        }
    }

    /****************************** START OF INITIALIZATION METHODS ******************************/

    /***
     * The StickProtocol initialization method. To be called for every user once at registration time.
     *
     * @param userId - String, unique userId
     * @param password - String, user's plaintext password
     * @param progressEvent - (optional) A ProgressEvent interface can be implemented to provide progress
     *                      feedback to the user while the keys are being generated.
     * @return JSONObject - contains the following:
     *                          * 1 Identity key
     *                          * 1 Signed prekey
     *                          * 10 prekeys
     *                          * localId
     *                          * oneTimeId
     *                          * initial password hash
     *                          * password salt
     */
    public JSONObject initialize(String userId, String password, ProgressEvent progressEvent) {
        try {
            // Store the user's password in BlockStore/KeyStore
            HashMap<String, String> serviceMap = new HashMap();
            serviceMap.put("service", passwordKey);
            if (!keychain.setGenericPassword(userId, userId, password, serviceMap)) throw new IllegalStateException("password not stored");
            PreferenceManager.getDefaultSharedPreferences(context).edit().putString("userId", userId).apply();
            BackupTarget backup = freshBackupTarget(password);
            backup.remember();

            // Generate password salt
            SecureRandom randomSalt = new SecureRandom();
            byte[] salt = new byte[32];
            randomSalt.nextBytes(salt);

            // Hashing pass using Argon2
            byte[] passwordHashBytes = new Argon2.Builder(Version.V13)
                    .type(Type.Argon2id)
                    .memoryCostKiB(4 * 1024)
                    .parallelism(2)
                    .iterations(3)
                    .hashLength(32)
                    .build()
                    .hash(password.getBytes(), salt)
                    .getHash();
            String passwordHash = Base64.encodeBytes(passwordHashBytes);

            SignalProtocolStore store = new MyProtocolStore(context);
            IdentityKeyUtil.generateIdentityKeys(context);
            IdentityKeyPair identityKey = store.getIdentityKeyPair();
            SignedPreKeyRecord signedPreKey = PreKeyUtil.generateSignedPreKey(context, identityKey, true);
            List<PreKeyRecord> preKeys = PreKeyUtil.generatePreKeys(context, 0, 10);
            JSONArray preKeysArray = new JSONArray();
            for (int i = 0; i < preKeys.size(); i++) {
                JSONObject preKey = new JSONObject();
                preKey.put("id", preKeys.get(i).getId());
                preKey.put("public", Base64.encodeBytes(preKeys.get(i).getKeyPair().getPublicKey().serialize()));
                HashMap<String, String> cipherMap = sealPrivateKey(preKeys.get(i).getKeyPair().getPrivateKey().serialize(), "pk", preKeys.get(i).getId(), password, userId);
                preKey.put("cipher", cipherMap.get("cipher"));
                preKey.put("salt", cipherMap.get("salt"));
                preKeysArray.put(preKey);

                // PROGRESS
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", i + 1);
                    event.put("total", preKeys.size());
                    progressEvent.execute(event);
                }
            }

            JSONObject signedPreKeyJson = new JSONObject();
            signedPreKeyJson.put("id", Preferences.getActiveSignedPreKeyId(context));
            signedPreKeyJson.put("public", Base64.encodeBytes(signedPreKey.getKeyPair().getPublicKey().serialize()));
            signedPreKeyJson.put("signature", Base64.encodeBytes(signedPreKey.getSignature()));
            HashMap<String, String> signedCipherMap = sealPrivateKey(signedPreKey.getKeyPair().getPrivateKey().serialize(), "spk", Preferences.getActiveSignedPreKeyId(context), password, userId);
            signedPreKeyJson.put("cipher", signedCipherMap.get("cipher"));
            signedPreKeyJson.put("salt", signedCipherMap.get("salt"));
            signedPreKeyJson.put("timestamp", Long.toString(signedPreKey.getTimestamp()));

            JSONObject identityKeyJson = new JSONObject();
            identityKeyJson.put("id", Preferences.getActiveIdentityKeyId(context));
            identityKeyJson.put("public", Base64.encodeBytes(identityKey.getPublicKey().serialize()));
            HashMap<String, String> identityCipherMap = sealPrivateKey(identityKey.getPrivateKey().serialize(), "ik", Preferences.getActiveIdentityKeyId(context), password, userId);
            identityKeyJson.put("cipher", identityCipherMap.get("cipher"));
            identityKeyJson.put("salt", identityCipherMap.get("salt"));
            identityKeyJson.put("timestamp", Preferences.getActiveIdentityKeyTimestamp(context));

            String oneTimeId = UUID.randomUUID().toString();
            int localId = KeyHelper.generateRegistrationId(false);
            Preferences.setLocalRegistrationId(context, localId);
            JSONObject map = new JSONObject();
            map.put("identityKey", identityKeyJson);
            map.put("signedPreKey", signedPreKeyJson);
            map.put("preKeys", preKeysArray);
            map.put("passwordHash", passwordHash);
            map.put("passwordSalt", Base64.encodeBytes(salt));
            map.put("oneTimeId", oneTimeId);
            map.put("localId", localId);
            PreferenceManager.getDefaultSharedPreferences(context).edit().putString("oneTimeId", oneTimeId).apply();
            PreferenceManager.getDefaultSharedPreferences(context).edit().putString("userId", userId).apply();
            return map;
        } catch (Exception e) {
            Log.e(TAG, "unexpected", e);
        }
        return null;
    }

    /***
     * The StickProtocol Re-Initialize method to decrypt the user's keys and re-establish the sticky
     * sessions. Needs to be called once, at login time.
     *
     * Every key of the bundle is decrypted (backup format v1 or v2, decided per row, server/KEY_BACKUP.md) and
     * checked against its public key before anything is written, so a wrong password, a malformed bundle or a
     * row the server altered changes nothing on the device and the login is reported as failed. A sticky session
     * that cannot be re-established is logged and skipped: it is fetched again when it is next needed.
     *
     * The account's backup salt and parameter set are taken from its v2 rows; when the bundle holds any v1 row,
     * {@link #needsBackupUpgrade()} becomes true and the app should call {@link #upgradeKeyCiphers} in the
     * background and post the result to the server's upgrade endpoint.
     *
     * @param bundle - JSONObject that needs to contain the following:
     *               * An array of identity keys
     *               * An array of signed prekeys
     *               * An array of prekeys
     *               * An array of sender keys (EncryptionSenderKeys)
     *               * localId
     * @param password - String, user's plaintext password
     * @param userId - String, user's unique id
     * @param progressEvent - (optional) A ProgressEvent interface can be implemented to provide progress
     *                        feedback to the user while the keys are being decrypted and the sessions
     *                        re-established.
     * @return whether every key was decrypted, checked and stored. False means the login failed: a refused bundle
     *         (wrong password, malformed, altered) leaves the device exactly as it was; a storage failure after the
     *         checks resets the device, so it never holds a partial account.
     */
    public boolean reInitialize(JSONObject bundle, String password, String userId, ProgressEvent progressEvent) {
        List<RestoredKey> identityKeys = new ArrayList<>();
        List<RestoredKey> signedPreKeys = new ArrayList<>();
        List<RestoredKey> preKeys = new ArrayList<>();
        JSONArray senderKeys;
        int localId;
        BackupState backup;
        int[] progress = {0};
        int totalKeys;
        // Phase 1: parse, decrypt and check every key. Nothing is written yet.
        try {
            localId = bundle.getInt("localId");
            senderKeys = bundle.optJSONArray("senderKeys");
            if (senderKeys == null) senderKeys = new JSONArray();
            JSONArray identityKeyEntries = bundle.getJSONArray("identityKeys");
            JSONArray signedPreKeyEntries = bundle.getJSONArray("signedPreKeys");
            JSONArray preKeyEntries = bundle.getJSONArray("preKeys");
            totalKeys = identityKeyEntries.length() + signedPreKeyEntries.length() + preKeyEntries.length() + senderKeys.length();
            backup = BackupState.of(identityKeyEntries, signedPreKeyEntries, preKeyEntries);
            for (int i = 0; i < identityKeyEntries.length(); i++) {
                identityKeys.add(new RestoredKey(identityKeyEntries.getJSONObject(i), "ik", password, userId));
                progress[0] = report(progressEvent, progress[0], totalKeys);
            }
            for (int i = 0; i < signedPreKeyEntries.length(); i++) {
                signedPreKeys.add(new RestoredKey(signedPreKeyEntries.getJSONObject(i), "spk", password, userId));
                progress[0] = report(progressEvent, progress[0], totalKeys);
            }
            for (int i = 0; i < preKeyEntries.length(); i++) {
                preKeys.add(new RestoredKey(preKeyEntries.getJSONObject(i), "pk", password, userId));
                progress[0] = report(progressEvent, progress[0], totalKeys);
            }
            int activeIdentityKeys = 0, activeSignedPreKeys = 0;
            for (RestoredKey key : identityKeys) if (key.active) activeIdentityKeys++;
            for (RestoredKey key : signedPreKeys) {
                if (key.active) activeSignedPreKeys++;
                if (key.signature == null) throw new IllegalArgumentException("signed prekey " + key.id + " without signature");
            }
            // Exactly one active key of each kind; without them a later lookup would generate an identity the
            // server has never seen.
            if (activeIdentityKeys != 1) throw new IllegalArgumentException("bundle has " + activeIdentityKeys + " active identity keys");
            if (activeSignedPreKeys != 1) throw new IllegalArgumentException("bundle has " + activeSignedPreKeys + " active signed prekeys");
        } catch (Exception e) {
            Log.e(TAG, "reInitialize: bundle refused", e);
            return false;
        }

        // Phase 2: publish the account and store the keys. A failure here is a storage failure, and the device is
        // reset: a half-written set of keys, or old rows beside a partial new set, is worse than no account, and
        // the caller treats false as a failed login either way.
        try {
            PreferenceManager.getDefaultSharedPreferences(context).edit().putString("userId", userId).apply();
            HashMap<String, String> serviceMap = new HashMap();
            serviceMap.put("service", passwordKey);
            if (!keychain.setGenericPassword(userId, userId, password, serviceMap)) throw new IllegalStateException("password not stored");
            SignalProtocolStore store = new MyProtocolStore(context);
            Preferences.setLocalRegistrationId(context, localId);
            for (RestoredKey key : identityKeys) {
                IdentityKey publicKey = new IdentityKey(key.publicKey, 0);
                ECKeyPair ecKeyPair = new ECKeyPair(publicKey.getPublicKey(), Curve.decodePrivatePoint(key.privateKey));
                DatabaseFactory.getIdentityKeyDatabase(context).insertIdentityKey(key.id, new IdentityKeyRecord(key.id, key.timestamp, ecKeyPair));
                if (key.active) {
                    Preferences.setNextIdentityKeyId(context, key.id + 1);
                    Preferences.setActiveIdentityKeyId(context, key.id);
                    Preferences.setActiveIdentityKeyTimestamp(context, key.timestamp);
                }
            }
            for (RestoredKey key : signedPreKeys) {
                ECKeyPair keyPair = new ECKeyPair(Curve.decodePoint(key.publicKey, 0), Curve.decodePrivatePoint(key.privateKey));
                store.storeSignedPreKey(key.id, new SignedPreKeyRecord(key.id, key.timestamp, keyPair, key.signature));
                if (key.active) {
                    Preferences.setActiveSignedPreKeyId(context, key.id);
                    Preferences.setActiveSignedPreKeyTimestamp(context, key.timestamp);
                    Preferences.setNextSignedPreKeyId(context, key.id + 1);
                }
            }
            for (RestoredKey key : preKeys) {
                ECKeyPair keyPair = new ECKeyPair(Curve.decodePoint(key.publicKey, 0), Curve.decodePrivatePoint(key.privateKey));
                store.storePreKey(key.id, new PreKeyRecord(key.id, keyPair));
            }
            if (backup.saltBase64 != null) Preferences.setBackup(context, backup.saltBase64, backup.parameterSet);
            Preferences.setBackupUpgradeNeeded(context, backup.anyV1);
        } catch (Exception e) {
            Log.e(TAG, "reInitialize: keys not stored; device reset", e);
            resetDatabase();
            return false;
        }

        // Phase 3: the account's own sticky sessions, best effort.
        for (int i = 0; i < senderKeys.length(); i++) {
            try {
                reinitMyStickySession(userId, senderKeys.getJSONObject(i));
            } catch (Exception e) {
                Log.e(TAG, "reInitialize: sticky session not re-established; it is fetched again when needed", e);
            }
            if (progressEvent != null) {
                try {
                    progress[0] += 1;
                    JSONObject event = new JSONObject();
                    event.put("progress", progress[0]);
                    event.put("total", totalKeys);
                    progressEvent.execute(event);
                } catch (Exception ignored) {
                }
            }
        }
        return true;
    }

    /**
     * One key of a server bundle, decrypted and checked: a 32-byte private scalar that belongs to the entry's
     * public key. The check is what turns a wrong password, or a row the server altered, into a refused login
     * instead of a store full of unusable keys; the v2 format refuses before that through its tag.
     */
    private final class RestoredKey {
        final int id;
        final byte[] publicKey;
        final byte[] privateKey;
        final long timestamp;
        final byte[] signature;
        final boolean active;

        RestoredKey(JSONObject entry, String keyType, String password, String userId) throws Exception {
            id = entry.getInt("id");
            publicKey = Base64.decode(entry.getString("public"));
            if (publicKey.length != 33) throw new IllegalArgumentException(keyType + " " + id + ": public key has unexpected length");
            privateKey = openPrivateKey(entry.getString("cipher"), entry.getString("salt"), password, userId, keyType, id);
            requirePrivateKeyMatches(privateKey, entry.getString("public"), keyType, id);
            timestamp = entry.has("timestamp") ? parseLong(entry.getString("timestamp")) : 0;
            if (timestamp < 0) throw new IllegalArgumentException(keyType + " " + id + ": negative timestamp");
            signature = entry.has("signature") ? Base64.decode(entry.getString("signature")) : null;
            active = entry.optBoolean("active", false);
        }
    }

    /** What a bundle says about the account's backup: the salt and set of its v2 rows, and whether any row is v1. */
    private static final class BackupState {
        final String saltBase64;
        final int parameterSet;
        final boolean anyV1;

        private BackupState(String saltBase64, int parameterSet, boolean anyV1) {
            this.saltBase64 = saltBase64;
            this.parameterSet = parameterSet;
            this.anyV1 = anyV1;
        }

        static BackupState of(JSONArray... groups) throws JSONException {
            String salt = null;
            int set = 0;
            boolean anyV1 = false;
            for (JSONArray group : groups) {
                for (int i = 0; i < group.length(); i++) {
                    JSONObject entry = group.getJSONObject(i);
                    int format = KeyBackup.formatOf(entry.optString("cipher", null));
                    if (format == 1) anyV1 = true;
                    if (format == 2 && salt == null) {
                        salt = entry.getString("salt");
                        set = KeyBackup.parameterSetOf(entry.getString("cipher"));
                    }
                }
            }
            return new BackupState(salt, set, anyV1);
        }
    }

    /***
     * This method is used to decrypt an array of prekeys. Can be useful to make the above reInitialize method finish faster
     * by decrypting only a limited number of prekeys in the reInitialize method at login, then decrypt
     * the rest of the prekeys in the background after login. Each entry is decrypted in its own format and
     * checked against its public key; an entry that fails is logged and skipped.
     *
     * @param preKeys - JSONArray
     * @return the number of prekeys stored
     */
    public int decryptPreKeys(JSONArray preKeys) throws Exception {
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        String password = storedPassword(userId);
        if (password == null) {
            Log.e(TAG, "decryptPreKeys: no stored password");
            return 0;
        }
        SignalProtocolStore store = new MyProtocolStore(context);
        int stored = 0;
        for (int i = 0; i < preKeys.length(); i++) {
            try {
                RestoredKey key = new RestoredKey(preKeys.getJSONObject(i), "pk", password, userId);
                ECKeyPair keyPair = new ECKeyPair(Curve.decodePoint(key.publicKey, 0), Curve.decodePrivatePoint(key.privateKey));
                store.storePreKey(key.id, new PreKeyRecord(key.id, keyPair));
                stored += 1;
            } catch (Exception e) {
                Log.e(TAG, "decryptPreKeys: entry skipped", e);
            }
        }
        return stored;
    }

    /***
     * This method is used to create the initial password hash using Argon2, from a provided password
     * and salt, at login.
     *
     * @param password - String, plaintext password
     * @param salt - String, the salt that was used to create the initial password hash at registration time.
     *
     * @return initial password hash - String
     */
    public String createPasswordHash(String password, String salt) throws IOException, Argon2Exception {
        byte[] passwordHashBytes = new Argon2.Builder(Version.V13)
                .type(Type.Argon2id)
                .memoryCostKiB(4 * 1024)
                .parallelism(2)
                .iterations(3)
                .hashLength(32)
                .build()
                .hash(password.getBytes(), Base64.decode(salt))
                .getHash();
        return Base64.encodeBytes(passwordHashBytes);
    }


    /***
     * This method is used to create a new password hash, for example when changing password.
     *
     * @param password - String, plaintext password
     *
     * @return JSONObject containing hash and salt
     */
    public JSONObject createNewPasswordHash(String password) {
        try {
            // Generate password salt
            SecureRandom randomSalt = new SecureRandom();
            byte[] salt = new byte[32];
            randomSalt.nextBytes(salt);


            // Hash
            byte[] passwordHashBytes = new Argon2.Builder(Version.V13)
                    .type(Type.Argon2id)
                    .memoryCostKiB(4 * 1024)
                    .parallelism(2)
                    .iterations(3)
                    .hashLength(32)
                    .build()
                    .hash(password.getBytes(), salt)
                    .getHash();
            JSONObject map = new JSONObject();
            map.put("salt", Base64.encodeBytes(salt));
            map.put("hash", Base64.encodeBytes(passwordHashBytes));
            return map;
        } catch (Argon2Exception | JSONException e) {
            Log.e(TAG, "unexpected", e);
            return null;
        }
    }

    /***
     * An interface with a method "execute" to be implemented to provide progress feedback to the user
     * during the initialize() and reInitialize() methods.
     */
    public interface ProgressEvent {
        void execute(JSONObject event);
    }

    /****************************** END OF INITIALIZATION METHODS *******************************/

    /************* START OF PAIRWISE SESSION METHODS REQUIRED BY STICKY SESSIONS *****************/

    /***
     * This method is used to initialize a Signal pairwise session.
     *
     * @param bundle - JSONObject that should contain the following:
     *               * userId - String
     *               * localId - int
     *               * identityKey (public) - String
     *               * signedPreKey (public) - String
     *               * signedPreKeyId - int
     *               * signature - String
     *               * preKey (public) - String
     *               * preKeyId - int
     *
     */
    public void initPairwiseSession(JSONObject bundle) {
        try {
            SignalProtocolStore store = new MyProtocolStore(context);
            SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(bundle.getString("userId"), 0);
            SessionBuilder sessionBuilder = new SessionBuilder(store, signalProtocolAddress);
            ECPublicKey signedPreKey = Curve.decodePoint(Base64.decode(bundle.getString("signedPreKey")), 0);
            ECPublicKey identityKey = Curve.decodePoint(Base64.decode(bundle.getString("identityKey")), 0);
            IdentityKey identityPublicKey = new IdentityKey(identityKey);

            ECPublicKey preKey = null;
            int preKeyId = -1;
            if (bundle.has("preKey")) {
                preKey = Curve.decodePoint(Base64.decode(bundle.getString("preKey")), 0);
                preKeyId = bundle.getInt("preKeyId");
            }

            PreKeyBundle preKeyBundle = new PreKeyBundle(
                    bundle.getInt("localId"),
                    0,
                    preKeyId,
                    preKey,
                    bundle.getInt("signedPreKeyId"),
                    signedPreKey,
                    Base64.decode(bundle.getString("signature")),
                    identityPublicKey
            );
            sessionBuilder.process(preKeyBundle);
        } catch (UntrustedIdentityException | InvalidKeyException | IOException | JSONException e) {
            Log.e(TAG, "unexpected", e);
        }
    }

    /***
     * This method is used to encrypt text in a pairwise session. Used to encrypt sender keys (sticky keys).
     *
     * @param userId - String
     * @param text - plaintext string to be encrypted
     */
    public String encryptTextPairwise(String userId, String text) {
        try {
            SignalProtocolStore store = new MyProtocolStore(context);
            SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(userId, 0);
            SessionCipher sessionCipher = new SessionCipher(store, signalProtocolAddress);
            CiphertextMessage cipher = sessionCipher.encrypt(text.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeBytes(cipher.serialize());
        } catch (UntrustedIdentityException e) {
            Log.e(TAG, "unexpected", e);
            return null;
        }
    }

    /***
     * This method is used to decrypt text in a pairwise session. Used to decrypt sender keys (sticky keys).
     *
     * @param senderId - String, the userId of the sender
     * @param isStickyKey - boolean, indicates whether the cipher text is a sticky key
     * @param cipher - String, ciphertext to be decrypted
     * @return plaintext - String
     */
    public String decryptTextPairwise(String senderId, boolean isStickyKey, String cipher) {
        return decryptTextPairwise(senderId, isStickyKey, cipher, null);
    }

    /**
     * As above, with the protocol store bound to the identity key {@code identityKeyId} (null: the active one):
     * a prekey message encrypted to an older identity key of this account opens only with that key. Returns null
     * when the account does not hold that key.
     */
    private String decryptTextPairwise(String senderId, boolean isStickyKey, String cipher, Integer identityKeyId) {
        if (identityKeyId != null && IdentityKeyUtil.getIdentityKeyPair(context, identityKeyId) == null) {
            Log.e(TAG, "decryptTextPairwise: identity key " + identityKeyId + " is not stored");
            return null;
        }
        byte[] raw;
        try {
            raw = Base64.decode(cipher);
        } catch (IOException | IllegalArgumentException e) {
            Log.e(TAG, "decryptTextPairwise: cipher is not base64");
            return null;
        }
        // A 1.4.0 client may prefix the Signal message type (3 prekey message, 2 whisper message; a serialized
        // Signal message itself starts with the version byte 0x33, so the two cannot be confused). Without the
        // prefix the kind is inferred as before: no session yet, or a sticky key, means a prekey message.
        Integer typed = raw.length > 0 && (raw[0] == CiphertextMessage.PREKEY_TYPE || raw[0] == CiphertextMessage.WHISPER_TYPE) ? (int) raw[0] : null;
        byte[] body = typed == null ? raw : Arrays.copyOfRange(raw, 1, raw.length);
        SignalProtocolStore store = new MyProtocolStore(context, identityKeyId);
        SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
        SessionCipher sessionCipher = new SessionCipher(store, signalProtocolAddress);
        boolean preKeyMessage = typed != null ? typed == CiphertextMessage.PREKEY_TYPE : (!store.containsSession(signalProtocolAddress) || isStickyKey);
        try {
            byte[] bytes = preKeyMessage ? sessionCipher.decrypt(new PreKeySignalMessage(body)) : sessionCipher.decrypt(new SignalMessage(body));
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (UntrustedIdentityException e) {
            // Never retried under another reading: an identity the store refused is a decision, not a parse error.
            Log.e(TAG, "decryptTextPairwise: untrusted identity", e);
            return null;
        } catch (InvalidMessageException | DuplicateMessageException | LegacyMessageException | InvalidVersionException
                 | InvalidKeyIdException | InvalidKeyException | NoSessionException e) {
            if (typed != null || preKeyMessage) {
                Log.e(TAG, "unexpected", e);
                return null;
            }
            // An untyped message read as a whisper message that was a prekey message after all (the session was
            // replaced): the one legitimate second reading.
            try {
                return new String(sessionCipher.decrypt(new PreKeySignalMessage(body)), StandardCharsets.UTF_8);
            } catch (UntrustedIdentityException ex) {
                Log.e(TAG, "decryptTextPairwise: untrusted identity", ex);
                return null;
            } catch (DuplicateMessageException | LegacyMessageException | InvalidMessageException | InvalidKeyIdException
                     | InvalidKeyException | InvalidVersionException ex) {
                Log.e(TAG, "unexpected", ex);
                return null;
            }
        }
    }


    /************* END OF PAIRWISE SESSION METHODS REQUIRED BY STICKY SESSIONS *****************/

    /****************************** START OF STICKY SESSION METHODS ******************************/

    /***
     * This method is used to create a sticky session and get the EncryptionSenderKey of a user for a party.
     *
     * @param userId
     * @param stickId - String, the stickId of the sticky session
     * @return JSONObject - contains the following:
     *                          * id - int, the sender key id
     *                          * key - encrypted sender key (chainKey || private signature key || public signature key)
     */
    public JSONObject createStickySession(String userId, String stickId) {
        try {
            SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
            SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(userId, 0);
            SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
            GroupSessionBuilder groupSessionBuilder = new GroupSessionBuilder(senderKeyStore);
            SenderKeyState senderKeyState;
            synchronized (CHAIN_LOCK) {
                SenderKeyDistributionMessage senderKeyDistributionMessage = groupSessionBuilder.create(senderKeyName);
                DatabaseFactory.getStickyKeyDatabase(context).insertStickyKey(stickId, Base64.encodeBytes(senderKeyDistributionMessage.serialize()));
                senderKeyState = senderKeyStore.loadSenderKey(senderKeyName).getSenderKeyState();
            }
            String key = Base64.encodeBytes(senderKeyState.getSenderChainKey().getSeed()) + Base64.encodeBytes(senderKeyState.getSigningKeyPrivate().serialize()) + Base64.encodeBytes(senderKeyState.getSigningKeyPublic().serialize());
            String encryptKey = encryptTextPairwise(userId, key);
            JSONObject map = new JSONObject();
            map.put("id", senderKeyState.getKeyId());
            map.put("key", encryptKey);
            return map;
        } catch (InvalidKeyException | InvalidKeyIdException | JSONException e) {
            Log.e(TAG, "unexpected", e);
            return null;
        }
    }

    /***
     * This method is used to get a user's sender key (DecryptionSenderKey) of a sticky session (or a standard group session)
     * in order to share it with other members of a party.
     *
     * @param senderId - userId (or oneTimeId)
     * @param targetId - target userId (or oneTimeId)
     * @param stickId - the id of the sticky session (or standard session)
     * @param isSticky - boolean, indicates whether the sender key is for a sticky session or a standard group session
     * @return encrypted sender key to the target - String
     */
    public String getSenderKey(String senderId, String targetId, String stickId, Boolean isSticky) throws IOException, InvalidMessageException, LegacyMessageException {
        SenderKeyDistributionMessage senderKeyDistributionMessage = null;
        if (isSticky)
            senderKeyDistributionMessage = new SenderKeyDistributionMessage(Base64.decode(DatabaseFactory.getStickyKeyDatabase(context).getStickyKey(stickId)));
        else {
            SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
            SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
            SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
            GroupSessionBuilder groupSessionBuilder = new GroupSessionBuilder(senderKeyStore);
            senderKeyDistributionMessage = groupSessionBuilder.create(senderKeyName);
        }
        return encryptTextPairwise(targetId, Base64.encodeBytes(senderKeyDistributionMessage.serialize()));
    }

    /**
     * This method is used to create a sticky session from a sender key that was encrypted to the user.
     *
     * @param senderId        - userId of the sender
     * @param stickId         - id of the sticky session
     * @param cipherSenderKey - encrypted sender key
     * @param identityKeyId   - the identity key id of the target user that was used to encrypt the sender key
     */
    public void initStickySession(String senderId, String stickId, String cipherSenderKey, int identityKeyId) {
        try {
            if (cipherSenderKey != null) {
                SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
                SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
                SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
                GroupSessionBuilder groupSessionBuilder = new GroupSessionBuilder(senderKeyStore);
                String senderKey = decryptStickyKey(senderId, cipherSenderKey, identityKeyId);
                if (senderKey != null) {
                    SenderKeyDistributionMessage senderKeyDistributionMessage = new SenderKeyDistributionMessage(Base64.decode(senderKey));
                    groupSessionBuilder.process(senderKeyName, senderKeyDistributionMessage);
                }
            }
        } catch (InvalidMessageException | LegacyMessageException | IOException e) {
            Log.e(TAG, "unexpected", e);
        }
    }


    /***
     * This method is used to make an encryption in a sticky session.
     *
     * @param senderId - userId (or oneTimeId)
     * @param stickId - id of the sticky session
     * @param text - plaintext to be encrypted
     * @param isSticky - boolean indicating whether this encryption is for a sticky session
     * @return ciphertext
     */
    public String encryptText(String senderId, String stickId, String text, Boolean isSticky) {
        try {
            SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
            SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
            SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
            GroupCipher groupCipher = new GroupCipher(senderKeyStore, senderKeyName);
            byte[] cipherText;
            synchronized (CHAIN_LOCK) {
                cipherText = groupCipher.encrypt(text.getBytes(StandardCharsets.UTF_8), isSticky);
            }
            return Base64.encodeBytes(cipherText);
        } catch (NoSessionException | InvalidMessageException | DuplicateMessageException e) {
            Log.e(TAG, "unexpected", e);
        }
        return null;
    }


    /***
     * This method is used to make a decryption in a sticky session
     *
     * @param senderId - id of the sender
     * @param stickId - id of the sticky session
     * @param cipher - ciphertext to be decrypted
     * @param isSticky - boolean indicating whether this decryption is for a sticky session
     */
    public String decryptText(String senderId, String stickId, String cipher, Boolean isSticky) {
        if (cipher.length() < 4)
            return null;
        try {
            Boolean isSelf = senderId.equals(PreferenceManager.getDefaultSharedPreferences(context).getString("userId", ""));
            SenderKeyStore mySenderKeyStore = new MySenderKeyStore(context);
            SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
            SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
            GroupCipher groupCipher = new GroupCipher(mySenderKeyStore, senderKeyName);
            byte[] decryptedCipher;
            decryptedCipher = groupCipher.decrypt(Base64.decode(cipher), isSticky, isSelf);
            return new String(decryptedCipher, StandardCharsets.UTF_8);
        } catch (LegacyMessageException | InvalidMessageException | DuplicateMessageException
                 | NoSessionException | IOException e) {
            Log.e(TAG, "unexpected", e);
        }
        return null;
    }


    /***
     * This method is used to encrypt files in a sticky session
     *
     * @param senderId - userId
     * @param stickId - id of the sticky session
     * @param filePath - path of the file to be encrypted
     * @param isSticky - boolean indicating whether this encryption is for a sticky session
     * @return JSONObject - contains the following:
     *                          * uri: path of the encrypted file
     *                          * cipher: (fileKey||fileHash) encrypted
     */
    public JSONObject encryptFile(String senderId, String stickId, String filePath, Boolean isSticky) throws JSONException {
        HashMap<String, String> hashMap = encryptBlob(filePath);
        String cipherText = encryptText(senderId, stickId, hashMap.get("secret"), isSticky);
        JSONObject map = new JSONObject();
        map.put("uri", hashMap.get("uri"));
        map.put("cipher", cipherText);
        return map;
    }


    /***
     * This method is used to decrypt files in a sticky session
     *
     * @param senderId - id of the sender
     * @param stickId - id of the sticky session
     * @param filePath - path of the encrypted file
     * @param cipher - (fileKey||fileHash) encrypted
     * @param outputPath - path to decrypt the file at
     * @param isSticky - boolean indicating whether this decryption is for a sticky session
     * @return absolute path of the decrypted file
     */
    public String decryptFile(String senderId, String stickId, String filePath, String cipher, String outputPath, Boolean isSticky) {
        return decryptFile(senderId, stickId, filePath, cipher, outputPath, isSticky, 0);
    }

    /**
     * As above, with the plaintext size the sender recorded, so the decrypted file is cut at the real end instead of
     * keeping the padding. Pass 0 when the size is unknown.
     */
    public String decryptFile(String senderId, String stickId, String filePath, String cipher, String outputPath, Boolean isSticky, long size) {
        String secret = decryptText(senderId, stickId, cipher, isSticky);
        if (secret == null) return null;
        return decryptBlob(filePath, secret, outputPath, size);
    }

    /***
     * This method is used to check if a sticky session exists.
     *
     * @param senderId - id of the sender
     * @param stickId - id of the sticky session
     * @return boolean
     */
    public Boolean sessionExists(String senderId, String stickId) {
        SenderKeyStore mySenderKeyStore = new MySenderKeyStore(context);
        SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
        SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
        SenderKeyRecord record = mySenderKeyStore.loadSenderKey(senderKeyName);
        return !record.isEmpty();
    }

    /***
     * This method is used to get the current chain step of a sticky session.
     *
     * @param userId
     * @param stickId - id of the sticky session
     * @return the chain step - int
     */
    public int getChainStep(String userId, String stickId) {
        SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
        SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(userId, 0);
        SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
        try {
            int step = senderKeyStore.loadSenderKey(senderKeyName).getSenderKeyState().getSenderChainKey().getIteration();
            return step;
        } catch (InvalidKeyIdException e) {
            Log.e(TAG, "unexpected", e);
            return 9999;
        }
    }

    /***
     * This method is used to ratchet the chain of a sticky session, in order to be matching across all devices.
     *
     * @param userId
     * @param stickId - id of the sticky sesison
     * @param steps - number of steps
     */
    public void ratchetChain(String userId, String stickId, int steps) throws NoSessionException {
        SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(userId, 0);
        SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
        SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
        GroupCipher groupCipher = new GroupCipher(senderKeyStore, senderKeyName);
        synchronized (CHAIN_LOCK) {
            groupCipher.ratchetChain(steps);
        }
    }

    /**
     * This method is used to re-establish a user's own sticky session.
     *
     * @param userId
     * @param senderKey - JSONObject, contains the following:
     *                  * id - int, id of the key
     *                  * key - encrypted sender key (chainKey || signaturePrivateKey || signaturePublicKey)
     *                  * stickId - String, id of the sticky session
     *                  * identityKeyId - int, id of the identity key used to encrypt the sender key
     *                  * step - represents the age of the sticky session
     */
    public void reinitMyStickySession(String userId, JSONObject senderKey) throws IOException, InvalidKeyException, NoSessionException, JSONException {
        SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(userId, 0);
        String stickId = senderKey.getString("stickId");
        SenderKeyName senderKeyName = new SenderKeyName(stickId, signalProtocolAddress);
        SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
        int keyId = senderKey.getInt("id");
        int serverStep = senderKey.getInt("step");

        // Held from the read of the local chain to its replacement, so an encryption on another thread cannot
        // advance the chain between the decision below and the write that would undo it.
        synchronized (CHAIN_LOCK) {
            SenderKeyRecord senderKeyRecord = senderKeyStore.loadSenderKey(senderKeyName);
            if (localChainIsAtOrBeyond(senderKeyRecord, keyId, serverStep)) {
                // This device already holds this chain at or past the step the server knows. Resetting to the
                // server's step would make it re-use message keys, and with them an AES key and IV, for new
                // plaintexts. Decided before the decrypt below, which costs a pairwise decryption.
                return;
            }
            String key = decryptStickyKey(userId, senderKey.getString("key"), senderKey.getInt("identityKeyId"));
            if (key == null) return;
            byte[][] material = parseStickyKeyMaterial(key);

            ECPublicKey senderPubKey = Curve.decodePoint(material[2], 0);
            ECPrivateKey senderPrivKey = Curve.decodePrivatePoint(material[1]);
            ECKeyPair signatureKey = new ECKeyPair(senderPubKey, senderPrivKey);

            senderKeyRecord.setSenderKeyState(keyId, 0, material[0], signatureKey);
            senderKeyStore.storeSenderKey(senderKeyName, senderKeyRecord);

            // Store initial sender key
            GroupSessionBuilder groupSessionBuilder = new GroupSessionBuilder(senderKeyStore);
            SenderKeyDistributionMessage senderKeyDistributionMessage = groupSessionBuilder.create(senderKeyName);
            DatabaseFactory.getStickyKeyDatabase(context).insertStickyKey(stickId, Base64.encodeBytes(senderKeyDistributionMessage.serialize()));

            // RATCHET CHAIN
            GroupCipher groupCipher = new GroupCipher(senderKeyStore, senderKeyName);
            groupCipher.ratchetChain(serverStep);
        }
    }

    /**
     * Splits decrypted sticky key material, base64(32-byte chain key) || base64(32-byte signing private key) ||
     * base64(33-byte signing public key), into its three decoded parts. The character count alone does not
     * establish the byte lengths (31 bytes also encode to 44 characters), so each part is decoded and measured.
     */
    static byte[][] parseStickyKeyMaterial(String key) throws InvalidKeyException {
        if (key == null || key.length() != 132) {
            throw new InvalidKeyException("sticky key material has unexpected length");
        }
        try {
            byte[] chainKey = Base64.decode(key.substring(0, 44));
            byte[] signaturePrivateKey = Base64.decode(key.substring(44, 88));
            byte[] signaturePublicKey = Base64.decode(key.substring(88, 132));
            if (chainKey.length != 32 || signaturePrivateKey.length != 32 || signaturePublicKey.length != 33) {
                throw new InvalidKeyException("sticky key material has unexpected shape");
            }
            return new byte[][]{chainKey, signaturePrivateKey, signaturePublicKey};
        } catch (IOException e) {
            throw new InvalidKeyException("sticky key material is not base64");
        }
    }

    /**
     * Whether the stored record already carries the chain `keyId` at an iteration at or beyond `serverStep`. The
     * server's step is what the account's devices synchronise to; it can lag the device that last encrypted, and
     * that device must never move its chain backwards.
     */
    static boolean localChainIsAtOrBeyond(SenderKeyRecord record, int keyId, int serverStep) {
        try {
            return record.getSenderKeyState(keyId).getSenderChainKey().getIteration() >= serverStep;
        } catch (InvalidKeyIdException e) {
            return false;
        }
    }

    /***
     * This method is used to decrypt a sticky key (sender key) that was encrypted to the identity key
     * {@code identityKeyId} of this account, which may be an older one. The protocol store used for the decryption
     * is bound to that key; nothing global changes, so rotations and other decryptions running at the same time
     * are unaffected. Before 1.4.0 the active identity key was swapped process-wide for the duration of the call,
     * which let a concurrent rotation sign with, or a concurrent decryption use, the wrong key.
     *
     * @param senderId - userId of the sender
     * @param cipher - the encrypted key
     * @param identityKeyId - the identity key id of the target user that was used to encrypt the sender key
     * @return the decrypted key, or null when it does not decrypt or the identity key is not stored
     */
    public String decryptStickyKey(String senderId, String cipher, int identityKeyId) {
        return decryptTextPairwise(senderId, true, cipher, identityKeyId);
    }

    /**
     * The identity public key of the other side of the pairwise session with {@code oneTimeId}, base64 of the
     * serialized key, or null when there is no session. It names the key the session was built against, which a
     * standard-session sender key upload sends so the recipient can open the key with that identity key after a
     * rotation (server library 1.4.0, `identity_key_public`).
     */
    public String getRemoteIdentityKey(String oneTimeId) {
        if (oneTimeId == null || !UuidUtil.isUuid(oneTimeId)) return null;  // sessions are keyed by UUID; nothing else has one
        SessionRecord record = new MySessionStore(context).loadSession(new SignalProtocolAddress(oneTimeId, 0));
        if (record == null || record.isFresh()) return null;
        IdentityKey remote = record.getSessionState().getRemoteIdentityKey();
        return remote == null ? null : Base64.encodeBytes(remote.serialize());
    }

    /****************************** END OF STICKY SESSION METHODS ******************************/

    /****************************** START OF USER KEYS METHODS ******************************/

    /**
     * Prepares an identity key rotation: a new identity key and a new signed prekey signed by it, both stored but
     * not yet active. The caller uploads the result to the server, which activates both in one transaction (server
     * library 1.4.0), and then calls {@link #commitIdentityKeyRotation()} to activate them here. Nothing on the
     * device changes until then: a failed upload leaves the active keys as they were, the server never learns of
     * the new ones, and the next call discards them and prepares fresh ones. Before 1.4.0 the new key went active
     * locally first, so a failed upload left the device one key ahead of the server.
     *
     * @param identityKeyAge - lifetime of an identity key in millis (ex.: TimeUnit.DAYS.toMillis(7))
     * @return null when the active key is young enough, else a JSONObject containing the following:
     * * id - int, id of the identity key
     * * public - String, public part of the key
     * * cipher - String, private part encrypted
     * * salt - String, salt used to encrypt the private part
     * * timestamp - Long, unix timestamp
     * * signedPreKey - JSONObject, the new signed prekey (id, public, signature, cipher, salt, timestamp)
     */
    public JSONObject refreshIdentityKey(long identityKeyAge) throws Exception {
        long activeDuration = System.currentTimeMillis() - Preferences.getActiveIdentityKeyTimestamp(context);
        if (activeDuration <= identityKeyAge) return null;
        discardPendingRotation();
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        String password = storedPassword(userId);
        if (password == null) {
            Log.e(TAG, "refreshIdentityKey: no stored password");
            return null;
        }
        // The key being replaced signs the new one (server/IDENTITY_CHAIN.md), so peers who pinned it accept the
        // rotation without a second verification.
        int previousId = Preferences.getActiveIdentityKeyId(context);
        IdentityKeyPair previous = IdentityKeyUtil.getIdentityKeyPair(context, previousId);
        IdentityKeyRecord identityRecord = IdentityKeyUtil.generateInactiveIdentityKey(context);
        ECKeyPair identityPair = identityRecord.getKeyPair();
        IdentityKeyPair identityKey = new IdentityKeyPair(new IdentityKey(identityPair.getPublicKey()), identityPair.getPrivateKey());
        SignedPreKeyRecord signedPreKey = PreKeyUtil.generateSignedPreKey(context, identityKey, false);
        Preferences.setPendingRotation(context, identityRecord.getId(), signedPreKey.getId());

        JSONObject identityKeyJson = new JSONObject();
        identityKeyJson.put("id", identityRecord.getId());
        identityKeyJson.put("public", Base64.encodeBytes(identityKey.getPublicKey().serialize()));
        if (previous != null) {
            identityKeyJson.put("prevKeyId", previousId);
            identityKeyJson.put("signature", Base64.encodeBytes(IdentityChain.sign(previous.getPrivateKey(), identityRecord.getId(),
                    identityKey.getPublicKey().serialize(), Long.toString(identityRecord.getTimestamp()))));
        }
        HashMap<String, String> identityCipherMap = sealPrivateKey(identityKey.getPrivateKey().serialize(), "ik", identityRecord.getId(), password, userId);
        identityKeyJson.put("cipher", identityCipherMap.get("cipher"));
        identityKeyJson.put("salt", identityCipherMap.get("salt"));
        identityKeyJson.put("timestamp", Long.toString(identityRecord.getTimestamp()));
        JSONObject signedPreKeyJson = new JSONObject();
        signedPreKeyJson.put("id", signedPreKey.getId());
        signedPreKeyJson.put("public", Base64.encodeBytes(signedPreKey.getKeyPair().getPublicKey().serialize()));
        signedPreKeyJson.put("signature", Base64.encodeBytes(signedPreKey.getSignature()));
        HashMap<String, String> spkCipherMap = sealPrivateKey(signedPreKey.getKeyPair().getPrivateKey().serialize(), "spk", signedPreKey.getId(), password, userId);
        signedPreKeyJson.put("cipher", spkCipherMap.get("cipher"));
        signedPreKeyJson.put("salt", spkCipherMap.get("salt"));
        signedPreKeyJson.put("timestamp", Long.toString(signedPreKey.getTimestamp()));
        identityKeyJson.put("signedPreKey", signedPreKeyJson);
        return identityKeyJson;
    }

    /**
     * Activates the identity key and signed prekey the last {@link #refreshIdentityKey} prepared, once the server
     * accepted them. Returns false when no rotation is pending or its keys are gone.
     */
    public boolean commitIdentityKeyRotation() {
        int identityKeyId = Preferences.getPendingIdentityKeyId(context);
        int signedPreKeyId = Preferences.getPendingSignedPreKeyId(context);
        if (identityKeyId < 0 || signedPreKeyId < 0) return false;
        IdentityKeyRecord identityRecord = DatabaseFactory.getIdentityKeyDatabase(context).getIdentityKey(identityKeyId);
        SignedPreKeyRecord signedPreKey;
        try {
            signedPreKey = new MyPreKeyStore(context).loadSignedPreKey(signedPreKeyId);
        } catch (InvalidKeyIdException e) {
            signedPreKey = null;
        }
        if (identityRecord == null || signedPreKey == null) {
            Log.e(TAG, "commitIdentityKeyRotation: pending keys are gone");
            Preferences.clearPendingRotation(context);
            return false;
        }
        IdentityKeyUtil.activate(context, identityRecord);
        Preferences.setActiveSignedPreKeyId(context, signedPreKeyId);
        Preferences.setActiveSignedPreKeyTimestamp(context, signedPreKey.getTimestamp());
        Preferences.clearPendingRotation(context);
        return true;
    }

    /** Removes the keys of a rotation the server never accepted, so the next attempt starts fresh. */
    private void discardPendingRotation() {
        int identityKeyId = Preferences.getPendingIdentityKeyId(context);
        int signedPreKeyId = Preferences.getPendingSignedPreKeyId(context);
        if (identityKeyId >= 0 && identityKeyId != Preferences.getActiveIdentityKeyId(context)) {
            DatabaseFactory.getIdentityKeyDatabase(context).removeIdentityKey(identityKeyId);
        }
        if (signedPreKeyId >= 0 && signedPreKeyId != Preferences.getActiveSignedPreKeyId(context)) {
            new MyPreKeyStore(context).removeSignedPreKey(signedPreKeyId);
        }
        Preferences.clearPendingRotation(context);
    }

    /**
     * This method is used to refresh the signed prekey creating a new signed key and setting it as
     * active.
     *
     * @param signedPreKeyAge - lifetime of a signed prekey in millis (ex.: TimeUnit.DAYS.toMillis(7))
     * @return signed prekey as a JSONObject containing the following:
     * * id - int, id of the identity key
     * * public - String, public part of the key
     * * cipher - String, private part encrypted
     * * salt - String, salt used to encrypt the private part
     * * signature - String
     * * timestamp - Long, unix timestamp
     */
    public JSONObject refreshSignedPreKey(long signedPreKeyAge) throws Exception {
        long activeDuration = System.currentTimeMillis() - Preferences.getActiveSignedPreKeyTimestamp(context);
        if (activeDuration > signedPreKeyAge) {
            IdentityKeyPair identityKey = IdentityKeyUtil.getIdentityKeyPair(context);
            SignedPreKeyRecord signedPreKey = PreKeyUtil.generateSignedPreKey(context, identityKey, true);

            String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
            HashMap<String, String> serviceMap = new HashMap();
            serviceMap.put("service", passwordKey);
            String password = keychain.getGenericPassword(userId, serviceMap);
            JSONObject signedPreKeyJson = new JSONObject();
            signedPreKeyJson.put("id", Preferences.getActiveSignedPreKeyId(context));
            signedPreKeyJson.put("public", Base64.encodeBytes(signedPreKey.getKeyPair().getPublicKey().serialize()));
            signedPreKeyJson.put("signature", Base64.encodeBytes(signedPreKey.getSignature()));
            HashMap<String, String> signedCipherMap = sealPrivateKey(signedPreKey.getKeyPair().getPrivateKey().serialize(), "spk", Preferences.getActiveSignedPreKeyId(context), password, userId);
            signedPreKeyJson.put("cipher", signedCipherMap.get("cipher"));
            signedPreKeyJson.put("salt", signedCipherMap.get("salt"));
            signedPreKeyJson.put("timestamp", Long.toString(signedPreKey.getTimestamp()));
            return signedPreKeyJson;
        }
        return null;
    }

    /***
     * This method is used to generate prekeys to be uploaded to the server whenever the available prekeys
     * go below a certain threshold.
     *
     * @param nextPreKeyId - int, id of the next prekey
     * @param count - int, number of prekeys to generate
     * @return Array of prekeys
     */
    public JSONArray generatePreKeys(int nextPreKeyId, int count) {
        try {
            String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
            HashMap<String, String> serviceMap = new HashMap();
            serviceMap.put("service", passwordKey);
            String password = keychain.getGenericPassword(userId, serviceMap);
            List<PreKeyRecord> preKeys = PreKeyUtil.generatePreKeys(context, nextPreKeyId, count);
            JSONArray preKeysArray = new JSONArray();
            for (int i = 0; i < preKeys.size(); i++) {
                JSONObject preKey = new JSONObject();
                preKey.put("id", preKeys.get(i).getId());
                preKey.put("public", Base64.encodeBytes(preKeys.get(i).getKeyPair().getPublicKey().serialize()));
                HashMap<String, String> cipherMap = sealPrivateKey(preKeys.get(i).getKeyPair().getPrivateKey().serialize(), "pk", preKeys.get(i).getId(), password, userId);
                preKey.put("cipher", cipherMap.get("cipher"));
                preKey.put("salt", cipherMap.get("salt"));
                preKeysArray.put(preKey);
            }
            return preKeysArray;
        } catch (Exception e) {
            Log.e(TAG, "unexpected", e);
        }
        return null;
    }

    /***
     * This method is used to reEncrypt the identity keys, signed prekeys and prekeys this device holds. Typically,
     * would be needed when changing the password. Writes backup format v2 under a fresh backup salt, as a password
     * change must (server/KEY_BACKUP.md). Prefer {@link #reEncryptKeys(JSONObject, String, String, ProgressEvent)},
     * which covers keys other devices of the account created.
     *
     * @param password - String, plaintext (new) password
     * @param progressEvent - (optional) A ProgressEvent interface can be implemented to provide progress
     *                        feedback to the user while the keys are being encrypted
     *
     * @return JSONObject containing an array of identity keys, an array of signed prekeys and an array of prekeys
     */
    public JSONObject reEncryptKeys(String password, ProgressEvent progressEvent)  {
        try {
            String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
            MyProtocolStore store = new MyProtocolStore(context);
            List<PreKeyRecord> preKeys = store.loadPreKeys();
            List<SignedPreKeyRecord> signedPreKeys = store.loadSignedPreKeys();
            List<IdentityKeyRecord> identityKeys = store.loadIdentityKeys();
            int total = identityKeys.size() + signedPreKeys.size() + preKeys.size();
            int progress = 0;
            BackupTarget target = freshBackupTarget(password);
            JSONArray preKeysArray = new JSONArray();
            for (PreKeyRecord record : preKeys) {
                preKeysArray.put(sealedEntry(target, record.getKeyPair().getPrivateKey().serialize(), "pk", record.getId(), userId));
                progress = report(progressEvent, progress, total);
            }
            JSONArray signedPreKeysArray = new JSONArray();
            for (SignedPreKeyRecord record : signedPreKeys) {
                signedPreKeysArray.put(sealedEntry(target, record.getKeyPair().getPrivateKey().serialize(), "spk", record.getId(), userId));
                progress = report(progressEvent, progress, total);
            }
            JSONArray identityKeysArray = new JSONArray();
            for (IdentityKeyRecord record : identityKeys) {
                identityKeysArray.put(sealedEntry(target, record.getKeyPair().getPrivateKey().serialize(), "ik", record.getId(), userId));
                progress = report(progressEvent, progress, total);
            }
            JSONObject map = new JSONObject();
            map.put("preKeys", preKeysArray);
            map.put("signedPreKeys", signedPreKeysArray);
            map.put("identityKeys", identityKeysArray);
            target.remember();
            return map;
        } catch (Exception e) {
            Log.e(TAG, "unexpected", e);
            return null;
        }
    }

    /**
     * Re-encrypts every private key in the server's key bundle under a new password, in backup format v2 under a
     * fresh backup salt (server/KEY_BACKUP.md).
     *
     * Unlike {@link #reEncryptKeys(String, ProgressEvent)}, which re-encrypts the keys this device holds, this
     * covers keys another device of the account created after this device logged in; the server refuses a password
     * change that does not cover every stored key. `bundle` is the key bundle the server returns for the current
     * password (`preKeys`, `signedPreKeys`, `identityKeys`, each entry with `id`, `cipher`, `salt`, and `public`
     * when the server has it); each row is decrypted in its own format.
     *
     * @throws Exception when a cipher does not decrypt with the current password or a recovered key does not belong
     *         to its public key; nothing is partially returned.
     */
    public JSONObject reEncryptKeys(JSONObject bundle, String currentPassword, String newPassword, ProgressEvent progressEvent) throws Exception {
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        // The target is not recorded as the account's until commitPasswordChange: the server has not accepted it.
        return resealBundle(bundle, currentPassword, userId, passwordChangeTarget(newPassword), progressEvent, false);
    }

    /**
     * Re-seals a piece of the integrator's data ({@link #encryptData}, or {@link #pbEncrypt} before it) under the
     * new password of a password change in progress, with the same fresh backup salt the keys are re-sealed under
     * by {@link #reEncryptKeys(JSONObject, String, String, ProgressEvent)}. Opens with `currentPassword`, the one the
     * server just verified, as the key re-encryption does, not with the password stored on the device. Returns
     * `cipher` and `salt` as {@link #encryptData} does.
     *
     * @throws Exception when the cipher does not open under `currentPassword`.
     */
    public HashMap<String, String> reEncryptData(String cipher, String salt, String purpose, String currentPassword, String newPassword) throws Exception {
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        byte[] plaintext = openData(cipher, salt, purpose, currentPassword, userId);
        BackupTarget target = passwordChangeTarget(newPassword);
        HashMap<String, String> map = new HashMap<>();
        map.put("cipher", Base64.encodeBytes(KeyBackup.seal(target.kek, target.parameterSet, plaintext, KeyBackup.dataAad(userId, purpose))));
        map.put("salt", Base64.encodeBytes(target.salt));
        return map;
    }

    /**
     * The server accepted the password change: the new password becomes the stored one and the fresh backup salt
     * the account's, so every later write and read uses them. To be called once, after `change-password`
     * succeeded; nothing the re-encryption produced is in force before. False when no change for that password
     * is in progress (nothing was re-sealed under it in this process), or when the Keychain did not store the new
     * password: then the old password and the old backup salt stay in force and the change stays pending, so the
     * integrator can retry or log the device out.
     */
    public synchronized boolean commitPasswordChange(String newPassword) {
        if (pendingPasswordChange == null || !pendingPasswordChangeDigest.equals(KeyBackup.cacheKey(newPassword, new byte[0], 0))) return false;
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        HashMap<String, String> serviceMap = new HashMap<>();
        serviceMap.put("service", passwordKey);
        // The write reports its outcome, and the stored value is read back: nothing is activated on a word.
        if (!keychain.setGenericPassword(userId, userId, newPassword, serviceMap) || !newPassword.equals(storedPassword(userId))) {
            Log.e(TAG, "commitPasswordChange: the new password was not stored");
            return false;
        }
        pendingPasswordChange.remember();
        pendingPasswordChange = null;
        pendingPasswordChangeDigest = null;
        return true;
    }

    /** The password change was refused or given up: the fresh target is dropped; the stored password stays. */
    public synchronized void abandonPasswordChange() {
        pendingPasswordChange = null;
        pendingPasswordChangeDigest = null;
    }

    /**
     * The fresh backup target of the password change in progress for `newPassword`: created on the first call and
     * reused by every re-seal until {@link #commitPasswordChange} or {@link #abandonPasswordChange}, so the keys and
     * the integrator's data end up under one salt and Argon2id runs once. A different new password starts over.
     */
    private synchronized BackupTarget passwordChangeTarget(String newPassword) throws Exception {
        String digest = KeyBackup.cacheKey(newPassword, new byte[0], 0);
        if (pendingPasswordChange == null || !digest.equals(pendingPasswordChangeDigest)) {
            pendingPasswordChange = freshBackupTarget(newPassword);
            pendingPasswordChangeDigest = digest;
        }
        return pendingPasswordChange;
    }

    /**
     * Moves the account's key ciphers to backup format v2 under the current password, after a login that returned
     * v1 rows ({@link #needsBackupUpgrade()}). `bundle` is the key bundle the login returned; the result has the
     * three arrays with `id`, `cipher` and `salt`, every cipher v2 under the account's one backup salt (the one its
     * v2 rows already carry, or a fresh one), ready for the server's upgrade endpoint together with the login
     * password hash. Rows already in v2 under that salt are re-sealed too; the result is a complete set. Call
     * {@link #backupUpgradeDone()} when the server accepted it.
     *
     * @throws Exception when a row does not decrypt or does not belong to its public key; nothing partial is returned.
     */
    public JSONObject upgradeKeyCiphers(JSONObject bundle, String password, ProgressEvent progressEvent) throws Exception {
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        return resealBundle(bundle, password, userId, accountBackupTarget(password), progressEvent, true);
    }

    /** Whether the last login returned a key in backup format v1, so {@link #upgradeKeyCiphers} should run. */
    public boolean needsBackupUpgrade() {
        return Preferences.getBackupUpgradeNeeded(context);
    }

    /** To be called once the server accepted the upgrade; until then a failed upload is retried, not forgotten. */
    public void backupUpgradeDone() {
        Preferences.setBackupUpgradeNeeded(context, false);
    }

    private JSONObject resealBundle(JSONObject bundle, String currentPassword, String userId, BackupTarget target, ProgressEvent progressEvent, boolean remember) throws Exception {
        String[] groups = {"preKeys", "signedPreKeys", "identityKeys"};
        String[] keyTypes = {"pk", "spk", "ik"};
        int total = 0;
        for (String group : groups) total += bundle.getJSONArray(group).length();
        int progress = 0;
        JSONObject result = new JSONObject();
        for (int g = 0; g < groups.length; g++) {
            JSONArray source = bundle.getJSONArray(groups[g]);
            JSONArray out = new JSONArray();
            for (int i = 0; i < source.length(); i++) {
                JSONObject entry = source.getJSONObject(i);
                int id = entry.getInt("id");
                byte[] privateKey = openPrivateKey(entry.getString("cipher"), entry.getString("salt"), currentPassword, userId, keyTypes[g], id);
                // A v1 ciphertext decrypts under any password; only the key's shape and its public key tell a
                // damaged or wrongly decrypted entry from a good one. Nothing is re-encrypted that could not be used.
                requirePrivateKeyMatches(privateKey, entry.optString("public", null), keyTypes[g], id);
                out.put(sealedEntry(target, privateKey, keyTypes[g], id, userId));
                progress = report(progressEvent, progress, total);
            }
            result.put(groups[g], out);
        }
        if (remember) target.remember();
        return result;
    }

    private static int report(ProgressEvent progressEvent, int progress, int total) throws JSONException {
        progress += 1;
        if (progressEvent != null) {
            JSONObject event = new JSONObject();
            event.put("progress", progress);
            event.put("total", total);
            progressEvent.execute(event);
        }
        return progress;
    }

    /**
     * Checks that `privateKey` is a Curve25519 scalar and, when the serialized public key is known, that a
     * signature made with it verifies under that public key.
     */
    static void requirePrivateKeyMatches(byte[] privateKey, String publicKeyBase64, String group, int id) throws InvalidKeyException {
        if (privateKey == null || privateKey.length != 32) {
            throw new InvalidKeyException(group + " " + id + ": recovered key has unexpected length");
        }
        if (publicKeyBase64 == null) return;
        byte[] publicKeyBytes;
        try {
            publicKeyBytes = Base64.decode(publicKeyBase64);
        } catch (IOException e) {
            throw new InvalidKeyException(group + " " + id + ": public key is not base64");
        }
        ECPublicKey publicKey = Curve.decodePoint(publicKeyBytes, 0);
        ECPrivateKey candidate = Curve.decodePrivatePoint(privateKey);
        byte[] probe = (group + ":" + id).getBytes(StandardCharsets.UTF_8);
        if (!Curve.verifySignature(publicKey, probe, Curve.calculateSignature(candidate, probe))) {
            throw new InvalidKeyException(group + " " + id + ": recovered key does not belong to its public key");
        }
    }

    /****************************** END OF USER KEYS METHODS ******************************/


    /****************************** START OF IDENTITY TRUST METHODS ******************************/

    private IdentityDatabase.IdentityRecord identityRecordOf(String userId) {
        if (userId == null || !UuidUtil.isUuid(userId)) return null;
        Optional<IdentityDatabase.IdentityRecord> record = DatabaseFactory.getIdentityDatabase(context).getIdentity(Recipient.external(context, userId).getId());
        return record.isPresent() ? record.get() : null;
    }

    /**
     * Judges the identity key chain the server presents for `userId` (a bundle's `identityKeyChain`, or the answer
     * of `fetch-ik-chain`) against what this device trusts, and records the outcome: `pinned` (first contact: the
     * chain's start becomes the root, its end the key in use), `trusted` (the chain ends at the key in use, or
     * extends it through valid links from the root; the key in use moves to the chain's end), `changed` (the
     * chain does not reach the root: an identity change the user must judge, see `acceptIdentity`) or `invalid`
     * (the chain is malformed). The identity mode the server serves decides what the integrator does with
     * `changed` and `invalid`.
     */
    public String trustIdentity(String userId, JSONArray chain) {
        return trustIdentity(userId, chain, null);
    }

    /**
     * As above, with `priorIdentityKeys` the keys the server serves beside the chain as the contact's keys the
     * chain does not reach (`prior_identity_keys`, server library 1.4.1; null or empty when it serves none). A
     * pending key found among them is accepted and cleared, as one the chain lists is: incoming material sealed
     * under a key from before the chain, unless the user verified the contact, for whom a key only the list
     * vouches for stays a change. A record no chain has confirmed and the user has not verified, whose root
     * or key in use is among them (pinned before chaining existed, or from a message under such a key), is
     * re-pinned to the chain, its start as the root and its end as the key in use. A record a chain has confirmed,
     * or the user has verified, is never re-pinned this way: the list is then a change like any other. Both on
     * the server's word, the trust the root itself gets at first contact; the key a session is built towards is
     * still the chain's end (server/IDENTITY_CHAIN.md, "Keys before the chain").
     */
    public String trustIdentity(String userId, JSONArray chain, JSONArray priorIdentityKeys) {
        try {
            List<IdentityChain.Entry> entries = IdentityChain.parse(chain);
            List<byte[]> prior = IdentityChain.parsePrior(priorIdentityKeys);
            IdentityDatabase database = DatabaseFactory.getIdentityDatabase(context);
            RecipientId recipientId = Recipient.external(context, userId).getId();
            IdentityDatabase.IdentityRecord record = identityRecordOf(userId);
            byte[] root = record == null ? null : record.getRootKey().serialize();
            byte[] lastSeen = record == null ? null : record.getIdentityKey().serialize();
            byte[] pending = record == null || record.getPendingKey() == null ? null : record.getPendingKey().serialize();
            Integer keyId = record == null ? null : record.getKeyId();
            IdentityChain.Status status = IdentityChain.evaluate(root, lastSeen, keyId, pending, entries, prior);
            boolean continuation = status == IdentityChain.Status.TRUSTED && IdentityChain.continuesFromPrior(root, lastSeen, keyId, entries, prior);
            boolean onPriorOnly = status == IdentityChain.Status.TRUSTED && (continuation || IdentityChain.pendingVouchedByPriorOnly(pending, entries, prior));
            if (onPriorOnly && record.getVerifiedStatus() == IdentityDatabase.VerifiedStatus.VERIFIED) {
                // The user compared the safety number with this contact: the server's word does not add to it, so
                // a root or a sender key only the list vouches for is a change the user judges.
                return IdentityChain.Status.CHANGED.wire();
            }
            IdentityChain.Entry last = entries.isEmpty() ? null : entries.get(entries.size() - 1);
            if (status == IdentityChain.Status.PINNED) {
                database.pinIdentity(recipientId, new IdentityKey(entries.get(0).publicKey, 0), new IdentityKey(last.publicKey, 0), last.id, IdentityDatabase.VerifiedStatus.DEFAULT);
            } else if (status == IdentityChain.Status.TRUSTED) {
                if (continuation) {
                    database.pinIdentity(recipientId, new IdentityKey(entries.get(0).publicKey, 0), new IdentityKey(last.publicKey, 0), last.id, IdentityDatabase.VerifiedStatus.DEFAULT);
                } else if (!Arrays.equals(last.publicKey, lastSeen) || record.getPendingKey() != null || record.getKeyId() == null) {
                    database.updateLastSeen(recipientId, new IdentityKey(last.publicKey, 0), last.id);
                }
            }
            return status.wire();
        } catch (Exception e) {
            Log.e(TAG, "trustIdentity: chain refused", e);
            return IdentityChain.Status.INVALID.wire();
        }
    }

    /**
     * The user accepted that `userId` has a new identity (a reinstall, or a change they verified out of band):
     * the chain's start becomes the new root and its end the key in use. False when the chain is malformed.
     */
    public boolean acceptIdentity(String userId, JSONArray chain) {
        try {
            List<IdentityChain.Entry> entries = IdentityChain.parse(chain);
            if (!IdentityChain.verify(entries)) return false;
            IdentityKey root = new IdentityKey(entries.get(0).publicKey, 0);
            IdentityChain.Entry last = entries.get(entries.size() - 1);
            DatabaseFactory.getIdentityDatabase(context).pinIdentity(Recipient.external(context, userId).getId(), root, new IdentityKey(last.publicKey, 0), last.id, IdentityDatabase.VerifiedStatus.DEFAULT);
            return true;
        } catch (Exception e) {
            Log.e(TAG, "acceptIdentity: chain refused", e);
            return false;
        }
    }

    /**
     * Contacts whose messages arrived under an identity key other than the one in use, not yet judged against the
     * chain: `[{userId, key}]`, with the key base64. The handlers fetch each contact's chain and call
     * `trustIdentity`, which clears the entry.
     */
    public JSONArray pendingIdentityChanges() throws JSONException {
        JSONArray out = new JSONArray();
        for (IdentityDatabase.IdentityRecord record : DatabaseFactory.getIdentityDatabase(context).getPendingIdentities()) {
            java.util.UUID uuid = DatabaseFactory.getRecipientDatabase(context).getUuid(record.getRecipientId());
            if (uuid == null) continue;
            JSONObject entry = new JSONObject();
            entry.put("userId", uuid.toString());
            entry.put("key", Base64.encodeBytes(record.getPendingKey().serialize()));
            out.put(entry);
        }
        return out;
    }

    /** What this device trusts about `userId`: `{root, lastSeen, pending?, verified}` with keys base64, or null. */
    public JSONObject trustedIdentity(String userId) throws JSONException {
        IdentityDatabase.IdentityRecord record = identityRecordOf(userId);
        if (record == null) return null;
        JSONObject out = new JSONObject();
        out.put("root", Base64.encodeBytes(record.getRootKey().serialize()));
        out.put("lastSeen", Base64.encodeBytes(record.getIdentityKey().serialize()));
        if (record.getPendingKey() != null) out.put("pending", Base64.encodeBytes(record.getPendingKey().serialize()));
        out.put("verified", record.getVerifiedStatus() == IdentityDatabase.VerifiedStatus.VERIFIED);
        return out;
    }

    /** Records that the user compared the safety number with `userId` (or withdrew that). */
    public void setIdentityVerified(String userId, boolean verified) {
        if (identityRecordOf(userId) == null) return;
        DatabaseFactory.getIdentityDatabase(context).setVerified(Recipient.external(context, userId).getId(),
                verified ? IdentityDatabase.VerifiedStatus.VERIFIED : IdentityDatabase.VerifiedStatus.DEFAULT);
    }

    /**
     * The safety number between this account and `userId`: this account's root identity key and the contact's
     * pinned root, each reduced to 30 digits and joined in lexical order (`IdentityChain.safetyNumber`). The own
     * root is the start of `ownChain`, the chain the server serves for this account, accepted only when the chain
     * verifies and starts at a key this device holds under that id (`IdentityChain.ownRoot`), so the server cannot
     * put another root in front of the account's keys. Null when the contact is not pinned or the own chain is
     * not this device's.
     */
    public String safetyNumber(JSONArray ownChain, String userId) {
        return safetyNumber(ownChain, userId, null);
    }

    /**
     * The safety number for a root other than the pinned one: `theirRootPublic` (base64), the start of the chain the
     * server serves for the contact now. Shown beside the pinned number when the contact's identity changed, so
     * the user can compare the new code with the contact before accepting it. Null `theirRootPublic` means the
     * pinned root. Null when the own chain is not this device's, or no root is known.
     */
    public String safetyNumber(JSONArray ownChain, String userId, String theirRootPublic) {
        try {
            IdentityDatabase.IdentityRecord record = identityRecordOf(userId);
            byte[] theirRoot = theirRootPublic != null ? Base64.decode(theirRootPublic) : record == null ? null : record.getRootKey().serialize();
            if (theirRoot == null || theirRoot.length != 33) return null;
            List<IdentityChain.Entry> own = IdentityChain.parse(ownChain);
            IdentityKeyPair held = own.isEmpty() ? null : IdentityKeyUtil.getIdentityKeyPair(context, own.get(0).id);
            byte[] myRoot = IdentityChain.ownRoot(own, held == null ? null : held.getPublicKey().serialize());
            if (myRoot == null) return null;
            String myUserId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
            return IdentityChain.safetyNumber(myRoot, myUserId, theirRoot, userId);
        } catch (Exception e) {
            Log.e(TAG, "safetyNumber: own chain refused", e);
            return null;
        }
    }

    /****************************** END OF IDENTITY TRUST METHODS ******************************/

    /****************************** START OF KEY BACKUP (FORMAT V2) METHODS ******************************/

    /** The salt, parameter set and derived kek a set of rows is sealed under. */
    private final class BackupTarget {
        final byte[] salt;
        final int parameterSet;
        final byte[] kek;

        BackupTarget(byte[] salt, int parameterSet, byte[] kek) {
            this.salt = salt;
            this.parameterSet = parameterSet;
            this.kek = kek;
        }

        /** Records this as the account's backup, so later single-key writes (prekey refills, rotations) use it. */
        void remember() {
            Preferences.setBackup(context, Base64.encodeBytes(salt), parameterSet);
        }
    }

    /** A fresh salt, as a password change or a registration needs; the parameter set is the account's, or measured. */
    private BackupTarget freshBackupTarget(String password) throws Exception {
        int set = Preferences.getBackupParameterSet(context);
        if (!KeyBackup.isKnownParameterSet(set)) set = KeyBackup.chooseParameterSet();
        byte[] salt = KeyBackup.randomBytes(KeyBackup.SALT_LENGTH);
        return new BackupTarget(salt, set, kekFor(password, salt, set));
    }

    /** The account's current backup salt and set when known (from its v2 rows or a previous write), else a fresh one. */
    private BackupTarget accountBackupTarget(String password) throws Exception {
        String saltBase64 = Preferences.getBackupSalt(context);
        int set = Preferences.getBackupParameterSet(context);
        if (saltBase64 == null || !KeyBackup.isKnownParameterSet(set)) return freshBackupTarget(password);
        byte[] salt = Base64.decode(saltBase64);
        return new BackupTarget(salt, set, kekFor(password, salt, set));
    }

    private byte[] kekFor(String password, byte[] salt, int parameterSet) throws Exception {
        String cacheKey = KeyBackup.cacheKey(password, salt, parameterSet);
        byte[] kek = KEK_CACHE.get(cacheKey);
        if (kek == null) {
            kek = KeyBackup.deriveKek(password, salt, parameterSet);
            KEK_CACHE.put(cacheKey, kek);
        }
        return kek;
    }

    private String storedPassword(String userId) {
        HashMap<String, String> serviceMap = new HashMap();
        serviceMap.put("service", passwordKey);
        return keychain.getGenericPassword(userId, serviceMap);
    }

    /**
     * Seals a private key in backup format v2 under the account's backup salt and set (a fresh one for an account
     * that has none yet), bound to its slot. Returns the stored `cipher` and `salt`.
     */
    HashMap<String, String> sealPrivateKey(byte[] privateKey, String keyType, int keyId, String password, String userId) throws Exception {
        BackupTarget target = accountBackupTarget(password);
        target.remember();
        HashMap<String, String> map = new HashMap<>();
        JSONObject entry = sealedEntry(target, privateKey, keyType, keyId, userId);
        map.put("cipher", entry.getString("cipher"));
        map.put("salt", entry.getString("salt"));
        return map;
    }

    private static JSONObject sealedEntry(BackupTarget target, byte[] privateKey, String keyType, int keyId, String userId) throws Exception {
        JSONObject entry = new JSONObject();
        entry.put("id", keyId);
        entry.put("cipher", Base64.encodeBytes(KeyBackup.seal(target.kek, target.parameterSet, privateKey, KeyBackup.keyAad(userId, keyType, keyId))));
        entry.put("salt", Base64.encodeBytes(target.salt));
        return entry;
    }

    /**
     * Opens a stored private key in whichever format its row is in: v1 through the per-key Argon2id derivation,
     * v2 through the account kek for the row's salt and set, with the slot as associated data. Throws when the
     * cipher is in no known format or does not open.
     */
    byte[] openPrivateKey(String cipher, String salt, String password, String userId, String keyType, int keyId) throws Exception {
        int format = KeyBackup.formatOf(cipher);
        if (format == 1) return pbDecrypt(cipher, salt, password);
        if (format == 2) {
            byte[] saltBytes = Base64.decode(salt);
            if (saltBytes.length != KeyBackup.SALT_LENGTH) throw new IllegalArgumentException("backup salt has unexpected length");
            byte[] kek = kekFor(password, saltBytes, KeyBackup.parameterSetOf(cipher));
            return KeyBackup.open(kek, Base64.decode(cipher), KeyBackup.keyAad(userId, keyType, keyId));
        }
        throw new IllegalArgumentException(keyType + " " + keyId + ": cipher is in no known backup format");
    }

    /**
     * Derives and caches the account's key encryption key from the stored password, so the first key operation of
     * the session does not pay for it. Returns false when the account has no v2 backup yet or no stored password.
     */
    public boolean unlock() {
        try {
            String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
            String password = storedPassword(userId);
            String saltBase64 = Preferences.getBackupSalt(context);
            int set = Preferences.getBackupParameterSet(context);
            if (password == null || saltBase64 == null || !KeyBackup.isKnownParameterSet(set)) return false;
            kekFor(password, Base64.decode(saltBase64), set);
            return true;
        } catch (Exception e) {
            Log.e(TAG, "unlock failed", e);
            return false;
        }
    }

    /**
     * Encrypts other data of the integrator (a Vault secret, a note) in backup format v2 under the account kek,
     * bound to the account and a `purpose` string the integrator chooses per kind of data. Returns `cipher` and
     * `salt` as for a key. Readable with {@link #decryptData}, which also reads data written with
     * {@link #pbEncrypt} (format v1).
     */
    public HashMap<String, String> encryptData(byte[] plaintext, String purpose) throws Exception {
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        BackupTarget target = accountBackupTarget(storedPassword(userId));
        target.remember();
        HashMap<String, String> map = new HashMap<>();
        map.put("cipher", Base64.encodeBytes(KeyBackup.seal(target.kek, target.parameterSet, plaintext, KeyBackup.dataAad(userId, purpose))));
        map.put("salt", Base64.encodeBytes(target.salt));
        return map;
    }

    /** Decrypts data written by {@link #encryptData} (v2) or {@link #pbEncrypt} (v1), deciding by the cipher. */
    public byte[] decryptData(String cipher, String salt, String purpose) throws Exception {
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        return openData(cipher, salt, purpose, storedPassword(userId), userId);
    }

    private byte[] openData(String cipher, String salt, String purpose, String password, String userId) throws Exception {
        byte[] raw = KeyBackup.decode(cipher);
        if (raw != null && raw.length >= 2 + KeyBackup.NONCE_LENGTH + KeyBackup.TAG_LENGTH && raw[0] == KeyBackup.VERSION_2 && KeyBackup.isKnownParameterSet(raw[1])) {
            // Looks like v2. A v1 cipher starts with these two bytes once in 32768 times and then fails the tag,
            // so a failed open falls through to the v1 path; a v2 cipher that fails the tag fails there too.
            byte[] saltBytes = Base64.decode(salt);
            if (saltBytes.length == KeyBackup.SALT_LENGTH) {
                try {
                    return KeyBackup.open(kekFor(password, saltBytes, raw[1]), raw, KeyBackup.dataAad(userId, purpose));
                } catch (GeneralSecurityException notV2) {
                    if (raw.length % 16 != 0) throw notV2;  // cannot be v1 either
                }
            }
        }
        return pbDecrypt(cipher, salt, password);
    }

    /****************************** END OF KEY BACKUP (FORMAT V2) METHODS ******************************/

    /****************************** START OF ARGON2 METHODS ******************************/

    /***
     * This method is used to encrypt private keys using a hash of the password derived using Argon2.
     *
     * @param text - a byte array of the plaintext (key) to be encrypted
     * @param pass - String, plaintext password
     * @return A hashmap containing the salt used and the produced cipher
     */
    public HashMap<String, String> pbEncrypt(byte[] text, String pass) throws Exception {
        // Generate salt
        SecureRandom randomSalt = new SecureRandom();
        byte[] salt = new byte[32];
        randomSalt.nextBytes(salt);

        // Generating IV.
        int ivSize = 16;
        byte[] iv = new byte[ivSize];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);
        IvParameterSpec ivParameterSpec = new IvParameterSpec(iv);

        // Hashing password using Argon2
        byte[] hash = new Argon2.Builder(Version.V13)
                .type(Type.Argon2id)
                .memoryCostKiB(4 * 1024)
                .parallelism(2)
                .iterations(3)
                .hashLength(32)
                .build()
                .hash(pass.getBytes(), salt)
                .getHash();
        SecretKeySpec secretKeySpec = new SecretKeySpec(hash, "AES");

        // Encrypt
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec, ivParameterSpec);
        byte[] encrypted = cipher.doFinal(text);

        // Combine IV and encrypted part.
        byte[] encryptedIVAndText = new byte[ivSize + encrypted.length];
        System.arraycopy(iv, 0, encryptedIVAndText, 0, ivSize);
        System.arraycopy(encrypted, 0, encryptedIVAndText, ivSize, encrypted.length);

        HashMap<String, String> map = new HashMap<>();
        map.put("salt", Base64.encodeBytes(salt));
        map.put("cipher", Base64.encodeBytes(encryptedIVAndText));
        return map;
    }

    /***
     * This method is used to decrypt the encrypted private keys using a hash of the password derived using Argon2.
     *
     * @param encryptedIvText, String - ciphertext
     * @param salt - String, the salt that was used
     * @param pass - String, plaintext password
     * @return plaintext as a byte array
     */
    public byte[] pbDecrypt(String encryptedIvText, String salt, String pass) throws Exception {
        int ivSize = 16;
        byte[] encryptedIvTextBytes = Base64.decode(encryptedIvText);
        // IV plus at least one cipher block; anything shorter is not a ciphertext of ours.
        if (encryptedIvTextBytes.length < ivSize + 16 || (encryptedIvTextBytes.length - ivSize) % 16 != 0) {
            throw new IllegalArgumentException("ciphertext has unexpected length");
        }

        // Extract IV.
        byte[] iv = new byte[ivSize];
        System.arraycopy(encryptedIvTextBytes, 0, iv, 0, iv.length);
        IvParameterSpec ivParameterSpec = new IvParameterSpec(iv);

        // Extract encrypted part.
        int encryptedSize = encryptedIvTextBytes.length - ivSize;
        byte[] encryptedBytes = new byte[encryptedSize];
        System.arraycopy(encryptedIvTextBytes, ivSize, encryptedBytes, 0, encryptedSize);

        // Hash pass using Argon2
        byte[] hash = new Argon2.Builder(Version.V13)
                .type(Type.Argon2id)
                .memoryCostKiB(4 * 1024)
                .parallelism(2)
                .iterations(3)
                .hashLength(32)
                .build()
                .hash(pass.getBytes(), Base64.decode(salt))
                .getHash();

        SecretKeySpec secretKeySpec = new SecretKeySpec(hash, "AES");

        // Decrypt.
        Cipher cipherDecrypt = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipherDecrypt.init(Cipher.DECRYPT_MODE, secretKeySpec, ivParameterSpec);
        return cipherDecrypt.doFinal(encryptedBytes);
    }


    /****************************** END OF ARGON2 METHODS ******************************/

    /****************************** START OF FILE ENCRYPTION METHODS ******************************/

    /**
     * This method is used to encrypt blob files.
     *
     * @param filePath - file to be encrypted
     * @return HashMap - contains the following:
     * * uri: path of the encrypted file
     * * blob secret: (fileKey||fileHash)
     */
    public HashMap<String, String> encryptBlob(String filePath) {
        File file = new File(filePath);
        String encryptedFilePath = path + "/" + UUID.randomUUID().toString();
        File encryptedFile = new File(encryptedFilePath);
        byte[] fileKey = Util.getSecretBytes(64);
        byte[] fileIV = Util.getSecretBytes(16);
        // Streamed from file to file: the plaintext is never held in memory, and the cipher stream is flushed and
        // closed before anything else so its final block and MAC reach the file.
        // The destination is its own resource: the cipher stream writes the IV in its constructor, and a failure
        // there (a full disk) must still close the file it was handed.
        try (InputStream plaintext = new PaddingInputStream(new FileInputStream(file), file.length());
             FileOutputStream destination = new FileOutputStream(encryptedFile);
             DigestingOutputStream ciphertext = new CipherOutputStreamFactory(fileKey, fileIV).createFor(destination)) {
            // Not Util.copy: it closes both streams, and the cipher stream must still be open for the flush that
            // writes the final block and the MAC.
            transfer(plaintext, ciphertext);
            ciphertext.flush();
            byte[] digest = ciphertext.getTransmittedDigest();
            String secret = Base64.encodeBytes(fileKey) + Base64.encodeBytes(digest);
            HashMap<String, String> map = new HashMap<>();
            map.put("uri", "file://" + encryptedFilePath);
            map.put("secret", secret);
            return map;
        } catch (IOException e) {
            Log.e(TAG, "encryptBlob", e);
            //noinspection ResultOfMethodCallIgnored
            encryptedFile.delete();
            return null;
        }
    }

    private static void transfer(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
        }
    }

    /***
     * This method is used to decrypt blob files. The output keeps the padding added at encryption; use the
     * overload with the plaintext size to cut it.
     *
     * @param filePath - path of the file to be decrypted
     * @param secret - (fileKey||fileHash)
     * @param outputPath - path to decrypt the file at
     * @return absolute path of the decrypted file
     */
    public String decryptBlob(String filePath, String secret, String outputPath) {
        return decryptBlob(filePath, secret, outputPath, 0);
    }

    /**
     * Decrypts a blob file, verifying its MAC first, and writes exactly `size` plaintext bytes when `size` is
     * positive. The encrypted file holds the plaintext padded to a bucket size; a decryption that does not know the
     * size returns the padding too, which is what the overload without `size` does.
     */
    public String decryptBlob(String filePath, String secret, String outputPath, long size) {
        byte[][] parsed = parseFileSecret(secret);
        if (parsed == null) {
            Log.e(TAG, "decryptBlob: secret has unexpected shape");
            return null;
        }
        if (size < 0 || size > Integer.MAX_VALUE) {
            Log.e(TAG, "decryptBlob: size out of range");
            return null;
        }
        File file = new File(filePath);
        File outputFile = new File(outputPath);
        // The plaintext goes to a sibling file first and replaces the output only when complete: whatever sits at
        // the output path, including the ciphertext itself when a caller decrypts in place, is never truncated
        // before the decryption has succeeded, and a failure leaves no partial plaintext behind.
        File parent = outputFile.getAbsoluteFile().getParentFile();
        File staging = new File(parent, outputFile.getName() + ".decrypting-" + UUID.randomUUID());
        try {
            // The MAC over the whole file is checked here, before any plaintext is produced.
            try (InputStream plaintext = CipherInputStream.createForFile(file, size, parsed[0], parsed[1]);
                 OutputStream output = new FileOutputStream(staging)) {
                transfer(plaintext, output);
            }
            if (!staging.renameTo(outputFile)) {
                throw new IOException("could not move the decrypted file into place");
            }
            return "file://" + outputPath;
        } catch (IOException | InvalidMessageException e) {
            Log.e(TAG, "decryptBlob", e);
            //noinspection ResultOfMethodCallIgnored
            staging.delete();
            return null;
        }
    }

    /**
     * Splits a file secret, base64(64-byte file key) || base64(32-byte digest), into its two decoded parts, or
     * returns null when it is not exactly that: the character count alone does not establish the byte lengths.
     */
    static byte[][] parseFileSecret(String secret) {
        if (secret == null || secret.length() != 132) return null;
        try {
            byte[] key = Base64.decode(secret.substring(0, 88));
            byte[] digest = Base64.decode(secret.substring(88));
            if (key.length != 64 || digest.length != 32) return null;
            return new byte[][]{key, digest};
        } catch (IOException e) {
            return null;
        }
    }

    /****************************** END OF FILE ENCRYPTION METHODS ******************************/

    /************************** START OF SIGNAL SESSION METHODS ***************************/

    /***
     * This method is used to encrypt files in a pairwise session
     *
     * @param  userId
     * @param filePath - path of the file to be encrypted
     * @return JSONObject - contains the following:
     *                          * uri: path of the encrypted file
     *                          * cipher: (fileKey||fileHash) encrypted
     */
    public JSONObject encryptFilePairwise(String userId, String filePath) throws JSONException {
        HashMap<String, String> hashMap = encryptBlob(filePath);
        String cipherText = encryptTextPairwise(userId, hashMap.get("secret"));
        JSONObject map = new JSONObject();
        map.put("uri", hashMap.get("uri"));
        map.put("cipher", cipherText);
        return map;
    }

    /***
     * This method is used to decrypt files in a pairwise session
     *
     * @param senderId - id of the sender
     * @param filePath - path of the encrypted file
     * @param cipher - (fileKey||fileHash) encrypted
     * @param outputPath - path to decrypt the file at
     * @return absolute path of the decrypted file
     */
    public String decryptFilePairwise(String senderId, String filePath, String cipher, String outputPath) {
        return decryptFilePairwise(senderId, filePath, cipher, outputPath, 0);
    }

    /** As above, with the plaintext size so the decrypted file is cut at the real end. Pass 0 when unknown. */
    public String decryptFilePairwise(String senderId, String filePath, String cipher, String outputPath, long size) {
        String secret = decryptTextPairwise(senderId, false, cipher);
        if (secret == null) return null;
        return decryptBlob(filePath, secret, outputPath, size);
    }

    /***
     * This method is used to check if a pairwise session exists.
     *
     * @param oneTimeId - String, a uuid
     * @return boolean
     */
    public boolean pairwiseSessionExists(String oneTimeId) {
        SignalProtocolStore store = new MyProtocolStore(context);
        SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(oneTimeId, 0);
        return store.containsSession(signalProtocolAddress);
    }

    /**
     * This method is used to create a standard group session from a sender key that was encrypted to the user.
     *
     * @param senderId        - userId of the sender
     * @param groupId         - id of the group
     * @param cipherSenderKey - encrypted sender key
     */
    public void initStandardGroupSession(String senderId, String groupId, String cipherSenderKey) {
        initStandardGroupSession(senderId, groupId, cipherSenderKey, null);
    }

    /**
     * As above, with the identity key the sender sealed the key to (server library 1.4.0 returns it as
     * `identity_key_ids`), so a key sealed before a rotation of this account still opens. Null: the active key.
     */
    public void initStandardGroupSession(String senderId, String groupId, String cipherSenderKey, Integer identityKeyId) {
        try {
            if (cipherSenderKey != null) {
                SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
                SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
                SenderKeyName senderKeyName = new SenderKeyName(groupId, signalProtocolAddress);
                GroupSessionBuilder groupSessionBuilder = new GroupSessionBuilder(senderKeyStore);
                String senderKey = decryptTextPairwise(senderId, false, cipherSenderKey, identityKeyId);
                if (senderKey != null) {
                    SenderKeyDistributionMessage senderKeyDistributionMessage = new SenderKeyDistributionMessage(Base64.decode(senderKey));
                    groupSessionBuilder.process(senderKeyName, senderKeyDistributionMessage);
                }
            }
        } catch (InvalidMessageException | LegacyMessageException | IOException e) {
            Log.e(TAG, "unexpected", e);
        }
    }

    /************************** END OF SIGNAL SESSION METHODS ***************************/

    /****************************** START OF UTILITY METHODS ******************************/

    /***
     * This method is used to get the password from BlockStore/KeyStore
     *
     * @param userId
     * @return password, String
     */
    public String recoverPassword(String userId) {
        HashMap<String, String> serviceMap = new HashMap();
        serviceMap.put("service", passwordKey);
        return keychain.getGenericPassword(userId, serviceMap);
    }

    /**
     * This method is used to reset the database on a user's device wiping all keys data.
     */
    public void resetDatabase() {
        abandonPasswordChange();
        DatabaseFactory.getInstance(context).resetDatabase(context);
        Preferences.resetPreferences(context);
        KEK_CACHE.clear();
    }

    /**
     * This method is used to check if the user has successfully completed the initialization method
     * at registration time.
     *
     * @return boolean
     */
    public boolean isInitialized() {
        SignalProtocolStore store = new MyProtocolStore(context);
        int localId = store.getLocalRegistrationId();
        return localId != 0;
    }

    /***
     * A helper method needed by Recipient.java class
     */
    public static @NonNull
    LiveRecipientCache getRecipientCache() {
        LiveRecipientCache cache = recipientCache;
        if (cache == null) {
            throw new IllegalStateException("StickProtocol has not been constructed in this process");
        }
        return cache;
    }

    /****************************** END OF UTILITY METHODS ******************************/

}
