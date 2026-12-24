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
import com.stiiick.stickprotocol.database.IdentityKeyRecord;
import com.stiiick.stickprotocol.keychain.Keychain;
import com.stiiick.stickprotocol.recipient.LiveRecipientCache;
import com.stiiick.stickprotocol.store.MySenderKeyStore;
import com.stiiick.stickprotocol.store.MyProtocolStore;
import com.stiiick.stickprotocol.util.Base64;
import com.stiiick.stickprotocol.util.IdentityKeyUtil;
import com.stiiick.stickprotocol.util.PreKeyUtil;
import com.stiiick.stickprotocol.util.Preferences;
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
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.List;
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
            keychain.setGenericPassword(userId, userId, password, serviceMap);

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
                HashMap<String, String> cipherMap = pbEncrypt(preKeys.get(i).getKeyPair().getPrivateKey().serialize(), password);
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
            HashMap<String, String> signedCipherMap = pbEncrypt(signedPreKey.getKeyPair().getPrivateKey().serialize(), password);
            signedPreKeyJson.put("cipher", signedCipherMap.get("cipher"));
            signedPreKeyJson.put("salt", signedCipherMap.get("salt"));
            signedPreKeyJson.put("timestamp", Long.toString(signedPreKey.getTimestamp()));

            JSONObject identityKeyJson = new JSONObject();
            identityKeyJson.put("id", Preferences.getActiveIdentityKeyId(context));
            identityKeyJson.put("public", Base64.encodeBytes(identityKey.getPublicKey().serialize()));
            HashMap<String, String> identityCipherMap = pbEncrypt(identityKey.getPrivateKey().serialize(), password);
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
     */
    public void reInitialize(JSONObject bundle, String password, String userId, ProgressEvent progressEvent) {
        try {
            PreferenceManager.getDefaultSharedPreferences(context).edit().putString("userId", userId).apply();

            // Store password in BlockStore/KeyStore
            HashMap<String, String> serviceMap = new HashMap();
            serviceMap.put("service", passwordKey);
            keychain.setGenericPassword(userId, userId, password, serviceMap);


            SignalProtocolStore store = new MyProtocolStore(context);
            Preferences.setLocalRegistrationId(context, bundle.getInt("localId"));
            JSONArray preKeys = (JSONArray) bundle.get("preKeys");
            JSONArray senderKeys = (JSONArray) bundle.get("senderKeys");
            JSONArray signedPreKeys = (JSONArray) bundle.get("signedPreKeys");
            JSONArray identityKeys = (JSONArray) bundle.get("identityKeys");
            int totalKeys = identityKeys.length() + signedPreKeys.length() + preKeys.length() + senderKeys.length();
            int progress = 0;

            for (int i = 0; i < identityKeys.length(); i++) {
                JSONObject IKJson = identityKeys.getJSONObject(i);
                IdentityKey publicKey = new IdentityKey(Base64.decode((String) IKJson.getString("public")), 0);
                byte[] identityCipher = pbDecrypt((String) IKJson.getString("cipher"), (String) IKJson.getString("salt"), password);
                ECPrivateKey privateKey = Curve.decodePrivatePoint(identityCipher);
                ECKeyPair ecKeyPair = new ECKeyPair(publicKey.getPublicKey(), privateKey);
                int identityKeyId = IKJson.getInt("id");
                IdentityKeyRecord identityKeyRecord = new IdentityKeyRecord(identityKeyId, parseLong(IKJson.getString("timestamp")), ecKeyPair);
                DatabaseFactory.getIdentityKeyDatabase(context).insertIdentityKey(identityKeyId, identityKeyRecord);
                if (IKJson.getBoolean("active")) {
                    Preferences.setNextIdentityKeyId(context, identityKeyId + 1);
                    Preferences.setActiveIdentityKeyId(context, identityKeyId);
                    Preferences.setActiveIdentityKeyTimestamp(context, parseLong(IKJson.getString("timestamp")));
                }

                // PROGRESS
                progress += 1;
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", progress);
                    event.put("total", totalKeys);
                    progressEvent.execute(event);
                }
            }

            for (int i = 0; i < signedPreKeys.length(); i++) {
                JSONObject SPKJson = signedPreKeys.getJSONObject(i);
                ECPublicKey sigPublicKey = Curve.decodePoint(Base64.decode((String) SPKJson.getString("public")), 0);
                byte[] signedCipher = pbDecrypt((String) SPKJson.getString("cipher"), (String) SPKJson.getString("salt"), password);
                ECPrivateKey sigPrivateKey = Curve.decodePrivatePoint(signedCipher);
                ECKeyPair sigKeyPair = new ECKeyPair(sigPublicKey, sigPrivateKey);
                int signedPreKeId = (int) SPKJson.get("id");
                SignedPreKeyRecord record = new SignedPreKeyRecord(signedPreKeId, parseLong(SPKJson.getString("timestamp")), sigKeyPair, Base64.decode(SPKJson.getString("signature")));
                store.storeSignedPreKey(signedPreKeId, record);
                if (SPKJson.getBoolean("active")) {
                    Preferences.setActiveSignedPreKeyId(context, signedPreKeId);
                    Preferences.setActiveSignedPreKeyTimestamp(context, parseLong(SPKJson.getString("timestamp")));
                    Preferences.setNextSignedPreKeyId(context, signedPreKeId + 1);
                }

                // PROGRESS
                progress += 1;
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", progress);
                    event.put("total", totalKeys);
                    progressEvent.execute(event);
                }
            }

            for (int i = 0; i < preKeys.length(); i++) {
                JSONObject preKeyJson = preKeys.getJSONObject(i);
                ECPublicKey prePubKey = Curve.decodePoint(Base64.decode(preKeyJson.getString("public")), 0);
                byte[] cipher = pbDecrypt(preKeyJson.getString("cipher"), preKeyJson.getString("salt"), password);
                ECPrivateKey prePrivKey = Curve.decodePrivatePoint(cipher);
                ECKeyPair preKey = new ECKeyPair(prePubKey, prePrivKey);
                PreKeyRecord pkRecord = new PreKeyRecord(preKeyJson.getInt("id"), preKey);
                store.storePreKey(preKeyJson.getInt("id"), pkRecord);

                // PROGRESS
                progress += 1;
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", progress);
                    event.put("total", totalKeys);
                    progressEvent.execute(event);
                }
            }

            // OWN SENDER KEYS
            for (int i = 0; i < senderKeys.length(); i++) {
                JSONObject senderKeyJson = senderKeys.getJSONObject(i);
                reinitMyStickySession(userId, senderKeyJson);

                // PROGRESS
                progress += 1;
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", progress);
                    event.put("total", totalKeys);
                    progressEvent.execute(event);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "unexpected", e);
        }
    }

    /***
     * This method is used to decrypt an array of prekeys. Can be useful to make the above reInitialize method finish faster
     * by decrypting only a limited number of prekeys in the reInitialize method at login, then decrypt
     * the rest of the prekeys in the background after login.
     *
     * @param preKeys - JSONArray
     **
     */
    public void decryptPreKeys(JSONArray preKeys) throws Exception {
        String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
        HashMap<String, String> serviceMap = new HashMap();
        serviceMap.put("service", passwordKey);
        String password = keychain.getGenericPassword(userId, serviceMap);
        SignalProtocolStore store = new MyProtocolStore(context);
        for (int i = 0; i < preKeys.length(); i++) {
            JSONObject preKeyJson = preKeys.getJSONObject(i);
            ECPublicKey prePubKey = Curve.decodePoint(Base64.decode(preKeyJson.getString("public")), 0);
            byte[] cipher = pbDecrypt(preKeyJson.getString("cipher"), preKeyJson.getString("salt"), password);
            ECPrivateKey prePrivKey = Curve.decodePrivatePoint(cipher);
            ECKeyPair preKey = new ECKeyPair(prePubKey, prePrivKey);
            PreKeyRecord pkRecord = new PreKeyRecord(preKeyJson.getInt("id"), preKey);
            store.storePreKey(preKeyJson.getInt("id"), pkRecord);
        }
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
        try {
            SignalProtocolStore store = new MyProtocolStore(context);
            SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
            SessionCipher sessionCipher = new SessionCipher(store, signalProtocolAddress);
            byte[] bytes;
            if (!store.containsSession(signalProtocolAddress) || isStickyKey) {
                PreKeySignalMessage preKeySignalMessage = new PreKeySignalMessage(Base64.decode(cipher));
                bytes = sessionCipher.decrypt(preKeySignalMessage);
            } else {
                SignalMessage signalMessage = new SignalMessage(Base64.decode(cipher));
                bytes = sessionCipher.decrypt(signalMessage);
            }
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (InvalidMessageException | DuplicateMessageException | LegacyMessageException
                 | UntrustedIdentityException | InvalidVersionException | InvalidKeyIdException
                 | InvalidKeyException | NoSessionException | IOException e) {
            Log.e(TAG, "unexpected", e);
            SignalProtocolStore store = new MyProtocolStore(context);
            SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
            SessionCipher sessionCipher = new SessionCipher(store, signalProtocolAddress);
            byte[] bytes = null;
            try {
                PreKeySignalMessage preKeySignalMessage = new PreKeySignalMessage(Base64.decode(cipher));
                bytes = sessionCipher.decrypt(preKeySignalMessage);
            } catch (DuplicateMessageException | LegacyMessageException | InvalidMessageException
                     | InvalidKeyIdException | InvalidKeyException | UntrustedIdentityException
                     | InvalidVersionException | IOException ex) {
                Log.e(TAG, "unexpected", ex);
            }
            if (bytes != null)
                return new String(bytes, StandardCharsets.UTF_8);
            else
                return null;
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
                // plaintexts. Decided before the decrypt below, which swaps the identity key and costs a pairwise
                // decryption.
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
     * This method is used to decrypt a sticky key (sender key). Before attempting to decrypt the ciphertext,
     * it will check and swap the current active identity key if needed.
     *
     * @param senderId - userId of the sender
     * @param cipher - the encrypted key
     * @param identityKeyId - the identity key id of the target user that was used to encrypt the sender key
     */
    public String decryptStickyKey(String senderId, String cipher, int identityKeyId) {
        int activeIdentityKeyId = Preferences.getActiveIdentityKeyId(context);
        // Swap identity key if needed
        if (activeIdentityKeyId != identityKeyId && !swapIdentityKey(identityKeyId)) return null;
        try {
            return decryptTextPairwise(senderId, true, cipher);
        } finally {
            // The swap is in-memory and process-wide; it must not outlive this call, even on an exception.
            if (activeIdentityKeyId != identityKeyId) swapIdentityKey(activeIdentityKeyId);
        }
    }

    /***
     * This method is used to swap the identity key, setting the provided keyId as being active.
     *
     * @param keyId - int
     */
    public boolean swapIdentityKey(int keyId) {
        if (keyId == Preferences.getActiveIdentityKeyId(context)) {
            IdentityKeyUtil.useActiveIdentityKey(context);
            return DatabaseFactory.getIdentityKeyDatabase(context).getIdentityKey(keyId) != null;
        }
        return IdentityKeyUtil.useIdentityKey(context, keyId);
    }


    /****************************** END OF STICKY SESSION METHODS ******************************/

    /****************************** START OF USER KEYS METHODS ******************************/

    /**
     * This method is used to refresh the identity key creating a new identity key and setting it as
     * active.
     *
     * @param identityKeyAge - lifetime of an identity key in millis (ex.: TimeUnit.DAYS.toMillis(7))
     * @return identity key as a JSONObject containing the following:
     * * id - int, id of the identity key
     * * public - String, public part of the key
     * * cipher - String, private part encrypted
     * * salt - String, salt used to encrypt the private part
     * * timestamp - Long, unix timestamp
     */
    public JSONObject refreshIdentityKey(long identityKeyAge) throws Exception {
        long activeDuration = System.currentTimeMillis() - Preferences.getActiveIdentityKeyTimestamp(context);
        if (activeDuration > identityKeyAge) {
            SignalProtocolStore store = new MyProtocolStore(context);
            IdentityKeyUtil.generateIdentityKeys(context);
            IdentityKeyPair identityKey = store.getIdentityKeyPair();

            String userId = PreferenceManager.getDefaultSharedPreferences(context).getString("userId", "");
            HashMap<String, String> serviceMap = new HashMap();
            serviceMap.put("service", passwordKey);
            String password = keychain.getGenericPassword(userId, serviceMap);
            JSONObject identityKeyJson = new JSONObject();
            identityKeyJson.put("id", Preferences.getActiveIdentityKeyId(context));
            identityKeyJson.put("public", Base64.encodeBytes(identityKey.getPublicKey().serialize()));
            HashMap<String, String> signedCipherMap = pbEncrypt(identityKey.getPrivateKey().serialize(), password);
            identityKeyJson.put("cipher", signedCipherMap.get("cipher"));
            identityKeyJson.put("salt", signedCipherMap.get("salt"));
            identityKeyJson.put("timestamp", Long.toString(Preferences.getActiveIdentityKeyTimestamp(context)));
            return identityKeyJson;
        }
        return null;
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
            HashMap<String, String> signedCipherMap = pbEncrypt(signedPreKey.getKeyPair().getPrivateKey().serialize(), password);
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
                HashMap<String, String> cipherMap = pbEncrypt(preKeys.get(i).getKeyPair().getPrivateKey().serialize(), password);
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
     * This method is used to reEncrypt the identity keys, signed prekeys and prekeys. Typically,
     * would be needed when changing the password.
     *
     * @param password - String, plaintext password
     * @param progressEvent - (optional) A ProgressEvent interface can be implemented to provide progress
     *                        feedback to the user while the keys are being encrypted
     *
     * @return JSONObject containing an array of identity keys, an array of signed prekeys and an array of prekeys
     */
    public JSONObject reEncryptKeys(String password, ProgressEvent progressEvent)  {
        try {
            MyProtocolStore store = new MyProtocolStore(context);
            List<PreKeyRecord> preKeys = store.loadPreKeys();
            List<SignedPreKeyRecord> signedPreKeys = store.loadSignedPreKeys();
            List<IdentityKeyRecord> identityKeys = store.loadIdentityKeys();
            int total = identityKeys.size() + signedPreKeys.size() + preKeys.size();
            int progress = 0;
            JSONArray preKeysArray = new JSONArray();
            for (int i=0; i<preKeys.size(); i++) {
                JSONObject key = new JSONObject();
                key.put("id", preKeys.get(i).getId());
                HashMap<String, String> cipherMap = pbEncrypt(preKeys.get(i).getKeyPair().getPrivateKey().serialize(), password);
                key.put("cipher", cipherMap.get("cipher"));
                key.put("salt", cipherMap.get("salt"));
                preKeysArray.put(key);

                // PROGRESS
                progress += 1;
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", progress);
                    event.put("total", total);
                    progressEvent.execute(event);
                }
            }
            JSONArray signedPreKeysArray = new JSONArray();
            for (int i=0; i<signedPreKeys.size(); i++) {
                JSONObject key = new JSONObject();
                key.put("id", signedPreKeys.get(i).getId());
                HashMap<String, String> cipherMap = pbEncrypt(signedPreKeys.get(i).getKeyPair().getPrivateKey().serialize(), password);
                key.put("cipher", cipherMap.get("cipher"));
                key.put("salt", cipherMap.get("salt"));
                signedPreKeysArray.put(key);

                // PROGRESS
                progress += 1;
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", progress);
                    event.put("total", total);
                    progressEvent.execute(event);
                }
            }
            JSONArray identityKeysArray = new JSONArray();
            for (int i=0; i<identityKeys.size(); i++) {
                JSONObject key = new JSONObject();
                key.put("id", identityKeys.get(i).getId());
                HashMap<String, String> cipherMap = pbEncrypt(identityKeys.get(i).getKeyPair().getPrivateKey().serialize(), password);
                key.put("cipher", cipherMap.get("cipher"));
                key.put("salt", cipherMap.get("salt"));
                identityKeysArray.put(key);

                // PROGRESS
                progress += 1;
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", progress);
                    event.put("total", total);
                    progressEvent.execute(event);
                }
            }
            JSONObject map = new JSONObject();
            map.put("preKeys", preKeysArray);
            map.put("signedPreKeys", signedPreKeysArray);
            map.put("identityKeys", identityKeysArray);
            return map;
        } catch (Exception e) {
            Log.e(TAG, "unexpected", e);
            return null;
        }
    }

    /**
     * Re-encrypts every private key in the server's key bundle under a new password.
     *
     * Unlike {@link #reEncryptKeys(String, ProgressEvent)}, which re-encrypts the keys this device holds, this
     * covers keys another device of the account created after this device logged in; the server refuses a password
     * change that does not cover every stored key. `bundle` is the key bundle the server returns for the current
     * password (`preKeys`, `signedPreKeys`, `identityKeys`, each entry with `id`, `cipher`, `salt`).
     *
     * @throws Exception when a cipher does not decrypt with the current password; nothing is partially returned.
     */
    public JSONObject reEncryptKeys(JSONObject bundle, String currentPassword, String newPassword, ProgressEvent progressEvent) throws Exception {
        String[] groups = {"preKeys", "signedPreKeys", "identityKeys"};
        int total = 0;
        for (String group : groups) total += bundle.getJSONArray(group).length();
        int progress = 0;
        JSONObject result = new JSONObject();
        for (String group : groups) {
            JSONArray source = bundle.getJSONArray(group);
            JSONArray target = new JSONArray();
            for (int i = 0; i < source.length(); i++) {
                JSONObject entry = source.getJSONObject(i);
                byte[] privateKey = pbDecrypt(entry.getString("cipher"), entry.getString("salt"), currentPassword);
                // A ciphertext decrypts under any password; only the key's shape and its public key tell a
                // damaged or wrongly decrypted entry from a good one. Nothing is re-encrypted that could not be used.
                requirePrivateKeyMatches(privateKey, entry.optString("public", null), group, entry.getInt("id"));
                HashMap<String, String> cipherMap = pbEncrypt(privateKey, newPassword);
                JSONObject key = new JSONObject();
                key.put("id", entry.getInt("id"));
                key.put("cipher", cipherMap.get("cipher"));
                key.put("salt", cipherMap.get("salt"));
                target.put(key);
                progress += 1;
                if (progressEvent != null) {
                    JSONObject event = new JSONObject();
                    event.put("progress", progress);
                    event.put("total", total);
                    progressEvent.execute(event);
                }
            }
            result.put(group, target);
        }
        return result;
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
        try {
            if (cipherSenderKey != null) {
                SenderKeyStore senderKeyStore = new MySenderKeyStore(context);
                SignalProtocolAddress signalProtocolAddress = new SignalProtocolAddress(senderId, 0);
                SenderKeyName senderKeyName = new SenderKeyName(groupId, signalProtocolAddress);
                GroupSessionBuilder groupSessionBuilder = new GroupSessionBuilder(senderKeyStore);
                String senderKey = decryptTextPairwise(senderId, false, cipherSenderKey);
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
        IdentityKeyUtil.useActiveIdentityKey(context);
        DatabaseFactory.getInstance(context).resetDatabase(context);
        Preferences.resetPreferences(context);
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
