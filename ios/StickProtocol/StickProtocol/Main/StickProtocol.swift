//
//  StickProtocol.swift
//  STiiiCK
//
//  Created by Omar Basem on 10/01/2021.
//  Copyright © 2018-2026 Sticknet. All rights reserved.
//

import Foundation
import SimpleKeychain
import CommonCrypto
import CryptoSwift
import SignalArgon2

public class SP {

    let db: YapDatabase
    let service: String
    let accessGroup: String

    public init(service: String, accessGroup: String, db: YapDatabase) {
        self.db = db
        self.service = service
        self.accessGroup = accessGroup
    }

    // MARK: - Shared plumbing

    private var defaults: UserDefaults {
        return UserDefaults(suiteName: accessGroup) ?? .standard
    }

    /// The one place the password Keychain item is described. It is synchronisable, so a user who restores a
    /// device keeps their password; it is readable only while the device is unlocked, since every reader runs in
    /// a foreground flow (login, key generation, Vault decryption).
    private func passwordKeychain(synchronizable: Bool = true) -> SimpleKeychain {
        return SimpleKeychain(service: service, accessGroup: accessGroup,
                              accessibility: .whenUnlocked, synchronizable: synchronizable)
    }

    private func passwordKey(_ userId: String) -> String {
        return userId + "-password"
    }

    /// Stores the password, replacing any existing item: SimpleKeychain updates only the value of an item that is
    /// already there, so without the delete an item written before 1.3.0 would keep its old accessibility class.
    private func storePassword(_ password: String, for userId: String) {
        let keychain = passwordKeychain()
        let key = passwordKey(userId)
        try? keychain.deleteItem(forKey: key)
        do {
            try keychain.set(password, forKey: key)
        } catch {
            spLog("password not stored in the Keychain: \(error)")
        }
    }

    private func encryptionManager() throws -> EncryptionManager {
        return try EncryptionManager(accessGroup: accessGroup, databaseConnection: db.newConnection())
    }

    /// The password of the logged-in user, from the Keychain.
    private func storedPassword() -> String? {
        guard let myId = defaults.string(forKey: SPDefaultsKey.userId) else { return nil }
        return recoverPassword(userId: myId)
    }

    private func address(_ name: String) -> SignalAddress {
        return SignalAddress(name: name, deviceId: 0)
    }

    /****************************** START OF INITIALIZATION METHODS ******************************/

    /***
     * The StickProtocol initialization method. To be called for every user once at registration time.
     *
     * @param userId - String, unique userId
     * @param password - String, user's plaintext password
     * @param progressEvent - an optional callback function to provide progress
     *                      feedback to the user while the keys are being generated.
     * @return Dictionary - contains the following, or is empty when a key could not be generated:
     *                          * 1 Identity key
     *                          * 1 Signed prekey
     *                          * 10 prekeys
     *                          * localId
     *                          * oneTimeId
     *                          * initial password hash
     *                          * password salt
     */
    public func initialize(userId: String, password: String, progressEvent: (([String: Any]) -> Void)?) -> [String: Any] {
        storePassword(password, for: userId)
        do {
            let passwordSalt = try PasswordCrypto.randomBytes(PasswordCrypto.saltLength)
            let passwordHash = try PasswordCrypto.passwordHash(password: password, salt: passwordSalt)

            defaults.set(userId, forKey: SPDefaultsKey.userId)
            let manager = try encryptionManager()
            guard let keyHelper = manager.keyHelper() else { throw SPError.storage("no key helper") }

            let localId = keyHelper.generateRegistrationId()
            defaults.set(localId, forKey: SPDefaultsKey.localId)

            let identityKey = manager.storage.generateIdentityKeyPair().identityKeyPair
            guard let signedPreKey = keyHelper.generateSignedPreKey(withIdentity: identityKey, signedPreKeyId: 0),
                  let signedPreKeyPair = signedPreKey.keyPair,
                  let signedPreKeyData = signedPreKey.serializedData() else {
                throw SPError.cryptoFailure("signed prekey generation failed")
            }
            let currentTime = Date().timestamp
            defaults.set(signedPreKey.preKeyId, forKey: SPDefaultsKey.activeSignedPreKeyId)
            defaults.set(currentTime, forKey: SPDefaultsKey.activeSignedPreKeyTimestamp)
            guard manager.storage.storeSignedPreKey(signedPreKeyData, signedPreKeyId: signedPreKey.preKeyId) else {
                throw SPError.storage("signed prekey not stored")
            }
            guard let preKeys = manager.generatePreKeys(0, count: 10) else {
                throw SPError.cryptoFailure("prekey generation failed")
            }

            var preKeysArray = [[String: Any]]()
            for (index, preKey) in preKeys.enumerated() {
                guard let keyPair = preKey.keyPair else { throw SPError.cryptoFailure("prekey without key pair") }
                let encrypted = try PasswordCrypto.encrypt(keyPair.privateKey, password: password)
                preKeysArray.append(["id": preKey.preKeyId,
                                     "public": keyPair.publicKey.base64EncodedString(),
                                     "cipher": encrypted.cipher,
                                     "salt": encrypted.salt])
                progressEvent?(["progress": index + 1, "total": preKeys.count])
            }

            let signedEncrypted = try PasswordCrypto.encrypt(signedPreKeyPair.privateKey, password: password)
            let signedMap: [String: Any] = ["id": signedPreKey.preKeyId,
                                            "public": signedPreKeyPair.publicKey.base64EncodedString(),
                                            "signature": signedPreKey.signature.base64EncodedString(),
                                            "cipher": signedEncrypted.cipher,
                                            "salt": signedEncrypted.salt,
                                            "timestamp": signedPreKey.unixTimestamp]

            let identityEncrypted = try PasswordCrypto.encrypt(identityKey.privateKey, password: password)
            let identityMap: [String: Any] = ["id": defaults.integer(forKey: SPDefaultsKey.activeIdentityKeyId),
                                              "public": identityKey.publicKey.base64EncodedString(),
                                              "cipher": identityEncrypted.cipher,
                                              "salt": identityEncrypted.salt,
                                              "timestamp": defaults.integer(forKey: SPDefaultsKey.activeIdentityKeyTimestamp)]

            return ["identityKey": identityMap,
                    "signedPreKey": signedMap,
                    "preKeys": preKeysArray,
                    "oneTimeId": UUID().uuidString.lowercased(),
                    "localId": localId,
                    "passwordHash": passwordHash,
                    "passwordSalt": passwordSalt.base64EncodedString()]
        } catch {
            spLog("initialize failed: \(error)")
            return [:]
        }
    }

    /***
     * The StickProtocol Re-Initialize method to decrypt the user's keys and re-establish the sticky
     * sessions. Needs to be called once, at login time.
     *
     * @param bundle - Dictionary that needs to contain the following:
     *               * An array of identity keys
     *               * An array of signed prekeys
     *               * An array of prekeys
     *               * An array of sender keys (EncryptionSenderKeys)
     *               * localId
     * @param password - String, user's plaintext password
     * @param userId - String, user's unique id
     * @param progressEvent - an optional callback function to provide progress
     *                        feedback to the user while the keys are being decrypted and the sessions
     *                        re-established.
     * @return whether every key in the bundle was decrypted and stored. False means the bundle was not in the
     *         expected shape or a key did not decrypt with this password; the app should treat the login as failed.
     *         A sticky session that cannot be re-established is logged and skipped, not reported here: it is
     *         re-fetched when it is next needed.
     */
    @discardableResult
    public func reInitialize(bundle: Dictionary<String, Any>, password: String, userId: String,
                             progressEvent: (([String: Any]) -> Void)?) -> Bool {
        guard let localId = spUInt32(bundle["localId"]),
              let identityKeys = bundle["identityKeys"] as? [[String: Any]],
              let signedPreKeys = bundle["signedPreKeys"] as? [[String: Any]],
              let preKeys = bundle["preKeys"] as? [[String: Any]] else {
            spLog("reInitialize: bundle is missing localId or a key array")
            return false
        }
        let senderKeys = bundle["senderKeys"] as? [[String: Any]] ?? []

        defaults.set(userId, forKey: SPDefaultsKey.userId)
        storePassword(password, for: userId)
        do {
            let manager = try encryptionManager()
            guard let keyHelper = manager.keyHelper() else { throw SPError.storage("no key helper") }
            manager.storage.setLocalRegistrationId(localId: localId)

            let totalKeys = identityKeys.count + signedPreKeys.count + preKeys.count + senderKeys.count
            var count = 0
            func report() {
                count += 1
                progressEvent?(["progress": count, "total": totalKeys])
            }

            for key in identityKeys {
                guard let keyId = spUInt32(key["id"]), let timestamp = spInt64(key["timestamp"]),
                      let publicKey = spBase64(key["public"]), let cipher = key["cipher"] as? String,
                      let salt = key["salt"] as? String else {
                    throw SPError.malformedInput("identity key entry")
                }
                let privateKey = try PasswordCrypto.decrypt(cipherBase64: cipher, saltBase64: salt, password: password)
                let identityKeyPair = try IdentityKeyPair(publicKey: publicKey, privateKey: privateKey)
                guard manager.storage.storeIdentityKey(identityKeyId: keyId, timestamp: timestamp, identityKeyPair: identityKeyPair) else {
                    throw SPError.storage("identity key \(keyId) not stored")
                }
                if spBool(key["active"]) == true {
                    _ = manager.storage.setActiveIdentityKeyPair(keyPair: identityKeyPair)
                    defaults.set(keyId, forKey: SPDefaultsKey.activeIdentityKeyId)
                    defaults.set(timestamp, forKey: SPDefaultsKey.activeIdentityKeyTimestamp)
                }
                report()
            }

            for key in signedPreKeys {
                guard let keyId = spUInt32(key["id"]), let timestamp = spInt64(key["timestamp"]), timestamp >= 0,
                      let publicKey = spBase64(key["public"]), let signature = spBase64(key["signature"]),
                      let cipher = key["cipher"] as? String, let salt = key["salt"] as? String else {
                    throw SPError.malformedInput("signed prekey entry")
                }
                let privateKey = try PasswordCrypto.decrypt(cipherBase64: cipher, saltBase64: salt, password: password)
                let keyPair = try KeyPair(publicKey: publicKey, privateKey: privateKey)
                guard let signedPreKey = keyHelper.createSignedPreKey(withKeyId: keyId, keyPair: keyPair, signature: signature, timestamp: UInt64(timestamp)),
                      let data = signedPreKey.serializedData() else {
                    throw SPError.cryptoFailure("signed prekey \(keyId) did not build")
                }
                guard manager.storage.storeSignedPreKey(data, signedPreKeyId: signedPreKey.preKeyId) else {
                    throw SPError.storage("signed prekey \(keyId) not stored")
                }
                if spBool(key["active"]) == true {
                    defaults.set(signedPreKey.preKeyId, forKey: SPDefaultsKey.activeSignedPreKeyId)
                    defaults.set(timestamp, forKey: SPDefaultsKey.activeSignedPreKeyTimestamp)
                }
                report()
            }

            for key in preKeys {
                try storePreKey(key, password: password, manager: manager, keyHelper: keyHelper)
                report()
            }

            for key in senderKeys {
                if !reinitMyStickySession(userId: userId, senderKey: key) {
                    spLog("reInitialize: sticky session \(key["stickId"] ?? "?") not re-established; it is fetched again when needed")
                }
                report()
            }
            return true
        } catch {
            spLog("reInitialize failed: \(error)")
            return false
        }
    }

    private func storePreKey(_ key: [String: Any], password: String, manager: EncryptionManager, keyHelper: KeyHelper) throws {
        guard let keyId = spUInt32(key["id"]), let publicKey = spBase64(key["public"]),
              let cipher = key["cipher"] as? String, let salt = key["salt"] as? String else {
            throw SPError.malformedInput("prekey entry")
        }
        let privateKey = try PasswordCrypto.decrypt(cipherBase64: cipher, saltBase64: salt, password: password)
        let keyPair = try KeyPair(publicKey: publicKey, privateKey: privateKey)
        guard let preKey = keyHelper.createPreKey(withKeyId: keyId, keyPair: keyPair), let data = preKey.serializedData() else {
            throw SPError.cryptoFailure("prekey \(keyId) did not build")
        }
        guard manager.storage.storePreKey(data, preKeyId: preKey.preKeyId) else {
            throw SPError.storage("prekey \(keyId) not stored")
        }
    }

    /***
     * This method is used to decrypt an array of prekeys. Can be useful to make the above reInitialize method finish faster
     * by decrypting only a limited number of prekeys in the reInitialize method at login, then decrypt
     * the rest of the prekeys in the background after login.
     *
     * @param preKeys - dictionary array
     * @return the number of prekeys stored; less than the count given when an entry was malformed or did not
     *         decrypt, or when no password is stored for the logged-in user.
     */
    @discardableResult
    public func decryptPreKeys(preKeys: [Dictionary<String, Any>]) -> Int {
        guard let password = storedPassword() else {
            spLog("decryptPreKeys: no stored password")
            return 0
        }
        guard let manager = try? encryptionManager(), let keyHelper = manager.keyHelper() else { return 0 }
        var stored = 0
        for key in preKeys {
            do {
                try storePreKey(key, password: password, manager: manager, keyHelper: keyHelper)
                stored += 1
            } catch {
                spLog("decryptPreKeys: \(error)")
            }
        }
        return stored
    }

    /***
     * This method is used to create the initial password hash using Argon2, from a provided password
     * and salt, at login.
     *
     * @param password - String, plaintext password
     * @param salt - String, the salt that was used to create the initial password hash at registration time.
     *
     * @return initial password hash - String, empty when the salt is not base64
     */
    public func createPasswordHash(password: String, salt: String) -> String {
        guard let saltData = Data(base64Encoded: salt), !saltData.isEmpty else {
            spLog("createPasswordHash: salt is not base64")
            return ""
        }
        do {
            return try PasswordCrypto.passwordHash(password: password, salt: saltData)
        } catch {
            spLog("createPasswordHash: \(error)")
            return ""
        }
    }

    /***
     * This method is used to create a new password hash, for example when changing password.
     *
     * @param password - String, plaintext password
     *
     * @return Dictionary containing hash and salt, empty on failure
     */
    public func createNewPasswordHash(password: String) -> [String: String] {
        do {
            let salt = try PasswordCrypto.randomBytes(PasswordCrypto.saltLength)
            return ["salt": salt.base64EncodedString(), "hash": try PasswordCrypto.passwordHash(password: password, salt: salt)]
        } catch {
            spLog("createNewPasswordHash: \(error)")
            return [:]
        }
    }

    /****************************** END OF INITIALIZATION METHODS ******************************/

    /************** START OF PAIRWISE SESSION METHODS REQUIRED BY STICKY SESSIONS *****************/

    /***
     * This method is used to initialize a Signal pairwise session.
     *
     * @param bundle - Dictionary that should contain the following:
     *               * userId - String
     *               * localId - int
     *               * identityKey (public) - String
     *               * signedPreKey (public) - String
     *               * signedPreKeyId - int
     *               * signature - String
     *               * preKey (public) - String, optional
     *               * preKeyId - int, with preKey
     * @return whether the session was established
     */
    @discardableResult
    public func initPairwiseSession(bundle: Dictionary<String, Any>) -> Bool {
        guard let userId = bundle["userId"] as? String, let localId = spUInt32(bundle["localId"]),
              let signedPreKey = spBase64(bundle["signedPreKey"]), let signedPreKeyId = spUInt32(bundle["signedPreKeyId"]),
              let identityKey = spBase64(bundle["identityKey"]), let signature = spBase64(bundle["signature"]) else {
            spLog("initPairwiseSession: bundle is missing a field")
            return false
        }
        do {
            let manager = try encryptionManager()
            let sessionBuilder = SessionBuilder(address: address(userId), context: manager.signalContext)
            let preKeyBundle: PreKeyBundle
            if let preKey = spBase64(bundle["preKey"]) {
                guard let preKeyId = spInt(bundle["preKeyId"]), preKeyId >= 0, preKeyId <= Int(Int32.max) else {
                    spLog("initPairwiseSession: preKey without a usable preKeyId")
                    return false
                }
                preKeyBundle = try PreKeyBundle(registrationId: localId, deviceId: 0, preKeyId: Int32(preKeyId), preKeyPublic: preKey,
                                                signedPreKeyId: signedPreKeyId, signedPreKeyPublic: signedPreKey,
                                                signature: signature, identityKey: identityKey)
            } else {
                preKeyBundle = try PreKeyBundle(registrationId: localId, deviceId: 0, signedPreKeyId: signedPreKeyId,
                                                signedPreKeyPublic: signedPreKey, signature: signature, identityKey: identityKey)
            }
            try sessionBuilder.processPreKeyBundle(preKeyBundle)
            return true
        } catch {
            spLog("initPairwiseSession: \(error)")
            return false
        }
    }

    /***
     * This method is used to encrypt text in a pairwise session. Used to encrypt sender keys (sticky keys).
     *
     * @param userId - String
     * @param text - plaintext string to be encrypted
     */
    public func encryptTextPairwise(userId: String, text: String) -> String? {
        do {
            let manager = try encryptionManager()
            let sessionCipher = SessionCipher(address: address(userId), context: manager.signalContext)
            let cipher = try sessionCipher.encryptData(Data(text.utf8))
            return cipher.data.base64EncodedString()
        } catch {
            spLog("encryptTextPairwise: \(error)")
            return nil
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
    public func decryptTextPairwise(senderId: String, isStickyKey: Bool, cipher: String) -> String? {
        guard let cipherData = Data(base64Encoded: cipher) else {
            spLog("decryptTextPairwise: cipher is not base64")
            return nil
        }
        do {
            let manager = try encryptionManager()
            let sessionCipher = SessionCipher(address: address(senderId), context: manager.signalContext)
            let type = isStickyKey ? SignalCiphertextType.preKeyMessage : SignalCiphertextType.unknown
            let decryptedBytes = try sessionCipher.decryptCiphertext(SignalCiphertext(data: cipherData, type: type))
            return String(decoding: decryptedBytes, as: UTF8.self)
        } catch {
            spLog("decryptTextPairwise: \(error)")
            return nil
        }
    }

    /*************** END OF PAIRWISE SESSION METHODS REQUIRED BY STICKY SESSIONS ********************/

    /****************************** START OF STICKY SESSION METHODS ******************************/

    /***
     * This method is used to create a sticky session and get the EncryptionSenderKey of a user for a party.
     *
     * @param userId
     * @param stickId - String, the stickId of the sticky session
     * @return Dictionary - contains the following:
     *                          * id - int, the sender key id
     *                          * key - encrypted sender key (chainKey || private signature key || public signature key)
     */
    public func createStickySession(userId: String, stickId: String) -> Dictionary<String, Any>? {
        do {
            let manager = try encryptionManager()
            let senderKeyName = SenderKeyName(groupId: stickId, address: address(userId))
            let distributionMessage = try GroupSessionBuilder(context: manager.signalContext).createSession(with: senderKeyName)
            db.newConnection().readWrite { transaction in
                transaction.setObject(distributionMessage.serializedData().base64EncodedString(), forKey: stickId, inCollection: SPCollection.stickyKey)
            }
            guard let senderKeyData = manager.storage.loadSenderKey(for: senderKeyName) else {
                throw SPError.storage("sender key not stored")
            }
            let senderKey = try SenderKeyRecord(data: senderKeyData, context: manager.signalContext)
            let key = senderKey.getSKSChainKey().base64EncodedString()
                + senderKey.getSKSPrivateKey().base64EncodedString()
                + senderKey.getSKSPublicKey().base64EncodedString()
            guard let encryptedKey = encryptTextPairwise(userId: userId, text: key) else {
                throw SPError.cryptoFailure("sticky key not encrypted to self")
            }
            return ["id": senderKey.getSKSId(), "key": encryptedKey]
        } catch {
            spLog("createStickySession: \(error)")
            return nil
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
    public func getSenderKey(senderId: String, targetId: String, stickId: String, isSticky: Bool) -> String? {
        var distributionMessage: String?
        if isSticky {
            db.newConnection().read { transaction in
                distributionMessage = transaction.object(forKey: stickId, inCollection: SPCollection.stickyKey) as? String
            }
        } else {
            do {
                let manager = try encryptionManager()
                let senderKeyName = SenderKeyName(groupId: stickId, address: address(senderId))
                distributionMessage = try GroupSessionBuilder(context: manager.signalContext)
                    .createSession(with: senderKeyName).serializedData().base64EncodedString()
            } catch {
                spLog("getSenderKey: \(error)")
                return nil
            }
        }
        guard let message = distributionMessage else {
            spLog("getSenderKey: no distribution message for \(stickId)")
            return nil
        }
        return encryptTextPairwise(userId: targetId, text: message)
    }

    /**
     * This method is used to create a sticky session from a sender key that was encrypted to the user.
     *
     * @param senderId        - userId of the sender
     * @param stickId         - id of the sticky session
     * @param cipherSenderKey - encrypted sender key
     * @param identityKeyId   - the identity key id of the target user that was used to encrypt the sender key
     */
    public func initStickySession(senderId: String, stickId: String, cipherSenderKey: String?, identityKeyId: Int) {
        guard let cipherSenderKey = cipherSenderKey else { return }
        guard let senderKey = decryptStickKey(senderId: senderId, cipher: cipherSenderKey, identityKeyId: identityKeyId) else { return }
        processDistributionMessage(senderKey, senderId: senderId, groupId: stickId, caller: "initStickySession")
    }

    private func processDistributionMessage(_ base64: String, senderId: String, groupId: String, caller: String) {
        guard let data = Data(base64Encoded: base64) else {
            spLog("\(caller): sender key is not base64")
            return
        }
        do {
            let manager = try encryptionManager()
            let senderKeyName = SenderKeyName(groupId: groupId, address: address(senderId))
            let message = try SenderKeyDistributionMessage(data: data, context: manager.signalContext)
            try GroupSessionBuilder(context: manager.signalContext).processSession(with: senderKeyName, senderKeyDistributionMessage: message)
        } catch {
            spLog("\(caller): \(error)")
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
    public func encryptText(userId: String, stickId: String, text: String, isSticky: Bool) -> String? {
        do {
            let manager = try encryptionManager()
            let senderKeyName = SenderKeyName(groupId: stickId, address: address(userId))
            let groupCipher = GroupCipher(senderKeyName: senderKeyName, context: manager.signalContext)
            let cipher = try groupCipher.encryptData(Data(text.utf8), isSticky: isSticky)
            return cipher.data.base64EncodedString()
        } catch {
            spLog("encryptText: \(error)")
            return nil
        }
    }

    /***
     * This method is used to make a decryption in a sticky session
     *
     * @param senderId - id of the sender
     * @param stickId - id of the sticky session
     * @param cipher - ciphertext to be decrypted
     * @param isSticky - boolean indicating whether this decryption is for a sticky session
     */
    public func decryptText(senderId: String, stickId: String, cipher: String, isSticky: Bool) -> String? {
        guard cipher.count >= 4, let cipherData = Data(base64Encoded: cipher) else {
            return nil
        }
        do {
            let isSelf = defaults.string(forKey: SPDefaultsKey.userId) == senderId
            let manager = try encryptionManager()
            let senderKeyName = SenderKeyName(groupId: stickId, address: address(senderId))
            let groupCipher = GroupCipher(senderKeyName: senderKeyName, context: manager.signalContext)
            let cipherText = SignalCiphertext(data: cipherData, type: SignalCiphertextType.senderKeyMessage)
            let decryptedBytes = try groupCipher.decryptCiphertext(cipherText, isSticky: isSticky, isSelf: isSelf)
            return String(decoding: decryptedBytes, as: UTF8.self)
        } catch {
            spLog("decryptText: \(error)")
            return nil
        }
    }

    /***
     * This method is used to encrypt files in a sticky session
     *
     * @param senderId - userId
     * @param stickId - id of the sticky session
     * @param filePath - path of the file to be encrypted
     * @param isSticky - boolean indicating whether this encryption is for a sticky session
     * @return Dictionary - contains the following, or is empty on failure:
     *                          * uri: path of the encrypted file
     *                          * cipher: (fileKey||fileHash) encrypted
     */
    public func encryptFile(senderId: String, stickId: String, filePath: String, isSticky: Bool) -> [String: String] {
        guard let blob = encryptBlob(filePath: filePath) else { return [:] }
        return wrapEncryptedBlob(blob) { encryptText(userId: senderId, stickId: stickId, text: $0, isSticky: isSticky) }
    }

    public func encryptFile(senderId: String, stickId: String, fileData: Data, isSticky: Bool) -> [String: String] {
        guard let blob = encryptBlob(fileData: fileData) else { return [:] }
        return wrapEncryptedBlob(blob) { encryptText(userId: senderId, stickId: stickId, text: $0, isSticky: isSticky) }
    }

    private func wrapEncryptedBlob(_ blob: [String: String], encryptSecret: (String) -> String?) -> [String: String] {
        guard let uri = blob["uri"], let secret = blob["secret"], let cipher = encryptSecret(secret) else {
            spLog("encryptFile: secret not encrypted")
            return [:]
        }
        return ["uri": uri, "cipher": cipher]
    }

    /***
     * This method is used to decrypt files in a sticky session
     *
     * @param senderId - id of the sender
     * @param stickId - id of the sticky session
     * @param filePath - path of the encrypted file
     * @param cipher - (fileKey||fileHash) encrypted
     * @param size - unpadded size
     * @param outputPath - path to decrypt the file at
     * @param isSticky - boolean indicating whether this decryption is for a sticky session
     * @return absolute path of the decrypted file
     */
    public func decryptFile(senderId: String, stickId: String, filePath: String, cipher: String, size: NSInteger, outputPath: String, isSticky: Bool) -> String? {
        guard let secret = decryptText(senderId: senderId, stickId: stickId, cipher: cipher, isSticky: isSticky) else { return nil }
        return decryptBlob(filePath: filePath, secret: secret, size: size, outputPath: outputPath)
    }

    /***
     * This method is used to check if a sticky session exists.
     *
     * @param senderId - id of the sender
     * @param stickId - id of the sticky session
     * @return boolean
     */
    public func sessionExists(senderId: String, stickId: String) -> Bool {
        do {
            let manager = try encryptionManager()
            let senderKeyName = SenderKeyName(groupId: stickId, address: address(senderId))
            guard let senderKeyData = manager.storage.loadSenderKey(for: senderKeyName) else { return false }
            let senderKey = try SenderKeyRecord(data: senderKeyData, context: manager.signalContext)
            return !senderKey.isEmpty()
        } catch {
            spLog("sessionExists: \(error)")
            return false
        }
    }

    /***
     * This method is used to get the current chain step of a sticky session.
     *
     * @param userId
     * @param stickId - id of the sticky session
     * @return the chain step - int, nil when there is no such session
     */
    public func getChainStep(userId: String, stickId: String) -> UInt32? {
        do {
            let manager = try encryptionManager()
            let senderKeyName = SenderKeyName(groupId: stickId, address: address(userId))
            guard let senderKeyData = manager.storage.loadSenderKey(for: senderKeyName) else { return nil }
            let senderKey = try SenderKeyRecord(data: senderKeyData, context: manager.signalContext)
            return senderKey.getChainStep()
        } catch {
            spLog("getChainStep: \(error)")
            return nil
        }
    }

    /***
    * This method is used to ratchet the chain of a sticky session, in order to be matching across all devices.
    *
    * @param userId
    * @param stickId - id of the sticky sesison
    * @param steps - number of steps
    */
    public func ratchetChain(userId: String, stickId: String, steps: Int32) {
        guard let manager = try? encryptionManager() else { return }
        let senderKeyName = SenderKeyName(groupId: stickId, address: address(userId))
        GroupCipher(senderKeyName: senderKeyName, context: manager.signalContext).ratchetChain(steps)
    }

    /**
    * This method is used to re-establish a user's own sticky session.
    *
    * @param userId
    * @param senderKey - Dictionary, contains the following:
    *                      * id - int, id of the key
    *                      * key - encrypted sender key (chainKey || signaturePrivateKey || signaturePublicKey)
    *                      * stickId - String, id of the sticky session
    *                      * identityKeyId - int, id of the identity key used to encrypt the sender key
    *                      * step - represents the age of the sticky session
    * @return whether the local session now matches the server's record. When this device already holds the chain
    *         at or beyond the server's step, the local state is kept and true is returned: resetting to the
    *         server's step would re-use message keys.
    */
    @discardableResult
    public func reinitMyStickySession(userId: String, senderKey: Dictionary<String, Any>) -> Bool {
        guard let stickId = senderKey["stickId"] as? String, let cipher = senderKey["key"] as? String,
              let identityKeyId = spInt(senderKey["identityKeyId"]), let keyId = spUInt32(senderKey["id"]),
              let serverStep = spUInt32(senderKey["step"]) else {
            spLog("reinitMyStickySession: sender key entry is missing a field")
            return false
        }
        do {
            let manager = try encryptionManager()
            let senderKeyName = SenderKeyName(groupId: stickId, address: address(userId))

            // Decided before the decrypt below, which swaps the identity key and costs a pairwise decryption.
            if let localData = manager.storage.loadSenderKey(for: senderKeyName),
               let local = try? SenderKeyRecord(data: localData, context: manager.signalContext), !local.isEmpty(),
               ChainSync.keepLocal(localKeyId: local.getSKSId(), localIteration: local.getSKSIteration(),
                                   serverKeyId: keyId, serverStep: serverStep) {
                return true
            }

            guard let key = decryptStickKey(senderId: userId, cipher: cipher, identityKeyId: identityKeyId) else {
                return false
            }
            guard let material = StickyKeyMaterial.parse(key) else {
                throw SPError.malformedInput("sticky key material has unexpected shape")
            }
            let signatureKey = try KeyPair(publicKey: material.signaturePublicKey, privateKey: material.signaturePrivateKey)
            let record = try SenderKeyRecord(context: manager.signalContext)
            record.setSenderKeyStateWithKeyId(keyId, chainKey: material.chainKey, sigKeyPair: signatureKey)
            guard let serialized = record.serializedData(),
                  manager.storage.storeSenderKey(serialized, senderKeyName: senderKeyName) else {
                throw SPError.storage("sender key not stored")
            }

            // Store the initial distribution message, which getSenderKey hands to new members.
            let distributionMessage = try GroupSessionBuilder(context: manager.signalContext).createSession(with: senderKeyName)
            db.newConnection().readWrite { transaction in
                transaction.setObject(distributionMessage.serializedData().base64EncodedString(), forKey: stickId, inCollection: SPCollection.stickyKey)
            }

            GroupCipher(senderKeyName: senderKeyName, context: manager.signalContext).ratchetChain(Int32(clamping: serverStep))
            return true
        } catch {
            spLog("reinitMyStickySession: \(error)")
            return false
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
    public func decryptStickKey(senderId: String, cipher: String, identityKeyId: Int) -> String? {
        let activeIdentityKeyId = defaults.integer(forKey: SPDefaultsKey.activeIdentityKeyId)
        let swapped = activeIdentityKeyId != identityKeyId
        if swapped {
            guard identityKeyId >= 0, swapIdentityKey(keyId: UInt32(identityKeyId)) else {
                spLog("decryptStickKey: identity key \(identityKeyId) is not stored")
                return nil
            }
        }
        defer {
            // The swap must not outlive this call, whatever the decryption does.
            if swapped, activeIdentityKeyId >= 0 {
                swapIdentityKey(keyId: UInt32(activeIdentityKeyId))
            }
        }
        return decryptTextPairwise(senderId: senderId, isStickyKey: true, cipher: cipher)
    }

    /***
     * This method is used to swap the identity key, setting the provided keyId as being active.
     *
     * @param keyId - int
     * @return whether a key with that id was stored and made active
     */
    @discardableResult
    public func swapIdentityKey(keyId: UInt32) -> Bool {
        guard let manager = try? encryptionManager(),
              let identityKeyPair = manager.storage.loadIdentityKey(withId: keyId) else {
            return false
        }
        _ = manager.storage.setActiveIdentityKeyPair(keyPair: identityKeyPair)
        return true
    }

    /****************************** END OF STICKY SESSION METHODS ******************************/

    /****************************** START OF USER KEYS METHODS ******************************/

    /**
     * This method is used to refresh the identity key creating a new identity key and setting it as
     * active.
     *
     * @param identityKeyAge - lifetime of an identity key in millis
     * @return identity key as a Dictionary containing the following, or nil when the key is young enough or
     *         no password is stored:
     *            * id - int, id of the identity key
     *            * public - String, public part of the key
     *            * cipher - String, private part encrypted
     *            * salt - String, salt used to encrypt the private part
     *            * timestamp - Long, unix timestamp
     */
    public func refreshIdentityKey(identityKeyAge: UInt64) -> [String: Any]? {
        let activeTimestamp = Int64(defaults.integer(forKey: SPDefaultsKey.activeIdentityKeyTimestamp))
        guard Date().timestamp - activeTimestamp > Int64(clamping: identityKeyAge) else { return nil }
        guard let password = storedPassword() else {
            spLog("refreshIdentityKey: no stored password")
            return nil
        }
        do {
            let manager = try encryptionManager()
            let identityKey = manager.storage.generateIdentityKeyPair().identityKeyPair
            let encrypted = try PasswordCrypto.encrypt(identityKey.privateKey, password: password)
            return ["id": defaults.integer(forKey: SPDefaultsKey.activeIdentityKeyId),
                    "public": identityKey.publicKey.base64EncodedString(),
                    "cipher": encrypted.cipher,
                    "salt": encrypted.salt,
                    "timestamp": Int64(defaults.integer(forKey: SPDefaultsKey.activeIdentityKeyTimestamp))]
        } catch {
            spLog("refreshIdentityKey: \(error)")
            return nil
        }
    }

    /**
     * This method is used to refresh the signed prekey creating a new signed key and setting it as
     * active.
     *
     * @param signedPreKeyAge - lifetime of a signed prekey in millis
     * @return signed prekey as a Dictionary containing the following, or nil when the key is young enough or
     *         no password is stored:
     *            * id - int, id of the identity key
     *            * public - String, public part of the key
     *            * cipher - String, private part encrypted
     *            * salt - String, salt used to encrypt the private part
     *            * signature - String
     *            * timestamp - Long, unix timestamp
     */
    public func refreshSignedPreKey(signedPreKeyAge: Int) -> [String: Any]? {
        let activeTimestamp = Int64(defaults.integer(forKey: SPDefaultsKey.activeSignedPreKeyTimestamp))
        guard Date().timestamp - activeTimestamp > Int64(signedPreKeyAge) else { return nil }
        guard let password = storedPassword() else {
            spLog("refreshSignedPreKey: no stored password")
            return nil
        }
        do {
            let manager = try encryptionManager()
            guard let keyHelper = manager.keyHelper() else { throw SPError.storage("no key helper") }
            let activeId = defaults.integer(forKey: SPDefaultsKey.activeSignedPreKeyId)
            guard activeId >= 0, activeId < Int(UInt32.max) else { throw SPError.storage("active signed prekey id out of range") }
            let identityKey = manager.storage.getIdentityKeyPair()
            guard let signedPreKey = keyHelper.generateSignedPreKey(withIdentity: identityKey, signedPreKeyId: UInt32(activeId) + 1),
                  let keyPair = signedPreKey.keyPair, let data = signedPreKey.serializedData() else {
                throw SPError.cryptoFailure("signed prekey generation failed")
            }
            guard manager.storage.storeSignedPreKey(data, signedPreKeyId: signedPreKey.preKeyId) else {
                throw SPError.storage("signed prekey not stored")
            }
            defaults.set(signedPreKey.preKeyId, forKey: SPDefaultsKey.activeSignedPreKeyId)
            defaults.set(UInt64(signedPreKey.unixTimestamp) ?? UInt64(Date().timestamp), forKey: SPDefaultsKey.activeSignedPreKeyTimestamp)
            let encrypted = try PasswordCrypto.encrypt(keyPair.privateKey, password: password)
            return ["id": signedPreKey.preKeyId,
                    "public": keyPair.publicKey.base64EncodedString(),
                    "signature": signedPreKey.signature.base64EncodedString(),
                    "cipher": encrypted.cipher,
                    "salt": encrypted.salt,
                    "timestamp": signedPreKey.unixTimestamp]
        } catch {
            spLog("refreshSignedPreKey: \(error)")
            return nil
        }
    }

    /***
     * This method is used to generate prekeys to be uploaded to the server whenever the available prekeys
     * go below a certain threshold.
     *
     * @param nextPreKeyId - int, id of the next prekey
     * @param count - int, number of prekeys to generate
     * @return Array of prekeys, empty when no password is stored or generation failed
     */
    public func generatePreKeys(nextPreKeyId: UInt, count: UInt) -> [[String: Any]] {
        guard let password = storedPassword() else {
            spLog("generatePreKeys: no stored password")
            return []
        }
        do {
            let manager = try encryptionManager()
            guard let preKeys = manager.generatePreKeys(nextPreKeyId, count: count) else {
                throw SPError.cryptoFailure("prekey generation failed")
            }
            var preKeysArray = [[String: Any]]()
            for preKey in preKeys {
                guard let keyPair = preKey.keyPair else { throw SPError.cryptoFailure("prekey without key pair") }
                let encrypted = try PasswordCrypto.encrypt(keyPair.privateKey, password: password)
                preKeysArray.append(["id": preKey.preKeyId,
                                     "public": keyPair.publicKey.base64EncodedString(),
                                     "cipher": encrypted.cipher,
                                     "salt": encrypted.salt])
            }
            return preKeysArray
        } catch {
            spLog("generatePreKeys: \(error)")
            return []
        }
    }

    /***
     * This method is used to reEncrypt the identity keys, signed prekeys and prekeys this device holds. Typically,
     * would be needed when changing the password. Prefer reEncryptKeys(bundle:currentPassword:newPassword:progressEvent:),
     * which covers keys created on the account's other devices as well.
     *
     * @param password - String, plaintext password
     * @param progressEvent - an optional callback function to provide progress
     *                        feedback to the user while the keys are being encrypted
     *
     * @return Dictionary containing an array of identity keys, an array of signed prekeys and an array of prekeys
     */
    public func reEncryptKeys(password: String, progressEvent: (([String: Any]) -> Void)?) -> [String: Any] {
        guard let manager = try? encryptionManager() else { return [:] }
        let preKeys = manager.storage.loadPreKeys()
        let signedPreKeys = manager.storage.loadSignedPreKeys()
        let identityKeys = manager.storage.loadIdentityKeys()
        let totalKeys = preKeys.count + signedPreKeys.count + identityKeys.count
        var progress = 0
        func encrypt(_ id: UInt32, _ privateKey: Data) -> [String: Any]? {
            guard let encrypted = try? PasswordCrypto.encrypt(privateKey, password: password) else { return nil }
            progress += 1
            progressEvent?(["progress": progress, "total": totalKeys])
            return ["id": id, "cipher": encrypted.cipher, "salt": encrypted.salt]
        }
        var map = [String: Any]()
        map["preKeys"] = preKeys.compactMap { key in key.keyPair.flatMap { encrypt(key.preKeyId, $0.privateKey) } }
        map["signedPreKeys"] = signedPreKeys.compactMap { key in key.keyPair.flatMap { encrypt(key.preKeyId, $0.privateKey) } }
        map["identityKeys"] = identityKeys.compactMap { id, pair in encrypt(id, pair.privateKey) }
        return map
    }

    /**
     * Re-encrypts every private key in the server's key bundle under a new password.
     *
     * The bundle is what the server returns for the current password (`preKeys`, `signedPreKeys`, `identityKeys`,
     * each entry with `id`, `cipher`, `salt`). The result has the same three arrays with `id`, `cipher` and `salt`.
     *
     * @throws SPError when the bundle is not in that shape or a cipher does not decrypt; nothing partial is returned.
     */
    public func reEncryptKeys(bundle: [String: Any], currentPassword: String, newPassword: String,
                              progressEvent: (([String: Any]) -> Void)?) throws -> [String: Any] {
        return try KeyBundleReencryption.reencrypt(bundle: bundle, currentPassword: currentPassword,
                                                   newPassword: newPassword, progress: progressEvent)
    }

    /****************************** END OF USER KEYS METHODS ******************************/

    /****************************** START OF ARGON2 METHODS ******************************/

    /***
     * This method is used to encrypt private keys using a hash of the password derived using Argon2.
     *
     * @param text - plaintext (key) to be encrypted as Data
     * @param pass - String, plaintext password
     * @return A Dictionary containing the salt used and the produced cipher; both nil on failure
     */
    public func pbEncrypt(text: Data, pass: String) -> Dictionary<String, String?> {
        do {
            let encrypted = try PasswordCrypto.encrypt(text, password: pass)
            return ["salt": encrypted.salt, "cipher": encrypted.cipher]
        } catch {
            spLog("pbEncrypt: \(error)")
            return ["salt": nil, "cipher": nil]
        }
    }

    /***
     * This method is used to decrypt the encrypted private keys using a hash of the password derived using Argon2.
     *
     * @param encryptedIvText, String - ciphertext
     * @param salt - String, the salt that was used
     * @param pass - String, plaintext password
     * @return plaintext as Data
     * @throws SPError.malformedInput when the ciphertext or salt is not in the stored shape, SPError.cryptoFailure
     *         when it does not decrypt. Before 1.3.0 either case terminated the app.
     */
    public func pbDecrypt(encryptedIvText: String, salt: String, pass: String) throws -> Data {
        return try PasswordCrypto.decrypt(cipherBase64: encryptedIvText, saltBase64: salt, password: pass)
    }

    /****************************** END OF ARGON2 METHODS ******************************/

    /****************************** START OF FILE ENCRYPTION METHODS ******************************/

    /**
     * This method is used to encrypt blob files.
     *
     * @param filePath - file to be encrypted
     * @return Dictionary - contains the following:
     *                          * uri: path of the encrypted file
     *                          * blob secret: (fileKey||fileHash)
     */
    public func encryptBlob(filePath: String) -> Dictionary<String, String>? {
        guard let fileData = FileManager.default.contents(atPath: filePath) else {
            spLog("encryptBlob: file not readable")
            return nil
        }
        return encryptBlob(fileData: fileData)
    }

    /**
    * Same as the above method, but takes a Data argument instead of String path
    */
    public func encryptBlob(fileData: Data) -> Dictionary<String, String>? {
        var nsEncryptionKey = NSData()
        var nsDigest = NSData()
        guard let encryptedData = FileCrypto.encryptFileData(fileData, shouldPad: true, outKey: &nsEncryptionKey, outDigest: &nsDigest),
              let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else {
            spLog("encryptBlob: encryption failed")
            return nil
        }
        let encryptedFileURL = directory.appendingPathComponent(UUID().uuidString.lowercased())
        do {
            try encryptedData.write(to: encryptedFileURL)
        } catch {
            spLog("encryptBlob: \(error)")
            return nil
        }
        let secret = (nsEncryptionKey as Data).base64EncodedString() + (nsDigest as Data).base64EncodedString()
        return ["uri": encryptedFileURL.absoluteString, "secret": secret]
    }

    /***
     * This method is used to decrypt blob files
     *
     * @param filePath - path of the file to be decrypted
     * @param secret - (fileKey||fileHash)
     * @param size - unpadded size
     * @param outputPath - path to decrypt the file at
     * @return absolute path of the decrypted file, nil when the secret has the wrong shape, the file is unreadable
     *         or does not authenticate, or the size is negative
     */
    public func decryptBlob(filePath: String, secret: String, size: NSInteger, outputPath: String) -> String? {
        guard let parsed = FileSecret.parse(secret) else {
            spLog("decryptBlob: secret has unexpected shape")
            return nil
        }
        guard size >= 0, size <= Int(UInt32.max) else {
            spLog("decryptBlob: size out of range")
            return nil
        }
        guard let fileData = FileManager.default.contents(atPath: filePath) else {
            spLog("decryptBlob: file not readable")
            return nil
        }
        do {
            let decryptedData = try FileCrypto.decryptFile(fileData, withKey: parsed.key, digest: parsed.digest, unpaddedSize: UInt32(size))
            try decryptedData.write(to: URL(fileURLWithPath: outputPath))
            return "file://" + outputPath
        } catch {
            spLog("decryptBlob: \(error)")
            return nil
        }
    }

    /****************************** END OF FILE ENCRYPTION METHODS ******************************/

    /************************** START OF SIGNAL SESSION METHODS ***************************/

    /***
     * This method is used to encrypt files in a pairwise session
     *
     * @param  userId
     * @param filePath - path of the file to be encrypted
     * @return Dictionary - contains the following, or is empty on failure:
     *                          * uri: path of the encrypted file
     *                          * cipher: (fileKey||fileHash) encrypted
     */
    public func encryptFilePairwise(userId: String, filePath: String) -> [String: String] {
        guard let blob = encryptBlob(filePath: filePath) else { return [:] }
        return wrapEncryptedBlob(blob) { encryptTextPairwise(userId: userId, text: $0) }
    }

    /***
     * This method is used to decrypt files in a pairwise session
     *
     * @param senderId - id of the sender
     * @param filePath - path of the encrypted file
     * @param cipher - (fileKey||fileHash) encrypted
     * @param size - unpadded size
     * @param outputPath - path to decrypt the file at
     * @return absolute path of the decrypted file
     */
    public func decryptFilePairwise(senderId: String, filePath: String, cipher: String, size: NSInteger, outputPath: String) -> String? {
        guard let secret = decryptTextPairwise(senderId: senderId, isStickyKey: false, cipher: cipher) else { return nil }
        return decryptBlob(filePath: filePath, secret: secret, size: size, outputPath: outputPath)
    }

    /***
    * This method is used to check if a pairwise session exists.
    *
    * @param oneTimeId - String, a uuid
    * @return boolean, nil when the store could not be opened
    */
    public func pairwiseSessionExists(oneTimeId: String) -> Bool? {
        guard let manager = try? encryptionManager() else { return nil }
        return manager.storage.sessionRecordExists(for: address(oneTimeId))
    }

    /**
     * This method is used to create a standard group session from a sender key that was encrypted to the user.
     *
     * @param senderId        - userId of the sender
     * @param groupId         - id of the group
     * @param cipherSenderKey - encrypted sender key
     */
    public func initStandardGroupSession(senderId: String, groupId: String, cipherSenderKey: String?) {
        guard let cipherSenderKey = cipherSenderKey else { return }
        guard let senderKey = decryptTextPairwise(senderId: senderId, isStickyKey: false, cipher: cipherSenderKey) else { return }
        processDistributionMessage(senderKey, senderId: senderId, groupId: groupId, caller: "initStandardGroupSession")
    }

    /************************** END OF SIGNAL SESSION METHODS ***************************/

    /****************************** START OF UTILITY METHODS ******************************/

    /***
     * This method is used to get the password from Keychain. A password stored by a version before the item
     * became synchronisable is read from the old item and copied over once.
     *
     * @param userId
     * @return password, String, or nil when neither item exists
     */
    public func recoverPassword(userId: String) -> String? {
        let key = passwordKey(userId)
        if let stored = try? passwordKeychain().string(forKey: key) {
            return stored
        }
        guard let legacy = try? passwordKeychain(synchronizable: false).string(forKey: key) else {
            return nil
        }
        do {
            try passwordKeychain().set(legacy, forKey: key)
        } catch {
            spLog("recoverPassword: legacy password not copied: \(error)")
        }
        return legacy
    }

    /**
     * This method is used to reset the database on a user's device wiping all keys data, and the library's
     * entries in the app-group defaults. Other keys in the suite are left alone.
     */
    public func resetDatabase() {
        db.newConnection().readWrite { transaction in
            for collection in SPCollection.all {
                transaction.removeAllObjects(inCollection: collection)
            }
        }
        let suite = defaults
        for key in SPDefaultsKey.all {
            suite.removeObject(forKey: key)
        }
    }

    /**
     * This method is used to check if the user has successfully completed the initialization method
     * at registration time.
     *
     * @return boolean
     */
    public func isInitialized() -> Bool {
        var count = 0
        db.newConnection().read { transaction in
            count = transaction.allCollections().count
        }
        return count > 0
    }

    /****************************** END OF UTILITY METHODS ******************************/

}

/****************************** START OF EXTENSIONS ******************************/

extension Date {
    var timestamp: Int64 {
        return Int64((self.timeIntervalSince1970).rounded()) * 1000
    }
}

/****************************** END OF EXTENSIONS ******************************/
