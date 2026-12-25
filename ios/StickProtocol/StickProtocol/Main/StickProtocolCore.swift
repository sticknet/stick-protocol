//
//  StickProtocolCore.swift
//  StickProtocol
//
//  Copyright © 2018-2026 Sticknet. All rights reserved.
//
//  The parts of the library that need neither libsignal nor the database: the password-based key encryption,
//  the parsing of the concatenated secrets, the chain-synchronisation rule and the re-encryption of a server
//  key bundle. Kept apart so they compile into the unit-test target, which cannot link the prebuilt libsignal
//  framework on an arm64 simulator.
//

import Foundation
import CryptoSwift
import SignalArgon2

/// Errors the library reports instead of trapping.
public enum SPError: Error, Equatable {
    /// Input that is not in the shape the library produces or the server documents.
    case malformedInput(String)
    /// A cryptographic primitive refused the input (a ciphertext that does not decrypt, a key that does not parse).
    case cryptoFailure(String)
    /// The database or the Keychain did not accept a write, or did not hold what was expected.
    case storage(String)
}

/// Prints only in debug builds: the library handles key material, and an error description can carry it.
func spLog(_ message: @autoclosure () -> String) {
    #if DEBUG
    print("StickProtocol: " + message())
    #endif
}

/// Names of the YapDatabase collections the library owns.
enum SPCollection {
    static let identity        = "SPIdentity"
    static let identityKey     = "SPIdentityKey"
    static let preKey          = "SPPreKey"
    static let signedPreKey    = "SPSignedPreKey"
    static let senderKey       = "SPSenderKey"
    static let signalSession   = "SPSignalSession"
    /// The user's own sender-key distribution messages, by stick id. Writes and the reset use this one name;
    /// before 1.3.0 the reset cleared a differently spelled collection and left these in place.
    static let stickyKey       = "StickyKey"
    /// Identity keys of contacts, by address name, as `saveIdentity` receives them. Read by the trust layer.
    static let contactIdentity = "SPContactIdentity"

    static let all = [identity, identityKey, preKey, signedPreKey, senderKey, signalSession, stickyKey, contactIdentity]
}

/// Keys the library keeps in the app-group `UserDefaults` suite. The reset removes exactly these, not the suite.
enum SPDefaultsKey {
    static let userId                      = "userId"
    static let localId                     = "localId"
    static let activeIdentityKeyId         = "activeIdentityKeyId"
    static let activeIdentityKeyTimestamp  = "activeIdentityKeyTimestamp"
    static let activeSignedPreKeyId        = "activeSignedPreKeyId"
    static let activeSignedPreKeyTimestamp = "activeSignedPreKeyTimestamp"
    /// Which accessibility class the password Keychain item was last written with; see PasswordItem.
    static let passwordItemAccessibility  = "stickProtocolPasswordItemAccessibility"

    /// The account's key backup salt (base64) and Argon2id parameter set (server/KEY_BACKUP.md); absent until the
    /// account writes format v2. The salt is public, it is stored in every v2 row on the server.
    static let backupSalt                  = "stickProtocolBackupSalt"
    static let backupParameterSet          = "stickProtocolBackupParameterSet"
    /// Set when a login returned a v1 row: the app should upgrade the account's ciphers in the background.
    static let backupUpgradeNeeded         = "stickProtocolBackupUpgradeNeeded"

    /// An identity key rotation generated and uploaded but not yet accepted by the server; see refreshIdentityKey.
    static let pendingIdentityKeyId        = "stickProtocolPendingIdentityKeyId"
    static let pendingSignedPreKeyId       = "stickProtocolPendingSignedPreKeyId"

    static let all = [userId, localId, activeIdentityKeyId, activeIdentityKeyTimestamp,
                      activeSignedPreKeyId, activeSignedPreKeyTimestamp, passwordItemAccessibility,
                      backupSalt, backupParameterSet, backupUpgradeNeeded, pendingIdentityKeyId, pendingSignedPreKeyId]
}

// MARK: - Value coercion for dictionaries that crossed a bridge

/// Values arriving from the JavaScript bridge or from JSON are `NSNumber`, `Int`, `Double` or `String`,
/// depending on the path. These accept every spelling the current clients produce and refuse the rest.
func spUInt32(_ value: Any?) -> UInt32? {
    switch value {
    case let v as UInt32: return v
    case let v as Int:    return v >= 0 && v <= Int(UInt32.max) ? UInt32(v) : nil
    case let v as Int64:  return v >= 0 && v <= Int64(UInt32.max) ? UInt32(v) : nil
    case let v as UInt64: return v <= UInt64(UInt32.max) ? UInt32(v) : nil
    case let v as Double: return v >= 0 && v <= Double(UInt32.max) && v == v.rounded() ? UInt32(v) : nil
    case let v as String: return UInt32(v)
    default:              return nil
    }
}

func spInt(_ value: Any?) -> Int? {
    switch value {
    case let v as Int:    return v
    case let v as Int64:  return v >= Int64(Int.min) && v <= Int64(Int.max) ? Int(v) : nil
    case let v as UInt32: return Int(v)
    case let v as Double: return v == v.rounded() && abs(v) < 9.0e15 ? Int(v) : nil
    case let v as String: return Int(v)
    default:              return nil
    }
}

func spInt64(_ value: Any?) -> Int64? {
    switch value {
    case let v as Int64:  return v
    case let v as Int:    return Int64(v)
    case let v as UInt64: return v <= UInt64(Int64.max) ? Int64(v) : nil
    case let v as Double: return v == v.rounded() && abs(v) < 9.0e18 ? Int64(v) : nil
    case let v as String: return Int64(v)
    default:              return nil
    }
}

func spBool(_ value: Any?) -> Bool? {
    switch value {
    case let v as Bool:   return v
    case let v as Int:    return v == 0 ? false : (v == 1 ? true : nil)
    case let v as String: return v == "true" ? true : (v == "false" ? false : nil)
    default:              return nil
    }
}

func spBase64(_ value: Any?) -> Data? {
    guard let string = value as? String else { return nil }
    return Data(base64Encoded: string)
}

// MARK: - Password-based encryption of private keys (format v1)

/// AES-256-CBC with PKCS#7 padding under a key derived with Argon2id (4 MiB, 3 passes, 2 lanes) from the password
/// and a 32-byte salt; stored as base64(IV ∥ ciphertext) plus base64(salt). This is the format every stored key
/// and Vault cipher uses today; it carries no authentication tag, so a wrong password is detected by the server's
/// password check, not here. The versioned, authenticated format replaces it in a later release.
enum PasswordCrypto {

    static let saltLength = 32
    static let ivLength   = 16

    static func randomBytes(_ count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else { throw SPError.cryptoFailure("random bytes: \(status)") }
        return data
    }

    static func deriveKey(password: String, salt: Data) throws -> [UInt8] {
        guard let passwordData = password.data(using: .utf8) else {
            throw SPError.malformedInput("password is not UTF-8")
        }
        do {
            let (hash, _) = try Argon2.hash(iterations: 3, memoryInKiB: 4 * 1024, threads: 2, password: passwordData,
                                            salt: salt, desiredLength: 32, variant: .id, version: .v13)
            return [UInt8](hash)
        } catch {
            throw SPError.cryptoFailure("argon2: \(error)")
        }
    }

    /// The login hash: Argon2id of the password under the account's password salt, base64.
    static func passwordHash(password: String, salt: Data) throws -> String {
        return Data(try deriveKey(password: password, salt: salt)).base64EncodedString()
    }

    static func encrypt(_ plaintext: Data, password: String) throws -> (cipher: String, salt: String) {
        let salt = try randomBytes(saltLength)
        let iv   = try randomBytes(ivLength)
        let key  = try deriveKey(password: password, salt: salt)
        do {
            let aes = try AES(key: key, blockMode: CBC(iv: [UInt8](iv)), padding: .pkcs7)
            let ciphertext = try aes.encrypt([UInt8](plaintext))
            return (cipher: (iv + Data(ciphertext)).base64EncodedString(), salt: salt.base64EncodedString())
        } catch {
            throw SPError.cryptoFailure("aes encrypt: \(error)")
        }
    }

    static func decrypt(cipherBase64: String, saltBase64: String, password: String) throws -> Data {
        guard let combined = Data(base64Encoded: cipherBase64) else {
            throw SPError.malformedInput("cipher is not base64")
        }
        // IV plus at least one block, and whole blocks after the IV; anything else is not a ciphertext of ours.
        guard combined.count >= ivLength + 16, (combined.count - ivLength) % 16 == 0 else {
            throw SPError.malformedInput("cipher has unexpected length \(combined.count)")
        }
        guard let salt = Data(base64Encoded: saltBase64), !salt.isEmpty else {
            throw SPError.malformedInput("salt is not base64")
        }
        let key = try deriveKey(password: password, salt: salt)
        let iv  = [UInt8](combined.prefix(ivLength))
        let ciphertext = [UInt8](combined.dropFirst(ivLength))
        let padded: [UInt8]
        do {
            // CryptoSwift strips PKCS#7 padding without checking it, so the padding is removed here and checked:
            // that catches a corrupted ciphertext and most wrong passwords (255 of 256), which is all an
            // unauthenticated format allows. Callers compare the key with its public half for the rest.
            let aes = try AES(key: key, blockMode: CBC(iv: iv), padding: .noPadding)
            padded = try aes.decrypt(ciphertext)
        } catch {
            throw SPError.cryptoFailure("aes decrypt: \(error)")
        }
        return try removePKCS7Padding(padded)
    }

    /// Strips PKCS#7 padding, refusing a block whose padding is not 1 to 16 copies of the pad length.
    static func removePKCS7Padding(_ bytes: [UInt8]) throws -> Data {
        guard let last = bytes.last, last >= 1, last <= 16, bytes.count >= Int(last) else {
            throw SPError.cryptoFailure("invalid padding")
        }
        let padLength = Int(last)
        guard bytes.suffix(padLength).allSatisfy({ $0 == last }) else {
            throw SPError.cryptoFailure("invalid padding")
        }
        return Data(bytes.dropLast(padLength))
    }
}

// MARK: - Key backup format v2

/// Key backup format v2 (server/KEY_BACKUP.md): one Argon2id derivation per account, HKDF-SHA256 to the key
/// encryption key, AES-256-GCM per key with the key's slot bound as associated data. The stored cipher is
/// `0x02 ∥ parameter set ∥ nonce (12) ∥ ciphertext ∥ tag (16)`, 62 bytes for a 32-byte private key, and the stored
/// salt is the account's backup salt. The format is told from v1 (always 64 bytes) by length and marker.
///
/// Everything here is pure: no password store, no defaults, no cache. `StickProtocol` owns those.
enum KeyBackup {
    static let version2: UInt8 = 0x02
    /// Argon2id 64 MiB, 3 passes, 4 lanes: RFC 9106's second recommendation.
    static let parameterSet64MiB: UInt8 = 0x01
    /// Argon2id 32 MiB, 4 passes, 4 lanes: for devices on which the first set takes longer than the threshold.
    static let parameterSet32MiB: UInt8 = 0x02
    static let saltLength = 32
    static let nonceLength = 12
    static let tagLength = 16
    static let keyLength = 32
    static let v1CipherLength = 64
    static let v2KeyCipherLength = 2 + nonceLength + keyLength + tagLength
    static let kekInfo = "stick-kek-v2"
    static let keyAadPrefix = "stick-key-v2|"
    static let dataAadPrefix = "stick-data-v2|"
    /// Above this, the 64 MiB set is too slow for the device and the 32 MiB set is chosen (once per account).
    static let fallbackThresholdSeconds = 1.5

    enum Format: Equatable { case v1, v2(parameterSet: UInt8), unknown }

    static func isKnownParameterSet(_ set: UInt8) -> Bool {
        return set == parameterSet64MiB || set == parameterSet32MiB
    }

    /// `.v1` for a 64-byte cipher, `.v2` for a v2 cipher naming a known parameter set, `.unknown` otherwise.
    static func format(of cipherBase64: String?) -> Format {
        guard let cipherBase64 = cipherBase64, let raw = Data(base64Encoded: cipherBase64) else { return .unknown }
        if raw.count == v1CipherLength { return .v1 }
        if raw.count >= 2 + nonceLength + tagLength, raw[raw.startIndex] == version2, isKnownParameterSet(raw[raw.startIndex + 1]) {
            return .v2(parameterSet: raw[raw.startIndex + 1])
        }
        return .unknown
    }

    /// `master = Argon2id(password, salt)` with the named set, 32 bytes.
    static func master(password: String, salt: Data, parameterSet: UInt8) throws -> Data {
        let memoryKiB: Int, passes: Int
        switch parameterSet {
        case parameterSet64MiB: memoryKiB = 64 * 1024; passes = 3
        case parameterSet32MiB: memoryKiB = 32 * 1024; passes = 4
        default: throw SPError.malformedInput("unknown parameter set \(parameterSet)")
        }
        guard salt.count == saltLength else { throw SPError.malformedInput("backup salt has unexpected length") }
        guard let passwordData = password.data(using: .utf8) else { throw SPError.malformedInput("password is not UTF-8") }
        do {
            let (hash, _) = try Argon2.hash(iterations: UInt32(passes), memoryInKiB: UInt32(memoryKiB), threads: 4, password: passwordData,
                                            salt: salt, desiredLength: keyLength, variant: .id, version: .v13)
            return hash
        } catch {
            throw SPError.cryptoFailure("argon2: \(error)")
        }
    }

    /// `kek = HKDF-SHA256(master, salt = empty, info = "stick-kek-v2", 32)` as in RFC 5869.
    static func kek(master: Data) throws -> Data {
        do {
            let derived = try HKDF(password: [UInt8](master), salt: nil, info: [UInt8](kekInfo.utf8), keyLength: keyLength, variant: .sha2(.sha256)).calculate()
            return Data(derived)
        } catch {
            throw SPError.cryptoFailure("hkdf: \(error)")
        }
    }

    static func deriveKek(password: String, salt: Data, parameterSet: UInt8) throws -> Data {
        return try kek(master: try master(password: password, salt: salt, parameterSet: parameterSet))
    }

    /// The associated data of a private key: the account, the key type (`ik`, `spk`, `pk`) and the id.
    static func keyAad(userId: String, keyType: String, keyId: UInt32) -> Data {
        return Data((keyAadPrefix + userId + "|" + keyType + "|" + String(keyId)).utf8)
    }

    /// The associated data of other data of the integrator, told apart from keys and from each other by a purpose.
    static func dataAad(userId: String, purpose: String) -> Data {
        return Data((dataAadPrefix + userId + "|" + purpose).utf8)
    }

    /// Seals `plaintext` with a fresh nonce; the result is the stored cipher's bytes.
    static func seal(kek: Data, parameterSet: UInt8, plaintext: Data, aad: Data) throws -> Data {
        return try seal(kek: kek, parameterSet: parameterSet, plaintext: plaintext, aad: aad, nonce: try PasswordCrypto.randomBytes(nonceLength))
    }

    static func seal(kek: Data, parameterSet: UInt8, plaintext: Data, aad: Data, nonce: Data) throws -> Data {
        guard isKnownParameterSet(parameterSet) else { throw SPError.malformedInput("unknown parameter set \(parameterSet)") }
        guard nonce.count == nonceLength, kek.count == keyLength else { throw SPError.malformedInput("nonce or key has unexpected length") }
        do {
            let gcm = GCM(iv: [UInt8](nonce), additionalAuthenticatedData: [UInt8](aad), tagLength: tagLength, mode: .combined)
            let aes = try AES(key: [UInt8](kek), blockMode: gcm, padding: .noPadding)
            let sealed = try aes.encrypt([UInt8](plaintext))
            return Data([version2, parameterSet]) + nonce + Data(sealed)
        } catch {
            throw SPError.cryptoFailure("aes-gcm seal: \(error)")
        }
    }

    /// Opens a v2 cipher. `cryptoFailure` when the key, the associated data or the bytes are not the ones it was
    /// sealed with; `malformedInput` when the bytes are not a v2 cipher at all.
    static func open(kek: Data, cipher: Data, aad: Data) throws -> Data {
        guard cipher.count >= 2 + nonceLength + tagLength, cipher[cipher.startIndex] == version2,
              isKnownParameterSet(cipher[cipher.startIndex + 1]) else {
            throw SPError.malformedInput("not a v2 cipher")
        }
        guard kek.count == keyLength else { throw SPError.malformedInput("key has unexpected length") }
        let nonce = [UInt8](cipher.dropFirst(2).prefix(nonceLength))
        let sealed = [UInt8](cipher.dropFirst(2 + nonceLength))
        do {
            let gcm = GCM(iv: nonce, additionalAuthenticatedData: [UInt8](aad), tagLength: tagLength, mode: .combined)
            let aes = try AES(key: [UInt8](kek), blockMode: gcm, padding: .noPadding)
            return Data(try aes.decrypt(sealed))
        } catch {
            throw SPError.cryptoFailure("aes-gcm open: \(error)")
        }
    }

    /// The parameter set for a new account on this device: the 64 MiB set unless one derivation with it takes
    /// longer than the threshold, then the 32 MiB set. Measured once, when the account moves to v2 or registers.
    static func chooseParameterSet() -> UInt8 {
        let start = Date()
        guard (try? master(password: "timing probe", salt: Data(count: saltLength), parameterSet: parameterSet64MiB)) != nil else {
            return parameterSet32MiB
        }
        return Date().timeIntervalSince(start) > fallbackThresholdSeconds ? parameterSet32MiB : parameterSet64MiB
    }

    /// The cache key of a derived kek: one entry per distinct salt and parameter set an account's rows carry.
    static func cacheKey(password: String, salt: Data, parameterSet: UInt8) -> String {
        let digest = Data(password.utf8).sha256()
        return digest.base64EncodedString() + ":" + salt.base64EncodedString() + ":" + String(parameterSet)
    }
}

/// Sizes and limits of the keys the server stores for an account.
enum KeyLimits {
    /// A Curve25519 private scalar.
    static let privateKeyLength = 32
    /// A serialized public key: the type byte and 32 bytes.
    static let publicKeyLength = 33
    /// Identity-key ids are incremented on rotation; the last value is kept unused so the increment cannot wrap.
    static let maxIdentityKeyId = UInt32.max - 1
}

// MARK: - Concatenated secrets

/// A file secret is base64(64-byte file key) ∥ base64(32-byte digest): 88 + 44 characters.
enum FileSecret {
    static let length = 132

    static func parse(_ secret: String) -> (key: Data, digest: Data)? {
        guard secret.count == length,
              let key = Data(base64Encoded: String(secret.prefix(88))), key.count == 64,
              let digest = Data(base64Encoded: String(secret.suffix(44))), digest.count == 32 else {
            return nil
        }
        return (key, digest)
    }
}

/// A sticky key is base64(32-byte chain key) ∥ base64(32-byte signing private key) ∥ base64(33-byte signing
/// public key): 44 + 44 + 44 characters.
enum StickyKeyMaterial {
    static let length = 132

    static func parse(_ key: String) -> (chainKey: Data, signaturePrivateKey: Data, signaturePublicKey: Data)? {
        guard key.count == length else { return nil }
        let parts = stride(from: 0, to: length, by: 44).map { offset -> String in
            let start = key.index(key.startIndex, offsetBy: offset)
            return String(key[start..<key.index(start, offsetBy: 44)])
        }
        guard let chainKey = Data(base64Encoded: parts[0]), chainKey.count == 32,
              let privateKey = Data(base64Encoded: parts[1]), privateKey.count == 32,
              let publicKey = Data(base64Encoded: parts[2]), publicKey.count == 33 else {
            return nil
        }
        return (chainKey, privateKey, publicKey)
    }
}

// MARK: - Chain synchronisation

/// The server's step is what the account's devices synchronise to. It can lag the device that last encrypted,
/// and that device must never move its chain backwards: it would re-use message keys, and with them an AES key
/// and IV, for new plaintexts.
enum ChainSync {
    /// Whether the locally stored chain should be kept as it is rather than reset to the server's state.
    static func keepLocal(localKeyId: UInt32?, localIteration: UInt32, serverKeyId: UInt32, serverStep: UInt32) -> Bool {
        guard let localKeyId = localKeyId, localKeyId == serverKeyId else { return false }
        return localIteration >= serverStep
    }
}

// MARK: - Re-encryption of a server key bundle

/// Re-encrypts every private key in the bundle the server returns for the current password. Unlike re-encrypting
/// the local store, this covers keys another device of the account created; the server refuses a password change
/// or an upgrade that does not cover every stored key.
enum KeyBundleReencryption {
    static let groups = ["preKeys", "signedPreKeys", "identityKeys"]
    static let keyTypes = ["preKeys": "pk", "signedPreKeys": "spk", "identityKeys": "ik"]

    /// `open(cipher, salt, keyType, id)` recovers a row's private key in whatever format the row is in;
    /// `seal(privateKey, keyType, id)` produces the new `cipher` and `salt`. `keyMatches` decides whether a
    /// recovered private key belongs to a serialized public key; it is supplied by the layer that has libsignal.
    /// When an entry carries its `public` key and the check fails, nothing is returned: a damaged entry that still
    /// decrypts must not replace a usable backup.
    static func reseal(bundle: [String: Any],
                       open: (String, String, String, UInt32) throws -> Data,
                       seal: (Data, String, UInt32) throws -> (cipher: String, salt: String),
                       keyMatches: ((Data, Data) -> Bool)? = nil,
                       progress: (([String: Any]) -> Void)?) throws -> [String: Any] {
        var entries = [String: [[String: Any]]]()
        var total = 0
        for group in groups {
            guard let array = bundle[group] as? [[String: Any]] else {
                throw SPError.malformedInput("bundle.\(group) is missing")
            }
            entries[group] = array
            total += array.count
        }
        var result = [String: Any]()
        var done = 0
        for group in groups {
            let keyType = keyTypes[group]!
            var out = [[String: Any]]()
            for entry in entries[group] ?? [] {
                guard let id = spUInt32(entry["id"]), let cipher = entry["cipher"] as? String,
                      let salt = entry["salt"] as? String else {
                    throw SPError.malformedInput("bundle.\(group) entry is missing id, cipher or salt")
                }
                let plaintext = try open(cipher, salt, keyType, id)
                guard plaintext.count == KeyLimits.privateKeyLength else {
                    throw SPError.cryptoFailure("bundle.\(group) \(id): recovered key has unexpected length")
                }
                if let keyMatches = keyMatches, let rawPublic = entry["public"], !(rawPublic is NSNull) {
                    // A `public` the server sent must decode and match; a malformed one is a damaged row, not a
                    // row without a public key, and must not be carried into the new format unchecked.
                    guard let publicKey = spBase64(rawPublic), publicKey.count == KeyLimits.publicKeyLength else {
                        throw SPError.malformedInput("bundle.\(group) \(id): public key is not a 33-byte base64 key")
                    }
                    guard keyMatches(plaintext, publicKey) else {
                        throw SPError.cryptoFailure("bundle.\(group) \(id): recovered key does not belong to its public key")
                    }
                }
                let encrypted = try seal(plaintext, keyType, id)
                out.append(["id": id, "cipher": encrypted.cipher, "salt": encrypted.salt])
                done += 1
                progress?(["progress": done, "total": total])
            }
            result[group] = out
        }
        return result
    }

    /// What a bundle says about the account's backup: the salt and set of its first v2 row, and whether any row is v1.
    static func backupState(of bundle: [String: Any]) -> (saltBase64: String?, parameterSet: UInt8, anyV1: Bool) {
        var salt: String? = nil
        var set: UInt8 = 0
        var anyV1 = false
        for group in groups {
            for entry in bundle[group] as? [[String: Any]] ?? [] {
                switch KeyBackup.format(of: entry["cipher"] as? String) {
                case .v1: anyV1 = true
                case .v2(let parameterSet):
                    if salt == nil, let rowSalt = entry["salt"] as? String { salt = rowSalt; set = parameterSet }
                case .unknown: break
                }
            }
        }
        return (salt, set, anyV1)
    }
}
