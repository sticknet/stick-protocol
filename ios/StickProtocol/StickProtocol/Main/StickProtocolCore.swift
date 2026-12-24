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

    static let all = [userId, localId, activeIdentityKeyId, activeIdentityKeyTimestamp,
                      activeSignedPreKeyId, activeSignedPreKeyTimestamp]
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
        do {
            let aes = try AES(key: key, blockMode: CBC(iv: iv), padding: .pkcs7)
            return Data(try aes.decrypt(ciphertext))
        } catch {
            throw SPError.cryptoFailure("aes decrypt: \(error)")
        }
    }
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

/// Re-encrypts every private key in the bundle the server returns for the current password under a new password.
/// Unlike re-encrypting the local store, this covers keys another device of the account created; the server
/// refuses a password change that does not cover every stored key.
enum KeyBundleReencryption {
    static let groups = ["preKeys", "signedPreKeys", "identityKeys"]

    static func reencrypt(bundle: [String: Any], currentPassword: String, newPassword: String,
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
            var out = [[String: Any]]()
            for entry in entries[group] ?? [] {
                guard let id = spUInt32(entry["id"]), let cipher = entry["cipher"] as? String,
                      let salt = entry["salt"] as? String else {
                    throw SPError.malformedInput("bundle.\(group) entry is missing id, cipher or salt")
                }
                let plaintext = try PasswordCrypto.decrypt(cipherBase64: cipher, saltBase64: salt, password: currentPassword)
                let encrypted = try PasswordCrypto.encrypt(plaintext, password: newPassword)
                out.append(["id": id, "cipher": encrypted.cipher, "salt": encrypted.salt])
                done += 1
                progress?(["progress": done, "total": total])
            }
            result[group] = out
        }
        return result
    }
}
