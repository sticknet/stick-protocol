//
//  StickProtocolDatabase.swift
//  StickProtocol
//
//  Opens the Stick protocol key database encrypted at rest.
//
//  The database holds the user's keys, sessions and sender keys. Before 1.3.0 integrators opened it with a plain
//  `YapDatabase(path:)`; this type keeps a random 256-bit key in the Keychain, encrypts an existing database in
//  place on first open, opens YapDatabase with the key, and excludes the database files from backups.
//

import Foundation
import Security
import SQLCipher
import SimpleKeychain
import YapDatabase

public enum StickProtocolDatabaseError: Error, Equatable {
    /// The file is encrypted but no key is available, because the Keychain item is gone (keychain reset, device
    /// migration). Nothing can read the file any more; the integrator deletes it and the user logs in again, which
    /// restores the keys from the server backup. `openOrReset` does exactly that.
    case keyMissingForEncryptedDatabase
    /// The Keychain refused to read or write the key. Configuration problem (access group, entitlements).
    case keychain(String)
    /// The in-place encryption of a plaintext database failed. The plaintext file is left untouched, so the next
    /// launch retries.
    case migrationFailed(String)
    /// SQLCipher refused to open the file with the stored key.
    case openFailed
    /// No container exists for the given app group.
    case noContainer(String)
}

/// Where the database key lives. Production uses the Keychain; tests inject a store.
public protocol StickProtocolDatabaseKeyStore {
    func loadKeyHex() throws -> String?
    func saveKeyHex(_ hex: String) throws
}

/// The key as a Keychain item: `afterFirstUnlockThisDeviceOnly` so a background launch can open the database but a
/// backup or a device migration cannot carry the key along, not synchronisable, and in the app-group access group
/// so an extension of the same app can open the database too.
public final class KeychainDatabaseKeyStore: StickProtocolDatabaseKeyStore {
    static let itemKey = "stick-protocol-database-key"
    private let keychain: SimpleKeychain

    public init(service: String, accessGroup: String?) {
        keychain = SimpleKeychain(service: service, accessGroup: accessGroup,
                                  accessibility: .afterFirstUnlockThisDeviceOnly, synchronizable: false)
    }

    public func loadKeyHex() throws -> String? {
        do {
            guard try keychain.hasItem(forKey: KeychainDatabaseKeyStore.itemKey) else { return nil }
            return try keychain.string(forKey: KeychainDatabaseKeyStore.itemKey)
        } catch {
            throw StickProtocolDatabaseError.keychain("\(error)")
        }
    }

    public func saveKeyHex(_ hex: String) throws {
        do {
            try keychain.set(hex, forKey: KeychainDatabaseKeyStore.itemKey)
        } catch {
            throw StickProtocolDatabaseError.keychain("\(error)")
        }
    }
}

@objc public final class StickProtocolDatabase: NSObject {
    public static let fileName = "database.sqlite"
    static let sqliteHeader = Data("SQLite format 3\0".utf8)
    static let sidecarSuffixes = ["", "-wal", "-shm"]

    /// `<app group container>/database.sqlite`, the path integrators have always used.
    @objc public static func databaseURL(appGroup: String) -> URL? {
        guard let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) else {
            return nil
        }
        return container.appendingPathComponent(fileName)
    }

    /// Opens (creating or migrating as needed) the database of the app group, keyed from the Keychain.
    @objc public static func open(appGroup: String, keychainService: String) throws -> YapDatabase {
        guard let url = databaseURL(appGroup: appGroup) else {
            throw StickProtocolDatabaseError.noContainer(appGroup)
        }
        return try open(at: url, keyStore: KeychainDatabaseKeyStore(service: keychainService, accessGroup: appGroup))
    }

    /// Like `open`, but when the file is encrypted and its key is gone, deletes the file and starts a fresh one.
    /// Returns whether that happened, so the integrator can send the user to login (the keys come back from the
    /// server backup). Every other failure is thrown unchanged: a failed migration leaves the plaintext file intact
    /// for a retry, and a configuration error should not destroy data.
    public static func openOrReset(appGroup: String, keychainService: String) throws -> (database: YapDatabase, didReset: Bool) {
        do {
            return (try open(appGroup: appGroup, keychainService: keychainService), false)
        } catch StickProtocolDatabaseError.keyMissingForEncryptedDatabase {
            _ = deleteDatabase(appGroup: appGroup)
            return (try open(appGroup: appGroup, keychainService: keychainService), true)
        }
    }

    /// Removes the database and its WAL and SHM files. Returns false when nothing was there.
    @objc @discardableResult public static func deleteDatabase(appGroup: String) -> Bool {
        guard let url = databaseURL(appGroup: appGroup) else { return false }
        return deleteDatabase(at: url)
    }

    // MARK: - Testable core

    public static func open(at url: URL, keyStore: StickProtocolDatabaseKeyStore) throws -> YapDatabase {
        let exists = FileManager.default.fileExists(atPath: url.path)
        let plaintext = exists && isPlaintextSQLite(at: url)
        let keyHex: String
        if let stored = try keyStore.loadKeyHex() {
            keyHex = stored
        } else {
            if exists && !plaintext {
                throw StickProtocolDatabaseError.keyMissingForEncryptedDatabase
            }
            keyHex = generateKeyHex()
            try keyStore.saveKeyHex(keyHex)
        }
        if plaintext {
            try encryptInPlace(at: url, keyHex: keyHex)
        }
        let options = YapDatabaseOptions()
        options.cipherKeyBlock = { rawKeySpec(keyHex) }
        guard let database = YapDatabase(path: url.path, options: options) else {
            throw StickProtocolDatabaseError.openFailed
        }
        excludeFromBackup(at: url)
        return database
    }

    @discardableResult static func deleteDatabase(at url: URL) -> Bool {
        var removed = false
        for suffix in sidecarSuffixes {
            let path = url.path + suffix
            if FileManager.default.fileExists(atPath: path) {
                try? FileManager.default.removeItem(atPath: path)
                removed = true
            }
        }
        return removed
    }

    /// A plain SQLite file starts with the magic header; a SQLCipher file starts with random salt.
    static func isPlaintextSQLite(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { handle.closeFile() }
        let head = handle.readData(ofLength: sqliteHeader.count)
        return head == sqliteHeader
    }

    static func generateKeyHex() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed: \(status)")
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// SQLCipher takes a key given as `x'<64 hex>'` as the raw 256-bit key, skipping PBKDF2. That makes opening
    /// fast and removes any dependence on the `kdf_iter` setting between the migration and later opens.
    static func rawKeySpec(_ keyHex: String) -> Data {
        return Data("x'\(keyHex)'".utf8)
    }

    /// Encrypts a plaintext database in place with `sqlcipher_export`: attach an empty encrypted database, copy
    /// everything into it, then swap the files. A failure before the swap leaves the original untouched.
    static func encryptInPlace(at url: URL, keyHex: String) throws {
        let temp = URL(fileURLWithPath: url.path + ".encrypting")
        deleteDatabase(at: temp)
        var handle: OpaquePointer?
        // CREATE is needed for the ATTACH below: an attached database is created with the main connection's flags.
        guard sqlite3_open_v2(url.path, &handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK,
              let db = handle else {
            let message = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "unknown"
            if let db = handle { sqlite3_close(db) }
            throw StickProtocolDatabaseError.migrationFailed("open: \(message)")
        }
        do {
            let escapedPath = temp.path.replacingOccurrences(of: "'", with: "''")
            try exec(db, "ATTACH DATABASE '\(escapedPath)' AS encrypted KEY \"x'\(keyHex)'\";")
            try exec(db, "SELECT sqlcipher_export('encrypted');")
            try exec(db, "DETACH DATABASE encrypted;")
        } catch {
            sqlite3_close(db)
            deleteDatabase(at: temp)
            throw error
        }
        sqlite3_close(db)
        guard FileManager.default.fileExists(atPath: temp.path), !isPlaintextSQLite(at: temp) else {
            deleteDatabase(at: temp)
            throw StickProtocolDatabaseError.migrationFailed("export produced no encrypted file")
        }
        do {
            deleteDatabase(at: url)
            try FileManager.default.moveItem(at: temp, to: url)
        } catch {
            throw StickProtocolDatabaseError.migrationFailed("swap: \(error)")
        }
    }

    private static func exec(_ db: OpaquePointer, _ sql: String) throws {
        var errorMessage: UnsafeMutablePointer<CChar>?
        guard sqlite3_exec(db, sql, nil, nil, &errorMessage) == SQLITE_OK else {
            let message = errorMessage.map { String(cString: $0) } ?? "unknown"
            sqlite3_free(errorMessage)
            throw StickProtocolDatabaseError.migrationFailed("\(sql.prefix(24))…: \(message)")
        }
    }

    /// The database holds key material, so it must not travel in device backups; the files are restored from the
    /// server bundle on a new device anyway. Applied to the WAL and SHM files too, which exist once YapDatabase has
    /// opened the file.
    static func excludeFromBackup(at url: URL) {
        for suffix in sidecarSuffixes {
            var file = URL(fileURLWithPath: url.path + suffix)
            guard FileManager.default.fileExists(atPath: file.path) else { continue }
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? file.setResourceValues(values)
        }
    }

    static func isExcludedFromBackup(at url: URL) -> Bool {
        return (try? url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup) ?? false
    }
}
