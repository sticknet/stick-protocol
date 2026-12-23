import SQLCipher
import XCTest
import YapDatabase

final class InMemoryKeyStore: StickProtocolDatabaseKeyStore {
    var keyHex: String?
    var saveCount = 0
    func loadKeyHex() throws -> String? { keyHex }
    func saveKeyHex(_ hex: String) throws { keyHex = hex; saveCount += 1 }
}

final class StickProtocolDatabaseTests: XCTestCase {
    var url: URL!

    override func setUpWithError() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("spdb-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        url = dir.appendingPathComponent(StickProtocolDatabase.fileName)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
    }

    /// What every install before 1.3.0 has on disk: a plain SQLite file written by YapDatabase without options,
    /// opened the way the old sample did (with the `file://` prefix, which SQLCipher resolves as a URI).
    private func writeLegacyPlaintextDatabase(objects: [String: String]) {
        withDatabase {
            let legacy = YapDatabase(path: "file://" + url.path)!
            legacy.newConnection().readWrite { transaction in
                for (key, value) in objects {
                    transaction.setObject(value, forKey: key, inCollection: "SPIdentityKey")
                }
            }
            return legacy
        }
    }

    /// YapDatabase allows one instance per file and deregisters the path in dealloc, which can lag the end of the
    /// scope. Runs `body`, then waits until its instance is gone before the caller opens the file again.
    private func withDatabase(_ body: () throws -> YapDatabase) rethrows {
        weak var instance: YapDatabase?
        try autoreleasepool { instance = try body() }
        let deadline = Date().addingTimeInterval(5)
        while instance != nil && Date() < deadline {
            RunLoop.current.run(until: Date().addingTimeInterval(0.01))
        }
        XCTAssertNil(instance, "the YapDatabase instance should have been released")
    }

    /// Opens the file with raw SQLCipher and reads the schema: true when `keyHex` (or no key) unlocks it.
    private func rawOpenSucceeds(keyHex: String?) -> Bool {
        var handle: OpaquePointer?
        guard sqlite3_open_v2(url.path, &handle, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let db = handle else { return false }
        defer { sqlite3_close(db) }
        if let keyHex = keyHex {
            let spec = StickProtocolDatabase.rawKeySpec(keyHex)
            let status = spec.withUnsafeBytes { sqlite3_key(db, $0.baseAddress, Int32(spec.count)) }
            guard status == SQLITE_OK else { return false }
        }
        return sqlite3_exec(db, "SELECT count(*) FROM sqlite_master;", nil, nil, nil) == SQLITE_OK
    }

    private func read(_ database: YapDatabase, key: String) -> String? {
        var value: String?
        database.newConnection().read { transaction in
            value = transaction.object(forKey: key, inCollection: "SPIdentityKey") as? String
        }
        return value
    }

    func testLegacyPlaintextFileIsEncryptedInPlaceAndDataSurvives() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1", "ik2": "private-key-2"])
        XCTAssertTrue(StickProtocolDatabase.isPlaintextSQLite(at: url), "fixture must start out as plain SQLite")

        let store = InMemoryKeyStore()
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: store)
            XCTAssertEqual(read(database, key: "ik1"), "private-key-1")
            XCTAssertEqual(read(database, key: "ik2"), "private-key-2")
            return database
        }
        XCTAssertFalse(StickProtocolDatabase.isPlaintextSQLite(at: url), "file header must no longer be SQLite's")
        XCTAssertEqual(store.saveCount, 1)
        XCTAssertEqual(store.keyHex?.count, 64)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path + ".encrypting"))
        XCTAssertTrue(StickProtocolDatabase.isExcludedFromBackup(at: url))
        XCTAssertTrue(rawOpenSucceeds(keyHex: store.keyHex), "the stored key must unlock the file")
        XCTAssertFalse(rawOpenSucceeds(keyHex: nil), "the file must not open without a key")
    }

    func testReopenWithSameKeyAndNewWritesPersist() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1"])
        let store = InMemoryKeyStore()
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: store)
            database.newConnection().readWrite { $0.setObject("after", forKey: "ik3", inCollection: "SPIdentityKey") }
            return database
        }
        try withDatabase {
            let reopened = try StickProtocolDatabase.open(at: url, keyStore: store)
            XCTAssertEqual(read(reopened, key: "ik1"), "private-key-1")
            XCTAssertEqual(read(reopened, key: "ik3"), "after")
            return reopened
        }
        XCTAssertEqual(store.saveCount, 1, "the key is generated once")
    }

    func testWrongKeyCannotOpen() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1"])
        let store = InMemoryKeyStore()
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: store) }
        XCTAssertTrue(rawOpenSucceeds(keyHex: store.keyHex))
        XCTAssertFalse(rawOpenSucceeds(keyHex: String(repeating: "ab", count: 32)), "a different key must not open the file")
        XCTAssertFalse(rawOpenSucceeds(keyHex: nil), "the file must not open without a key either")
        XCTAssertThrowsError(try StickProtocolDatabase.open(at: url, keyStore: InMemoryKeyStore())) { error in
            XCTAssertEqual(error as? StickProtocolDatabaseError, .keyMissingForEncryptedDatabase)
        }
    }

    func testEncryptedFileWithoutKeyIsRefusedNotDestroyed() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1"])
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: InMemoryKeyStore()) }
        let sizeBefore = try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int

        XCTAssertThrowsError(try StickProtocolDatabase.open(at: url, keyStore: InMemoryKeyStore())) { error in
            XCTAssertEqual(error as? StickProtocolDatabaseError, .keyMissingForEncryptedDatabase)
        }
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int, sizeBefore)
    }

    func testFreshDatabaseIsCreatedEncrypted() throws {
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        let store = InMemoryKeyStore()
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: store)
            database.newConnection().readWrite { $0.setObject("v", forKey: "k", inCollection: "SPIdentityKey") }
            return database
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
        XCTAssertFalse(StickProtocolDatabase.isPlaintextSQLite(at: url))
        XCTAssertTrue(rawOpenSucceeds(keyHex: store.keyHex))
        XCTAssertFalse(rawOpenSucceeds(keyHex: nil))
    }

    func testRawKeySpecFormat() {
        let hex = String(repeating: "0f", count: 32)
        XCTAssertEqual(String(data: StickProtocolDatabase.rawKeySpec(hex), encoding: .utf8), "x'\(hex)'")
        XCTAssertEqual(StickProtocolDatabase.generateKeyHex().count, 64)
        XCTAssertNotEqual(StickProtocolDatabase.generateKeyHex(), StickProtocolDatabase.generateKeyHex())
    }

    func testDeleteRemovesSidecars() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "v"])
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: InMemoryKeyStore()) }
        XCTAssertTrue(StickProtocolDatabase.deleteDatabase(at: url))
        for suffix in StickProtocolDatabase.sidecarSuffixes {
            XCTAssertFalse(FileManager.default.fileExists(atPath: url.path + suffix), suffix)
        }
        XCTAssertFalse(StickProtocolDatabase.deleteDatabase(at: url))
    }
}
