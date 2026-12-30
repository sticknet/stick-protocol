import SQLCipher
import XCTest
import YapDatabase

final class InMemoryKeyStore: StickProtocolDatabaseKeyStore {
    var keySpecHex: String?
    var saveCount = 0
    func loadKeySpecHex() throws -> String? { keySpecHex }
    func saveKeySpecHex(_ hex: String) throws { keySpecHex = hex; saveCount += 1 }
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

    // MARK: - Helpers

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

    /// Opens the file with raw SQLCipher the way the library does (key spec, plaintext header) and reads the
    /// schema: true when `keySpecHex` (or no key) unlocks it.
    private func rawOpenSucceeds(keySpecHex: String?) -> Bool {
        var handle: OpaquePointer?
        guard sqlite3_open_v2(url.path, &handle, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let db = handle else { return false }
        defer { sqlite3_close(db) }
        if let keySpecHex = keySpecHex {
            let spec = StickProtocolDatabase.rawKeySpec(keySpecHex)
            guard spec.withUnsafeBytes({ sqlite3_key(db, $0.baseAddress, Int32(spec.count)) }) == SQLITE_OK else { return false }
            guard sqlite3_exec(db, "PRAGMA cipher_plaintext_header_size = 32;", nil, nil, nil) == SQLITE_OK else { return false }
        }
        return sqlite3_exec(db, "SELECT count(*) FROM sqlite_master;", nil, nil, nil) == SQLITE_OK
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

    private func read(_ database: YapDatabase, key: String) -> String? {
        var value: String?
        database.newConnection().read { transaction in
            value = transaction.object(forKey: key, inCollection: "SPIdentityKey") as? String
        }
        return value
    }

    private func header(of file: URL) -> Data {
        let handle = try! FileHandle(forReadingFrom: file)
        defer { handle.closeFile() }
        return handle.readData(ofLength: 16)
    }

    private func directoryListing() -> Set<String> {
        return Set((try? FileManager.default.contentsOfDirectory(atPath: url.deletingLastPathComponent().path)) ?? [])
    }

    // MARK: - Where the database lives

    func testWithoutAnAppGroupTheDatabaseIsInApplicationSupport() throws {
        let location = try XCTUnwrap(StickProtocolDatabase.databaseURL(appGroup: nil))
        let support = try XCTUnwrap(FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first)
        XCTAssertEqual(location, support.appendingPathComponent(StickProtocolDatabase.ownDirectoryName, isDirectory: true)
                                        .appendingPathComponent(StickProtocolDatabase.fileName))
        var isDirectory: ObjCBool = false
        XCTAssertTrue(FileManager.default.fileExists(atPath: location.deletingLastPathComponent().path, isDirectory: &isDirectory))
        XCTAssertTrue(isDirectory.boolValue, "the directory is created so that the first open can create the file")
        // Nothing is there yet, and saying so is not an error.
        XCTAssertFalse(try StickProtocolDatabase.deleteDatabase(appGroup: nil))
        // With an app group the path is the group's container, as it has always been. (The simulator answers a
        // container for any identifier; a device answers nil for one the app is not entitled to.)
        let grouped = try XCTUnwrap(StickProtocolDatabase.databaseURL(appGroup: "group.stick.protocol.tests"))
        XCTAssertEqual(grouped.lastPathComponent, StickProtocolDatabase.fileName)
        XCTAssertNotEqual(grouped, location)
    }

    func testADatabaseFromBeforeTheAppGroupIsAdoptedIntoIt() throws {
        // `url` stands for the app's own directory; the group's container is another directory.
        let groupDir = FileManager.default.temporaryDirectory.appendingPathComponent("spdb-group-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: groupDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: groupDir) }
        let group = groupDir.appendingPathComponent(StickProtocolDatabase.fileName)
        let ownStore = InMemoryKeyStore(), groupStore = InMemoryKeyStore()
        // Nothing to adopt while the app has no database.
        XCTAssertFalse(try StickProtocolDatabase.adoptDatabase(from: url, to: group, ownKeyStore: ownStore, keyStore: groupStore))
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: ownStore)
            database.newConnection().readWrite { $0.setObject("kept", forKey: "k", inCollection: "SPIdentityKey") }
            return database
        }
        XCTAssertTrue(try StickProtocolDatabase.adoptDatabase(from: url, to: group, ownKeyStore: ownStore, keyStore: groupStore))
        XCTAssertEqual(groupStore.keySpecHex, ownStore.keySpecHex, "the key follows the database into the group's access group")
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path), "moved, not copied")
        XCTAssertTrue(FileManager.default.fileExists(atPath: group.path))
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: group, keyStore: groupStore)
            XCTAssertEqual(read(database, key: "k"), "kept")
            return database
        }
        // Once the group has a database, a database in the app's own directory is left alone.
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: InMemoryKeyStore()) }
        XCTAssertFalse(try StickProtocolDatabase.adoptDatabase(from: url, to: group, ownKeyStore: ownStore, keyStore: groupStore))
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path))
        // A key already in the group's store is not replaced.
        let other = InMemoryKeyStore(); other.keySpecHex = groupStore.keySpecHex
        let fresh = InMemoryKeyStore(); fresh.keySpecHex = StickProtocolDatabase.generateKeySpecHex()
        try? FileManager.default.removeItem(at: group)
        XCTAssertTrue(try StickProtocolDatabase.adoptDatabase(from: url, to: group, ownKeyStore: fresh, keyStore: other))
        XCTAssertEqual(other.keySpecHex, groupStore.keySpecHex)
    }

    // MARK: - Migration

    func testLegacyPlaintextFileIsEncryptedInPlaceAndDataSurvives() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1", "ik2": "private-key-2"])
        XCTAssertEqual(try StickProtocolDatabase.classify(at: url), .plaintext, "fixture must start out as plain SQLite")

        let store = InMemoryKeyStore()
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: store)
            XCTAssertEqual(read(database, key: "ik1"), "private-key-1")
            XCTAssertEqual(read(database, key: "ik2"), "private-key-2")
            return database
        }
        XCTAssertEqual(try StickProtocolDatabase.classify(at: url), .encrypted)
        // The SQLite header stays in plaintext so iOS recognises the file as a database; the pages are encrypted.
        XCTAssertEqual(header(of: url), StickProtocolDatabase.sqliteHeader)
        XCTAssertEqual(store.saveCount, 1)
        XCTAssertEqual(store.keySpecHex?.count, 96)
        XCTAssertFalse(FileManager.default.fileExists(atPath: StickProtocolDatabase.migrationTempURL(for: url).path))
        XCTAssertTrue(StickProtocolDatabase.isExcludedFromBackup(at: url))
        for suffix in ["-wal", "-shm"] where FileManager.default.fileExists(atPath: url.path + suffix) {
            XCTAssertTrue(StickProtocolDatabase.isExcludedFromBackup(at: URL(fileURLWithPath: url.path + suffix)), suffix)
        }
        XCTAssertTrue(rawOpenSucceeds(keySpecHex: store.keySpecHex), "the stored key spec must unlock the file")
        XCTAssertFalse(rawOpenSucceeds(keySpecHex: nil), "the file must not open without a key")
    }

    func testOpenExistingRefusesToMigrateAndLeavesThePlaintextFileAlone() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1"])
        let store = InMemoryKeyStore()
        XCTAssertThrowsError(try StickProtocolDatabase.openExisting(at: url, keyStore: store)) { error in
            XCTAssertEqual(error as? StickProtocolDatabaseError, .migrationPending)
        }
        XCTAssertEqual(try StickProtocolDatabase.classify(at: url), .plaintext, "nothing was changed")
        XCTAssertNil(store.keySpecHex, "no key was created either")
        // Once the app has migrated, the same call opens the encrypted file.
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: store) }
        try withDatabase { try StickProtocolDatabase.openExisting(at: url, keyStore: store) }
        XCTAssertEqual(try StickProtocolDatabase.classify(at: url), .encrypted)
    }

    func testOpenExistingDoesNotCreateADatabaseOrAKey() throws {
        let store = InMemoryKeyStore()
        XCTAssertThrowsError(try StickProtocolDatabase.openExisting(at: url, keyStore: store)) { error in
            XCTAssertEqual(error as? StickProtocolDatabaseError, .databaseMissing)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        XCTAssertNil(store.keySpecHex)
        // The lock file that serialises opens across processes is the one thing the call leaves behind.
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: url.deletingLastPathComponent().path)
        XCTAssertEqual(leftovers, [url.lastPathComponent + ".lock"])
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
        XCTAssertEqual(store.saveCount, 1, "the key spec is generated once")
    }

    func testFreshDatabaseIsCreatedEncrypted() throws {
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        let store = InMemoryKeyStore()
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: store)
            database.newConnection().readWrite { $0.setObject("v", forKey: "k", inCollection: "SPIdentityKey") }
            return database
        }
        XCTAssertEqual(try StickProtocolDatabase.classify(at: url), .encrypted)
        XCTAssertEqual(header(of: url), StickProtocolDatabase.sqliteHeader)
        XCTAssertTrue(rawOpenSucceeds(keySpecHex: store.keySpecHex))
        XCTAssertFalse(rawOpenSucceeds(keySpecHex: nil))
    }

    // MARK: - Keys

    func testWrongKeyCannotOpenAndMissingKeyIsRefusedNotDestroyed() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1"])
        let store = InMemoryKeyStore()
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: store) }
        let sizeBefore = try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int

        XCTAssertTrue(rawOpenSucceeds(keySpecHex: store.keySpecHex))
        XCTAssertFalse(rawOpenSucceeds(keySpecHex: String(repeating: "ab", count: 48)), "a different key spec must not open the file")
        XCTAssertFalse(rawOpenSucceeds(keySpecHex: nil))

        XCTAssertThrowsError(try StickProtocolDatabase.open(at: url, keyStore: InMemoryKeyStore())) { error in
            XCTAssertEqual(error as? StickProtocolDatabaseError, .keyMissingForEncryptedDatabase)
        }
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int, sizeBefore)
    }

    func testWrongStoredKeyFailsWithoutReplacingTheFile() throws {
        // YapDatabase's default on an unreadable file is to rename it aside and create an empty one; the opener
        // must refuse instead, leaving the user's keys where they are.
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1"])
        let store = InMemoryKeyStore()
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: store) }
        let goodKey = store.keySpecHex!
        let before = directoryListing()
        let sizeBefore = try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int

        store.keySpecHex = String(repeating: "cd", count: 48)
        XCTAssertThrowsError(try StickProtocolDatabase.open(at: url, keyStore: store)) { error in
            XCTAssertEqual(error as? StickProtocolDatabaseError, .openFailed)
        }
        XCTAssertEqual(directoryListing(), before, "no file may be renamed, created or removed")
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int, sizeBefore)

        store.keySpecHex = goodKey
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: store)
            XCTAssertEqual(read(database, key: "ik1"), "private-key-1")
            return database
        }
    }

    func testMalformedStoredKeyIsRefused() {
        for bad in ["not-a-key", String(repeating: "0f", count: 32)] {   // the second is the 64-hex pre-release shape
            let store = InMemoryKeyStore()
            store.keySpecHex = bad
            XCTAssertThrowsError(try StickProtocolDatabase.open(at: url, keyStore: store)) { error in
                if case .keychain = error as? StickProtocolDatabaseError {} else { XCTFail("\(error)") }
            }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
    }

    func testKeySpecHelpers() {
        let hex = StickProtocolDatabase.generateKeySpecHex()
        XCTAssertEqual(hex.count, 96)
        XCTAssertTrue(StickProtocolDatabase.isValidKeySpecHex(hex))
        XCTAssertNotEqual(hex, StickProtocolDatabase.generateKeySpecHex())
        XCTAssertEqual(StickProtocolDatabase.data(fromHex: hex).count, 48)
        XCTAssertEqual(StickProtocolDatabase.data(fromHex: "00ff10"), Data([0x00, 0xff, 0x10]))
        XCTAssertEqual(String(data: StickProtocolDatabase.rawKeySpec(hex), encoding: .utf8), "x'\(hex)'")
    }

    // MARK: - Unreadable files and crash recovery

    func testFileThatCannotBeOpenedIsUnreadableNotReset() throws {
        // Something sits at the database path that SQLite cannot open at all (here a directory, standing in for a
        // file locked or damaged at the filesystem level). This must not be read as "encrypted with no key".
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        let store = InMemoryKeyStore()
        XCTAssertThrowsError(try StickProtocolDatabase.open(at: url, keyStore: store)) { error in
            if case .unreadable = error as? StickProtocolDatabaseError {} else { XCTFail("\(error)") }
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.path), "nothing is deleted")
        XCTAssertNil(store.keySpecHex, "no key is created for a file that could not be classified")
    }

    func testStrandedEncryptedCopyIsMovedIntoPlace() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1"])
        let store = InMemoryKeyStore()
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: store) }
        let temp = StickProtocolDatabase.migrationTempURL(for: url)
        try FileManager.default.moveItem(at: url, to: temp)
        for suffix in ["-wal", "-shm"] { try? FileManager.default.removeItem(atPath: url.path + suffix) }

        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: store)
            XCTAssertEqual(read(database, key: "ik1"), "private-key-1")
            return database
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: temp.path))
    }

    func testPartialCopyNextToPlaintextIsDiscardedAndMigrationRedone() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "private-key-1"])
        let temp = StickProtocolDatabase.migrationTempURL(for: url)
        try Data("garbage".utf8).write(to: temp)
        let store = InMemoryKeyStore()
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: store)
            XCTAssertEqual(read(database, key: "ik1"), "private-key-1")
            return database
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: temp.path))
        XCTAssertEqual(try StickProtocolDatabase.classify(at: url), .encrypted)
    }

    // MARK: - Deletion

    func testDeleteRemovesSidecarsAndStagedCopy() throws {
        writeLegacyPlaintextDatabase(objects: ["ik1": "v"])
        try withDatabase { try StickProtocolDatabase.open(at: url, keyStore: InMemoryKeyStore()) }
        let temp = StickProtocolDatabase.migrationTempURL(for: url)
        try Data("stale".utf8).write(to: temp)

        XCTAssertTrue(try StickProtocolDatabase.deleteDatabase(at: url))
        for path in StickProtocolDatabase.allFiles(for: url) {
            XCTAssertFalse(FileManager.default.fileExists(atPath: path), path)
        }
        XCTAssertFalse(try StickProtocolDatabase.deleteDatabase(at: url))
        // After a delete, a fresh open must not resurrect anything from a staged copy.
        try withDatabase {
            let database = try StickProtocolDatabase.open(at: url, keyStore: InMemoryKeyStore())
            XCTAssertNil(read(database, key: "ik1"))
            return database
        }
    }
}
