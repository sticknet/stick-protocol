//
//  DatabaseSetup.swift
//
//  Sample for integrators: how to open the Stick protocol key database. Copy into your app target.
//
//  The database is encrypted at rest with a key kept in the Keychain (see StickProtocolDatabase). An install that
//  still has the pre-1.3.0 plaintext file gets it encrypted in place on the first open. If the key is gone while the
//  file is encrypted, the file is unreadable for good; `openOrReset` deletes it and your app must send the user to
//  login, which restores their keys from the server backup.
//

import Foundation
#if canImport(StickProtocol)
import StickProtocol   // the library as a built module; not needed when its sources are copied into the app target
#endif
import YapDatabase

enum DatabaseSetup {
    /// Opens the database for `bundleId`'s app group, `group.<bundleId>`. `didReset` tells you to force a login.
    static func setupDatabase(bundleId: String) throws -> (database: YapDatabase, didReset: Bool) {
        return try StickProtocolDatabase.openOrReset(appGroup: "group." + bundleId, keychainService: bundleId + ".database")
    }

    static func deleteDatabase(bundleId: String) {
        _ = try? StickProtocolDatabase.deleteDatabase(appGroup: "group." + bundleId)
    }
}
