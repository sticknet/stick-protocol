//
//  DatabaseSetup.swift
//
//  Sample for integrators: how to open the Stick protocol key database. Copy into your app target.
//
//  Setup, beside the Podfile in the README:
//  - Entitlements: the app group `group.<bundle id>`, and the same app group as a Keychain access group. The key
//    database lives in the app group's container and its key in the Keychain under that access group, so an app
//    extension of yours can open the same database.
//  - Open the database once at launch, through this type, and pass `multiProcess: true` in every process that opens
//    it (the app and its extensions). Never open it with a plain `YapDatabase(path:)`: SQLCipher refuses the
//    encrypted file. An extension that must not create or migrate the database (a notification service extension
//    decrypting a push) opens it with `StickProtocolDatabase.openExisting(appGroup:keychainService:multiProcess:)`,
//    which throws `migrationPending` or `databaseMissing` instead of doing that work itself.
//  - Then `SP(service: bundleId, accessGroup: "group." + bundleId, db: database)`.
//  - An app whose own Swift opens the database with YapDatabase's cipher options needs `-Xcc -DSQLITE_HAS_CODEC` on
//    that target; the pod passes it to the library itself.
//
//  The database is encrypted at rest with a key kept in the Keychain (see StickProtocolDatabase). An install that
//  still has the pre-1.3.0 plaintext file gets it encrypted in place on the first open. If the key is gone while the
//  file is encrypted, the file is unreadable for good; `openOrReset` deletes it and your app must send the user to
//  login, which restores their keys from the server backup. Methods that take server or peer input report failure
//  instead of terminating the app: `pbDecrypt` throws, `reInitialize` returns false for a bundle that does not
//  decrypt (treat it as a failed login), `reEncryptKeys(bundle:currentPassword:newPassword:progressEvent:)` covers
//  the keys the user's other devices created. The password is kept in a synchronisable Keychain item readable while
//  the device is unlocked; read it only from foreground flows.
//

import Foundation
// The library as a built module (the pod's Swift module is StickProtocol; it was StickProtocolLib from 1.3.1 to 1.3.3);
// neither import is needed when the library's sources are copied into the app target.
#if canImport(StickProtocolLib)
import StickProtocolLib
#elseif canImport(StickProtocol)
import StickProtocol
#endif
import YapDatabase

enum DatabaseSetup {
    /// Opens the database for `bundleId`'s app group, `group.<bundleId>`. `didReset` tells you to force a login.
    static func setupDatabase(bundleId: String) throws -> (database: YapDatabase, didReset: Bool) {
        return try StickProtocolDatabase.openOrReset(appGroup: "group." + bundleId, keychainService: bundleId + ".database",
                                                     multiProcess: true)
    }

    static func deleteDatabase(bundleId: String) {
        _ = try? StickProtocolDatabase.deleteDatabase(appGroup: "group." + bundleId)
    }
}
