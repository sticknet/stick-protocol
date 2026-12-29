//
//  DatabaseSetup.swift
//
//  Sample for integrators: how to open the Stick protocol key database. Copy into your app target.
//
//  Setup, beside the Podfile in the README:
//  - Open the database once at launch, through this type, and never with a plain `YapDatabase(path:)`: SQLCipher
//    refuses the encrypted file. Then `SP(service: bundleId, accessGroup: appGroup, db: database)`.
//  - An app group is optional (since 1.3.6). Without one the database lives in the app's Application Support
//    directory and its key in the app's own Keychain. Pass one (any identifier; Sticknet uses `group.<bundle id>`),
//    declared as an app group and as a Keychain access group in the entitlements, only when an app extension of
//    yours must open the same database: the database then lives in the group's container and its key under that
//    access group. Then pass `multiProcess: true` in every process that opens it (the app and its extensions). An
//    extension that must not create or migrate the database (a notification service extension decrypting a push)
//    opens it with `StickProtocolDatabase.openExisting(appGroup:keychainService:multiProcess:)`, which throws
//    `migrationPending` or `databaseMissing` instead of doing that work itself. An app that starts without a group and
//    adds one later keeps its data: the first open with the group moves the database, its key and the password
//    into the group's container and access group, and the user stays logged in.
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
    /// Opens the database: in the app group's container when `appGroup` is given (an app with extensions that share
    /// it), in the app's own Application Support directory when it is nil. `didReset` tells you to force a login.
    static func setupDatabase(bundleId: String, appGroup: String?) throws -> (database: YapDatabase, didReset: Bool) {
        return try StickProtocolDatabase.openOrReset(appGroup: appGroup, keychainService: bundleId + ".database",
                                                     multiProcess: appGroup != nil)
    }

    static func deleteDatabase(appGroup: String?) {
        _ = try? StickProtocolDatabase.deleteDatabase(appGroup: appGroup)
    }
}
