# iOS installation guide

The library is consumed as the `StickProtocol` CocoaPod, built from this repository at a tag (since 1.3.3; this is
how Sticknet's own app takes it). It needs iOS 15 or later, CocoaPods with static frameworks, an app group, and
the key database opened once at launch through the library.

## 1. Podfile

`ios/StickProtocol/StickProtocol.podspec` is not at the repository root, which a `:git` reference would need, so
name the file itself; its `source` points the pod at the same tag. The podspec depends on `YapDatabase/SQLCipher`,
and the second line makes that resolve to the signal-release fork the library is built against.

```ruby
use_frameworks! :linkage => :static

pod 'StickProtocol', :podspec => 'https://raw.githubusercontent.com/sticknet/stick-protocol/ios-1.3.5/ios/StickProtocol/StickProtocol.podspec'
pod 'YapDatabase/SQLCipher', :git => 'https://github.com/signalapp/YapDatabase.git', branch: 'signal-release', :modular_headers => true
```

Run `pod install`. Everything else the library needs (libsignal, SQLCipher, Argon2, CryptoSwift, Mantle,
SimpleKeychain, CocoaLumberjack) comes with the pod. The Swift module is `StickProtocol`:

```swift
import StickProtocol
```

(From 1.3.1 to 1.3.3 the pod and module were `StickProtocolLib`; give your own bridging module another name instead,
as Sticknet's `ExpoStickProtocol` does.) The podspec passes
the `SQLITE_HAS_CODEC` define to Swift so the key database's cipher options compile; an app whose own Swift opens the
database with YapDatabase's cipher options needs the same flag (`-Xcc -DSQLITE_HAS_CODEC`) on that target.

## 2. Entitlements

Your app needs the app group `group.<bundle id>`, and the same app group as a Keychain access group. The key
database lives in the app group's container, its key in the Keychain under that access group, so an app extension
of yours can open the same database.

## 3. The key database, once at launch

`StickProtocolDatabase` opens the key database encrypted at rest: a random 256-bit key is kept in the Keychain
(`afterFirstUnlockThisDeviceOnly`, not synchronisable), a database left in plain SQLite by a version before 1.3.0 is
encrypted in place on the first open, and the database files are excluded from backups.

```swift
let bundleId = Bundle.main.bundleIdentifier!
let opened = try StickProtocolDatabase.openOrReset(appGroup: "group." + bundleId,
                                                   keychainService: bundleId + ".database",
                                                   multiProcess: true)
if opened.didReset {
    // The file was encrypted but its key was gone (a device migration or a keychain reset): the old file has been
    // deleted. Send the user to login, which restores their keys from the server backup.
}
let stickProtocol = SP(service: bundleId, accessGroup: "group." + bundleId, db: opened.database)
```

`ios/StickProtocol/DatabaseSetup/DatabaseSetup.swift` is the same call as a small sample. From Objective-C the call
is `[StickProtocolDatabase openWithAppGroup:keychainService:multiProcess:error:]`.

Never open the database with a plain `YapDatabase(path:)` again: SQLCipher refuses the encrypted file. Pass
`multiProcess: true` in every process that opens the database (the app and its extensions), so YapDatabase
invalidates its caches across processes. An extension that must not create or migrate the database (a notification
service extension decrypting a push) opens it with `StickProtocolDatabase.openExisting(appGroup:keychainService:multiProcess:)`,
which throws `migrationPending` or `databaseMissing` instead of doing that work itself.

## Calling the library

Methods that take server or peer input report failure instead of terminating the app:

- `pbDecrypt` throws `SPError` for a ciphertext that is not in the stored shape or does not decrypt. Call it with
  `try`.
- `reInitialize` returns `false` when the bundle is malformed or a key does not decrypt with the password; treat
  that as a failed login. `initPairwiseSession` and `reinitMyStickySession` return `Bool`, and `decryptPreKeys` the
  number of prekeys stored. All are `@discardableResult`.
- `reEncryptKeys(bundle:currentPassword:newPassword:progressEvent:)` re-encrypts the key bundle the server returns
  for the current password. Use it for a password change, so keys created on the user's other devices are covered.

The password is kept in a synchronisable Keychain item readable while the device is unlocked (`whenUnlocked`). Read
it only from foreground flows.

The sources can also be added to an Xcode project directly (`ios/StickProtocol/StickProtocol`); the Podfile entries
apart from the first line, the entitlements and the database setup are the same. The pod is the supported route.

Now your app should compile and run, and you can follow the
<a href="https://www.sticknet.org/stick-protocol/usage-documentation">usage documentation</a>.
