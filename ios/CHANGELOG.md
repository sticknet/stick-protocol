# Changelog (iOS library)

## 1.3.6

Released December 2026 (tag `ios-1.3.6`; iOS only). An app group is no longer required.

Changed
- `StickProtocolDatabase.open`, `openExisting`, `openOrReset`, `deleteDatabase` and `databaseURL` take an optional
  `appGroup`; `SP(service:accessGroup:db:)` an optional `accessGroup`, nil by default. Without an app group the
  database lives in `<Application Support>/StickProtocol/database.sqlite` in the app's own container, its key and
  the password in the app's own Keychain, and the library's preferences in the standard `UserDefaults`. With one,
  everything is where it was: the group's container, its access group, its defaults suite, which is what lets an
  app extension open the same database. An app with no extension had no reason to add an app group for the
  library, and the installation guide that said it must is gone; the README's Podfile and the `DatabaseSetup`
  sample are the whole installation.
- An app that ran without an app group and adds one later keeps its account: the first `open` or `openOrReset`
  with the group moves the database and its sidecars from the app's own directory into the group's container,
  copies the database key into the group's access group, and the password and the library's preferences follow
  on their first read. `openExisting` never does this (an extension leaves it to the app). The reverse, dropping
  a group, is not supported.

## 1.3.5

Released December 2026 (tag `ios-1.3.5`; Android 1.3.3). Keys before the chain, with server library 1.4.1 and
handlers 1.4.2 (remediation plan row 12c): without this every account older than the chaining release was judged
`changed` for every contact at its first login on the new app, since every sender key sealed before the release
carries an identity key no chain reaches.

Added
- `trustIdentity(userId:chain:priorIdentityKeys:)`: the keys the server serves beside the chain as the contact's
  keys the chain does not reach (`prior_identity_keys`, server library 1.4.1). A pending key found among them is
  accepted and cleared, as one the chain lists is: incoming material sealed under a key from before the chain,
  unless the user verified the contact, for whom a key only the list vouches for stays `changed`. A
  record no chain has confirmed and the user has not verified, whose root or key in use is among them (pinned
  before chaining existed, or from a message under such a key), is re-pinned to the chain, its start as the root
  and its end as the key in use. A record a chain has confirmed (its key id known) or the user has verified is
  never re-pinned by the list: for it the list is a change like any other, so a server cannot re-root a contact
  by calling its pinned root a key from before the chain. Both on the server's word, the trust the root itself
  gets at first contact; the key a session is built towards is still the chain's end, which the handlers
  enforce. A malformed list refuses the whole call as `invalid`. `trustIdentity(userId:chain:)` is unchanged.
- `IdentityChain.parsePrior`, `IdentityChain.continuesFromPrior` and `IdentityChain.evaluate(..., prior:)`, pure.

## 1.3.4

Released December 2026 (tag `ios-1.3.4`; iOS only, the Android library stays at 1.3.2). The pod and its Swift module
are `StickProtocol` again.

Changed
- The pod is `StickProtocol` (`ios/StickProtocol/StickProtocol.podspec`) and so is its Swift module: `import
  StickProtocol`, as the Xcode project's framework target has always been named. From 1.3.1 to 1.3.3 both were
  `StickProtocolLib`, to leave the name to an integrator's own module; an integrator's bridging module takes another
  name instead (Sticknet's Expo module is `ExpoStickProtocol`). The umbrella header is `StickProtocol.h` in `Main`,
  which now imports every public header; `StickProtocolLib.h` from 1.3.3 is gone.

## 1.3.3

Released December 2026 (tag `ios-1.3.3`; iOS only, the Android library stays at 1.3.2). The pod as a dependency.

Fixed
- `StickProtocolLib.h`, the umbrella header named after the module. Swift's generated interface header for the
  module imports `<StickProtocolLib/StickProtocolLib.h>` because the module's `@objc` API uses the library's own
  Objective-C types, and CocoaPods names the umbrella it generates differently, so an app that depended on the pod
  could not build the module (`'StickProtocolLib/StickProtocolLib.h' file not found`). Sticknet's Expo module is
  the first consumer of the pod; until now it compiled a copy of the sources instead.
- The podspec declares `CocoaLumberjack`, which `SPLogs.h` imports, instead of relying on YapDatabase bringing it.

## 1.3.2

Released December 2026 (tags `1.3.2` for Android, `ios-1.3.2` for iOS). Two additions the app's audit release needs
that missed the 1.3.1 tag.

Added
- `safetyNumber(ownChain, userId, theirRoot)`: the safety number for a candidate root (the start of the chain the
  server serves after an identity change), so the user can compare the new code before accepting it.
- `StickProtocolDatabase.openExisting`: opens the key database without creating or migrating it or its key: a
  plaintext file is not encrypted in place (`migrationPending`) and a missing database is not created
  (`databaseMissing`); only the lock file that serialises opens across processes may appear. For an app extension
  that must leave that work to the app.

## 1.3.1

Released December 2026 (tags `1.3.1` for Android, `ios-1.3.1` for iOS). A password change in one piece (companion review I7; the Vault half of WP4).

Added
- `reEncryptData(cipher, salt, purpose, currentPassword, newPassword)`: re-seals a piece of the integrator's data
  (`encryptData`, or `pbEncrypt` before it) under the new password of a password change in progress, with the same fresh backup salt
  `reEncryptKeys(bundle, currentPassword, newPassword)` re-seals the keys under, so the keys and the data land under
  one salt and Argon2id runs once for the new password.
- `commitPasswordChange(newPassword)`: to be called once the server accepted the change. The new password becomes
  the stored one and the fresh salt the account's; nothing the re-encryption produced is in force before, so a
  refused change leaves the device exactly as it was. `abandonPasswordChange()` drops the prepared target.

Changed
- The pod's Swift module is `StickProtocolLib` instead of `StickProtocol`, so the library can be linked beside an
  integrator's own `StickProtocol` module (Sticknet's Expo module); `import StickProtocolLib`. The podspec passes
  `-Xcc -DSQLITE_HAS_CODEC` to Swift, which the key database's SQLCipher options need.
- `reEncryptKeys(bundle, currentPassword, newPassword)` no longer records the fresh salt as the account's when it
  returns; `commitPasswordChange` does. Keys written between the two (a prekey refill) stay under the password the
  device still holds. `upgradeKeyCiphers` still records the account target it re-seals under, as before.

## 1.3.0

Released 25 December 2026 (tag `1.3.0` for Android, `ios-1.3.0` for iOS, with client handlers 1.4.0; server library
1.4.0 live). Client-side part of the fixes that followed the external security audit (revision 1.2) of the Stick
protocol, in one release: key backup format v2, identity keys by id, the identity key chain with trust on first
use, and the storage and session fixes below. Every wire and storage format this release introduces carries a
marker, and every reader keeps the previous format, so a device on 1.2.x keeps working against the same server.

Identity key chain and trust on first use (audit A1, A7, I4; companion review R1; server/IDENTITY_CHAIN.md).

Added
- `refreshIdentityKey` signs the new identity key with the one it replaces and returns `prevKeyId` and
  `signature` with it (`IdentityChain.sign`, XEdDSA over `stick-ik-rotation|<id>|<public base64>|<timestamp>`),
  so peers that pinned the old key accept the rotation by checking the chain the server serves. XEdDSA
  signing and verification are exposed on `SignalContext` (`sign(_:withPrivateKey:)`,
  `verifySignature(_:of:withPublicKey:)`) over the C library.
- `trustIdentity(userId, chain)` judges a contact's identity key chain (a bundle's `identityKeyChain`, or the
  answer of `fetch-ik-chain`) against what the device trusts and records the outcome: `pinned` on first contact,
  `trusted` when the chain ends at the key in use, or extends it through valid links, or verifies from the pinned
  root to a key id above the one in use (another device rotated from an earlier key), `changed` when it reaches
  neither or points back to a retired key, `invalid` when it is malformed. `acceptIdentity(userId, chain)` makes the
  chain's start the contact's new root after the user accepted a change. `pendingIdentityChanges()` lists the
  contacts whose messages arrived under a key other than the one on record, for the handlers to judge against the
  fetched chain. `trustedIdentity(userId)`, `setIdentityVerified(userId, verified)` and
  `safetyNumber(ownChain, userId)` (60 digits from the two root keys and user ids, the same on both sides and
  unchanged by rotations; the own root is taken from the account's served chain only when it verifies and starts
  at a key the device holds) back a safety-number screen.
- The contact identity record (`ContactIdentity`, stored in the `SPContactIdentity` collection) keeps the root key
  the contact was first met with, a pending key and whether the user verified the safety number beside the key
  last seen; a bare key stored by an earlier release reads as its own root.

Changed
- `StorageManager.saveIdentity` no longer overwrites a contact's key when a message arrives under another one:
  the key is recorded as pending and the record keeps its root and the key in use. Decryption is not refused
  (`isTrustedIdentity` still answers true): the identity mode the server serves decides what the app does with a
  change, and refusing inside libsignal would fail before the chain could be fetched.
- Pairwise ciphertexts may carry a leading type byte (3 prekey message, 2 whisper message; a Signal message starts
  with 0x33, so there is no ambiguity). `decryptTextPairwise` reads it and passes the kind to the cipher; an untyped
  message is read as before. This release reads the type byte and does not yet write it, so a device on the previous
  release can still decrypt what this one sends.

Identity keys by id instead of a process-wide swap (companion review R13, R14; todo T5).

Changed
- `decryptStickKey` and `initStandardGroupSession(…, identityKeyId:)` decrypt with the storage bound to that
  identity key (`StorageManager.boundIdentityKeyId`),
  so nothing global changes and a rotation or another decryption running at the same time is unaffected. The
  active identity key used to be swapped for the duration of the call; `swapIdentityKey` is gone.
- `refreshIdentityKey` prepares the new identity key and the signed prekey it signs without activating them
  and returns both (the signed prekey under `signedPreKey`); the server activates them in one transaction, and
  `commitIdentityKeyRotation()` activates them on the device afterwards. A failed upload leaves the device on its
  current keys, and the next call prepares a fresh pair; before, the new key went active locally first and a
  failed upload left the device one key ahead of the server.

Added
- `remoteIdentityKey(oneTimeId:)` (and `SessionCipher.remoteIdentityKey` underneath): the identity public key the pairwise session with `oneTimeId` was built
  against, which a standard-session sender key upload sends (`identity_key_public`) so a recipient that rotated
  meanwhile opens the key with the right identity key.

Key backup format v2 (server/KEY_BACKUP.md; audit X1 and X2, companion review R3 and R6).
Every private key this library stores on the server is now sealed with AES-256-GCM under one
key encryption key per account (Argon2id over the password and an account backup salt, then
HKDF-SHA256), with the account, key type and key id bound as associated data, instead of one
unauthenticated AES-CBC cipher per key under its own Argon2id run. Both formats are read.

Added
- `KeyBackup`: the format's primitives (derivation, seal, open, format detection, the
  parameter-set choice), pure and checked against the shared test vectors in
  `server/tests/key_backup_vectors.json`.
- `upgradeKeyCiphers(bundle:password:progressEvent:)`: the full set of a login bundle
  re-sealed in v2 under the account's one backup salt, for the server's `upgrade-key-ciphers`
  endpoint; `needsBackupUpgrade()` says when a login returned a v1 row.
- `unlock()`: derives and caches the account's key encryption key from the stored password,
  so the first key operation of a session does not pay for Argon2id. The key lives in memory
  only and is cleared by `resetDatabase()`.
- `encryptData(_:purpose:)` / `decryptData(cipher:salt:purpose:)`: the same
  primitive for other data of the integrator (Vault secrets), bound to the account and a
  purpose; `decryptData` also reads data written with `pbEncrypt`.

Changed
- `reInitialize`, already staged and verified, decrypts every key in its own format and
  records the account's backup salt and parameter set from its v2 rows.
- `initialize`, `generatePreKeys`, `refreshSignedPreKey`, `refreshIdentityKey` and both
  `reEncryptKeys` write v2 (`KeyBundleReencryption.reseal` is the generic bundle pass); a password change uses a fresh backup salt.
- The Argon2id parameter set (64 MiB, 3 passes, 4 lanes, or 32 MiB, 4 passes on a device
  where the first takes longer than 1.5 s) is chosen once per account and then read from the
  account's rows. `pbEncrypt` and `pbDecrypt` (v1) stay for the integrator's data.

Added
- `StickProtocolDatabase`: opens the key database encrypted at rest (SQLCipher) with the
  first 32 bytes, the SQLite header, left in plaintext, which is what keeps iOS from
  terminating a suspended app that holds the file in the shared container (0xdead10cc). A
  random key spec (256-bit key plus 128-bit salt) is kept in the Keychain (`afterFirstUnlockThisDeviceOnly`, not synchronisable, in the
  app-group access group); a database left in plain SQLite by an earlier version is
  encrypted in place on the first open with `sqlcipher_export`; the database files are
  excluded from backups. `openOrReset` deletes an encrypted file whose key is gone and
  reports it, so the integrator can send the user to login. (R19, T2)
- `StickProtocolTests`: the first XCTest target of the library, covering the migration,
  reopen, wrong key, missing key, malformed key, crash recovery, fresh database and deletion.

- `SP.reEncryptKeys(bundle:currentPassword:newPassword:progressEvent:)`: re-encrypts the
  server's full key bundle, so keys created on another device are covered when the password
  changes (WP1.5 client half).
- `StorageManager.saveIdentity` records the identity key each contact presents, by address
  name, in the `SPContactIdentity` collection, and `contactIdentity(forAddressName:)` reads
  it; trust decisions still come later (I4 storage half).
- `allDeviceIds(forAddressName:)` and `deleteAllSessions(forAddressName:)` work against the
  session collection instead of returning constants (I12).
- `StickProtocolDatabaseTests` now also covers the password-based key encryption, the parsing
  of file secrets and sticky keys, the chain-sync rule, bundle re-encryption and the bridged
  value coercions, through `StickProtocolCore.swift`, which the test target compiles directly.

Changed
- No forced unwrap, forced cast or `try!` is left on a path that takes server or peer input.
  `pbDecrypt` throws `SPError` instead of terminating the app on a ciphertext that is not in
  the stored shape or does not decrypt; `reInitialize`, `initPairwiseSession`,
  `reinitMyStickySession` and `swapIdentityKey` return `Bool` and `decryptPreKeys` the count
  stored (all `@discardableResult`); every other method returns nil or an empty collection
  where it used to trap. Concatenated secrets are length-checked before they are sliced (I5,
  I6, I11).
- `recoverPassword` no longer writes a nil password back to the Keychain when neither item
  exists; the Forgot Password flow reaches its missing-password branch (I2).
- One Keychain description for the password item, `whenUnlocked` and synchronisable, used by
  every reader and writer; the previous code used the default `afterFirstUnlock` (I1, R10).
- The sticky-key collection has one name, `StickyKey`, for writes and for the reset; the
  reset used to clear `SPStickyKey`, which never held anything, and left the user's
  distribution messages in place. The reset also clears `SPIdentity` and the new contact
  identity collection, and removes the library's six keys from the app-group defaults instead
  of calling `resetStandardUserDefaults`, which touched neither suite (I8).
- `loadSenderKey` returns nil for a missing record, so libsignal starts an empty one, instead
  of empty data that libsignal happened to accept (I10).
- Sender-key records are keyed by the full sender key name (`groupId::sender::deviceId`);
  the 32-bit `hashCode` key let two sessions collide. A record stored under the old key is
  found by hash on its first use and moved under its name (R11).
- `reinitMyStickySession` never rewinds: when this device already holds the chain at or beyond
  the server's step, the local state is kept, decided before the sticky key is decrypted (R9
  client half).
- `decryptStickKey` restores the identity-key swap in a `defer`, and refuses an identity key
  id that is not stored instead of trapping.
- Logging goes through `spLog`, which prints only in debug builds.
- The podspec builds from the repository at tag `ios-<version>` instead of fetching a zip
  from a file-sharing link, and the Xcode project generates its Info.plist files, which were
  never committed, so the library target builds from a fresh clone (I9).
- Review follow-ups: `reInitialize` decrypts and checks the whole bundle before it writes or
  publishes anything (each private key must be 32 bytes and belong to its public key, exactly one
  identity key and one signed prekey active, no negative timestamps), so a wrong password or a
  malformed bundle changes nothing on the device, and a storage failure on a fresh device leaves
  it logged out; the same key checks apply to `decryptPreKeys` and to the bundle re-encryption,
  through `KeyPair.privateKey(_:matchesPublicKey:)`. PKCS#7 padding is checked on decryption
  (CryptoSwift strips it unchecked). The password item is updated in place, value and
  accessibility together, migrated once on the first read for a device that upgrades while
  logged in, and the pre-synchronisation copy is removed only after the protected item exists;
  a Keychain write failure fails the initialisation. Every operation on the account's own
  sender-key chains runs under one lock. `getChainStep` returns nil for an empty record;
  `decryptStickKey` checks both ids fit `UInt32`; identity-key ids stop one short of `UInt32.max`;
  the by-hash sender-key migration re-checks the named record inside its write transaction; a
  bad private key and a tampered file are reported through errors, never asserted. The podspec
  names the module `StickProtocol` and depends on `YapDatabase/SQLCipher`; the guide installs it
  by `:podspec` URL, since the file is not at the repository root.
- The library builds for iOS 15 and later (its dependencies no longer build for less, and
  neither does current Xcode).
- The `DatabaseSetup` sample is now Swift and opens the database through
  `StickProtocolDatabase`; the sample and `StickProtocolDatabase`'s header describe the migration and the reset
  case. Opening the database with a plain `YapDatabase(path:)` no longer works once a
  database has been encrypted.
