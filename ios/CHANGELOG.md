# Changelog (iOS library)

## Unreleased (1.3.0)

Client-side part of the fixes that followed the external security audit (revision 1.2)
of the Stick protocol.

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
  `StickProtocolDatabase`; `ios_installation.md` describes the migration and the reset
  case. Opening the database with a plain `YapDatabase(path:)` no longer works once a
  database has been encrypted.
