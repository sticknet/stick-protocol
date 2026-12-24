# Changelog (iOS library)

## Unreleased (1.3.0)

Client-side part of the fixes that followed the external security audit (revision 1.2)
of the Stick protocol.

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

Changed
- The library builds for iOS 15 and later (its dependencies no longer build for less, and
  neither does current Xcode).
- The `DatabaseSetup` sample is now Swift and opens the database through
  `StickProtocolDatabase`; `ios_installation.md` describes the migration and the reset
  case. Opening the database with a plain `YapDatabase(path:)` no longer works once a
  database has been encrypted.
