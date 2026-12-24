# Changelog (Android library)

## Unreleased (1.3.0)

Client-side part of the fixes that followed the external security audit (revision 1.2)
of the Stick protocol.

Changed
- Database schema version 2 with real migrations. `onUpgrade` used to drop and recreate
  every table, so any future schema change would have erased the user's keys, sessions and
  sender keys (A10). Logout now calls `resetAllTables` explicitly.
- Sender keys are keyed by their full name (`stickId::sender::deviceId`) instead of a 32-bit
  `hashCode()` that two sessions could share (R11). Rows written before the upgrade are
  resolved by the old hash on first use and moved to the new table.
- Sticky keys store the stick id as `TEXT`; the column was declared `INTEGER` while holding
  text.
- The active identity key pair is read from the SQLCipher database; the plaintext copy that
  earlier versions kept in `SharedPreferences` is removed on first use (A2, R7).
- `minSdkVersion` 23; the pre-Marshmallow paths that stored the database secret in the clear
  are gone, and a secret found in the clear is sealed with the Keystore on first use (A8).
- The sealed database secret is serialised with `org.json`; Jackson is no longer a dependency.
  The stored format is unchanged, so existing secrets still parse (A9).
- The library manifest sets `allowBackup="false"` and excludes the database and the
  library's preferences from backups and device transfers.
- Build: the repository's `gradle.properties` no longer pins a machine-specific JDK path.

Added
- Instrumented tests (`app/src/androidTest`): version-1 database upgrades with every row
  intact and legacy sender keys resolved by hash; fresh database keyed by name; reset clears
  everything; identity key lives only in the database and the legacy preference copy is
  removed, or recovered when it is the only source; temporary use of an older identity key;
  sealed-secret round trip and compatibility with the Jackson format; an unsealed legacy
  secret gets sealed.
