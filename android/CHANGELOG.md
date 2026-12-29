# Changelog (Android library)

## 1.3.3

Released December 2026 (tags `1.3.3` for Android, `ios-1.3.5` for iOS). Keys before the chain, with server library
1.4.1 and handlers 1.4.2 (remediation plan row 12c): without this every account older than the chaining release
was judged `changed` for every contact at its first login on the new app, since every sender key sealed before
the release carries an identity key no chain reaches.

Added
- `trustIdentity(userId, chain, priorIdentityKeys)`: the keys the server serves beside the chain as the contact's
  keys the chain does not reach (`prior_identity_keys`, server library 1.4.1). A pending key found among them is
  accepted and cleared, as one the chain lists is: incoming material sealed under a key from before the chain,
  unless the user verified the contact, for whom a key only the list vouches for stays `changed`. A
  record no chain has confirmed and the user has not verified, whose root or key in use is among them (pinned
  before chaining existed, or from a message under such a key), is re-pinned to the chain, its start as the root
  and its end as the key in use. A record a chain has confirmed (its key id known) or the user has verified is
  never re-pinned by the list: for it the list is a change like any other, so a server cannot re-root a contact
  by calling its pinned root a key from before the chain. Both on the server's word, the trust the root itself
  gets at first contact; the key a session is built towards is still the chain's end, which the handlers
  enforce. A malformed list refuses the whole call as `invalid`. The two-argument `trustIdentity` is unchanged.
- `IdentityChain.parsePrior`, `IdentityChain.continuesFromPrior` and `IdentityChain.evaluate(..., prior)`, pure.

## 1.3.2

Released December 2026 (tags `1.3.2` for Android, `ios-1.3.2` for iOS). Two additions the app's audit release needs
that missed the 1.3.1 tag.

Added
- `safetyNumber(ownChain, userId, theirRoot)`: the safety number for a candidate root (the start of the chain the
  server serves after an identity change), so the user can compare the new code before accepting it.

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
  so peers that pinned the old key accept the rotation by checking the chain the server serves.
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
- The identities table (database version 3) keeps the root key the contact was first met with and a pending key
  beside the key last seen; existing rows become their own root.

Changed
- `MyIdentityKeyStore.saveIdentity` no longer overwrites a contact's key when a message arrives under another one:
  the key is recorded as pending and the record keeps its root and the key in use. Decryption is not refused
  (`isTrustedIdentity` still answers true): the identity mode the server serves decides what the app does with a
  change, and refusing inside libsignal would fail before the chain could be fetched.
- Pairwise ciphertexts may carry a leading type byte (3 prekey message, 2 whisper message; a Signal message starts
  with 0x33, so there is no ambiguity). `decryptTextPairwise` reads it and no longer retries a message under
  another reading when the type is given; an untyped message is read as before. An `UntrustedIdentityException`
  is never retried. This release reads the type byte and does not yet write it, so a device on the previous
  release can still decrypt what this one sends.

Identity keys by id instead of a process-wide swap (companion review R13, R14; todo T5).

Changed
- `decryptStickyKey` and `initStandardGroupSession` (new overload taking the identity key id the sender sealed
  the key to) decrypt with a protocol store bound to that identity key (`MyProtocolStore(context, identityKeyId)`),
  so nothing global changes and a rotation or another decryption running at the same time is unaffected. The
  active identity key used to be swapped for the duration of the call; `swapIdentityKey`,
  `IdentityKeyUtil.useIdentityKey` and `useActiveIdentityKey` are gone, `IdentityKeyUtil.getIdentityKeyPair(context,
  keyId)` reads a key by id.
- `refreshIdentityKey` prepares the new identity key and the signed prekey it signs without activating them
  and returns both (the signed prekey under `signedPreKey`); the server activates them in one transaction, and
  `commitIdentityKeyRotation()` activates them on the device afterwards. A failed upload leaves the device on its
  current keys, and the next call discards the pair and prepares a fresh one; before, the new key went active
  locally first and a failed upload left the device one key ahead of the server.

Added
- `getRemoteIdentityKey(oneTimeId)`: the identity public key the pairwise session with `oneTimeId` was built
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
- `upgradeKeyCiphers(bundle, password, progressEvent)`: the full set of a login bundle
  re-sealed in v2 under the account's one backup salt, for the server's `upgrade-key-ciphers`
  endpoint; `needsBackupUpgrade()` says when a login returned a v1 row.
- `unlock()`: derives and caches the account's key encryption key from the stored password,
  so the first key operation of a session does not pay for Argon2id. The key lives in memory
  only and is cleared by `resetDatabase()`.
- `encryptData(plaintext, purpose)` / `decryptData(cipher, salt, purpose)`: the same
  primitive for other data of the integrator (Vault secrets), bound to the account and a
  purpose; `decryptData` also reads data written with `pbEncrypt`.

Changed
- `reInitialize` returns a boolean and is staged: every key is decrypted in its own format
  and checked against its public key before anything is written, so a wrong password, a
  malformed bundle or a row the server altered changes nothing and the login is reported as
  failed (X2). It records the account's backup salt and parameter set from its v2 rows.
- `initialize`, `generatePreKeys`, `refreshSignedPreKey`, `refreshIdentityKey` and both
  `reEncryptKeys` write v2; a password change uses a fresh backup salt. `decryptPreKeys`
  returns the number of prekeys stored and skips an entry that does not decrypt or does not
  belong to its public key.
- The Argon2id parameter set (64 MiB, 3 passes, 4 lanes, or 32 MiB, 4 passes on a device
  where the first takes longer than 1.5 s) is chosen once per account and then read from the
  account's rows. `pbEncrypt` and `pbDecrypt` (v1) stay for the integrator's data.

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
- A sealed database secret the device's Keystore cannot open (preferences restored or
  transferred from another device, or a lost Keystore entry) no longer fails every launch:
  the unreadable database is discarded, the library's preferences are reset and a new secret
  is created, so the app sees a logged-out device and the keys come back from the server at
  login. The Keychain's own preferences file is excluded from backups and transfers too.
- Inserts into the identity-key and sender-key tables fail loudly instead of returning -1;
  the move of a legacy sender-key row is one transaction. The identity-key copy from
  SharedPreferences is settled before a rotation, is deleted unread when no account is
  active (judged by the registration id, since the old logout left the active id at 0), and
  the next-id counter is kept ahead of every stored key.
- File encryption streams from file to file instead of holding the plaintext in memory
  twice, closes the cipher stream before the destination so the final block and MAC are
  written, and `decryptBlob` / `decryptFile` / `decryptFilePairwise` take the plaintext size
  so the decrypted file is cut at its real end instead of keeping the padding (A6, A12, R15).
- Concatenated secrets are checked for length before they are sliced (A11).
- `PaddingInputStream` zero-fills the padding on bulk reads; it used to return the buffer as
  it was, so the padding repeated the plaintext bytes read just before it.
- The static path and the public `setPathForTesting` hook are gone; `StickProtocol` holds its
  context and path as instance state (A13).
- All logging goes through `util.Log`, which is silent unless the integrating app is
  debuggable; the 28 `printStackTrace` calls are gone (A14).
- `resetPreferences` removes keys instead of writing ints over long timestamps, which threw on
  the next read after a reset. `reInitialize` stores the password under the same Keychain
  service name every reader uses.
- `reinitMyStickySession` never rewinds: when this device already holds the chain at or beyond
  the server's step, the local state is kept (R9 client half).
- `reEncryptKeys(bundle, currentPassword, newPassword, progress)` re-encrypts the server's full
  key bundle, so keys created on another device are covered (WP1.5 client half).
- Review follow-ups: concatenated secrets are checked by decoded byte length, not character
  count; `decryptBlob` writes to a sibling file and moves it into place, so in-place decryption
  works and nothing at the output path is touched on failure; `encryptBlob` closes its
  destination when the cipher stream fails to open; the MAC verifier and the length streams use
  long counters; the bundle re-encryption refuses a recovered key that is not 32 bytes or does
  not match the entry's public key; every operation on the account's own sender-key chains is
  serialised with the never-rewind decision; the logger has no runtime enable switch.

Added
- Instrumented tests (`app/src/androidTest`): version-1 database upgrades with every row
  intact and legacy sender keys resolved by hash; fresh database keyed by name; reset clears
  everything; identity key lives only in the database and the legacy preference copy is
  removed, or recovered when it is the only source; temporary use of an older identity key;
  sealed-secret round trip and compatibility with the Jackson format; an unsealed legacy
  secret gets sealed.
