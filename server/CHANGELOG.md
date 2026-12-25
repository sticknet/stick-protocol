# Changelog

## 1.4.0 (unreleased)

Server side of the fixes to the password-protected key backup that followed the external security audit
(revision 1.2, findings X1 and X2; companion review R3 and R6). The backup format moves from one unauthenticated
AES-CBC cipher per key under its own Argon2id derivation to one Argon2id derivation per account, AES-256-GCM per
key with the slot bound in the associated data, and a verified restore. The server stores both formats; the
contract clients implement is in `KEY_BACKUP.md`.

Added
- `StickProtocol.upgrade_key_ciphers(data, user)`: moves every stored private-key cipher of an account to format
  v2 under the current password. Checks the password first, requires the submission to cover every stored key,
  every cipher to be v2 and every salt to be the account's one 32-byte backup salt, and writes all rows in one
  transaction under the user's row lock or none. The password, its hash and its salt are untouched and no device
  is logged out. Reasons: `wrong_password`, `incomplete`, `wrong_format`, `salt_mismatch`.
- `stick_protocol.stick_protocol.key_cipher_version(cipher)` (1, 2 or None) and `is_key_salt(salt)`, with the
  format constants, so integrators validate uploads against the same definition the library uses.
- `StickProtocol.key_cipher_report()` and the management command `key_cipher_report`: rows per format and
  accounts still holding a v1 row, the signal for retiring the v1 reader.
- `KEY_BACKUP.md`: the two formats, the derivation, the associated data, restore, upgrade and password change.
- The library has its own test run: `python runtests.py` from `server/` against SQLite, with stub `users` and
  `groups` apps standing in for the integrator's models. Tests are not shipped in the package.

Changed
- `process_reencrypted_keys` accepts the full set in either format (a client on v2 re-encrypts in v2), and its
  completeness check now runs under the user's row lock together with the writes, so a key another device uploads
  between the client's bundle fetch and the password change makes the change fail instead of raising (before, a
  row created in that window was a `KeyError` in the write loop).
- No schema change: a v2 cipher (62 bytes, 84 characters base64) fits the existing `cipher` column and the
  backup salt the existing `salt` column.

## 1.3.1

Server-side part of the fixes that followed the external security audit (revision 1.2): the
low-severity findings S8 to S11, the retention command announced in 1.3.0, and bulk forms of the
authorisation rule.

Added
- `StickProtocol.prune_pre_keys(older_than_days=7, apply=False)` and the management command
  `prune_pre_keys [--days N] [--apply]`: delete used PreKeys that no sender key references and
  that were used more than the grace period ago. PreKeys referenced by an Encryption- or
  DecryptionSenderKey are never deleted: their private part re-establishes the sticky session on
  a new device. PreKeys marked used before 1.3.0 have no `used_at`; the first applying run stamps
  them. Without `--apply` the command only reports. Deletion runs in locked batches that re-check
  for references, so an upload racing the run is never cascaded away. A negative grace period is
  refused.
- `StickProtocol.is_authorized_for_many(user, member_ids, stick_id=None)`: the subset of
  `member_ids` the user may fetch key material for, in a bounded number of queries, and
  `StickProtocol.session_member_ids(stick_id)`: the participants of a session. `is_authorized_for`
  is now defined through them, so the single and bulk forms cannot disagree.
- `StickProtocol.active_identity_key(user)` and `active_signed_pre_key(user)`: the active key,
  healing a state with more than one active key by keeping the newest.

Changed
- `update_active_ik` and `update_active_spk` run in one transaction under the user's row lock,
  deactivate the old key before writing the new one, and treat an upload that repeats an existing
  key_id with the same public key as a retry that changes nothing (also when a newer key has been
  installed since), so concurrent uploads and client retries cannot leave two active keys or
  reinstate an old one (S9). A repeated key_id with a different public key raises
  `KeyIdConflict`; the integrating server should answer with a conflict status.
- `get_active_stick_id` returns `{'exists': False}` when the user has no sticky session for the
  party, instead of raising IndexError (S10). The integrating server should answer not-found.
- `verify_password_and_get_keys` saves the one-time id it assigns to a known device; before, the
  login response carried an id the server had not stored (S8).
- `process_sender_key` and `process_sender_keys` accept a sender key without a `pre_key_id` (the
  session was built from a bundle served by an exhausted PreKey pool) or whose PreKey row the server
  no longer holds (pruned); the key is stored without the link.
- The login bundle reports `pre_key_id: None` for such a sender key instead of failing the login.
- `get_sender_key` and `get_pre_key_bundles` catch the exceptions they mean instead of everything
  (S11). `get_pre_key_bundles` also leaves out a user without active key material instead of
  raising on it.

Request validation (S7) is the integrating server's part: shapes are checked at the API layer
before these methods are called.

## 1.3.0

Server-side part of the fixes that followed the external security audit (revision 1.2)
of the Stick protocol.

Added
- `StickProtocol.update_chain_step(user, stick_id, step)`: monotonic, atomic update of a
  sticky session's chain step. Malformed input (booleans, floats, non-numeric strings, a
  stick_id without a numeric chain suffix) returns False instead of raising. Integrating
  servers should call it from every endpoint that accepts a `chain_step` instead of
  assigning `EncryptionSenderKey.step` directly.
- `StickProtocol.is_authorized_for(user, member_id, stick_id=None)`: whether a user may
  fetch another user's PreKeyBundle. With a `stick_id`, both users must be participants of
  that session (the same rule as `get_sender_key`), which covers users joined only through
  a Party; without one, self, connection, common group or pending invitation. Integrating
  servers should call it before `get_pre_key_bundle` and `get_pre_key_bundles`, and meter
  those endpoints.
- `StickProtocol.check_stick_id_authorization(user, stick_id, is_invitation)`: the
  sender-key authorisation rule, factored out of `get_sender_key` so it can be reused.
- `PreKey.used_at`: when a PreKey was handed out in a bundle (migration 0014).

Changed
- `get_pre_key_bundle` no longer deletes a PreKey when the requester says the bundle is
  for a standard session. Every PreKey handed out is marked used and stamped with
  `used_at`; retention is the server's decision. A used PreKey that a sender key
  references must be kept (it re-establishes that session on a new device); one that
  nothing references can be pruned after a grace period. `is_sticky` is still accepted
  and ignored.
- `process_reencrypted_keys` checks the current password before any write, refuses a
  submission that does not cover every stored PreKey, SignedPreKey and IdentityKey id
  (`{'success': False, 'reason': 'incomplete'}`), and writes in one transaction. A key
  left under the old password made the next login fail as a whole; this can happen when
  another device of the account generated keys after the changing device logged in.
  Clients should re-encrypt the full set the server returns, not their local store.
- `get_sender_key` no longer returns the key owner's phone number. The response carries
  `pending: true` when a `PendingKey` was created instead of the former `phone` field.
- Docstrings state what the integrating server must provide: attempt limits on password
  checks, verify-before-write and a transaction around password changes.
