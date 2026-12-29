# Changelog

## 1.4.1

Keys before the chain. No migration; one additive response field, so clients on 1.4.0 and earlier see no change.

Added
- `prior_identity_keys` in both bundle fetches and in `fetch_identity_key_chain`: the user's identity keys the
  served chain does not reach, each `{'id', 'public', 'timestamp'}` in key id order. They are the keys rotated
  before chaining existed, older than the chain's start, and the losing branch of a rotation from two devices.
  Every sender key sealed before the chaining release was sealed under such a key and is still on the server, so
  a receiver that re-establishes its sessions meets them all again inside prekey messages; without the list the
  chain judges every such contact `changed`, a false alarm for every account older than the release. The
  clients (Android 1.3.3, iOS 1.3.5, handlers 1.4.2) accept a key from the list for incoming material only, never
  as the key a session is built towards, never for a contact the user verified, and re-root by it only a record
  no chain has confirmed. The list is the server's word, the same trust the chain's start gets at
  first contact; `IDENTITY_CHAIN.md`, "Keys before the chain".
- `StickProtocol.identity_keys_of(user, key_id)`: `(chain, prior)` from one query; `identity_key_chain` is
  unchanged and returns the first.

## 1.4.0

Server side of the two protocol-level fixes that followed the external security audit (revision 1.2), with the
clients to follow in one release. One migration (`0015`, two nullable columns on `IdentityKey`); every new request
field is optional and every new response field additive, so clients on 1.3.x keep working unchanged.

- Key backup format v2 (findings X1 and X2; companion review R3 and R6): from one unauthenticated AES-CBC cipher
  per key under its own Argon2id derivation to one Argon2id derivation per account, AES-256-GCM per key with the
  slot bound in the associated data, and a verified restore. The server stores both formats, moves an account to
  v2 under its current password, and reports what remains on v1. Contract in `KEY_BACKUP.md`.
- Identity keys (finding A1; companion review R1, R13, R14; todo T5): a rotation uploads the new identity key
  with the signed prekey it signed, activated together; standard-session sender keys name the recipient's identity
  key like sticky ones always did; a rotated key is chained to the one it replaced by that key's signature, bundles
  carry the chain, and a receiver can fetch it; an `identity_mode` value tells the clients whether an unverified
  identity change is accepted, shown or blocked. Contract in `IDENTITY_CHAIN.md`.
- Bundles are read under the target user's row lock, so a fetch never pairs an identity key with a signed prekey
  from another rotation, and two fetches never receive the same PreKey.
- The key writers and both re-encryption calls refuse material in no known format, key ids are canonical, and the
  library has its own test run (`python runtests.py` from `server/`, 62 tests).

Added
- `StickProtocol.upgrade_key_ciphers(data, user)`: moves every stored private-key cipher of an account to format
  v2 under the current password. Checks the password under the user's row lock against the hash the row holds
  then, requires the submission to cover every stored key with each id listed once, every cipher to be v2 and
  every salt to be the account's one 32-byte backup salt, and writes all rows in that transaction or none. The password, its hash and its salt are untouched and no device
  is logged out. Reasons: `wrong_password`, `incomplete`, `wrong_format`, `salt_mismatch`.
- `stick_protocol.stick_protocol.key_cipher_format(cipher)` (`(1, None)`, `(2, parameter_set)` or `(None, None)`),
  `key_cipher_version(cipher)` and `is_key_salt(salt)`, with the format constants and the known Argon2id
  parameter sets, so integrators validate uploads against the same definition the library uses.
- `StickProtocol.key_cipher_report()` and the management command `key_cipher_report`: private-key rows per
  format and accounts still holding a v1 row, the signal for retiring v1 for private keys (an integrator's own
  ciphers on the same construction are its own count).
- `InvalidKeyCipher`, raised by `process_pre_key_bundle`, `process_pre_keys`, `update_active_ik` and
  `update_active_spk` before anything is written when an uploaded cipher is in neither format or its salt is not
  32 bytes (`check_key_material`). Integrators already validating uploads see no change; a v2-era validator must
  accept both formats, or v2 clients cannot upload.
- `key_id_of(value)`: the key id of a submitted entry, an integer or its string of ASCII digits, never a coerced
  boolean or float.
- `update_active_ik` accepts an embedded `signed_pre_key` (the shape `update_active_spk` takes) signed by the
  new identity key, and activates both in one transaction under the user's row lock. A rotation in two requests
  left a window in which a bundle paired the new identity key with a signed prekey it had not signed. A conflict
  or bad key material on either key rolls both back, and after success the active signed prekey is the embedded
  one with the embedded signature: a signed prekey the client keeps across the rotation (same id, same key pair)
  is re-signed in place. A retry is a no-op as a whole; a retry of an identity key a later rotation superseded
  leaves its signed prekey alone. The bare upload is unchanged. Closes the server side of the audit's
  identity-key swap race (companion review R13, R14; todo T5).
- Identity key chaining (`IDENTITY_CHAIN.md`, migration `0015`): `IdentityKey.prev_key_id` and `signature`,
  null for a root key and for keys rotated before this release; `update_active_ik` stores them when the upload
  carries both (`InvalidIdentityKeyChain` for one without the other or a predecessor the user does not hold);
  both bundle fetches return `identity_key_chain`, the chain from its start to the bundle's key, read in the same
  locked transaction; `identity_key_chain(user, key_id)` and `fetch_identity_key_chain(data)` for a receiver that
  meets a key it has not seen; the login bundle carries the two fields on every identity key. A peer that pinned
  one key of the chain accepts later keys without a second verification; the server cannot forge the chain, which
  it stores but does not sign. Closes the server side of the audit's A1 (companion review R1).
- `StickProtocol(..., identity_mode='warn')`: `off`, `warn` or `enforce`, served in the login bundle as
  `identity_mode`, so the integrator moves the clients from warning to blocking on an unverified identity change
  with a setting and no app release.
- `process_standard_sender_keys` accepts, per recipient one-time id, either the sender key string as before or
  `{'key', 'for_user', 'identity_key_id'}` naming the recipient's identity key the pairwise session was built
  against, or `identity_key_public` in place of the id (what a session record holds); the row links that
  `IdentityKey` (the column existed for sticky keys). The recipient is the user holding the entry's one-time id,
  `for_user` is optional and must agree, and any object-form entry that cannot be stored as it says is
  `InvalidSenderKeyUpload` with nothing of the batch written. `get_standard_sender_keys`
  returns `identity_key_ids` next to the unchanged `sender_keys`, None where the upload did not say. A recipient
  that rotated its identity key between the sender's bundle fetch and the fetch of this key can then open it with
  the right private key instead of its active one. No PreKey link on standard keys: the sticky key of the same
  member holds the one-to-one link to the shared session's PreKey.
- `KEY_BACKUP.md`: the two formats, the derivation, the associated data, restore, upgrade and password change,
  with test vectors (`tests/key_backup_vectors.json`, generated by `tests/make_key_backup_vectors.py`) for the
  client libraries to check against.
- The library has its own test run: `python runtests.py` from `server/` (Django installed) against SQLite, with
  stub `users` and `groups` apps standing in for the integrator's models. Tests are not shipped in the package.

Changed
- `process_reencrypted_keys` accepts the full set in either format, all in one (a client on v2 re-encrypts in
  v2), refuses a cipher in neither format or a salt that is not 32 bytes (`wrong_format`, new reason) instead of
  storing it, and its completeness check now runs under the user's row lock together with the writes, so a key
  another device uploads between the client's bundle fetch and the password change makes the change fail instead
  of raising (before, a row created in that window was a `KeyError` in the write loop). Rows are written with
  queryset updates so a PreKey the retention job deletes meanwhile cannot make the write raise.
- `process_reencrypted_keys` and `upgrade_key_ciphers` check the current password under the user's row lock,
  against the hash the row holds then. Before, the check ran on the caller's instance before the lock, so a
  password change committed by another device in between could pass with the old password and leave the account
  with the new password hash and ciphers under the old one, which no login could restore. The password change
  also saves only the password and its salt, not the rest of a possibly stale instance.
- `get_pre_key_bundle` and `get_pre_key_bundles` read the active identity key, the active signed prekey and the
  PreKey they hand out under the user's row lock, the lock rotations write under. Read separately, a rotation
  committing between the two reads handed out the old identity key with a signed prekey signed by the new one;
  the lock also means two concurrent fetches cannot receive the same PreKey.
- Both re-encryption calls refuse a key id listed twice in a group (`wrong_format`) and treat a boolean, float
  or non-decimal id as unusable (`incomplete`); before, `int()` coerced `True` and `1.7` to id 1 and a repeated id
  silently kept the last cipher.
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
