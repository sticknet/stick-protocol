# Changelog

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
