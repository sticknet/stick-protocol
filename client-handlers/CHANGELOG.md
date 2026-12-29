# Changelog (client handlers)

## 1.4.2

Keys before the chain, with server library 1.4.1, Android 1.3.3 and iOS 1.3.5 (remediation plan row 12c).

Added
- `priorIdentityKeys`, the contact's keys the chain does not reach as the server serves them beside a bundle's
  chain and in `fetch-ik-chain/` (server library 1.4.1), are passed to the native library's `trustIdentity` as a
  third argument on every path that judges a chain: bundles, pending keys and the one-time record check before a
  standard send. The library accepts a key from the list for incoming material only (an older library ignores
  the argument). A server that does not send the list is read as sending none; a list that is not a list of keys
  is a typed error. `fetchIdentityKeys(userId, stickId?)` returns `{chain, priorIdentityKeys}`;
  `fetchIdentityKeyChain` is unchanged and returns the chain alone. `StickProtocol.trustIdentity` in the type
  takes the optional third argument; `PriorIdentityKey` and `IdentityKeys` are exported.

## 1.4.1

Released 28 December 2026 (tag `handlers-1.4.1`).

Changed
- A pending identity key the library judged `changed` or `invalid` is judged once: the same key is not fetched
  or reported again until the user accepts the identity (`acceptIdentity`), another key arrives from that
  contact, the identity mode changes or the verdict is ten minutes old (`PENDING_VERDICT_TTL_MS`), and
  `onIdentityChanged` is called once per user per process across the bundle, pending-key and one-time-session
  paths. Before, every receive path fetched the contact's chain and reported the same change
  again, so one changed contact meant a report per message, and a fresh login (where every sender key's prekey
  message is met again) a report per contact and message. The verdict a caller receives is unchanged; in mode
  `enforce` a changed member is still refused on every attempt.

## 1.4.0

Released 25 December 2026 (tag `handlers-1.4.0`; 1.3.0 below was never published, so this is the first release
after 1.2.3). Client handlers for server library 1.4.0 and the native libraries' identity-key changes (companion review R13,
R14; todo T5), and the identity key chain with trust on first use (audit A1, A7, I4; companion review R1).

Added
- Every bundle the handlers fetch is judged by the native library's `trustIdentity` before a session is built
  from it, with the chain the server sends (`identityKeyChain`; a bundle without one, from a server before 1.4.0,
  is judged by its identity key alone; one whose chain does not end at the bundle's identity key is `invalid`). A standard session's one-time address is pinned with the same chain. What
  happens on `changed` (the chain does not reach the key the device trusts) or `invalid` (a malformed chain)
  follows the identity mode: `off` accepts silently, `warn` (the default) calls `onIdentityChanged(userId,
  status)` and continues, `enforce` calls it and refuses the operation with `IdentityChangedError`. The mode is
  given at construction (`identityMode`) or set with `setIdentityMode` from the server's `identityMode` setting.
- On every receive path (`canDecrypt`, `fetchStandardSenderKey` with an optional `userId`,
  `checkStandardSessionKeys`) `resolvePendingIdentityChanges` fetches the chain (`fetch-ik-chain/`, with the
  session id) of every contact whose message arrived under a key other than the one on record and lets the
  library judge it; a change is reported through `onIdentityChanged`, never thrown, and a failed fetch never fails
  the message. Before `checkStandardSessionKeys` seals this device's sender key to anyone, pending keys and the
  one-time sessions the other side opened are judged against the user's record and chain; in mode `enforce` a
  changed member refuses the operation before any upload. The `StickProtocol` type requires `trustedIdentity`.
  `acceptIdentity(userId)` records the user's acceptance of a new identity; `safetyNumber(userId)` hands this account's own
  chain to the library's `safetyNumber`, which returns the 60 digits once it has checked the chain against the
  device's keys;
  `fetchIdentityKeyChain(userId, stickId?)` is the raw fetch. The `StickProtocol` type requires `trustIdentity`,
  `acceptIdentity` and `pendingIdentityChanges`.
- Standard-session sender keys are uploaded with the recipient's identity public key the pairwise session was
  built against (`keysToUpload[oneTimeId] = { key, identityKeyPublic }`) when the native library exposes
  `getRemoteIdentityKey`; the server resolves it to the recipient's identity key id. The bare key is still sent
  when the library does not. The fetch side reads the server's `identityKeyIds` and passes the id to
  `initStandardGroupSession`, so a key sealed before the recipient rotated still opens.
- `getStickId` starts the next chain when the server holds this device's sender key for a chain the device has no
  local session for (its PreKey was pruned, or it did not decrypt at login): the next chain id is used and sender
  keys for every member are uploaded, as the server does when a chain expires. Before, the device was left unable
  to encrypt on a chain the server kept reporting.
- `refreshIdentityKey` posts the signed prekey the native library now returns with a new identity key, which the
  server activates together with it, and then calls the library's `commitIdentityKeyRotation` so the device
  activates the pair only once the server has. A refused upload leaves the device on its current keys. The
  `StickProtocol` type requires `commitIdentityKeyRotation`.

Changed
- A standard sender key the server already handed out (it blanks the stored key on the first fetch and returns an
  empty string afterwards) is skipped like a missing one instead of being reported as a malformed answer, which
  aborted the rest of `checkStandardSessionKeys` on a repeated fetch.
- `identityKeyIds` present in a fetch answer must be an object naming every key fetched with null or a
  non-negative integer; anything else is a typed error rather than a silent fall back to the active identity key,
  which would fail to open a one-time key for good. The field may still be absent (a server before 1.4.0).

## 1.3.0

Client-handler part of the fixes that followed the external security audit (revision 1.2) of the
Stick protocol.

Changed
- Every bundle fetch for a sticky session sends the session's `stickId` (`fetch-pkbs` body,
  `fetch-pkb` query), so the server can authorise it by session membership. `uploadPendingKey`
  sends `isSticky: true` explicitly (H3).
- Query parameters are passed as a `params` object instead of being formatted into the URL;
  README documents the wire contract, including which side converts casing (H1).
- `canDecrypt` clears the pending flag on every outcome except a genuinely pending key: a party
  that no longer exists, a failed request and a malformed answer no longer leave a session
  marked pending for good. `senderKeyReceived` is the call for the integrator's listener (H4).
- Server responses are validated before use and a `StickProtocolHandlersError` names the
  endpoint and field; no more non-null assertions on response data (H5).
- `uploadPendingKey` takes an explicit `memberIdKind` (`'user'` or `'oneTime'`) instead of
  deciding by the length of the id; the heuristic remains as a fallback when the kind is not
  given (H6).
- `getActiveStickId` returns `{ exists, stickId, step }` and reports a missing session (the
  server's 404 since library 1.3.1) instead of throwing.
- `getStickId` accepts the `individual` party type (which the server knows and the app sends)
  and null member lists; `type group` without a group is a typed error instead of a TypeError.
- Bundles are checked for every field the native library reads (`userId`, `localId`,
  `signedPreKeyId`, and `preKeyId` with `preKey` as a pair); `null` for the pair means no
  one-time PreKey. Standard sender keys must be strings. A null from `createStickySession` is a
  typed error and nothing is uploaded.
- `uploadPendingKey` with a one-time id makes no request (before, it fetched a bundle for an id
  the server cannot resolve).
- `fetch-sk` answers are checked in full before they are acted on: `partyExists` must be a
  boolean, a `senderKey` that is present must be an object (only absent or null means pending,
  so a malformed answer no longer leaves the pending flag set), and the caller's own key must
  carry the numeric `id` and `step` the native library restores the chain from; only those
  fields are passed to it. The standard sender keys `checkStandardSessionKeys` uploads must be
  strings from the native library.
- `TDecryptionSenderKey.ofUser`/`forUser` (were misspelt).
- The package builds: `main` and `types` point into `dist/`, a `build` script, `prepublishOnly`,
  `files`, declarations on, repository URLs corrected (H7).

Added
- Tests on Node's built-in runner (`npm test`) with a scripted HTTP client and a fake native
  module: stick id on every bundle fetch, the id-kind decision, the pending flag on each path,
  own-key re-establishment, malformed responses, the 404 and the chain sync.
