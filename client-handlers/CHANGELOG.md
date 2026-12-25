# Changelog (client handlers)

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
