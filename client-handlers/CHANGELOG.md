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
- The package builds: `main` and `types` point into `dist/`, a `build` script, `prepublishOnly`,
  `files`, declarations on, repository URLs corrected (H7).

Added
- Tests on Node's built-in runner (`npm test`) with a scripted HTTP client and a fake native
  module: stick id on every bundle fetch, the id-kind decision, the pending flag on each path,
  own-key re-establishment, malformed responses, the 404 and the chain sync.
