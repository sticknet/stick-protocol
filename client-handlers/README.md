# stick-protocol-handlers

Common client-side handlers for the [Stick protocol](https://github.com/sticknet/stick-protocol): the request
sequences an app needs around the native library (sticky-session set-up, sender-key distribution, prekey refills,
key rotation). They are one implementation; an integrator may write their own in any language.

Releases since 1.4.0 are published as a tarball on the GitHub release of their tag (the npm registry still holds
1.2.3):

```
yarn add https://github.com/sticknet/stick-protocol/releases/download/handlers-1.4.2/stick-protocol-handlers-1.4.2.tgz
```

```ts
import StickProtocolHandlers from 'stick-protocol-handlers';

const handlers = new StickProtocolHandlers(StickProtocol, { axios, userId, userOneTimeId, URL, token });
```

`StickProtocol` is the native module (see the `StickProtocol` type for the methods used). `axios` is the HTTP
client described below.

## Wire contract

The handlers call the server library's endpoints as the Sticknet engine exposes them under `/api/`. Two conventions
sit between the handlers and the server, and both are the integrator's `axios` instance's job:

- **Request bodies** are written in camelCase (`stickId`, `usersId`, `forUser`) and must reach the server in
  snake_case (`stick_id`, `users_id`, `for_user`). The supplied `axios.post` converts them.
- **Query strings** are passed as a `params` object (`fetch-pkb` is the one GET endpoint) and are *not* converted;
  the server reads both spellings of every query parameter it defines (`id`, `isSticky`/`is_sticky`,
  `stickId`/`stick_id`).
- **Responses** must arrive camelCased (`stickId`, `bundlesToFetch`, `senderKey`, `identityKeyId`); the supplied
  `axios` converts them.

The handlers validate the shape of every response field they read, and of every bundle field the native library
reads, and throw `StickProtocolHandlersError` (with `endpoint` and `field`) when it is not what the server library
documents, instead of failing later on an undefined value. A result of the native library that is not a key
(`createStickySession` answering null) is reported the same way.

| Endpoint | Method | Sent by | Body or params | Read from the response |
|---|---|---|---|---|
| `fetch-uploaded-sks/` | POST | `getStickId`, `checkStandardSessionKeys` | `groupsIds`, `connectionsIds`, `isSticky`, `isProfile`, `type`, optional `partyId`, `stickId` | `stickId`, `partyId`, `bundlesToFetch`, `step`, `members` |
| `fetch-pkbs/` | POST | `uploadSenderKeys` | `usersId` or `groupId`, and `stickId` | `bundles` (by user id), `usersId` |
| `fetch-pkb/` | GET | `checkPairwiseSession`, `uploadPendingKey` | `id`, `isSticky`, `stickId` (sticky only) | a PreKeyBundle |
| `upload-sks/` | POST | `uploadSenderKeys` | `keys` (by user id), `usersId` | — |
| `upload-sk/` | POST | `uploadPendingKey` | `preKeyId`, `identityKeyId`, `key`, `stickId`, `forUser` | — |
| `fetch-sk/` | POST | `canDecrypt` | `stickId`, `memberId`, `isInvitation` | `partyExists`, `senderKey` (`key`, `identityKeyId`, and for the owner `id`, `step`) |
| `upload-pre-keys/` | POST | `refillPreKeys` | `preKeys`, `nextPreKeyId` | — |
| `get-active-stick-id/` | POST | `getActiveStickId` | `partyId` | `stickId`, `step`; 404 when the caller has no session for the party (see below) |
| `fetch-standard-sks/` | POST | `fetchStandardSenderKey`, `checkStandardSessionKeys` | `stickId`, `keysToFetch`, `groupId` | `senderKeys` (by one-time id; null for a key nobody uploaded, an empty string for one already handed out, both skipped); since server 1.4.0 `identityKeyIds` (by one-time id, null when the uploader did not say), passed to `initStandardGroupSession` |
| `upload-standard-sks/` | POST | `checkStandardSessionKeys` | `stickId`, `keysToUpload`: per one-time id the sealed key, or `{ key, identityKeyPublic }` with the recipient's identity public key from the session record when the native library offers `getRemoteIdentityKey` (server 1.4.0 resolves it to the key id) | — |
| `update-active-spk/`, `update-active-ik/` | POST | `refreshSignedPreKey`, `refreshIdentityKey` | the key the native library returns; since 1.4.0 the identity key carries `signedPreKey`, the signed prekey it signed, and the server activates both at once, and `prevKeyId` with `signature`, the chain link signed by the key being replaced; the handlers then call the library's `commitIdentityKeyRotation`, so the device activates the pair only after the server did | — |
| `fetch-ik-chain/` | GET | `resolvePendingIdentityChanges`, `acceptIdentity`, `safetyNumber` | `id`, optional `stickId` | `chain` (oldest first, each `id`, `public`, `prevKeyId`, `signature`, `timestamp`); `priorIdentityKeys` (server library 1.4.1: the user's keys the chain does not reach, each `id`, `public`, `timestamp`; absent from older servers); 404 for an unknown user |

Both bundle fetches also return `identityKeyChain`, the chain ending at the bundle's identity key, which the
handlers pass to the native library's `trustIdentity` before building a session (see below), and since server
library 1.4.1 `priorIdentityKeys`, the user's keys the chain does not reach, passed with it.

Every bundle fetch for a sticky session carries the session's `stickId`, so the server can authorise it by
session membership: members of a Party who are neither connected nor in a common group with the caller are still
participants of the session.

## Parties

`getStickId(groups, connections, isProfile, type)` takes the party types the server distinguishes: `group` (one
group), `multi` (a set of groups and connections; with `isProfile`, the caller's connections and the caller) and
`individual` (the caller alone). Member lists may be null when the type does not read them. Ids are used as keys of
request objects (`keys`, `keysToUpload`), so they must survive the integrator's casing conversion: lower-case ids
such as UUIDs do.

## A party the caller has no session for

`getActiveStickId(partyId)` returns `{ exists, stickId, step }`. `exists` is false when the server holds no sticky
session of the caller for that party; `stickId` is null then. The session is created by `getStickId` for the
party (for a group, `getStickId([groupId], null, false, 'group')`): the server chooses the stick id and names the
members who lack the caller's sender key, the caller included, and the handlers upload it to each of them.
`uploadSenderKeys(stickId, usersId)` on its own does not choose a stick id; it distributes the key of a session
whose id was chosen that way to `usersId`.

## A chain this device cannot use

At login the native library re-establishes the account's own sticky sessions from the server's sender keys. One
of them can fail to come back: its PreKey was pruned by the server's retention job, or the key did not decrypt. The
server still holds that sender key, so `fetch-uploaded-sks` keeps reporting the chain as existing while the device
has no session for it and cannot encrypt. `getStickId` detects that (`members[userId].exists` with no local
session), moves to the next chain id and uploads sender keys for every member of the party, exactly as the server
does when a chain reaches its life cycle. Members keep the old chain's keys for the messages already on it.

## Identity trust

Each device pins the first identity key it meets for a contact (trust on first use) and accepts later keys only
through the identity key chain: every rotated key is signed by the key it replaces, and the server serves the
chain with each bundle (`identityKeyChain`) and on request (`fetch-ik-chain/`). The native library keeps the
record and makes the decision (`trustIdentity`); the handlers decide where to ask and what to do with the answer:

- Before a session is built from a bundle (`uploadSenderKeys`, `uploadPendingKey`, `checkPairwiseSession`), the
  bundle's chain is judged for its user; a chain that does not end at the bundle's own identity key is treated as
  no chain (`invalid`). The keys before the chain (`priorIdentityKeys`, server library 1.4.1) go to the library
  with it, on this path and the two below: the library accepts a pending key the list names (incoming material
  sealed under a key from before the chain) and re-roots by the list only a record no chain has confirmed and the
  user has not verified; the key a session is built towards is always the chain's end. A standard session, addressed by the member's one-time id, is pinned under that address
  too, so a message under another key is judged against the user's identity.
- A message that arrives under a key other than the one on record is decrypted and the key recorded as pending;
  on every receive path (`canDecrypt`, `fetchStandardSenderKey`, `checkStandardSessionKeys`) the handlers fetch
  each pending contact's chain, with the session id so a participant the caller is not otherwise connected to can
  be asked about, and let the library judge it (`resolvePendingIdentityChanges`, which the integrator may also
  call; a record under a one-time id is resolved through the map from one-time ids to user ids the caller passes,
  asked for as a user once otherwise, and left for a later call). A failed fetch never fails the message.
- Before this device's standard sender key is sealed to the members of a group (`checkStandardSessionKeys`), the
  pending keys are judged and every one-time session the other side opened (its prekey message arrived first, so
  the address was pinned by trust on first use) is checked against the user's record, and against the user's
  chain when the two disagree. In mode `enforce` a member whose verdict is `changed` or `invalid` refuses the
  whole operation before anything is uploaded; it proceeds once the user accepted or the member's chain vouches.

The outcome `changed` (the chain does not reach the key the device trusts: a reinstall, a rotation by a device on
an older release, or an attack) and `invalid` (a chain that does not verify) follow the identity mode the server
serves (`identityMode` in `get-app-settings`, `warn` at release): `off` accepts silently, `warn` calls
`onIdentityChanged(userId, status)` and continues, `enforce` calls it and refuses the operation with
`IdentityChangedError`. `enforce` refuses the operations that build a session towards the contact (sending); a
message that already arrived under a changed key is decrypted and reported, as in Signal. A change is reported
once per user per process, and a pending key judged a change is not fetched or judged again until the user accepts
the identity, another key arrives, the identity mode changes or the verdict is ten minutes old (1.4.1). The record is updated in
every mode, so a later switch to `enforce` judges against what the device has seen. When the user accepts a change,
`acceptIdentity(userId)` makes the chain's start the contact's new root; `safetyNumber(userId)` gives the 60 digits
a safety-number screen shows, the same on both sides and unchanged by rotations (the own half comes from the
account's chain as the server serves it, which the library accepts only when it starts at a key the device holds).

## Pending sender keys

`canDecrypt` takes the integrator's `fetchingSenderKeys` map, keyed by `stickId + memberId`. The flag is set when the
server answers that the key is pending (the owner has been asked to upload it) and stays set until the owner's
upload arrives; the integrator's listener for that event calls `senderKeyReceived(fetchingSenderKeys, stickId,
memberId)` before calling `canDecrypt` again. Every other outcome, including a failed request and a malformed
answer, clears the flag; only an absent or null `senderKey` in an answer with `partyExists: true` means pending.

## Identifying members

`uploadPendingKey(memberId, stickId, memberIdKind)` takes `'user'` or `'oneTime'`. A sticky session's sender key is
uploaded only for a user id; for a one-time id the method does nothing (standard sessions are served by
`checkStandardSessionKeys`). Without the kind the pre-1.3.0 heuristic (36 characters means a user id) is used;
pass the kind.

## Development

```
npm run build   # compiles src/ to dist/ with declarations
npm test        # compiles and runs test/ on Node's built-in runner
```
