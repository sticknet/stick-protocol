# Identity key chain

How a Stick protocol server stores and serves the link between a user's successive identity keys, so that a peer
who verified one of them can accept later ones without a second verification. Server library 1.4.0.

## Why

A user's identity key rotates. Before 1.4.0 a peer learned the current key from the server and had no way to tell
a rotation from a substitution: a server (or anyone holding the server's keys) could hand out a key of its own.
With chaining, each new identity key carries the previous key's signature over it, so a peer that pinned any key
of the chain can check that every later key descends from it. Only the first key ever needs to be verified out of
band (the safety number on the profile screen).

## Storage

`IdentityKey` has two nullable columns since migration `0015`:

- `prev_key_id`: the `key_id` of the identity key this one replaced, within the same user.
- `signature`: base64 of the previous key's signature over this key, 64 bytes, 88 characters.

Both are null for a root key (the key uploaded at registration) and for keys rotated by clients older than the
chaining release, which did not sign. A key's chain fields are written when the key is created and never changed.

## What is signed

The previous identity key signs, with XEdDSA as `Curve.calculateSignature` does, the UTF-8 bytes of

```
"stick-ik-rotation|" + new key id in decimal + "|" + new public key in base64 + "|" + timestamp
```

where the public key is the base64 string uploaded as `public` (the 33-byte serialised key, standard base64, no
line breaks) and `timestamp` is the decimal digits of the key's unix-millisecond timestamp, exactly the characters
the server stores and returns in `timestamp` (a client that uploads the timestamp as a JSON number signs its
decimal digits; nothing else, no sign, no exponent, no leading zeros). The id is the decimal digits of the stored
integer, as the server returns it in `id`; the server refuses an upload whose id is spelled otherwise (`"02"`), so
what a client signs is always what a peer reads back. A peer rebuilds
the message from the chain entry it received and verifies with the previous entry's public part,
`Curve.verifySignature`. The server stores the signature and does not verify it: it has no XEdDSA implementation,
and a server that could forge the chain is exactly what the chain protects against. It does check the shape: 64
bytes of base64.

## Upload

`StickProtocol.update_active_ik` takes `prev_key_id` and `signature` beside the key: both or neither, and the
previous key must be another identity key of the user, else `InvalidIdentityKeyChain` and nothing is written. The
rest of the upload (embedded signed prekey, retries, conflicts) is unchanged. A retry of a known key keeps what
was stored.

## Reading the chain

`identity_key_chain(user, key_id)` walks `prev_key_id` from `key_id` back to a key with no predecessor and
returns the keys oldest first, each as `{id, public, prev_key_id, signature, timestamp}`. A link to a key the user
does not hold, or a loop, ends the walk there; neither occurs through `update_active_ik`.

- Both bundle fetches return `identity_key_chain`, the chain ending at the bundle's identity key, read in the same
  locked transaction as the key itself.
- `fetch_identity_key_chain({'user_id', 'key_id'?})` serves a receiver that met an identity key it had not seen
  (inside a prekey message, or in a bundle whose active key has since moved on): the chain up to `key_id`, or to
  the active key without it. `{'exists': False}` for an unknown user; an empty chain for a key the user does not
  hold. The integrating server decides who may ask, as for bundles.

A user whose active key was rotated by an older client has a chain of one key, that key: for peers it is a new
root, and the keys before it are served beside the chain ("Keys before the chain"). The next chained rotation
continues from it. During the transition, while one device of an account runs the
new app and another the old one, a rotation by the old device therefore shows at peers as an identity change
without a chain; this is why the clients ship with `identity_mode` `warn`, and why `enforce` waits until the
release has reached most users. The server does not refuse such a rotation: an older device that could no longer
rotate would keep its key indefinitely, and the warning is the lesser cost.

## Keys before the chain

Since 1.4.1 both bundle fetches and `fetch_identity_key_chain` also return `prior_identity_keys`: the user's
identity keys the served chain does not reach, each `{id, public, timestamp}` in key id order, from the same query
as the chain (`identity_keys_of`). Three kinds of key end up there: keys rotated before chaining existed, which are
older than the chain's start; a key an older client rotated to after the chain existed, which restarted the chain
and left every earlier key behind; and the losing branch of a rotation from two devices.

Why: a sender key is sealed to its recipient inside a prekey message that carries the sender's identity key of
that moment, and the server keeps the sealed key for as long as the session's posts exist. A device that
re-establishes its sessions opens every one of them again, so it meets every identity key its contacts ever
sealed with, including all the keys from before the chaining release, which no chain reaches. Judged against the
chain alone, every such contact is `changed`: a false alarm, once per contact, for every account older than the
release, and again at every reinstall.

What the clients do with the list (Android 1.3.3, iOS 1.3.5, handlers 1.4.2):

- A pending key, one met inside a message, that the chain does not list but the prior list does is accepted and
  cleared, as a key the chain lists is. Only for incoming material: the key a session is built towards is still
  the end of the bundle's chain, and a chain that ends elsewhere is still treated as no chain. And only for a
  contact the user has not verified: once the safety number was compared, a key the chain does not reach is a
  change whatever the list says, since the server's word adds nothing to a comparison the user made. The
  handlers pass the list to the library with every chain they judge.
- A record pinned before the chaining release, or pinned from a message under a key from before it, holds a root
  the chain does not reach. When that root (or the key in use) is in the prior list, and no chain has yet
  confirmed the record (the clients keep the key id a chain named; a record pinned from a message or before the
  release has none) and the user has not verified it, the chain is taken as the contact's continuation: the
  chain's start becomes the root and its end the key in use. Without the list such a record would be `changed`
  at the first bundle after the release. A record a chain has confirmed, or the user has verified, is never
  re-rooted by the list: for it a chain that does not reach the root is `changed`, as before.

What the list is worth: the server's word. A server can put any public key in a user's prior list and a receiver
that has not verified the user will then open incoming material sealed under it as the user's; that is the trust
the chain's start already gets at first contact, applied to the past instead of the present. It stops at incoming
material, since the list can never make a device seal anything to a key of the server's choosing, and it stops
at verification, since a verified contact's unchained keys stay a change. No signed transition can exist for a
key from before chaining, so this is the choice: the server's word for the unverified, a warning for the
verified, or a false alarm for every account older than the release. The one place the list touches a root is a
record no chain has confirmed and the user has not verified, which the server could re-root once, on its word,
as it could have chosen that root at first contact; after that the record is anchored to the chain. The list
exists for the transition. Once the server shows no sender key sealed under an unchained identity key, the
clients can stop reading it.

## Identity mode

`StickProtocol(..., identity_mode=...)` is `off`, `warn` (default) or `enforce`; the login bundle carries it as
`identity_mode`. It tells the clients what to do when a contact's key changes without a valid chain from the key
they trust: accept silently, show the change and keep sending, or refuse to send until the user accepts. The server
does not act on it. The integrating server reads it from a setting, so moving from `warn` to `enforce` is a config
change, not an app release.

## On the clients

The native libraries (Android and iOS 1.3.0, handlers 1.4.0) pin the first identity key they meet for a contact
as its root and the key in use, with the key's id once a chain has named it. A chain presented later is:

- `trusted` when it ends at the key in use (that key is already trusted, so its history is not re-checked: a
  damaged signature in the server's copy cannot alarm about an unchanged contact), or when its links verify and
  it passes through the key in use (a rotation), or when it verifies from the pinned root while bypassing the key
  in use and ends at a key id above the one in use (another device of the account rotated from an earlier key).
  The key in use then moves to the chain's end; the root does not.
- `changed` when a verified chain reaches neither the key in use nor the root, or reaches the root but ends at a
  key id not above the one in use: ids grow per account, so that chain points back to a retired key, which the
  rotation was meant to leave behind.
- `invalid` when a link does not verify and the chain's end is not the key in use.

A key that arrived in a message and is not the key in use is recorded as pending and judged against the fetched
chain; one the chain does not list is a change, one it lists (a retired key too: a sender key sealed before a
rotation and fetched after it) is accepted. The handlers also require a bundle's chain to end at the bundle's own
identity key before a session is built; a chain for some other key is treated as no chain. The user's acceptance
of a change makes the chain's start the new root.

The safety number is derived from the two root keys (SHA-512 over root ∥ user id, six 5-byte groups mod 100000
each, the two halves in lexical order), so it survives rotations and changes only when a root is accepted anew.
The device takes its own root from the chain the server serves for its account, accepted only when the links
verify and the first key is one the device holds under that id, so the server cannot put a root of its choosing
in front of the account's keys.

What this does not cover: a retired key whose private part leaked can still open sender keys that were sealed to
it, and a message sent under it is accepted as one sealed before the rotation; the chain stops a leaked retired
key from being presented as the current one, not from being used where it was legitimately used before.

## Two devices

Two devices of one account may rotate independently from the same key, each signing its new key with the one it
held. The server stores both; the active key is the last one activated, and its chain is followed along its own
predecessors. A peer that pinned an earlier key verifies either branch. The retired branch's key stays readable
through `fetch_identity_key_chain` with its `key_id`, for messages that were encrypted to it.

## What stays the same

Bundles, rotations and the login bundle without the new fields behave as before; a client that ignores
`identity_key_chain`, `prev_key_id`, `signature` and `identity_mode` sees no difference.
