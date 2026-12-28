# The Stick Protocol, Version 2

**Authenticated key backup, verifiable identity rotation, and hardened session management for re-establishable
end-to-end encryption**

Omar Basem, Sticknet. December 2026. Draft.

## Abstract

The Stick protocol (IEEE TDSC, 2022) extends the Signal protocol with *sticky sessions*: group encryption
sessions that a user can re-establish after reinstalling the application or moving to another device, in an
asynchronous multi-device setting, while keeping forward secrecy and gaining backward secrecy every *N*
encryptions. Re-establishment rests on two things the original design took on trust from the server: the
encrypted backup of a user's private keys, and the identity keys the server hands out for a user. An external
security audit of the protocol and its libraries in 2026 showed that both could be manipulated by the server or
by anyone holding its keys, and found a number of smaller defects in how sessions, prekeys and rotations were
managed. Version 2 of the protocol closes these without changing what the protocol does for its users. This paper
describes the changes: an authenticated key backup format with one derivation per account and every ciphertext
bound to the slot it belongs in; identity keys chained by signature so that a rotation is verifiable and a
substitution is not; trust on first use with a safety number that survives rotations; atomic rotations and
decryption bound to a named identity key; monotonic session chain steps, server-decided prekey retention, and
authorised, metered key-bundle distribution; and fail-closed behaviour throughout the clients. Every change ships
with a format marker and a reader for the old format, so an installed client keeps working against the new server
and upgrades in place.

## 1 Introduction

The Stick protocol answers a need that messaging protocols do not: on a social network, a user who reinstalls the
application or opens it on a second device expects every post they shared or received to still decrypt. Signal's
sessions cannot do this by design, so Stick introduced sticky sessions, re-established from the user's own private
keys, which the protocol backs up encrypted under the user's password, and from the *sender keys* that other users
sealed to those keys. The design, its Verifpal models and its evaluation are in the original paper [1].

In 2026 the protocol and its four libraries (Android, iOS, server, client handlers) went through an external
security audit [2], followed by a companion review and an internal pass over the libraries. The audit confirmed the
protocol's core properties and found that its trust in the server had two gaps the original threat model had meant
to exclude. First, the key backup was malleable: a private key was encrypted with AES-CBC and no authentication,
each under its own derivation, so a server could alter a stored key or move a ciphertext from one key's slot to
another, and the client would install what came back. Second, identity key rotation, which Stick added so that a
leaked identity key heals over time, made a substituted identity key indistinguishable from a rotated one: a peer
learned the current key from the server and had nothing to check it against. Beyond these, the audit listed
defects in session management (a session's chain step could be moved backwards by a stale device; prekeys were
deleted on fetch, defeating re-establishment; bundles could be fetched by anyone for anyone), races in rotation,
and places where the clients trusted input they should have refused.

Version 2 is the protocol as it stands after these fixes. It is not a redesign. Sticky sessions, multiple pairwise
sessions, the session life cycle, refreshing identity keys and double hashing are unchanged, and a reader of the
original paper will recognise every mechanism here. What changes is what the protocol takes on the server's word.
This paper is about the protocol; the application that uses it is mentioned only where a choice was left to the
integrator.

Section 2 recalls the protocol in the terms used throughout. Section 3 states what the audit found, as a
specification of the problem. Sections 4 to 7 describe the four groups of changes. Section 8 covers compatibility
and rollout, which were design constraints rather than afterthoughts. Section 9 discusses the security properties
gained, their limits, and the state of the formal models. Section 10 lists limitations and future work.

## 2 The protocol, in brief

A user holds three kinds of Curve25519 keys, as in Signal: a long-term *identity key* (IK), a *signed prekey*
(SPK), and a pool of *one-time prekeys* (OPK). Stick refreshes the identity key periodically; the user therefore
holds several identity keys over time, of which one is *active*, and every sender key sealed to the user records
the id of the identity key it was sealed to.

A *sticky session* is an encryption session between a user and a *party* (a group, a collection of groups and
connections, or the user's own profile). It is a Signal sender-key session with a life cycle: after *N*
encryptions (the integrator's choice; 300 in Sticknet) it freezes and a new chain begins, which is what gives
backward secrecy at group scale. A session is named by its *stick id*, the party id followed by the chain id. The
sender holds an *encryption sender key* (chain key and signature key pair); each recipient holds the matching
*decryption sender key*. Sender keys are distributed through Signal pairwise sessions, one fresh pairwise session
per sender key, so that re-establishing the pairwise session again yields exactly that key (the *multiple pairwise
sessions* of the original paper).

Re-establishment works because the private halves of a user's identity keys, signed prekeys and prekeys are stored
on the server encrypted under a key derived from the user's password, and because the server keeps the sealed
sender keys and the prekeys they were sealed with. At login the client decrypts its keys, rebuilds its pairwise
sessions and its sticky sessions, and ratchets each chain to the step the server last saw. The password itself
never reaches the server: the client sends an Argon2id hash of it (*double hashing*), which the server hashes again
and stores.

## 3 What the audit found

Stated as properties the version 1 protocol lacked, in the audit's numbering:

- **X1, X2. Backup integrity and slot binding.** Each private key was encrypted with AES-256-CBC under its own
  Argon2id derivation (4 MiB, 3 passes, 2 lanes, one random salt per key), with no authentication tag. A change
  to the stored bytes decrypted to a different key with no error, and a ciphertext moved to another slot (another
  key id, another key type, another account) decrypted there. A client re-establishing its keys installed whatever
  the bundle contained, so a server that altered or swapped rows could leave a device holding keys it never
  generated. The audit's ProVerif model 03 demonstrates the swap.
- **A1. Unverifiable identity rotation.** A peer learned a user's current identity key from the server and had no
  way to tell a rotation from a substitution; the clients also overwrote a contact's stored identity key when a
  message arrived under a new one.
- **R13, R14. Rotation races.** Decrypting a sender key sealed to an older identity key swapped the device's
  active identity key for the duration of the call, process-wide; a rotation in two server requests left a window
  in which a bundle paired the new identity key with a signed prekey signed by the old one; and a device activated
  its new key before the server had accepted it.
- **A4. Chain-step regression.** A session's chain step was stored as the client sent it, so a stale device could
  move it backwards for the whole account, and message keys would be reused.
- **S1, S2, S4. Prekey retention and bundle distribution.** The server deleted a prekey on fetch at the fetcher's
  request, which destroyed the key that re-establishment of a sticky session later needs; any authenticated user
  could fetch anyone's bundles, without limit.
- **A7. Pairwise ciphertext typing.** The kind of a pairwise message (prekey message or ratchet message) was
  guessed by trying one decryption and falling back to the other, which turned some errors into retries.
- **T2, A2, A8. Key storage on the device.** The iOS key database was plain SQLite in a shared container; Android
  kept a plaintext copy of the identity key pair in preferences and, on old API levels, the database secret in the
  clear.
- **Password change.** A change re-encrypted the keys a device held locally, not the set the server held, so keys
  added by another device since login stayed under the old password and the account could not log in again.

## 4 Key backup format v2

The backup is the foundation of re-establishment, so it is the first change. The full contract, with test vectors,
is `server/KEY_BACKUP.md`.

**One derivation per account.** The client generates a 32-byte `backup_salt` once, when the account is created or
moved to v2, and derives

```
master = Argon2id(password, backup_salt)                      32 bytes, version 0x13
kek    = HKDF-SHA256(ikm = master, salt = ∅, info = "stick-kek-v2")   32 bytes
```

Two parameter sets exist, recorded in every ciphertext: 0x01 is 64 MiB, 3 passes, 4 lanes (RFC 9106's second
recommended setting); 0x02 is 32 MiB, 4 passes, 4 lanes, for a device where the first takes longer than about 1.5
seconds. The set is chosen once per account and then read from the account's rows, so one login costs one Argon2id
run instead of one per key, and the derived key is cached in memory for the unlocked session. The HKDF step
separates the key-encryption key from other keys an integrator may derive from the same master for its own data.

**Authenticated encryption, bound to the slot.** Each private key is sealed with AES-256-GCM under `kek`, a fresh
12-byte nonce, and associated data naming where the ciphertext belongs:

```
aad    = "stick-key-v2|" ∥ user_id ∥ "|" ∥ key_type ∥ "|" ∥ key_id      key_type ∈ {ik, spk, pk}
cipher = 0x02 ∥ parameter_set ∥ nonce(12)
         ∥ AES-256-GCM(kek, nonce, private_key(32), aad)                 32 + 16 bytes
```

A ciphertext moved to another key, another key type or another account fails authentication. The stored `salt`
field carries `backup_salt`, so every row is self-describing and a bundle decrypts without side information.

**Telling formats apart.** A v1 ciphertext is 64 bytes, a v2 ciphertext 62 bytes with a leading 0x02, so length
decides and the marker confirms. The server classifies rows with the same function the clients use and refuses
anything in neither format; an account may hold both formats at once while an older device still writes v1
prekeys, so the clients decide per row.

**Verified restore.** At login the client decrypts every row in its own format and, for every recovered private
key, checks that it pairs with the row's public key (the libraries sign a probe with the recovered scalar and verify
it with the stored public key). Any authentication failure, any padding or length error, and any pairing failure
fails the whole restore: nothing is installed and the login is reported as failed. This check also covers v1 rows,
so a tampered v1 row is refused rather than installed, and it is what the audit's model 03 asked for.

**Upgrade and password change.** When a login returns any v1 row, the client re-seals the full set in v2 under the
account's salt and submits it with the login password hash; the server verifies the password under the account's
row lock, requires every stored key to be covered with each id listed once, and writes all rows or none. The
password, its hash and its salt are untouched and no device is logged out. A password change follows the same
rule: the client fetches the server's full key set against the current password, re-seals keys and the
integrator's data under a fresh salt, and the server verifies the password first, under the lock, and refuses an
incomplete set. On the device, nothing the re-encryption produced is in force until the server has accepted the
change, so a refused change leaves the device as it was.

**The integrator's data.** The same primitive is offered for data an integrator protects with the account password
(Sticknet's Vault secrets and notes), with `aad = "stick-data-v2|" ∥ user_id ∥ "|" ∥ purpose`; the server stores
these as opaque strings and takes no part in them.

**What stays.** The login hash, `Argon2id(password, password_salt)` with the v1 parameters, double-hashed by the
server, is unchanged; upgrading it is a separate step with its own version field.

## 5 Identity key chain and trust on first use

Refreshing identity keys heals a leaked key over time, but only if a peer can tell a rotation from a substitution.
Version 2 links successive identity keys by signature and gives the clients a trust record per contact. The
contract is `server/IDENTITY_CHAIN.md`.

**The chain.** When a user rotates, the retiring identity key signs the new one, with XEdDSA over

```
"stick-ik-rotation|" ∥ new_key_id ∥ "|" ∥ new_public_key(base64) ∥ "|" ∥ timestamp
```

and the new key is uploaded with its predecessor's id and that signature. The server stores both and never changes
them; it cannot forge a link, because it holds no identity private key, and it does not verify links, because a
server that could forge the chain is exactly what the chain protects against. The *chain* of a key is the sequence
from the oldest key reachable through predecessors (the *root*) to that key. Every key bundle the server hands out
carries the chain ending at the bundle's identity key, read in the same locked transaction as the key itself, and a
receiver that meets an identity key it has not seen, inside a prekey message, can fetch that key's chain.

**The trust record.** For each contact, a client keeps the *root* it first met the contact with, the key *in use*
with its id once a chain has named it, a *pending* key met in a message but not yet judged, and whether the user
verified the contact. The first key a client meets is pinned as both root and key in use: trust on first use. A
chain presented later is judged as

- *trusted* when it ends at the key in use, or when its links verify and it passes through the key in use (a
  rotation), or when it verifies from the root while bypassing the key in use and ends at a higher key id (another
  device of the contact rotated from an earlier key); the key in use moves to the chain's end, the root does not;
- *changed* when a verified chain reaches neither the key in use nor the root, or reaches the root but ends at a key
  id not above the one in use, which points back to a retired key;
- *invalid* when a link does not verify and the chain does not end at the key in use.

A bundle's chain must end at the bundle's own identity key before a session is built from it; a chain for some
other key vouches for nothing. A key that arrives in a message under a key other than the one in use is recorded as
pending and judged against the fetched chain, not written over the record: a sender key sealed before a rotation and
fetched after it is accepted because its key is in the chain, and a key the chain does not list is a change. The
user's acceptance of a change makes the chain's start the new root.

**Safety number.** The 60-digit safety number is derived from the two root keys and user ids (SHA-512 over
root ∥ user id, six 5-digit groups per side, the two halves in lexical order). It is the same on both sides and
unchanged by rotations, so one out-of-band comparison covers every later rotation; it changes only when a root is
accepted anew. A device takes its own root from the chain the server serves for its account only when the links
verify and the first key is one the device holds under that id, so the server cannot put a root of its choosing in
front of the account's keys.

**Identity mode.** What a client does with a *changed* or *invalid* verdict is a setting the server serves and the
client reads at start-up: `off` accepts silently, `warn` tells the user and continues, `enforce` tells the user and
refuses to build a session towards the contact until the change is accepted. Decryption of a message that already
arrived is never refused, as in Signal; the mode governs what the device seals to the contact. The setting exists
because the chain cannot vouch for the past: keys rotated before chaining carry no signature, so during the
transition a rotation by an older client shows at peers as a change without a chain. Moving the mode is a server
configuration change, not a client release.

**Two devices.** Two devices of one account may rotate independently from the same key, each signing its new key
with the one it held. The server stores both branches; the active key is the last one activated, its chain follows
its own predecessors, and a peer that pinned an earlier key verifies either branch.

## 6 Rotation, decryption and session management

**Rotation as one transaction.** A rotation uploads the new identity key together with a signed prekey signed by
it, and the server activates both under the user's row lock, so a bundle never pairs an identity key with a signed
prekey from another rotation. On the device, the new pair is prepared but not activated until the server has
accepted it; a refused upload leaves the device on its current keys. Uploads that repeat a known key are retries
that change nothing, and a repeated id with a different key is a conflict.

**Decryption bound to a key.** A sender key sealed to an older identity key is opened with a protocol store bound
to that key by id. Nothing process-wide changes, so a rotation or another decryption running at the same time is
unaffected. Standard (non-sticky) sender keys now name the recipient's identity key too, which sticky sender keys
always did, so a recipient that rotated between the sender's bundle fetch and its own fetch of the key opens it
with the right key.

**Bundles under lock.** The server reads the active identity key, the active signed prekey and the prekey it hands
out under the user's row lock, the same lock rotations write under, so two fetches cannot receive the same prekey.

**Monotonic chain steps.** The server updates a sticky session's chain step only forwards and atomically
(`update(step) where step < new_step`), and validates the step as an integer within the session's life cycle. On
the client, re-establishing a session whose local record already holds a higher iteration keeps the local state
instead of rewinding, so a stale device can no longer cause message keys to be reused. (Two devices encrypting
concurrently on one chain can still pick the same iteration; see Section 10.)

**Prekey retention decided by the server.** A fetched prekey is marked used and timestamped rather than deleted. A
retention job deletes used prekeys that no sender key references after a grace period; a prekey that wraps a sender
key is never deleted, because its private half is what re-establishes the session on a new device. The fetcher's
flag is still accepted but no longer decides retention. A sender key whose prekey has gone is stored and served
without the link, and a client that finds no local session for a chain the server reports starts the next chain.

**Authorised, metered distribution.** A key bundle may be fetched for a user only by that user, a connection, a
member of a common group, an invitee of the group named, or, when the request names a session, a participant of
that session; the same rule covers sender-key fetches. Bundle fetches are rate-limited per caller. Both were
introduced in a shadow mode that logged its decisions against real traffic before enforcing.

**Typed pairwise ciphertexts.** A pairwise ciphertext may carry a leading type byte (3 for a prekey message, 2 for
a ratchet message; a Signal message begins with 0x33, so the byte is unambiguous). Receivers read it and no longer
guess; senders start writing it in a later release, once every receiver reads it.

## 7 Storage and failure behaviour on the device

The key database is encrypted at rest. On iOS it is a SQLCipher database with the first 32 bytes, the SQLite header,
left in plaintext, which keeps the system from terminating a suspended application that holds the file in a shared
container; its 256-bit key lives in the Keychain, not synchronised, and a database left in plain SQLite by an
earlier version is encrypted in place on first open. On Android the database secret is sealed with the hardware
Keystore and the plaintext copy of the identity key pair that earlier versions kept in preferences is gone; the
schema migrates instead of being dropped, sender keys are keyed by their full name instead of a 32-bit hash, and
nothing is backed up to the cloud. A database whose key is lost (a device migration, a reset Keystore) is deleted
and reported, and the keys come back from the server at the next login.

Every path that takes server or peer input fails closed: a ciphertext in no known format, a key that does not pair
with its public key, a malformed chain or a malformed bundle is refused with a typed error, and no library call
terminates the process on such input. Secrets are checked for length before they are sliced, and file encryption
streams from file to file with the authenticated length carried so that padding is never returned as content.

## 8 Compatibility and rollout

Three rules governed every change, because the installed base could not be asked to re-register:

1. Every new wire or storage format carries a marker, and every reader keeps the previous format. A v1 backup row,
   an unchained identity key, an untyped pairwise ciphertext and a sender key without an identity key id are all
   still read.
2. The server learns to read a new thing before any client sends it. The server library shipped first (1.3.0,
   1.3.1, 1.4.0), each release additive, with request fields optional and response fields new; an installed client
   sees no difference until it is updated.
3. Behaviour that might otherwise need a second client release is a mode the client reads from the server at
   start-up: the identity mode, and the authorisation and throttle flags, which moved from shadow to enforcing
   without a client change.

The clients then shipped in one release (Android and iOS 1.3.x, handlers 1.4.x), which upgrades an account's
backup to v2 in the background after its first login and starts chaining identity keys at its next rotation.
Retiring v1 is a counting exercise: the server reports the private-key rows still in v1 and the accounts holding
one, and the v1 reader can go once the count has been zero for a release cycle.

## 9 Security analysis

**Threat model.** The original paper's threat model stands: an untrusted network, an untrusted service provider,
malicious participants, and the compromise of a user's keys or session state. Version 2 makes one assumption
explicit that version 1 had only implied: the server, or anyone holding its keys, may alter or substitute anything
it stores or serves, and the protocol must detect this wherever a client would otherwise install a key or build a
session on the server's word.

**Properties gained.**

- *Backup integrity and slot binding.* A stored private key that was altered, or moved to another slot or account,
  fails authentication, and a restore installs nothing unless every key authenticates and pairs with its public
  key. The server cannot leave a device with a key it did not generate. One Argon2id run per account also lets the
  parameters rise to a memory-hard setting that was impractical per key.
- *Verifiable rotation, continuity from first contact.* A peer that verified any one identity key of a contact
  (by safety number) accepts every later key that descends from it by signature and rejects one that does not; a
  server substitution is a visible identity change. The safety number is stable across rotations because it is
  over roots.
- *Rotation atomicity and key-bound decryption.* No bundle pairs keys from different rotations, no device runs
  ahead of the server, and no decryption changes global state.
- *Chain-step monotonicity.* A stale device cannot rewind a session's step, so message keys are not reused by that
  path.
- *Re-establishment preserved.* The prekeys that re-establishment depends on are retained by the server's rule, not
  destroyed by a fetcher's flag.
- *Distribution under authorisation.* Key material is handed out by relationship or session membership and under a
  rate limit, which closes the enumeration and prekey-exhaustion paths.

**Limits.**

- *First contact is trust on first use.* The chain vouches for continuity from the first key a client met, not
  for that key's authenticity. Verifying the safety number out of band remains the only guarantee against a
  substitution at first contact, as in Signal.
- *Pre-chain history is unverifiable.* Keys rotated before chaining carry no signature, so a contact's history
  before version 2 cannot be checked; during the transition, a legacy key met in old material reads as a change,
  and the identity mode is kept at `warn` or `off` until that history has aged out or is handled by a planned
  extension (Section 10).
- *A leaked retired key.* The chain stops a leaked retired key from being presented as the current one, not from
  being used where it was legitimately used before: it still opens sender keys that were sealed to it.
- *Concurrent devices on one chain.* Monotonic steps prevent rewinding, not two devices choosing the same
  iteration at the same time; see Section 10.
- *The login hash.* The password hash sent at login keeps the version 1 Argon2id parameters; its upgrade is a
  separate step.

**Formal models.** The five Verifpal models of version 1 (pairwise session, sticky session, re-establishment,
backward secrecy, malicious participant) and the properties they prove are unchanged by version 2, which does not
alter the session constructions. The audit's ProVerif models reproduce the backup slot swap against version 1. The
re-establishment model is to be extended so that the slot is part of the associated data, and the pairwise model
so that the guarded identity key becomes a guarded root with signed successors; both are in progress, and the
claims of Section 9 for the new constructions rest on the standard properties of AES-GCM with associated data and
of XEdDSA until they are done.

## 10 Limitations and future work

- **Pre-chain identity keys.** Every account that existed before version 2 holds identity keys no chain can reach,
  and sender keys sealed to them are met again at every fresh login. The planned extension has the server list a
  user's pre-chain keys, frozen for a contact at the moment it is first pinned, and the clients accept such a key
  for incoming material only, never for the key a session is built towards; this trusts the server's word about the
  pre-chain era to the same extent trust on first use already does, and lets the identity mode move to `warn` and
  then `enforce`.
- **Server-reserved chain steps.** Two devices encrypting concurrently on one sticky session can pick the same
  iteration. An atomic server-side increment the client requests before encrypting removes the collision; per-device
  sub-chains would be a protocol change for a later revision.
- **The login hash.** Moving the login hash to the version 2 parameter set needs a per-user version field and a
  re-hash on the next successful login.
- **Writing typed pairwise ciphertexts**, once every receiver reads them, and retiring the heuristic.
- **Retiring version 1** of the backup once the server's count of v1 rows has been zero for a release cycle.
- **Formal models** for the version 2 backup and the identity chain, in Verifpal and ProVerif, and the computational
  model in CryptoVerif, as the original paper proposed.
- From the original paper, still open: a biometric key derivation for users who lose both password and device, and
  perfect backward secrecy for a re-establishable session.

## 11 Conclusion

Version 1 of the Stick protocol showed that end-to-end encrypted sessions can be re-established across reinstalls
and devices without giving up forward secrecy, and can gain backward secrecy at group scale. Its re-establishment,
however, trusted the server for two things it should not have: the integrity of the user's backed-up keys and the
provenance of a contact's identity key. Version 2 removes both: the backup authenticates and binds every key to its
slot under one memory-hard derivation per account, and identity keys are chained by signature so that a rotation is
verifiable and a substitution is a visible change, anchored by a safety number that survives rotations. Around
these, rotations are atomic, decryption is bound to named keys, chain steps only advance, prekeys are retained by
the server's rule, key material is distributed under authorisation, and the clients refuse what they cannot verify.
Every change arrived with a marker and a reader for what came before, so the protocol's users upgraded in place.

## References

1. O. Basem, A. Ullah, H. Ragab Hassen, "Stick: an End-to-End Encryption Protocol Tailored for Social Network
   Platforms," IEEE Transactions on Dependable and Secure Computing, 2022.
2. D. Bertola, "Security Audit of the Stick Protocol," revision 1.2, 2026 (report to the project, unpublished).
3. M. Marlinspike, T. Perrin, "The X3DH Key Agreement Protocol," Signal, 2016; "The Double Ratchet Algorithm,"
   Signal, 2016.
4. A. Biryukov, D. Dinu, D. Khovratovich, "Argon2: the memory-hard function for password hashing and other
   applications," RFC 9106, 2021.
5. H. Krawczyk, P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, 2010.
6. T. Perrin, "The XEdDSA and VXEdDSA Signature Schemes," Signal, 2016.
7. Stick protocol repository: `server/KEY_BACKUP.md` (key backup format), `server/IDENTITY_CHAIN.md` (identity
   key chain), changelogs of the server library (1.3.0 to 1.4.0), the Android and iOS libraries (1.3.0 to 1.3.4)
   and the client handlers (1.3.0 to 1.4.1), and `FormalVerification/VerifpalModels`.

## Appendix A. Formats and parameters

| Item | Version 1 | Version 2 |
|---|---|---|
| Private-key derivation | Argon2id per key: 4 MiB, 3 passes, 2 lanes, salt per key | Argon2id per account: 64 MiB, 3 passes, 4 lanes (set 0x01) or 32 MiB, 4 passes, 4 lanes (set 0x02), one `backup_salt`; then HKDF-SHA256 with info `stick-kek-v2` |
| Private-key cipher | AES-256-CBC, PKCS#7, no tag: IV(16) ∥ ct(48), 64 bytes | AES-256-GCM: 0x02 ∥ set(1) ∥ nonce(12) ∥ ct(32) ∥ tag(16), 62 bytes |
| Associated data | none | `stick-key-v2\|user_id\|key_type\|key_id`; `stick-data-v2\|user_id\|purpose` for integrator data |
| Restore | install what decrypts | authenticate, pair with the public key, install all or nothing |
| Identity key record (server) | key id, public, active | plus `prev_key_id`, `signature` (XEdDSA over `stick-ik-rotation\|id\|public\|timestamp`) |
| Bundle | IK, SPK, OPK, ids | plus the identity key chain to the bundle's key, read under the user's lock |
| Sender key (standard) | key | plus the recipient's identity key id |
| Chain step (server) | stored as sent | `step < new_step`, within the life cycle |
| Prekey after fetch | deleted at the fetcher's request | marked used; pruned after a grace period unless a sender key references it |
| Pairwise ciphertext | untyped | optional leading type byte (3 prekey, 2 ratchet), read now, written later |
| Login hash | Argon2id (4 MiB, 3, 2) over password and salt, double-hashed by the server | unchanged |

## Appendix B. Library versions carrying version 2

Server library 1.4.0 (PyPI `stick-protocol-server`); Android library 1.3.2 (JitPack tag `1.3.2`); iOS library
1.3.4 (CocoaPods `StickProtocol`, tag `ios-1.3.4`); client handlers 1.4.1 (`stick-protocol-handlers`).
