# The Stick Protocol, Version 2

**Authenticated key backup, verifiable identity rotation, and hardened session management for re-establishable
end-to-end encryption**

Omar Basem, Sticknet. December 2026. Draft.

## Abstract

The Stick protocol (IEEE TDSC, 2022) extends the Signal protocol with *sticky sessions*: group encryption sessions
that a user can re-establish after reinstalling the application or moving to another device, in an asynchronous
multi-device setting, with forward secrecy and with backward secrecy every *N* encryptions. Re-establishment works
because the protocol keeps the user's private keys on the server, encrypted under a password-derived key, and
keeps the prekeys that sealed each sender key. An external security audit of the protocol and its four libraries
in 2026 found that this retained material was poorly protected and not authenticated: a key could be altered or
moved between slots by the server without the client noticing, the password-derived key was far cheaper to guess
than the standards allow, and a substituted identity key could not be told from a rotated one. The audit also
found a number of defects in how sessions, prekeys and rotations were managed. Version 2 of the protocol closes
these without changing what the protocol does for its users. This paper describes the changes: a key backup format
with one memory-hard derivation per account and every ciphertext authenticated and bound to its slot; identity keys
chained by signature, with trust on first use and a safety number that survives rotations; atomic rotations and
decryption bound to a named key; monotonic chain steps, server-decided prekey retention and authorised key-bundle
distribution; and fail-closed behaviour throughout the clients. It also states precisely, for the first time, the
forward secrecy a re-establishable session can have: the retained key set is what makes re-establishment possible,
and the protocol's guarantees are stated against leakage of ephemeral and chain state, with the password as the
protection of the retained set. Every change ships with a format marker and a reader for the old format, so an
installed client keeps working against the new server and upgrades in place.

## 1 Introduction

The Stick protocol answers a need that messaging protocols do not: on a social network, a user who reinstalls the
application or opens it on a second device expects every post they shared or received to still decrypt. Signal's
sessions cannot do this by design, since their forward secrecy rests on deleting key material. Stick keeps that
material instead: the user's private keys are stored on the server encrypted under the user's password, and the
prekeys that sealed each group sender key are kept so that the sender key can be opened again on a new device.
The design, its Verifpal models and its evaluation are in the original paper [1].

In October 2026 the protocol and its four libraries (Android, iOS, server, client handlers) went through an
external security audit [2]: ten ProVerif models translated from the published Verifpal models and strengthened
with injective correspondences, weak-secret queries and phased compromise, followed by a reading of every source
file against them. The audit reported 47 findings, eleven of high severity, concentrated in four areas. Identity
verification did not take place: the libraries accepted any identity key presented for a contact, and the trust
layer the code comments pointed to did not exist. No private key the server held was ever deleted. One-time prekeys
were never destroyed and could be exhausted by any account. And the password protecting the backup was derived at
a cost below the standards and, in the clients' restore path, used to decrypt keys that nothing authenticated.

Those four areas are not all defects. Two of them describe the protocol's design: a session that can be
re-established on a device that holds nothing must be able to recover its keys from the server, so the keys that
sealed its sender keys cannot be deleted, and an identity key that rotates on a schedule cannot be pinned the way
libsignal's trust store expects. A companion assessment went through the audit item by item and recorded, for each,
whether it stood, was over-rated, was already handled, was a design decision, or did not hold. The retention of
prekeys and retired keys, the re-decryption of sticky content and the password item's synchronisation were recorded
as design; everything that stood was fixed. What the audit did show about the design is that its consequences had
not been stated: the original paper claims *perfect* forward secrecy for the exchange of sender keys, and that is
not what a retained key set gives. Version 2 therefore has two parts. One is a set of changes to the protocol and
its libraries. The other is a precise statement of what the protocol guarantees and against whom, which this paper
gives in Section 9.

Version 2 is not a redesign. Sticky sessions, multiple pairwise sessions, the session life cycle, refreshing
identity keys and double hashing are unchanged, and a reader of the original paper will recognise every mechanism.
What changes is what the protocol takes on the server's word, how expensive the retained material is to attack, and
how the libraries behave on input they cannot verify. This paper is about the protocol; the application that uses
it is mentioned only where a choice was left to the integrator.

Section 2 recalls the protocol in the terms used throughout. Section 3 states what the audit found, as properties
version 1 lacked and as design decisions it surfaced. Sections 4 to 7 describe the changes. Section 8 covers
compatibility and rollout, which were design constraints rather than afterthoughts. Section 9 states the security
properties, their limits, and the state of the formal models. Section 10 lists what remains open.

## 2 The protocol, in brief

A user holds three kinds of Curve25519 keys, as in Signal [3]: a long-term *identity key* (IK), a *signed prekey*
(SPK), and a pool of *one-time prekeys* (OPK). Stick refreshes the identity key periodically (monthly in the
reference integration); the user therefore holds several identity keys over time, of which one is *active*, and
every sender key sealed to the user records the id of the identity key it was sealed to.

A *sticky session* is an encryption session between a user and a *party* (a group, a collection of groups and
connections, or the user's own profile). It is a Signal sender-key session with a life cycle: after *N* encryptions
(an integrator setting; 300 in the reference integration) it freezes and a new chain begins, which is what gives
backward secrecy at group scale. A session is named by its *stick id*, the party id followed by the chain id. The
sender holds an *encryption sender key* (a chain key and a signature key pair); each recipient holds the matching
*decryption sender key*. Sender keys are distributed through Signal pairwise sessions, one fresh pairwise session
per sender key, so that re-establishing the pairwise session again yields exactly that key (the *multiple pairwise
sessions* of the original paper). A frozen session is never used to encrypt again, but its content can be decrypted
again at any time: re-decryption is what a social network needs, and it is why sticky content is outside the
anti-replay rules a messenger would apply.

Re-establishment works because the private halves of a user's identity keys, signed prekeys and prekeys are stored
on the server encrypted under a key derived from the user's password, and because the server keeps the sealed sender
keys and the prekeys they were sealed with. At login the client decrypts its keys, rebuilds its pairwise sessions
and its sticky sessions, and ratchets each chain to the step the server last saw. The password itself never reaches
the server: the client sends an Argon2id hash of it (*double hashing*), which the server hashes again and stores.
The password is also kept on the device, in the platform's protected storage, so that prekey refills and rotations
can seal new keys without asking for it.

Three consequences of this design are worth holding in mind, because the audit returned to each of them.

- The keys that sealed a sender key, the identity key, signed prekey and one-time prekey on the recipient's side,
  must be kept for as long as that sender key may need to be opened on a new device. "Retired" keys in Stick are
  not retired; they are the keys of an earlier period, still in use for re-establishment.
- The password-derived key protects the whole retained set. Its cost per guess is a protocol parameter, not an
  implementation detail.
- An identity key that rotates monthly cannot be the thing a peer pins, and re-establishment presents sender keys
  sealed to earlier identity keys as a matter of course. Trust must be anchored in something that survives rotation.

## 3 What the audit found

### 3.1 Defects

Stated as properties the version 1 protocol lacked, with the audit's identifiers (A for Android, I for iOS, S for
server, H for handlers, X for cross-component).

- **Backup integrity and slot binding (X2, I5).** Each private key was encrypted with AES-256-CBC under its own
  Argon2id derivation and a random salt stored beside it, with no authentication tag and nothing binding the
  ciphertext to its slot. A change to the stored bytes decrypted to a different key with no error from the cipher,
  and a cipher-and-salt pair moved to another slot (another key id, another key type, another account) decrypted
  there. The restoring client installed what the bundle contained without checking that the recovered private key
  matched the slot's declared public key, so a server that altered or swapped rows could leave a device holding
  keys it never generated, and on iOS a malformed bundle terminated the process. The audit's ProVerif model of
  re-establishment exhibits the swap.
- **Cost of a guess (X1, S5).** Argon2id ran at 4 MiB, 3 passes, 2 lanes at every call site on both platforms,
  below RFC 9106's constrained profile (64 MiB, 4 lanes) and below the lightest setting OWASP considers adequate,
  and the server library imposed no limit on password attempts. Because the retained set is protected by nothing
  else, the cost of a guess is what bounds an attacker who obtains the server's database.
- **Unverifiable identity (A1, I4).** The clients' trust stores answered that every identity key was trusted, the
  Android store never updated a contact's key and the iOS store never wrote one, and no layer above decided trust.
  A peer learned a user's current identity key from the server and had no way to tell a rotation from a
  substitution.
- **Rotation races (companion review R13, R14).** Decrypting a sender key sealed to an older identity key swapped
  the device's active identity key for the duration of the call, process-wide; a rotation in two server requests
  left a window in which a bundle paired the new identity key with a signed prekey signed by the old one; and a
  device activated its new key before the server had accepted it.
- **Chain-step regression (A4).** A session's chain step was stored as the client sent it, and a restoring device
  reset the chain and re-advanced it by that value with no comparison, so a stale device could move it backwards
  for the whole account, and a message key, with its AES key and IV, would be used for a second plaintext.
- **Prekey handling and bundle distribution (S1, S3, S4).** The server deleted a prekey on fetch when the fetcher
  said the bundle was for a standard session, which destroyed the key that re-establishment of a sticky session
  later needs; any authenticated account could fetch anyone's bundles, without limit, consuming a prekey per read,
  and could resolve any group id to its member list.
- **Pairwise ciphertext typing (A7).** The kind of a pairwise message (prekey message or ratchet message) was
  guessed by trying one decryption and falling back to the other, which turned some errors into retries.
- **Key storage on the device (A2, A8, A10, I8).** Android kept a plaintext copy of the identity key pair in
  preferences, with no backup exclusion, and on old API levels the database secret in the clear; a schema upgrade
  dropped every table; the iOS reset cleared the wrong collection.
- **Password change (I7, companion review).** A change re-encrypted the keys a device held locally, not the set the
  server held, so keys added by another device since login stayed under the old password and the next login
  failed as a whole; on iOS the stored password was not updated.
- **Request hygiene (S6 to S11, H1 to H7).** A sender-key fetch returned the owner's phone number; no transactions
  or locks guarded concurrent rotation; responses were consumed unvalidated; the two reference implementations
  disagreed on the wire contract.

### 3.2 Design decisions the audit surfaced

Three high-severity items describe the protocol rather than a defect in it, and the assessment recorded them as
design. They are listed here because Section 9 depends on them.

- **Retention (A3, I3, S2, S12).** The clients do not delete a one-time prekey after use and the server keeps a
  prekey that sealed a sender key, together with the identity keys and signed prekeys of earlier periods, each
  private half encrypted under the password. Deleting any of them would end re-establishment for every session of
  that period. The audit's objection is that this makes the forward secrecy of X3DH, which rests on destroying the
  one-time prekey, conditional on the password; that is correct, and it is the trade the protocol makes.
- **Re-decryption (A5).** Sticky content is exempt from anti-replay and the receiving chain does not consume message
  keys, because the same post must decrypt again on every device and after every reinstall.
- **The stored password (I1, I2).** The password is kept in the platform's protected storage and, on iOS, in the
  synchronised Keychain, so that it survives a device loss and the user can recover it. The Keychain is encrypted
  storage and iCloud Keychain is end-to-end encrypted; what synchronisation changes is the number of trusted devices
  it can be read from, which the original paper accepted in exchange for recovery.

## 4 Key backup format v2

The backup is the foundation of re-establishment, so it is the first change. The full contract, with test vectors,
is `server/KEY_BACKUP.md`.

**One derivation per account.** The client generates a 32-byte `backup_salt` once, when the account is created or
moved to v2, and derives

```
master = Argon2id(password, backup_salt)                      32 bytes, version 0x13
kek    = HKDF-SHA256(ikm = master, salt = ∅, info = "stick-kek-v2")   32 bytes
```

Two parameter sets exist, and every ciphertext names the one it was made with: 0x01 is 64 MiB, 3 passes, 4 lanes,
RFC 9106's recommended profile for constrained memory [4]; 0x02 is 32 MiB, 4 passes, 4 lanes, for a device on
which the first takes longer than about 1.5 seconds. The set is chosen once per account and then read from the
account's rows, so a device that could decrypt the bundle at login can seal with the same set, and one login costs
one Argon2id run instead of one per key. That is also what makes the higher cost affordable: at one run per key,
raising the memory sixteenfold would have made login take minutes. The derived key is cached in memory for the
unlocked session and never written to disk. The HKDF step [5] separates the key-encryption key from other keys an
integrator may derive from the same master for its own data, so one derivation serves all of them. The server
refuses a ciphertext naming a parameter set it does not know; adding a set is a library release first, then
clients.

**Authenticated encryption, bound to the slot.** Each private key is sealed with AES-256-GCM under `kek`, a fresh
12-byte nonce, and associated data naming where the ciphertext belongs:

```
aad    = "stick-key-v2|" ∥ user_id ∥ "|" ∥ key_type ∥ "|" ∥ key_id      key_type ∈ {ik, spk, pk}
cipher = 0x02 ∥ parameter_set ∥ nonce(12)
         ∥ AES-256-GCM(kek, nonce, private_key(32), aad)                 32 + 16 bytes
```

A ciphertext moved to another key, another key type or another account fails authentication. The stored `salt`
field of every v2 row carries `backup_salt`, so each row is self-describing and a bundle decrypts without side
information. (Two devices upgrading an account at the same time may each pick a salt; the last complete upload
wins, and a client derives once per distinct salt and parameter set it meets.)

**Telling formats apart.** A v1 ciphertext is 64 bytes, a v2 ciphertext 62 bytes with a leading 0x02, so length
decides and the marker confirms. The server classifies rows with the same function the clients use and refuses
anything in neither format; an account may hold both formats at once while an older device still writes v1
prekeys, so the clients decide per row.

**Verified restore.** At login the client decrypts every row in its own format and, for every recovered private
key, checks that it pairs with the row's public key: the libraries sign a probe with the recovered scalar and
verify it with the stored public key. Any authentication failure, any padding or length error, and any pairing
failure fails the whole restore. Nothing is installed and the login is reported as failed. The check also covers v1
rows, so a tampered v1 row is refused rather than installed. This is the property the audit's re-establishment
model asked for; the pairing check is also the oracle an offline attacker already had, now used on the defender's
side.

**Upgrade.** When a login returns any v1 row, the client re-seals the full set the login returned in v2, under the
account's existing salt if any v2 row is present and otherwise a fresh one, and submits it with the login password
hash. The server verifies the password under the account's row lock, against the hash the row holds at that moment,
requires every stored key to be covered with each id listed once, every cipher to be v2 and every salt to be the
account's one salt, and writes all rows in one transaction or none. The password, its hash and its salt are
untouched and no device is logged out.

**Password change.** A change follows the same completeness rule, now for the right set: the client re-seals the
server's full key set, fetched against the current password, under the new password and a fresh salt, together
with the integrator's data under that salt; the server verifies the current password under the lock, refuses an
incomplete set, and writes all or nothing. On the device, nothing the re-encryption produced is in force until the
server has accepted the change, so a refused change leaves the device exactly as it was.

**The integrator's data.** The same primitive is offered for data an integrator protects with the account password,
with `aad = "stick-data-v2|" ∥ user_id ∥ "|" ∥ purpose` for a plaintext of any length; the server stores these as
opaque strings and takes no part in them.

**What stays.** The login hash, `Argon2id(password, password_salt)` with the v1 parameters, double-hashed by the
server, is unchanged; upgrading it is a separate step with its own version field. The server library requires the
integrating server to limit password attempts on the login and verification endpoints, which its docstrings now
state; the reference integration locks an account out after a threshold.

## 5 Identity key chain and trust on first use

Refreshing identity keys heals a leaked key over time, but only if a peer can tell a rotation from a substitution,
and only if the thing a peer trusts is not the key that rotates. Version 2 links successive identity keys by
signature and gives the clients a trust record per contact anchored in the first key met. The contract is
`server/IDENTITY_CHAIN.md`.

**The chain.** When a user rotates, the retiring identity key signs the new one, with XEdDSA [6] over the UTF-8
bytes of

```
"stick-ik-rotation|" ∥ new_key_id ∥ "|" ∥ new_public_key(base64) ∥ "|" ∥ timestamp
```

where the id and the timestamp are the decimal digits the server stores and returns, so what a client signs is
always what a peer reads back. The new key is uploaded with its predecessor's id and that signature. The server
stores both and never changes them. It cannot forge a link, because it holds no identity private key, and it does
not verify links, because a server that could be trusted to verify the chain is exactly what the chain is for. The
*chain* of a key is the sequence from the oldest key reachable through predecessors (the *root*) to that key.
Every key bundle the server hands out carries the chain ending at the bundle's identity key, read in the same
locked transaction as the key itself, and a receiver that meets an identity key it has not seen, inside a prekey
message, can fetch that key's chain.

**The trust record.** For each contact, a client keeps the *root* it first met the contact with, the key *in use*
with its id once a chain has named it, a *pending* key met in a message but not yet judged, and whether the user
verified the contact. The first key a client meets is pinned as both root and key in use: trust on first use. A
chain presented later is judged as

- *trusted* when it ends at the key in use (that key is already trusted, so its history is not re-checked: a
  damaged signature in the server's copy cannot raise an alarm about an unchanged contact), or when its links
  verify and it passes through the key in use (a rotation), or when it verifies from the root while bypassing the
  key in use and ends at a key id above the one in use (another device of the contact rotated from an earlier key);
  the key in use moves to the chain's end, the root does not;
- *changed* when a verified chain reaches neither the key in use nor the root, or reaches the root but ends at a
  key id not above the one in use: ids grow per account, so that chain points back to a retired key, which the
  rotation was meant to leave behind;
- *invalid* when a link does not verify and the chain does not end at the key in use.

A bundle's chain must end at the bundle's own identity key before a session is built from it; a chain for some
other key vouches for nothing. A key that arrives in a message under a key other than the one in use is recorded
as pending and judged against the fetched chain, not written over the record: a sender key sealed before a rotation
and fetched after it is accepted because its key is in the chain, and a key the chain does not list is a change.
Decryption of a message that has arrived is never refused on account of its key: refusing inside the cipher would
fail before the chain could be fetched, and the key that sealed an old sender key is, by design, an older one. The
user's acceptance of a change makes the chain's start the new root. A contact judged changed is reported to the
user once, not once per message, and is judged again only when another key arrives, the user accepts, the mode
changes or the verdict has aged.

**Safety number.** The 60-digit safety number is derived from the two root keys and user ids: each side's half is
the first 30 bytes of SHA-512 over its root public key followed by its user id, read as six 5-byte integers each
reduced modulo 100000 and written with five digits; the two halves are joined in lexical order. It is the same on
both sides and unchanged by rotations, so one out-of-band comparison covers every later rotation, and it changes
only when a root is accepted anew. A device takes its own root from the chain the server serves for its account
only when the links verify and the first key is one the device holds under that id, so the server cannot put a
root of its choosing in front of the account's keys to make the number lie.

**Identity mode.** What a client does with a *changed* or *invalid* verdict is a setting the server serves in the
login bundle: `off` accepts silently, `warn` tells the user and continues, `enforce` tells the user and refuses to
seal anything to the contact until the change is accepted. The mode governs what the device sends, never what it
decrypts. The setting exists because the chain cannot vouch for the past: keys rotated before chaining carry no
signature, so during the transition a rotation by an older client shows at peers as a change without a chain, and
the server does not refuse such a rotation, since an older device that could no longer rotate would keep its key
indefinitely. Moving the mode is a server configuration change, not a client release.

**Two devices.** Two devices of one account may rotate independently from the same key, each signing its new key
with the one it held. The server stores both branches; the active key is the last one activated and its chain
follows its own predecessors, and a peer that pinned an earlier key verifies either branch. The other branch's key
stays readable by id, for sender keys that were sealed to it.

## 6 Rotation, decryption and session management

**Rotation as one transaction.** A rotation uploads the new identity key together with a signed prekey signed by
it, and the server activates both under the user's row lock, so a bundle never pairs an identity key with a signed
prekey from another rotation. On the device, the new pair is prepared but not activated until the server has
accepted it; a refused upload leaves the device on its current keys, and the next attempt prepares a fresh pair.
An upload that repeats a known key is a retry that changes nothing, and a repeated id with a different key is a
conflict.

**Decryption bound to a key.** A sender key sealed to an older identity key is opened with a protocol store bound
to that key by id. Nothing process-wide changes, so a rotation or another decryption running at the same time is
unaffected. Standard (non-sticky) sender keys now name the recipient's identity key too, as sticky sender keys
always did, so a recipient that rotated between the sender's bundle fetch and its own fetch of the key opens it with
the right key.

**Bundles under lock.** The server reads the active identity key, the active signed prekey and the prekey it hands
out under the user's row lock, the same lock rotations write under, so a fetch never sees a half-applied rotation
and two fetches cannot receive the same prekey.

**Monotonic chain steps.** The server records a session's chain step only when the new value is above the stored
one, with one conditional update so that two reports cannot interleave, and it rejects a value that is not a whole
number or is further ahead of the stored step than one session life cycle. On the client, re-establishing a session
whose local record already holds the chain at or beyond the server's step keeps the local state instead of
rewinding, decided before the sticky key is decrypted, and every operation on the account's own chains is
serialised. A stale device can no longer cause a message key to be reused by this path. Two devices encrypting
concurrently on one chain can still pick the same iteration; see Section 10.

**Prekey retention decided by the server.** A fetched prekey is marked used and timestamped rather than deleted. A
retention job deletes used prekeys that no sender key references after a grace period, in locked batches that
re-check for references; a prekey that sealed a sender key is never deleted, because its private half is what
re-establishes the session on a new device. The fetcher's flag is still accepted and no longer decides anything. A
sender key whose prekey has gone, or that was built from a bundle served by an exhausted pool, is stored and served
without the link, and a client that finds no local session for a chain the server reports starts the next chain
instead of staying unable to encrypt.

**Authorised distribution.** A key bundle may be fetched for a user only by that user, a connection, a member of a
common group, an invitee of the group named, or, when the request names a session, a participant of that session;
the same rule covers sender-key fetches, and resolving a session's member list requires membership. The protocol
requires the integrating server to meter the bundle endpoints per caller; the reference integration introduced
both rules in a shadow mode that logged its decisions against real traffic before enforcing them.

**Typed pairwise ciphertexts.** A pairwise ciphertext may carry a leading type byte (3 for a prekey message, 2 for
a ratchet message; a Signal message begins with 0x33, so the byte is unambiguous). Receivers read it and no longer
guess, and an untrusted-identity error is never retried; senders start writing it in a later release, once every
receiver reads it.

## 7 Storage and failure behaviour on the device

The key database is encrypted at rest. On iOS it is a SQLCipher database with the first 32 bytes, the SQLite header,
left in plaintext, which keeps the system from terminating a suspended application that holds the file in a shared
container; its key lives in the Keychain, not synchronised and bound to the device, and a database left in plain
SQLite by an earlier version is encrypted in place on first open. The password item keeps its synchronisation, for
the recovery the original design chose, under the stronger `whenUnlocked` protection class. On Android the database
secret is sealed with the Keystore on every supported API level, the plaintext copy of the identity key pair that
earlier versions kept in preferences is removed, the schema migrates instead of being dropped, sender keys are
keyed by their full name instead of a 32-bit hash two sessions could share, and the database and the library's
preferences are excluded from cloud backups and device transfers. A database whose key is lost (a device migration,
a reset Keystore) is deleted and reported, and the keys come back from the server at the next login.

Every path that takes server or peer input fails closed: a ciphertext in no known format, a key that does not pair
with its public key, a malformed chain or a malformed bundle is refused with a typed error, and no library call
terminates the process on such input. Secrets are checked for length before they are sliced; file encryption
streams from file to file and the decryptor is told the plaintext length so that padding is never returned as
content; the padding stream zero-fills instead of repeating the bytes before it. Logging is silent outside debug
builds, and a sender-key fetch no longer discloses the owner's phone number.

## 8 Compatibility and rollout

Three rules governed every change, because the installed base could not be asked to re-register:

1. Every new wire or storage format carries a marker, and every reader keeps the previous format. A v1 backup row,
   an unchained identity key, an untyped pairwise ciphertext and a sender key without an identity key id are all
   still read.
2. The server learns to read a new thing before any client sends it. The server library shipped first, in three
   additive releases (1.3.0, 1.3.1, 1.4.0), with every new request field optional and every new response field
   added beside the old ones; a client on the previous release sees no difference until it is updated.
3. Behaviour that might otherwise need a second client release is a setting the client reads from the server: the
   identity mode, and in the reference integration the authorisation and metering flags, which moved from shadow to
   enforcing without a client change.

The clients then shipped in one release (Android and iOS 1.3.x, handlers 1.4.x), which upgrades an account's
backup to v2 in the background after its first login and starts chaining identity keys at its next rotation.

The rules have one limit, which follows from the first: a reader keeps the old format, but an old reader cannot
learn the new one. Once an account has moved to v2, a device on the previous release keeps working while it stays
logged in, and its next login fails until the application is updated; a password change made from such a device
writes v1 and moves the account back, and the next login on a current device moves it forward again. Retiring v1
is a counting exercise: the server reports the private-key rows still in v1 and the accounts holding one, and the
v1 reader can go once the count has been zero for a release cycle.

## 9 Security analysis

### 9.1 Threat model

The original paper's threat model stands: an untrusted network, an untrusted service provider, malicious
participants, and the compromise of a user's keys or session state. Version 2 makes two assumptions explicit that
version 1 had only implied. First, the server, or anyone holding its keys, may alter or substitute anything it
stores or serves, and the protocol must detect this wherever a client would otherwise install a key or build a
session on the server's word. Second, an attacker may obtain the server's database and attack the retained key set
offline, and the protocol's only defence against that attacker is the cost of a password guess and the strength of
the password; no rate limit reaches an attack that never contacts the server.

### 9.2 What re-establishable sessions guarantee

This is the statement the original paper should have made. For the exchange of sender keys through pairwise
sessions, and for the content of a sticky session:

- *Forward secrecy against leakage of ephemeral and chain state.* A leaked ephemeral key, ratchet state or chain
  key reveals nothing sent before it, exactly as in Signal, and each sender key is exchanged through its own
  pairwise session, so one leaked exchange exposes one sender key.
- *Backward secrecy every N encryptions.* A leaked chain key is useless once the session has frozen and the next
  chain has begun, which happens after at most *N* encryptions.
- *The retained set is protected by the password.* The identity keys, signed prekeys and one-time prekeys of every
  period are kept, encrypted under the key of Section 4, because they are what re-establishes the sessions of that
  period. An attacker who obtains the server's database and the user's password obtains those keys and, with
  retained traffic, the X3DH secrets they protected. This is the forward secrecy that Signal's deletion of the
  one-time prekey gives unconditionally, made conditional on the password. It is the price of re-establishment, and
  version 2 pays it in the only currencies available: a memory-hard derivation at the standard's profile, run once
  per account so that it is affordable, authentication so that the set cannot be altered, and attempt limits on the
  online path.

The original paper's "perfect forward and backward secrecy for sharing sender keys" should be read as the first two
points above, with the third as their condition.

### 9.3 Properties gained in version 2

- *Backup integrity and slot binding.* A stored private key that was altered, or moved to another slot or account,
  fails authentication, and a restore installs nothing unless every key authenticates and pairs with its public
  key. The server cannot leave a device with a key it did not generate.
- *Cost of a guess.* One guess now costs an Argon2id run at 64 MiB with four lanes instead of 4 MiB with two, and
  the derivation is made once per account rather than once per key, which is what let the parameters rise.
- *Verifiable rotation, continuity from first contact.* A peer that verified any one identity key of a contact, by
  safety number, accepts every later key that descends from it by signature and sees one that does not as an
  identity change. The safety number is stable across rotations because it is over roots, and a device's own root
  cannot be chosen by the server.
- *Rotation atomicity and key-bound decryption.* No bundle pairs keys from different rotations, no device runs
  ahead of the server, and no decryption changes global state.
- *Chain-step monotonicity.* A stale device cannot rewind a session's step, so message keys are not reused by that
  path.
- *Re-establishment preserved.* The prekeys that re-establishment depends on are retained by the server's rule, not
  destroyed by a fetcher's flag.
- *Distribution under authorisation.* Key material is handed out by relationship or session membership and under a
  limit, which closes the enumeration and prekey-exhaustion paths, and with them the attack that removed the
  one-time prekey from every future handshake of a victim.

### 9.4 Limits

- *First contact is trust on first use.* The chain vouches for continuity from the first key a client met, not for
  that key's authenticity. Comparing the safety number out of band remains the only guarantee against a
  substitution at first contact, as in Signal.
- *Pre-chain history is unverifiable.* Keys rotated before chaining carry no signature, so a contact's history
  before version 2 cannot be checked. During the transition a legacy key met in old material reads as a change, and
  the identity mode is kept below `enforce` until that history is handled by the extension in Section 10.
- *A leaked retired key.* The chain stops a leaked retired key from being presented as the current one, not from
  being used where it was legitimately used before: it still opens sender keys that were sealed to it, and a message
  sent under it is accepted as one sealed before the rotation.
- *A one-time prekey is unsigned.* As in X3DH, the server can substitute the one-time prekey in a bundle it serves,
  so forward secrecy against the server itself rests on the signed prekey, which is retained by the same design.
- *Concurrent devices on one chain.* Monotonic steps prevent rewinding, not two devices choosing the same
  iteration at the same time; see Section 10.
- *The login hash.* The password hash sent at login keeps the version 1 Argon2id parameters; the server's second
  hash and the attempt limit are what protect it, and its upgrade is a separate step.
- *Sticky content and the post it belongs to.* A sticky ciphertext is not bound to the post it was attached to, so
  a party member could present one post's ciphertext as another's; binding it would change the sender-key message
  format and is left to a later revision.

### 9.5 Formal models

The five Verifpal models of version 1 (pairwise session, sticky session, re-establishment, backward secrecy,
malicious participant) and the properties they prove are unchanged by version 2, which does not alter the session
constructions; they have been migrated to the Verifpal 1.x language. The audit's ten ProVerif models, published in
the auditor's fork of the repository and proposed for inclusion, translate them and add controls. Two of their
results matter here. An ablation of the one-time prekey shows, with one term moved, that forward secrecy in the
handshake rests on DH4 alone, which is the formal ground for Section 9.2. And the re-establishment model fails
authentication and reports the password as guessable: the first is the slot swap, which Section 4 closes, and the
second is the offline attack, which Section 4 makes more expensive and nothing can remove. The models' replay
failures in concurrent sessions reflect the re-decryption the protocol wants, not a defect.

Models of the version 2 constructions are still to be written: the re-establishment model with the slot in the
associated data and the pairing check, which should turn its authentication verdict; and the pairwise model with
the guarded identity key replaced by a guarded root and signed successors, against which the auditor's unpinned
variant, where Bob takes the verification key from the network, should fail and the pinned one hold. Until they
are done, the claims of Section 9.3 for the new constructions rest on the standard properties of AES-GCM with
associated data and of XEdDSA, and on the test vectors every library checks against.

## 10 Limitations and future work

- **Pre-chain identity keys.** Every account that existed before version 2 holds identity keys no chain can reach,
  and sender keys sealed to them are met again at every fresh login. The planned extension has the server list a
  user's pre-chain keys, frozen for a contact at the moment it is first pinned, and the clients accept such a key
  for incoming material only, never as the key a session is built towards; this trusts the server's word about the
  pre-chain era to the same extent trust on first use already does, and lets the identity mode move to `warn` and
  then `enforce`.
- **Server-reserved chain steps.** Two devices encrypting concurrently on one sticky session can pick the same
  iteration. An atomic server-side increment the client requests before encrypting removes the collision;
  per-device sub-chains would be a protocol change for a later revision.
- **Sender-key rotation on membership change.** Signal rotates a group's sender keys when a member leaves; Stick
  starts a new chain only at the end of a life cycle. A server-triggered new chain on membership change fits the
  existing chain-id scheme and is recommended for a later revision.
- **Binding sticky ciphertexts to their post**, which needs associated data in the sender-key message.
- **The login hash.** Moving the login hash to the version 2 parameter set needs a per-user version field and a
  re-hash on the next successful login.
- **Writing typed pairwise ciphertexts**, once every receiver reads them, and retiring the heuristic.
- **Retiring version 1** of the backup once the server's count of v1 rows has been zero for a release cycle.
- **Formal models** for the version 2 backup and the identity chain, in Verifpal and ProVerif, and the computational
  model in CryptoVerif, as the original paper proposed.
- From the original paper, still open: a key derivation that does not depend on a password the user can forget,
  and perfect backward secrecy for a re-establishable session.

## 11 Conclusion

Version 1 of the Stick protocol showed that end-to-end encrypted sessions can be re-established across reinstalls
and devices, and can gain backward secrecy at group scale. It did so by keeping what Signal deletes, and it
described the result in Signal's terms. Version 2 keeps the design and corrects both the protection and the
description. The retained key set is now authenticated and bound to its slots under one memory-hard derivation per
account, so the server cannot alter it and a guess costs what the standard says it should; identity keys are chained
by signature so that a rotation is verifiable and a substitution is a visible change, anchored by a safety number
that survives rotations; rotations are atomic, decryption is bound to named keys, chain steps only advance, prekeys
are retained by the server's rule, key material is distributed under authorisation, and the clients refuse what
they cannot verify. And the guarantee is stated as it is: forward secrecy against leakage of ephemeral and chain
state, backward secrecy every *N* encryptions, and a retained set whose protection is the password. Every change
arrived with a marker and a reader for what came before, so the protocol's users upgraded in place.

## References

1. O. Basem, A. Ullah, H. Ragab Hassen, "Stick: an End-to-End Encryption Protocol Tailored for Social Network
   Platforms," IEEE Transactions on Dependable and Secure Computing, 2022.
2. D. Bertola, "Stick Protocol, Security Audit," revision 1.2, October 2026, with its ProVerif models at
   github.com/SDIGS/stick-protocol (report to the project; publication by the author to follow the agreed window).
3. M. Marlinspike, T. Perrin, "The X3DH Key Agreement Protocol," Signal, 2016; "The Double Ratchet Algorithm,"
   Signal, 2016.
4. A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, "Argon2 Memory-Hard Function for Password Hashing and
   Proof-of-Work Applications," RFC 9106, 2021.
5. H. Krawczyk, P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, 2010.
6. T. Perrin, "The XEdDSA and VXEdDSA Signature Schemes," Signal, 2016.
7. Stick protocol repository: `server/KEY_BACKUP.md` (key backup format), `server/IDENTITY_CHAIN.md` (identity
   key chain), the changelogs of the server library (1.3.0 to 1.4.0), the Android and iOS libraries (1.3.0 to
   1.3.4) and the client handlers (1.3.0 to 1.4.1), and `FormalVerification/VerifpalModels`.

## Appendix A. Formats and parameters

| Item | Version 1 | Version 2 |
|---|---|---|
| Private-key derivation | Argon2id per key: 4 MiB, 3 passes, 2 lanes, salt per key | Argon2id per account: 64 MiB, 3 passes, 4 lanes (set 0x01) or 32 MiB, 4 passes, 4 lanes (set 0x02), one `backup_salt`; then HKDF-SHA256 with info `stick-kek-v2` |
| Private-key cipher | AES-256-CBC, PKCS#7, no tag: IV(16) ∥ ct(48), 64 bytes | AES-256-GCM: 0x02 ∥ set(1) ∥ nonce(12) ∥ ct(32) ∥ tag(16), 62 bytes |
| Associated data | none | `stick-key-v2\|user_id\|key_type\|key_id`; `stick-data-v2\|user_id\|purpose` for integrator data |
| Restore | install what decrypts | authenticate, pair with the public key, install all or nothing |
| Identity key record (server) | key id, public, active | plus `prev_key_id` and `signature`, XEdDSA by the previous key over `stick-ik-rotation\|id\|public\|timestamp` |
| Bundle | IK, SPK, OPK, ids | plus the identity key chain to the bundle's key, read under the user's lock |
| Sender key (standard) | key | plus the recipient's identity key id |
| Chain step (server) | stored as sent | advanced only above the stored step, at most one life cycle ahead |
| Prekey after fetch | deleted at the fetcher's request | marked used; pruned after a grace period unless a sender key references it |
| Bundle fetch | any account, unmetered | self, connection, common group, invitee or session participant; metered by the integrator |
| Pairwise ciphertext | untyped | optional leading type byte (3 prekey, 2 ratchet), read now, written later |
| Safety number | none | 60 digits from the two root identity keys and user ids |
| Login hash | Argon2id (4 MiB, 3, 2) over password and salt, double-hashed by the server | unchanged |

## Appendix B. Library versions carrying version 2

Server library 1.4.0 (PyPI `stick-protocol-server`); Android library 1.3.2 (JitPack tag `1.3.2`); iOS library
1.3.4 (CocoaPods `StickProtocol`, tag `ios-1.3.4`); client handlers 1.4.1 (GitHub release `handlers-1.4.1`).
