<h1 align="center">ProVerif Models</h1>
<p align="center">Expected results, and what each verdict means</p>

Checked against ProVerif 2.05. How to run them is in the [root README](../../README.md); the output of each model is in
`outputs/`.

## Expected results

| Model | Secrecy | Authentication | Notes |
| --- | --- | --- | --- |
| `01_pairwise_session.pv` | holds | holds | The X3DH handshake as specified |
| `01_pairwise_session_no_opk.pv` | **fails** | holds | Same handshake, one-time prekey and DH4 removed |
| `02_sticky_session.pv` | holds | **fails** | Group messaging, no replay protection |
| `02_sticky_session_fixed.pv` | holds | *cannot be proved* | Replay protection via stored counters |
| `02_sticky_session_pass.pv` | holds | holds | Two messages unrolled, replay resistance from the ratchet alone |
| `03_re-establish.pv` | holds\* | **fails** | Backing up private keys to the server |
| `04_backward_secrecy.pv` | holds† | holds | Recovery after a chain key is compromised |
| `04_backward_secrecy_multi.pv` | holds† | **fails** | The same, concurrent sessions |
| `05_malicious_no_explicit_server.pv` | holds | holds | Signature checked against a known key |
| `05_malicious_no_explicit_server_multi.pv` | holds | **fails** | The same, concurrent sessions |
| `05_malicious_no_explicit_server_no_pinning.pv` | holds | **fails** | Bob accepts the signing key from the network, unpinned |

\* The private keys are never derivable, but the model also reports a successful guessing attack against the password.

† Refers to `postY`, sent after the compromise. Both `04_` models also query `postX`, which is meant to fail.

## Reading a verdict

| Output | Meaning |
| --- | --- |
| `not attacker(secret) is true` | The good outcome. The attacker never obtains the value |
| An authentication query `is false` | ProVerif found a concrete attack |
| `cannot be proved` | Settled neither way, which says something about the tool and nothing about the protocol |
| `Weak secret X is false` | The query asks whether the value resists offline guessing, so this verdict means guessing succeeded |

Most of the time only the `Verification summary` at the end of an output matters. When a query fails, the `Derivation`
above it lists each step of the attack. Two details are easy to misread:

- `attacker_p1` means phase 1, after keys are leaked: a value can be safe before the compromise and reachable after it.
- A failure followed by `RESULT (but event(...) is true.)` means only the injective form broke: a message was accepted
  more than once, but nothing was forged.

## Why the failures are not all alike

**Controls.** `01_pairwise_session_no_opk.pv` is `01_pairwise_session.pv` without the one-time prekey and the exchange
that uses it. Secrecy fails there and holds in the full handshake: once the long-term keys leak, the one-time prekey is
what keeps the first message secret. `postX` in the two `04_` models is a control of the same kind, since a leaked key
that opened nothing would test nothing. `05_malicious_no_explicit_server_no_pinning.pv` differs from
`05_malicious_no_explicit_server.pv` only in that Bob takes the verification key from the network instead of checking
it against a known one: the attacker signs Alice's ciphertext with its own key and Bob accepts it. The content stays
secret; what breaks is the link between the message and Alice's key.

**Replays.** `02_sticky_session.pv`, `04_backward_secrecy_multi.pv` and `05_malicious_no_explicit_server_multi.pv` fail
the same way: one legitimate message delivered to two instances of the recipient. Only the injective form breaks, and
the replay is orthogonal to what each of these models measures.

**A limit of the tool.** `02_sticky_session_fixed.pv` answers `cannot be proved` on both correspondence queries:
ProVerif reaches no conclusion, which says nothing about the protocol either way.

**A weakness of the protocol.** `03_re-establish.pv` is the one model whose verdict reports a real defect, in the
mechanism that restores private keys onto a new device. Both forms of the correspondence break there.

## How they are built

**Only the `01_` models need tuning.** They declare Diffie-Hellman commutativity, and without pruning directives and a
`nounif` weighting the solver runs out of memory. The `nounif` only changes the order of exploration; the pruning is an
assumption, which ProVerif checks before relying on it (`secrecy assumption verified` in the output).

**Three `02_` models.** `02_sticky_session.pv` has no replay protection. `02_sticky_session_fixed.pv` keeps a table of
counters guarded by a lock, as the real sender key store does, and ProVerif cannot settle it.
`02_sticky_session_pass.pv` unrolls two messages and shows that the ratchet alone makes an old message useless once the
key has moved on: a weaker claim, but one the tool can establish.

**The `_multi` variants** run the same protocol in concurrent sessions. `04_` and `05_` pass in a single session and
fail in many; `03_` exists only in the replicated form, because there even the non-injective query fails.
