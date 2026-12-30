<h1 align="center">Verifpal Models</h1>
<p align="center">Expected results, and what each verdict means</p>

Checked against Verifpal 1.6.7, which analyses two parallel sessions per principal. How to run them is in the
[root README](../../README.md); the output of each model is in `outputs/`.

## Expected results

| Model | Confidentiality | Authentication | Notes |
| --- | --- | --- | --- |
| `01_pairwise_session.vp` | **fails** | **fails** | The X3DH handshake, long-term keys leaked afterwards |
| `02_sticky_session.vp` | holds | **fails** | Group messaging |
| `03_re-establish.vp` | **fails**\* | – | Backing up private keys to the server |
| `04_backward_secrecy.vp` | holds | **fails** | Recovery after a chain key is compromised |
| `05_malicious.vp` | – | – | Rejected before any query is checked |
| `05_malicious_no_explicit_server.vp` | holds | **fails** | Signature checked against a pinned key |

\* Only for `alicePass2`: the three private keys and `alicePass` hold. The passwords are hashed with `HASH[weak]`, which
declares the hash guessable, so this verdict follows from that assumption.

## Reading a verdict

**Replays.** The authentication failures of `02_`, `04_` and `05_malicious_no_explicit_server.vp` are tagged
`duplicate acceptance`: one legitimate message is accepted twice, in two sessions, and nothing is forged. The ProVerif
models report the same replays.

**`01_pairwise_session.vp`.** Its ProVerif counterpart passes both queries. The two models differ, and the attack
traces in `outputs/01_pairwise_session.txt` show the steps behind each failure.

**`05_malicious.vp` does not run.** A scripted `Server` appends data to the ciphertext, so Bob's signature check fails
even in the honest run and Verifpal stops at its sanity check. `05_malicious_no_explicit_server.vp` asks the same
question with the tampering left to the network attacker.
