# DSIP 2.0 — draft (post-quantum)

DSIP Core 2.0 is a draft, assembled from 1.0 at tag `poc-v1.0` plus the in-place 1.0 clarifications (Appendix A.16).
It replaces every public-key algorithm 1.0 used, while DSIP had no deployments. The state machine, messages, reason
registry and transport are 1.0's. Appendix A.17 of `dsip_v_2_0_decentralized_session_initiation_protocol.md` lists
what 2.0 changes, with spec-gaps 197–207. `../v1.0/` stays as it is: 1.0 is final, and 2.0 does not negotiate with it
(§11.4).

| | 1.0 | 2.0 |
|---|---|---|
| Signatures (§10.2) | Ed25519 MUST, ES256 MAY | `ML-DSA-65-Ed25519` only: the RFC 10073 composite under a DSIP `alg` value (3,373-byte signature, 1,984-byte key) |
| Sealing (§10.4) | HPKE X25519 / HKDF-SHA256 / AES-128-GCM | HPKE X-Wing / HKDF-SHA256 / AES-256-GCM (`hpke-base-xwing-sha256-aes256gcm`) |
| Self-certifying DID (§7.2) | `did:key` (Ed25519, X25519 derived from it) | `did:dsip`: SHA-256 of a key record holding a signing key, an independent X-Wing key and a commitment to a successor (unused in 2.0), presented in `dsip_keys` |
| MLS (M§6.1) | `0x0001` (X25519, Ed25519) | X-Wing + ML-DSA-44 (`0x0020`, draft-ietf-mls-pq-ciphersuites-08), leaf key named by the delegation's `mls_key` |
| Signaling binding (§13.2) | `ws/1.0`, 65,536-byte envelopes | `ws/2.0`, 524,288-byte envelopes; `MAX_MLS_BYTES` 131,072 (was 24,576) |
| Introduction cap (§19.4) | 4,096 / 16,384 bytes | 32,768 / 45,056 bytes |
| Hints (DHT Hints §2, §3, §9) | overlay `/dsip/hints/0.6` + Pkarr; a hint carries its delegations | overlay `/dsip/hints/2.0`; a hint names a credential bundle published once; Pkarr withdrawn |
| `dsip.core` (§11.4) | `1.0` | `2.0`, and nothing else is accepted |

| document | what | status |
|---|---|---|
| `dsip_v_2_0_decentralized_session_initiation_protocol.md` | DSIP Core 2.0 | draft (1.0 text + A.17) |
| `dsip-schemas-v2.0/` | Core JSON Schema set | regenerated for 2.0 (see below) |
| `dsip-messaging-profile-v2.0.md` | Messaging Profile 2.0 and Mailbox 2.0 (`messaging/2.0`) | draft 2.0 (Appendix M-B) |
| `dsip-messaging-schemas-draft/` | Messaging Profile schema set | regenerated for 2.0 |
| `dsip-dht-hints-profile-v2.0-draft.md` | DHT Reachability Hints Profile | draft; thin hints and the credential bundle (§2.1, spec-gap 205), `/dsip/hints/2.0`, Pkarr withdrawn (§9) |
| `dsip-presence-profile-v2.0-draft.md` | Presence Profile, cited `P§n` | draft; sealed-record secret is the X-Wing seed (P§12.1); resting records, `presence/0.3` (P§13, spec-gap 275) |
| `dsip-wake-profile-v2.0-draft.md` | Wake Profile, cited `W§n` | draft; wake key is a `did:dsip`, `seal_key` is X-Wing |
| `dsip-wake-schemas-draft/` | Wake Profile schema set | regenerated for 2.0 |
| `dsip-number-attestation-profile-v2.0-draft.md` | Number Attestation Profile, cited `N§n` | draft; STIR/SHAKEN stays ES256, `did:dsip` back-reference open (spec-gap 204) |
| `dsip-alias-transparency-profile-v2.0-draft.md` | Alias Transparency Profile, cited `T§n` | draft; KT suite stays Ed25519 until KEYTRANS has a PQ suite (spec-gap 204) |
| `dsip-recording-profile-v2.0-draft.md` | Recording Profile, cited `C§n` | draft; examples only |
| `dsip-webrtc-media-binding-v2.0.md` | WebRTC Media Binding 1.0 | normative, unchanged |
| `dsip-rtp-srtp-media-binding-v2.0-draft.md` | RTP/SRTP Media Binding | draft, unchanged |
| `dsip-gateway-profile-v2.0.md` | Gateway Profile 1.0 | normative, unchanged |
| `dsip-device-events-profile-v2.0.md` | Device Events Profile 1.0 | normative, unchanged |

**Schemas: done.** The three generators in `v2.0/` are at 2.0 and their schemas are regenerated: `$id`
`…/schema/2.0/…` and `…/schema/messaging/2.0/…`; `max_envelope_bytes` 524288; the hint's `credentials` in place of
`key_agreement`, and `credential-bundle`; `KeyAgreementDelegation.key` and `next_public_key_multibase` as base64url;
the new `device-delegation` (with `mls_key`) and `protected-header` (with `dsip_keys`); `hint-schedule` `credentials`,
an X-Wing `seal_key` and a `did:dsip` wake key; `key-packages` `remaining`. `dsip.core` `2.0` is a semantic check,
not a schema one (§11.4). Nothing reads the two new schemas yet: where they sit in the verdict pipeline is settled
with the vectors.

**Vectors and `impl-ts`: done** (2,733 vectors; spec-gaps 206–212). `impl/tools` signs and verifies 2.0,
`impl/vectors` is regenerated, and `impl-ts` agrees with the Python harness on every vector
(`parity_ts.py --require-all`). What the suite had to decide is spec-gap 207.

**Not done yet.** Per the engineering rules, the next steps are, in order:

1. (done) The vectors: every vector that holds a key, a signature, a DID or a sealed value changes, and `alg-unsupported`,
   `kid-unresolvable`, `sealed-alg-unsupported` and the `pkarr` kind change meaning or go
   (`impl/vectors/README.md`).
2. (done) `impl-ts`.
3. dsip-rs: all three agree on the 2,733 vectors at the pinned commit (branch `pq-crypto-2.0` of dsip-rs). Its own
   test suites, lints and the browser client are not moved yet; `poc-v2.0` is tagged when they are.
