# DSIP 2.0 — draft (post-quantum)

DSIP Core 2.0 is a draft, assembled from 1.0 at tag `poc-v1.0` plus the in-place 1.0 clarifications (Appendix A.16).
It replaces every public-key algorithm 1.0 used, while DSIP had no deployments. The state machine, messages, reason
registry and transport are 1.0's. Appendix A.17 of `dsip_v_2_0_decentralized_session_initiation_protocol.md` lists
what 2.0 changes, with spec-gaps 197–204. `../v1.0/` stays as it is: 1.0 is final, and 2.0 does not negotiate with it
(§11.4).

| | 1.0 | 2.0 |
|---|---|---|
| Signatures (§10.2) | Ed25519 MUST, ES256 MAY | `ML-DSA-65-Ed25519` composite only (3,373-byte signature, 1,984-byte key) |
| Sealing (§10.4) | HPKE X25519 / HKDF-SHA256 / AES-128-GCM | HPKE X-Wing / HKDF-SHA256 / AES-256-GCM (`hpke-base-xwing-sha256-aes256gcm`) |
| Self-certifying DID (§7.2) | `did:key` (Ed25519, X25519 derived from it) | `did:dsip`: SHA-256 of a key record holding a signing key and an independent X-Wing key, presented in `dsip_keys` |
| MLS (M§6.1) | `0x0001` (X25519, Ed25519) | X-Wing + ML-DSA-44 (`0xF0D9` until IANA assigns), leaf key bound by `dsip_leaf_key` |
| Introduction cap (§19.4) | 4,096 / 16,384 bytes | 24,576 / 36,864 bytes |
| Hints (DHT Hints §3, §9) | overlay `/dsip/hints/0.6` + Pkarr | overlay `/dsip/hints/2.0` (131,072-byte messages); Pkarr withdrawn |
| `dsip.core` (§11.4) | `1.0` | `2.0`, and nothing else is accepted |

| document | what | status |
|---|---|---|
| `dsip_v_2_0_decentralized_session_initiation_protocol.md` | DSIP Core 2.0 | draft (1.0 text + A.17) |
| `dsip-schemas-v2.0/` | Core JSON Schema set | **not yet regenerated**: still 1.0's (see below) |
| `dsip-messaging-profile-v2.0.md` | Messaging Profile 2.0 and Mailbox 2.0 (`messaging/2.0`) | draft 2.0 (Appendix M-B) |
| `dsip-messaging-schemas-draft/` | Messaging Profile schema set | **not yet regenerated** |
| `dsip-dht-hints-profile-v2.0-draft.md` | DHT Reachability Hints Profile | draft; key records in hints, `/dsip/hints/2.0`, Pkarr withdrawn (§9) |
| `dsip-presence-profile-v2.0-draft.md` | Presence Profile, cited `P§n` | draft; sealed-record secret is the X-Wing seed (P§12.1) |
| `dsip-wake-profile-v2.0-draft.md` | Wake Profile, cited `W§n` | draft; wake key is a `did:dsip`, `seal_key` is X-Wing |
| `dsip-wake-schemas-draft/` | Wake Profile schema set | **not yet regenerated** |
| `dsip-number-attestation-profile-v2.0-draft.md` | Number Attestation Profile, cited `N§n` | draft; STIR/SHAKEN stays ES256, `did:dsip` back-reference open (spec-gap 204) |
| `dsip-alias-transparency-profile-v2.0-draft.md` | Alias Transparency Profile, cited `T§n` | draft; KT suite stays Ed25519 until KEYTRANS has a PQ suite (spec-gap 204) |
| `dsip-recording-profile-v2.0-draft.md` | Recording Profile, cited `C§n` | draft; examples only |
| `dsip-webrtc-media-binding-v2.0.md` | WebRTC Media Binding 1.0 | normative, unchanged |
| `dsip-rtp-srtp-media-binding-v2.0-draft.md` | RTP/SRTP Media Binding | draft, unchanged |
| `dsip-gateway-profile-v2.0.md` | Gateway Profile 1.0 | normative, unchanged |
| `dsip-device-events-profile-v2.0.md` | Device Events Profile 1.0 | normative, unchanged |

**Not done yet.** This snapshot is spec text only. Per the engineering rules, the next steps are, in order:

1. The schema generators in `v2.0/` (`$id` `…/schema/2.0/…`; `dsip.core` `2.0`; `dsip_keys` in the protected header;
   `KeyAgreementDelegation.key` as base64url; `mls_blob`, `welcome_blob`, `group_info_blob`; `key-packages`
   `remaining`), then regenerate.
2. The vectors: every vector that holds a key, a signature, a DID or a sealed value changes, and `alg-unsupported`,
   `kid-unresolvable`, `sealed-alg-unsupported` and the `pkarr` kind change meaning or go
   (`impl/vectors/README.md`).
3. `impl-ts`, then dsip-rs, until all three agree; then tag `poc-v2.0`.
