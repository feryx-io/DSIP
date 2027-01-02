# dsip-ts — the second implementation

A TypeScript implementation of DSIP, measured against the conformance vectors in `../impl/vectors`.
It exists to test the project's second purpose: that the vector suite, not the Rust code, is the
contract (`../impl/docs/dsip_poc_dev_plan.md`).

**Tracks:** DSIP Core 2.0 (`../v2.0/`, draft, post-quantum; 1.0 final at `poc-v1.0`). Node ≥ 20. Runtime dependencies: `ajv`
(JSON Schema 2020-12), `@noble/post-quantum` (ML-DSA-65, ML-KEM-768), `@noble/curves` (X25519) and `@noble/hashes`
(SHA-3, SHAKE256). Ed25519, SHA-2, HMAC and AES-GCM are `node:crypto`. The composite signature `ML-DSA-65-Ed25519`
(§10.2), X-Wing and its HPKE suite (§10.4) and `did:dsip` (§7.2) are assembled in `src/pq.ts` and `src/hpke.ts` from
the spec's own statement of each, not taken from a library's hybrid.

## The independence rule

This code is written from three sources only:

1. the spec text in `../v2.0/`,
2. the JSON Schemas in `../v2.0/` (core, messaging and wake sets; loaded in place at start-up, never copied),
3. `../impl/vectors/README.md` and the vectors themselves.

It is **never** written by reading dsip-rs (the Rust implementation, formerly `../impl/crates/`) or the verdict logic in `../impl/tools/dsipvec/`.
When a vector cannot be passed from those three sources, that is a finding: the README or the spec is
fixed (a `spec-gap` entry when the spec is at fault), not the ignorance. The generator modules
(`dsipvec/gen/`) may be edited to add vectors, since they author expectations by hand from the spec.

`Spec:` / `Impl:` doc-comment lines follow the repository standard (`../CLAUDE.md`).

## Running

```bash
npm ci && npm run build
npm run vectors                          # every vector; unimplemented kinds are reported as skipped
node dist/run-vectors.js --json out.json # results in the parity format (vectors README, "Runner results")
python3 ../impl/tools/parity_ts.py       # Python harness vs this implementation, actual against actual
```

## Coverage

**Every vector: 3577 of 3577**, no kind skipped. Python/TypeScript parity compares actual with actual on all of them.

| Kind | Vectors | Modules |
|---|---|---|
| `envelope`, `transport`, `dht` | 204, 34, 91 | `pq.ts` (2.0: the composite signature, X-Wing, key records and `did:dsip`), `envelope.ts` (key records held or presented in `dsip_keys`; the delegation `mls_key` rule; stage 7's candidates, the latest failure in the check order reported; revocations presented in the header's `revocations`, §7.4, spec-gap 232), `did.ts` (AKP JWKs in documents), `encoding.ts`, `dht.ts` (2.0: thin hints verified through the credential bundle they name, DHT Hints Profile §2.1, §4; the revocations of every held bundle of the subject, spec-gap 232; which bundles a node keeps, Hints Profile §4, spec-gap 244: the `bundle-store` trace; where a record is put, Hints Profile §3, spec-gap 252: the `puts` check) |
| `payload`, `semantic` | 171, 129 | `schema.ts`, `semantic.ts`, `registry.ts` |
| `state` | 269 | `endpoint.ts` (v0.17: presence keys in the grants it issues and holds, rotation, re-granting and rotation chains, P§12.3–P§12.5), `relay.ts`, `broadcast-state.ts` (v0.17: the authority's presence records, P§3; who may watch, audiences and the body per subscription, P§6; shares and `grant-revocation`, P§7; sealed records, P§12.6; 2.0, spec-gap 275: resting records, P§13.2), `timers.ts` |
| `presence` | 66 | `presence/presence.ts` (Presence Profile draft P§4–P§5: the subscriber's combining rule), `presence/sealed.ts` (P§12: keys, sealing and opening a record, a grant's keys, the subscriber's view); the authority's side is `broadcast-state.ts` |
| `broadcast`, `trust`, `media-binding` | 21, 23, 78 | `broadcast.ts`, `trust.ts`, `binding.ts` |
| `gateway` | 72 | `gateway.ts` |
| `messaging` | 1166 | `hpke.ts` (HPKE base mode, X-Wing / HKDF-SHA256 / AES-256-GCM), `profile-card.ts`, `messaging/`: `message`, `object`, `rules`, `blobs`, `crypto` (stateless; 2.0: the MLS leaf key is the delegation's `mls_key`), `renewal` (stateless; 2.0, spec-gap 256: taking a renewed delegation, and when to send one), `pages` (signs `items` envelopes with the fixture's composite key); `device`, `sync`, `client`, `hub`, `mailbox`, `enrolment` (the trace machines) |
| `did-webvh` | 67 | `did/webvh.ts` (log verification, restricted JCS, I-JSON), `encoding.ts` |
| `device-events` | 330 | `events/device-events.ts` (trap translation, syslog table, rule mapping; the alarm-list and escalation machine; inform deduplication; the clear hold-down), `events/syslog.ts` (RFC 5424 / RFC 3164 datagram parsing, syslog rules), `events/usm.ts` (SNMPv3 USM: key localization, BER, the RFC 3414 §3.2 receiver with HMAC-SHA-2 and AES-128-CFB, the engine cache), `events/tsm.ts` (SNMPv3 over TLS: the certificate-to-security-name table, TLS stream framing, the v0.11 DTLS record check — one record is exactly one message, else dropped — and the TSM receiver with RFC 5343 discovery), `events/syslog-sign.ts` (RFC 5848 signed syslog: the collector's held messages and waiting hashes, Certificate Block assembly and reboot sessions, Signature Block groups, v0.11 gap detection; OpenPGP MPIs, DSA verification on BigInt with FIPS 186 digest truncation, the DSA key of a `C` signer's certificate; the key blob types of a Certificate Block payload — `C`, `K`, the OpenPGP `P` key (v0.11: the KeyID and an OpenPGP certificate framed as RFC 4880 packets, its first a v4 DSA Public-Key packet, the KeyID checked against the SHA-1 V4 fingerprint), `N` (no key sent: the configured key) and `U` (refused `unsupported-key-blob`)) |
| `alias-transparency` | 140 | `kt/alias-transparency.ts` (alias normalization, with v0.12's `tel:` aliases — a global number, separators removed, E.164 digits, the label `tel:+<digits>`; VrfInput, commitments, prefix and log trees, Configuration, tree head, search tree, ladder), `kt/vrf.ts` (ECVRF-EDWARDS25519-SHA512-TAI verify on BigInt Edwards25519 arithmetic; RFC 9381 Examples 16–18 are vectors) |
| `key-agreement` | 89 | `key-agreement.ts` (§7.3: verifying a key agreement delegation; the recipient key — document, delegation, key record; §10.4, spec-gap 257: whether a message's bodies are sealed, sent in clear or not sent; M§12.4, spec-gap 251: taking a `key-agreement-key` object, the revocations the current key does not account for, kept across later keys, and when the object may be sent) |
| 35 | `welcome-origin` (M§14.2, spec-gap 208) passed its first 16 vectors and parity from the README row at the first build, with readings the text did not settle and no vector pinned: the capability of the binding delegation, a non-string `origin`, an `mls` that is not base64url, whether a `reason` is reported, which of stage 8, the version check and `to` are judged, and whether revocations apply. This implementation had read the capability as `dsip.signaling` ("the binding of a `hello`"). | Decided in M§14.2 and the README row, and pinned by vectors (22 `welcome-origin-*`): the binding is by a delegation that carries `dsip.messaging` where stage 7 asks for `dsip.signaling` (`welcome-origin-delegation-for-calls-only`, `-for-messaging-only`, `-held-delegation-for-calls-only`); revocations apply (`-delegation-revoked`); a non-string `origin` is `origin-invalid` (`-not-a-string`); an `mls` that is not unpadded base64url is `origin-welcome` (`-welcome-not-base64url`); the check reports no `reason`; `to`, stage 8 and the version check are not judged. `openBoundCredential` in `src/envelope.ts` now takes the capability and `checkWelcomeOrigin` in `src/messaging/crypto.ts` passes `dsip.messaging`; the one remaining `Impl:` note covers an absent or mistyped `group` or `mls`, which the row does not give a verdict for. |
| `wake` | 214 | `wake/wake.ts` (Wake Profile draft W§3–W§6: enrolment, registration, the gateway's checks and forward, the sealed hint, wake traces, the hint schedule and the credential bundle it may carry; W§5.1 "Whose call", spec-gap 242: `callers` in a registration and the `caller-admitted` check; W§5.3, spec-gap 243: the gateway holds a registration to the waker's time bound, answers `wake.registration-ended` under a revoked handle, and reads a `wake-revoke`, the `gateway-revoke` check) |
| `recording` | 79 | `recording/recording.ts` (the counterparty's consent machine for calls: disclosure, acceptance per session and recorder, held answer and media, decline by `reject` or `bye`; the recorder device in conversations; the recording party's checks on its recorder leg) |
| `tn-binding` | 334 | `tn/binding.ts`, `tn/x509.ts`, `tn/der.ts` (Number Attestation N§3: compact-JWS ES256 binding, I-JSON, PEM chain, X.509 path to the STI-CA list with the pinned parse rules, strict-DER TNAuthList (RFC 8226, EXPLICIT tags) and coverage, time, DID back-reference, status policy, `attested_by`), `tn/claim.ts` (N§4: a caller's `tel` claim carrying a binding, verified against the envelope's signing identity, the number matched, the attested or `(unverified)` line; N§5: the identity-change warning against the address book, with a UTC date; N§6 route 1: a node's verify-before-store, steps 1–5 then the held set of at most 4, one per DID, with eviction; N§6–N§7: the reader's number → DID choice, newest `iat` winning, and the `others` that signal a port or hijack; v0.12 N§6 route 2: the authorities' `.well-known` answers pooled — a 200 with a `bindings` array, strings once each — then the same choice, and `served_by`, the authorities that served the winner), `tn/gateway.ts` (the gateway as a relying party: G§5 verification of an inbound `Identity` header, RFC 8224 §8.3 canonical numbers, the SHAKEN PASSporT's shape, `orig` against `From`, `dest`, freshness, `x5u` against `info`, then N§3.4 steps 2–4 with coverage for `A` only; G§3.2/N§6.1 routing of a dialled number, the operator's table before any binding; N§4.1 assertion toward the PSTN: the first attested claim, the gateway's own chain and coverage, the key against the leaf, and an ES256-signed PASSporT at level `A` with RFC 8225 §9 serialization) |

What this is not: a product. It has no transport, no MLS library and no storage — it is the protocol's *decisions*,
which is what the vectors measure. The wire demos remain the Rust implementation's (dsip-rs `demos/`).

## Findings so far

What writing this from the contract alone turned up (stage 1: the verification pipeline).

| # | Finding | Disposition |
|---|---|---|
| 1 | The README never said how `actual` is compared with `expect`. Read as "the members `expect` names", an implementation that raised an extra warning passed. | README "Runner results": deep equality, and the `--json` result format parity tools diff. |
| 2 | §9.3 puts `session.expired` / `policy.terminated` on a terminal `notify`; §15.1 and the §15.4 "valid on" column never mention `notify`. First real three-way divergence. | spec-gap 73. |
| 3 | `payload-shape` was documented as "missing or wrong primitive type"; the suite also expects it for an `id` that is not a ULID (`envelope/payload-prose-ulid`). | README verdict table. |
| 4 | §11.2 does not say what a profile list with one mutual and one unknown profile means; no vector had one. All three implementations turned out to agree (accept). | New vector `semantic/version-known-profile-among-unknown`. |
| 5 | The README has no section for kind `trust` (13 vectors). | Written in stage 3. |

Stage 2 (the state traces):

| # | Finding | Disposition |
|---|---|---|
| 6 | The README's emission-order convention (timer stops → sends → media → ui → timer starts) is not what the suite does in five places (answered-elsewhere cancel after `ui answered`, `ui progress` before the T-Ring/T-Queue adjustment, `missed_call` before `ended`, equal-id glare, screening escalation). | README: the departures are listed as part of the contract. |
| 7 | Undocumented engine behavior the traces expect: `place_call` cites a held grant; `answer_update` sends `answered_by: user`; the token auto-grant's scope and one-year `valid_until`; `refused` and `drop` reasons; relay leg state is `delivered` (README said `alerting`), outcome `cancelled`, `inbox` counts every queued envelope; which snapshots are compared in full. | README event, snapshot and vocabulary tables. |
| 8 | A `grant` goes to the introducing identity, the `reject` of the same introduction to the device. | spec-gap 74 — decided: both to the identity. |
| 9 | §12.5 rule 2 read literally ends a just-answered call when `cancel session.answered-elsewhere` reaches the answering leg. | spec-gap 75. |
| 10 | §12.7 rule 6 has nothing to forward when every leg expired; the suite pinned `endpoint.unavailable` in the first leg's name. | spec-gap 76 — decided: the relay's own `error transport.no-response`. |

Stage 3 (`trust`, `broadcast`, `media-binding`):

| # | Finding | Disposition |
|---|---|---|
| 11 | Kind `trust` compares exact display strings that exist nowhere but in the vectors — §18.1 gives "Domain verified by did:web", the suite expects `Domain verified (<did>)`. | README "Kind: `trust`" now carries every template. |
| 12 | Every verified provenance statement is `integrity_mode: derivative-bound`, a plain `relay` too, while the displayed mode for the same stream is `metadata-only`. | spec-gap 77 — decided: the per-statement field is gone. |
| 13 | §22.3's "any statement where [policy] forbids redistribution" had no vector, and the `policy_violation` tokens were undocumented. | New vector `broadcast/provenance-policy-redistribution-forbidden` (all three agree); README. |
| 14 | The order of the 13 media-binding checks, and that binding traces keep expectations in `expect.steps` (unlike `state`), were unstated. | README. |
| 15 | This implementation first also required a statement's `output_variant` to be advertised — the `state` authority traces pass either way. §22.3 requires only `input_variant`; followed the spec. | Noted as unpinned below. |

Stage 4 (`gateway`):

| # | Finding | Disposition |
|---|---|---|
| 16 | G§4's list of "attempt" tokens names six; Rust and Python use eight. A literal reading sent `bye endpoint.unavailable` mid-call. The second real divergence — found by adding a vector, and the existing set established with probe vectors, not by reading the code. | spec-gap 78; four new vectors. |
| 17 | G§4.2 gives category fallbacks a status but no Q.850 cause, and BYE causes for two rows only; the suite pins both. | spec-gap 79; one new vector. |
| 18 | The gateway's DID (`did:web:gw.example`) is fixed by the suite, not an input; the `downgrade-error` check, the trace states, the local-event vocabulary and the exact `ignore` strings were undocumented. | README, kind `gateway`. |

Stage 5 (`messaging`, the stateless checks):

| # | Finding | Disposition |
|---|---|---|
| 19 | The deposit class field table behind `deposit-fields` is written nowhere. This implementation's table, built from M§5.2's prose, passed every vector and still disagreed with Rust and Python on 7 of 87 class × field combinations — found by a differential probe with temporary vectors. | spec-gap 80; README table; 4 new vectors. |
| 20 | Nine `messaging` checks were missing from the README table (`introduction`, `sealed-introduction-open`, `hpke-open`, `hpke-derive-key-pair`, `x25519-key-agreement`, `blob-put`, `blob-get`, `registration-on-removal`, `hub-outage-trace`), with their codes and check orders. | README. |

**Differential probing** is now a tool: `python3 ../impl/tools/fuzz.py` (random traces and table rows through all three
implementations; CI runs it with a fixed seed and the run's number as a second, a weekly workflow with a fresh one). Its first run found a real bug in
Rust *and* Python (the commit-retry fallback escaped M§6.5's bound of three proposals), the first disagreement between
Rust and Python themselves (glare with two attempts of ours, spec-gap 84), seven wrong readings in this implementation,
and two open protocol questions (spec-gaps 82, 83). When a rule is a table (class × field, token × phase), passing the vectors proves little: generate
every combination as temporary vectors, run all three implementations, and compare `actual` with `actual`. It respects the
independence rule — nothing is read, only observed — and it is how findings 16 and 19 were made. Probes are deleted
afterwards; the disagreements become real vectors.

Stage 6 (`messaging`, the nine trace machines):

| # | Finding | Disposition |
|---|---|---|
| 21 | Passing all 867 vectors was not agreement. Random traces run through all three implementations (180 for the device machines, about 700 for the hub, about 2,400 for the mailbox; Rust and Python never differed from each other) found: the order of a hub's refusals — notably that a re-deposit is answered `duplicate` *before* membership and epoch; that a handover wait holds off everything from the new hub and is judged before numbering; that grant deposits are rate-limited like introductions; push order; and that the §15.3 fallback's one retry is its own. | spec-gap 81; 8 new vectors (874). |
| 22 | The README's mailbox table left out three events (`first_contact`, `forward`, `forward_failed`), two emissions (`handover_expired`, `close`), the `key_packages.devices` map, and the hub's ack-the-head rule. | README. |
| 23 | Deciding spec-gap 82 (a relay routes by `to`) took the relay fuzz target out of quarantine, and its first clean-rules runs split the implementations four more ways: traffic from a device that is not a leg, a `cancel` addressed to one leg's device (this implementation cancelled every leg; §12.11 says one), a leg added in the invite's last second, and the order of simultaneous expiries. | Spec §13.3; ten `state/relay-*` vectors; all three implementations. |
| 24 | Spec-gap 83 (a device starts counting at its welcome's `seq`) reversed a vector: `deposit-welcome-with-seq-refused` pinned the reading the decision rejects, and became `deposit-welcome-with-seq-valid`. This implementation also did not treat an external-commit re-join as a join, so a late welcome for the group was processed twice. | M§5.2, M§6.5; `resume-*` vectors incl. `resume-rejoin-is-a-join`. |
| 25 | The gateway checks (`passport`, `route`, `assert`), written from the README alone, passed every vector and still left five readings to the implementer: where a parameter value starts when it holds `=`, a trailing `;`, the case of `alg`/`ppt` values, an empty `info` URI, and whether a SEC1 `EC PRIVATE KEY` PEM is "a PKCS#8 PEM" (the Python reference would have read it). | README text; five `passport-*`/`assert-*` vectors; the Python reference fixed (spec-gap 110 I). |
| 26 | Presence admission, audiences and shares (P§6, P§7; spec-gaps 144–147) passed the suite and still split from the Python harness under `fuzz.py` (`presence-admission`, `presence-authority`) three ways the README does not settle: which targets "exist" for the uniform reject before a grant is looked at (an identity of `context.identities` that never bound and has no policy; a target only a capability names); whether a share's end waits for every lapse in the same `advance` or both are one pass in subscription order; and whether the unbind grace, once started, outlives a record that expires during it. Also unwritten: "subscription order" is subscription-id order, not arrival. | Reported as findings; this implementation takes the readings probes showed (`Impl:` notes in `broadcast-state.ts`). |

Stage 7 (the port to 2.0, post-quantum: spec-gaps 197–207). The suite passed from the allowed sources at the first
complete build; what follows was found by probe vectors (signed with the fixture keys, which the README's seed rule
reproduces byte for byte) run through this implementation and the Python harness, actual against actual.

| # | Finding | Disposition |
|---|---|---|
| 27 | The README's `message` row gave the 1.0 cap ("decoded length > 24,576") where M§5.1 says `MAX_MLS_BYTES` is 131,072, and the `profile-card-send` row 1.0's "4,096 when absent". | README corrected. |
| 28 | "A DID is compared after lowercasing" read as a rule for every comparison; §7.2 said it of the resolver only, and the harness compared strings everywhere else. | Spec §7.2 and README: lowercased in resolution only (spec-gap 207); vector `envelope/did-case-folded-in-resolution-only`. |
| 29 | `header-invalid` was "its `dsip_keys` is not an array of at most 4 strings"; the harness read `dsip_keys: null` as absent (`kid-unresolvable`). | README: `null` included; vector `envelope/key-records-null`. |
| 30 | A JWK `pub` whose last character carries stray bits is not "the unpadded base64url of" its bytes, but the harness read such a `pub` in a document's verification method and in `document_key_agreement`. | README: exactly the unpadded base64url of the key; vectors `envelope/document-key-stray-bits`, `key-agreement/recipient-document-stray-bits-ignored`. |
| 31 | A delegation *presented* (header, or a bundle's) that names another device or subject, or cannot be read: the README's `signer-mismatch` and `delegation-invalid` rows both applied. The harness answered `signer-mismatch`; this implementation had answered `delegation-invalid` since 1.0. | README: it links nothing and is not looked at further, `signer-mismatch` (spec-gap 207); vector `envelope/delegation-in-header-for-another-device`; this implementation changed (`bind` in `src/envelope.ts`). |
| 32 | Unsaid and now observed to agree: a delegation whose `capabilities` is not a list is `delegation-capability`, one whose times are not integers `delegation-expired` (the `mls_key` rule before both); an envelope member that is the empty string is `envelope-shape` (the envelope schema); `input.envelope` in compact form is `envelope-shape`, while a revocation is read in either form wherever it is held; a delegation's own `dsip_keys` serve that delegation and never the envelope that presents it; a bundle delegation's capability, time, revocation and `mls_key` rule are judged only when a hint binds through it, after `key-agreement-invalid`. | README, and pinned: "Stage 7 in detail", "Key records and the credentials an envelope carries", the `envelope-shape` row, the Revocations fixture; twenty `envelope/` vectors (`delegation-capabilities-not-a-list`, `delegation-issued-at-not-an-integer`, `envelope-empty-*`, `delegation-revocation-held-compact`, `delegation-own-key-records-*`, …). One reading was decided the other way, finding 33. |
| 33 | Two readings of this implementation the README now decides against (spec-gap 207, item 13). Among several delegations naming the subject and device it reported the first failure in candidate order, so a forged delegation placed first changed the verdict; and it left a bundle delegation's `mls_key` rule to the binding, so a self-signed hint passed with a bundle holding a delegation that breaks it. | README "Stage 7 in detail": the result latest in `delegation-invalid` → `delegation-capability` → `delegation-expired` → `delegation-revoked`, whatever the candidate order; "Checking a bundle": the `mls_key` rule is a bundle check (`delegation-invalid`). This implementation changed (`bind` in `src/envelope.ts`, `checkBundle` in `src/dht.ts`); vectors `envelope/delegations-*`, `dht/bundle-delegation-breaks-mls-key-rule`. A document key whose `pub` is not 1,984 bytes is pinned `kid-unresolvable` (`envelope/document-key-wrong-length`). |
| 34 | "Device lists in `roster` are sorted" (README, `hub-trace`) was read as a rule for the lists a commit changes: this implementation sorted a list when it added a device to it or took a returning group's view, and reported a list of `context.roster` as given. Found by the differential fuzzer (`fuzz.py`, hub target) on 2.0's DIDs; the 1.0 fixtures happened to be given in sorted order, so the suite never showed it. | Vector `messaging/hub-roster-given-unsorted`; this implementation changed (`sortedRoster` in `src/messaging/hub.ts`): every member's list is sorted by code point from the start, whether or not a commit touches it. |
| 35 | §12.4 "An `invite` for a session already held" (spec-gap 259) excepts the id of an attempt of ours to the sender's own identity, "which is glare", and leaves two things unsaid. (a) An earlier attempt of ours to that identity wins: §12.6 has the invites of equal id both rejected, the README has the smallest of all the ids win. (b) First contact would refuse the invite: §12.4 does not say whether that or glare comes first. This implementation used to put an ended responder session in place of our live attempt in both. | Decided in §12.4: both ids are rejected only when the equal id is the smallest of all, and first contact is judged before glare; in both cases our attempt goes on, as here (`recvInvite` in `src/endpoint.ts`). Pinned by `state/glare-equal-to-a-later-attempt-of-ours` and `state/first-contact-refuses-before-equal-ids-are-glare`. |
| 36 | This implementation accepted a `kp_upload` from a device that is not a registered device of the owner, a revoked one included, where M§5.5 refuses it `policy.blocked`. Found by probing spec-gap 260 (how long a KeyPackage is kept); no vector pinned it. It also emitted `close` for a revoked device that had no live binding, where M§5.7 has the mailbox "close its live binding" and the README read either way. | Vector `messaging/mailbox-revoked-device-uploads-no-key-packages`; README: `close` follows only for a revoked device that has a live binding. This implementation changed (`kpUpload` and `config` in `src/messaging/mailbox.ts`). |
| 37 | Found by probing spec-gaps 261 to 265. (a) This implementation asked whether an external commit validates (`valid`) with its M§6.8 authorization, before the epoch, where M§6.5 "The order of a hub's refusals" puts a commit's validity after it: `policy.blocked` for a late one instead of `mailbox.commit-conflict` or `mailbox.stale-epoch`. (b) A commit that removes a device and adds it again: M§6.5 rule 5 sends a `welcome` for "a device the group did not have"; this implementation sends one (the device's new leaf can join by nothing else), the Python harness none. An Add of a device already in the roster, with no Remove beside it, got none here either. (c) A `tel` claim whose `did:web` verifier has a path: the README had the verifier's host shown, so a user of a domain was shown as the domain. | (a) This implementation changed (`src/messaging/hub.ts`); vector `messaging/hub-invalid-external-commit-of-another-epoch`. (b) M§6.5 rule 5 (spec-gap 267): a hub goes by the Adds of the commit; vectors `messaging/hub-commit-adds-a-device-the-group-has-sends-welcome` and `messaging/hub-commit-adds-its-own-sender-sends-welcome`; this implementation changed (`src/messaging/hub.ts`). (c) G§5 and the README: the path is shown; vector `trust/basis-tel-verifier-with-a-path`; this implementation changed (`verifierName` in `src/trust.ts`). |
| 38 | Holding a call (spec-gap 270) passed its vectors at the first build and still differed from the Python harness in two places that no vector pins, found with 1,500 random traces. (a) We hold and play something, and send another `update` that holds without `hold_audio`: here what we play stops as that `update` is sent, in the harness when an exchange is next answered. (b) A held session that we hang up ourselves: the harness still says whose hold it was in the snapshot of the ended session, though not when the peer ends it; here an ended session is not on hold. | Vectors `state/hold-again-with-other-audio` and `state/hold-ends-when-we-hang-up`, both as here. |

Readings this implementation makes that no vector pins yet (found by mutating the code and seeing the suite stay green):

- Order of version failures when several hold at once: core → profile → critical extension.
- A provenance statement whose `output_variant` the publication does not advertise is accepted (§22.3 constrains only `input_variant`).
- Category-fallback causes for `identity`, `session`, `media`, `policy`, `transport`, `gateway` (only `user` and `endpoint` are pinned).
- In a handover wait, the seqs reported `missing` are counted from the lowest seq the mailbox has stored (from 1 when it
  has none); the random mailbox traces never told this apart from any other baseline.
- The `trust` basis for a `tel` claim whose verifier is not a `did:web` shows the verifier DID as is.
- Signed syslog (`src/events/syslog-sign.ts`): a Certificate Block repeats the established payload only with the same
  TPBL; FLEN counts the unescaped value bytes; the payload's timestamp is any non-empty field. A `P` key's OpenPGP
  certificate is framed as a whole (every packet header read and fitting the bytes, an indeterminate or partial
  length anywhere failing it) while only the first packet's contents are examined; a Public-Key body over 65,535
  bytes does not read.
