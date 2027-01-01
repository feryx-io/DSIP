# Spec-gap issue drafts (v0.6 → v0.7 worklist)

Each entry is the text of a `spec-gap` issue, per plan §11 and the CLAUDE.md
documentation standard. Numbers match the `Impl (spec-gap N)` comments in
`impl/tools/dsipvec/` and the Rust crates, and the list in
`impl/vectors/README.md`. Vectors named here pin the PoC's choice; if the spec
resolves differently, the vector changes first, then the code.

## v0.7 worklist (dispositions)

**Status (2026-08-21):** every disposition below is transcribed into `v0.7/dsip_v_0_7_decentralized_session_initiation_protocol.md` (changelog Appendix A.4) and pinned by the 298-vector v0.7 suite.

Status of every gap as input to the v0.7 assembly. *Disposition* is what v0.7 should say;
for gaps 1–13 it is the **Suggested fix** already recorded under each entry. Gaps 14–22
carry an explicit **v0.7 disposition** paragraph (added 2026-08-21). "adopt" = make the PoC
choice normative as written; "adopt-with-change" = normative text differs from the PoC and the
vectors change first. No gap is awaiting a decision.

| # | sections | disposition | pinned by |
|---|---|---|---|
| 1 | §12.4, §12.5 | adopt (crossed vs late cancel) | `state/race-responder-*` |
| 2 | §12.6 | adopt (suggested fix) | `state/glare-*` |
| 3 | §12.8 r4 | adopt (suggested fix) | `state/update-second-outstanding` |
| 4 | §12.9 | adopt (suggested fix) | `state/t-ring-*` |
| 5 | §12.7 r3, §12.4 | adopt (suggested fix) | `state/fork-*` |
| 6 | §20.6 | adopt (300 s, reject) | `envelope/ulid-*` |
| 7 | §12.9 | adopt (symmetric window) | `envelope/replay-future` |
| 8 | §7.4 | adopt (header `delegations`) | `envelope/delegation-in-header` |
| 9 | §14.2 | adopt (suggested fix) | `semantic/selection-*` |
| 10 | §15.4 | adopt (warning, not reject) | `payload/reject-*` |
| 11 | §12.10 | adopt (suggested fix) | `state/queue-*` |
| 12 | §12.4, §12.7 | adopt (`session.failed`) | `state/answer-after-reject` |
| 13 | §12.4 | adopt (drop ENDING) | all state traces |
| 14 | §19.4, §13.2 | adopt | `state/relay-introduction-anti-enumeration` |
| 15 | §19.4 | adopt | `state/first-contact-*` |
| 16 | §12.12, §16.3, §26 | adopt → **WebRTC Media Binding** (`v0.7/dsip-webrtc-media-binding-v0.7.md`) | `payload/info-*` incl. `info-webrtc-missing-mid` (binding schema, v0.7), `state/info-active-only` |
| 17 | §13.2, §13.3, §12.7 | adopt | `state/relay-store-and-forward-*`, `state/relay-*-queued-*` |
| 18 | §22.1 | adopt | `broadcast/publication-*` |
| 19 | §9.3, §9.4 | adopt (refuse over-cap with `error policy.subscription-lifetime`; authority-asserted presence) | `state/broadcast-authority-presence`, `semantic/subscribe-presence-over-cap` (carries the token since v0.7) |
| 20 | §22.2 | **adopt-with-change** (record-level `integrity`) — done in v0.7 vectors | `broadcast/publication-integrity-*` (3, v0.7), `broadcast/publication-valid-metadata-only`, `broadcast/provenance-derivative-bound` |
| 21 | §22.3 | adopt; `provenance` is a core message with a spec schema — done in v0.7 vectors | `broadcast/provenance-*`, `payload/provenance-*` (v0.7) |
| 22 | §7.5 | adopt (c): DID document authoritative + `key-rotation` record defined — schema + checks in v0.7 | `envelope/rotated-did-web-*`, `envelope/key-rotation-signed-by-previous-key`, `payload/key-rotation-*`, `semantic/key-rotation-*` (v0.7) |
| 23 | §15.5, §6.3 | adopt → **Gateway Profile 1.0** (`v0.8/dsip-gateway-profile-v0.8.md`) | `gateway/*` (53) |
| 24 | §15.5 | adopt (`Reason: DSIP;text=`) | `gateway/reason-outbound-*`, `gateway/trace-*` |
| 25 | §18.1, §24.2 | adopt; register `tel` claim type | `gateway/claims-*` |
| 26 | §12.12 | adopt → `media:dtmf` in `dsip-info-about` with `dtmf-info-data` (spec-gap 70; core v0.8 §12.12 + G§9 errata, 2026-09-17) | `payload/info-dtmf-*` (7), `gateway/trace-dtmf-*` (3) |
| 27 | §6.3 | adopt (named downgrade losses) | `gateway/downgrade-*` |
| 28 | §15.5, App. C | adopt (per-trunk early-media policy) | `gateway/trace-outbound-early-media*` |
| 29 | §12.7 | adopt (single contact; no SIP→DSIP forking in v1) | `gateway/trace-*` |
| 30 | §17.2, §24.4 | adopt → **RTP/SRTP Media Binding 1.0** (`v0.8/dsip-rtp-srtp-media-binding-v0.8-draft.md`) | G§6 (`gateway/sdp-*`) |

---

## 1. §12.4 vs §12.5 — responder in ACTIVE receiving `cancel`

**Conflict.** The §12.4 responder table says `ACTIVE` + `Recv cancel` → send
`error` (`session.invalid-state`), session continues. §12.5 rule 2 says a
responder that has already sent `answer` when `cancel` arrives MUST treat the
session as ended and MUST NOT treat the crossed cancel as an error. Both rows
fire on the same input.

**Choices considered.** (a) Always error (table wins) — breaks the race rule.
(b) Always tear down (rule wins) — lets a stale/forged-path cancel kill an
established call. (c) Distinguish "crossed" from "late" by whether the
initiator has been observed post-answer.

**PoC choice.** (c): a cancel received in ACTIVE before any initiator message
has arrived since our answer is treated as crossed (teardown, no error); after
the initiator has spoken post-answer (`info`, `update`, `bye`, an update
reply), cancel is `session.invalid-state`. Vectors:
`state/race-responder-crossed-cancel`,
`state/race-responder-cancel-after-post-answer-traffic`.

**Suggested fix.** Add the distinguishing condition to both §12.4 and §12.5,
or define that the initiator MUST NOT send `cancel` after accepting an answer
except `session.answered-elsewhere` addressed to the identity, and that
responders in ACTIVE MUST ignore `session.answered-elsewhere` silently.

## 2. §12.6 — who sends `reject session.glare`, and with which message

**Ambiguity.** "The endpoint whose invite lost MUST send `reject` with reason
`session.glare` for the losing invite." The loser cannot `reject` its own
invite (`reject` is a responder message); the winner "ignores the glare
condition", so nobody withdraws the losing invite at the winner's side.

**PoC choice.** The loser withdraws its own invite with `cancel
session.glare` (the initiator's withdrawal verb; §15.4 lists `session.glare`
as valid on `cancel`) and proceeds as responder. The winner rejects the
inbound losing invite with `reject session.glare`. Both legs of the losing
invite therefore end deterministically whichever message arrives first.
Vectors: `state/glare-we-win`, `state/glare-we-lose`, `state/glare-equal-ids`.

## 3. §12.8 rule 4 — "processes neither"

**Ambiguity.** A second `update` from the same sender while its first is
outstanding yields `error session.update-pending` "and processes neither".
Does the first update remain outstanding?

**PoC choice.** Literal reading: both are discarded; the session has no
outstanding update afterwards. Vector:
`state/renegotiation-second-update-same-direction`.

## 4. §12.9 — T-Ring restart semantics; what bounds PROCEEDING after `trying`

**Gaps.** (a) T-Ring is "started on first `progress` with status `ringing`";
the PROCEEDING row says later `progress` "adjusts timers per §12.9" without
saying how. (b) T-Establish is "stopped by first `progress`" of any status,
but nothing starts on `trying`/`forwarded`, so PROCEEDING is unbounded until
the relay signals an outcome.

**PoC choice.** A `ringing` progress carrying `ring_timeout` (re)starts T-Ring
at `clamp(ring_timeout, 30, 300)`; a `ringing` without it starts T-Ring only
if none is running. A non-ringing, non-queued progress starts T-Ring (default)
as a backstop when neither T-Ring nor T-Queue runs. Vectors:
`state/timer-t-ring-extension-honored`, `state/timer-repeat-ringing-no-restart`,
`state/timer-trying-backstop`.

## 5. §12.7 rule 3 / §12.4 — when does the initiator know an invite was forked?

**Gap.** §12.4 says "if forked, send `cancel`"; §12.7 rule 3 says the
initiator MUST send it unconditionally. The initiator cannot observe forking.

**PoC choice.** Send `cancel session.answered-elsewhere` to the invite's `to`
when the accepted answer's `from` differs from `to` (identity-addressed
delivery may have forked); do not send it when the invite addressed the
answering device directly. Vectors: `state/fork-first-answer-wins`,
`state/direct-device-call-no-fork-cancel`.

## 6. §20.6 — ULID/`issued_at` consistency tolerance

**Gap.** "SHOULD verify … MAY reject on gross mismatch" defines neither the
tolerance nor the verdict. **PoC choice.** Reject when the ULID timestamp
component differs from `issued_at` by more than the 300 s replay window.
Vectors: `envelope/ulid-backdated`, `envelope/ulid-within-tolerance`.

## 7. §12.9 — future-dated `issued_at`

**Gap.** Replay window text rejects envelopes "older than the window" only.
**PoC choice.** Symmetric window: `issued_at` more than 300 s in the future
is also rejected. Vector: `envelope/replay-window-future`.

## 8. §7.4 — conveying delegation credentials to a verifier

**Gap.** §7.4 shows the DeviceDelegation object but not how a verifier
obtains it for a `did:key` identity (which has no DID document to host it).
**PoC choice.** A delegation is a DSIP-JOSE envelope over the DeviceDelegation
object, signed directly by a key of the subject (no chains). Verifiers accept
delegations from a local store and from an optional `delegations` array in
the envelope's protected header. Vectors: `envelope/delegation-*`.

## 9. §14.2 / schema README check 9 — subset semantics

**Gap.** "Selections are subsets of the referenced offer" is not defined per
field. **PoC choice.** Match descriptors on `type`+`purpose`; codecs by `id`
⊆ offered; SDP-style direction answers; the single transport `id` ∈ offered.
Vectors: `semantic/selection-*`.

## 10. §15.4 — registered token on a message type it is not listed as valid on

**PoC choice.** Accept with a `reason-not-valid-on-type` warning rather than
reject; the registry column reads as guidance for senders. Vector:
`semantic/reason-not-valid-on-type`.

## 11. §12.10 — re-queue limit exceeded

**PoC choice.** The fourth consecutive `queued` is treated as T-Queue expiry
(`cancel session.timeout`). Vector: `state/timer-t-queue-requeue-limit`.

## 12. §12.4/§12.7 — `bye` reason for an answer after a terminal `reject`

**Gap.** `session.cancelled` covers answers crossing a cancel;
`session.already-answered` covers late legs of an established session. No
token covers an answer arriving after the attempt ended by `reject`.
**PoC choice.** `bye session.failed`. Vector:
`state/initiator-rejected-while-proceeding`. The third case — an answer arriving after a session that *was* established
has ended — is spec-gap 85.

## 13. §12.4 — ENDING

**PoC choice.** ENDING is collapsed into ENDED; the reference engine's local
teardown is synchronous. A future media-bound implementation may surface
ENDING as an observable state without changing any emission.

## 14. §19.4 vs §13.2 — relay handling of introductions to unknown recipients

**Conflict.** §13.2: "A relay MUST NOT silently drop envelopes on a live connection … it MUST
respond with a signed `error` (`transport.unknown-recipient` …)". §19.4: "an introduction to a
nonexistent identity and an ignored introduction are indistinguishable to the sender." A relay
that answers `transport.unknown-recipient` to an introduction is an enumeration oracle.

**PoC choice.** For `introduction` only, the relay queues the envelope for the addressed identity
whether or not it knows it (bounded per-inbox, until the introduction's `expires_at`) and returns
nothing; bound devices receive it immediately; a later `hello` binding flushes the queue. All
other message types keep the §13.2 error. Vector: `state/relay-introduction-anti-enumeration`.

**Suggested fix.** Add to §13.2: "except for `introduction`, where §19.4 anti-enumeration
governs: the relay MUST accept without a routing error regardless of recipient existence."

**v0.7 disposition.** Adopt. §13.2: append to the MUST-NOT-silently-drop rule — "except
`introduction`, which §19.4 governs: a relay MUST accept an introduction for any recipient
without a routing response, MAY hold it (bounded per recipient) until its `expires_at`, and
MUST deliver it on the recipient's next binding." §19.4: state the bound (PoC: 16 per inbox)
as a SHOULD with a registry-free deployment knob. No vector change.

## 15. §19.4 — grant matching, scope, and contact-token semantics

**Gaps.** (a) Whether the optional `grant` field in an invite is required for a relay/endpoint to
honor a grant, or whether holding a grant for the inviting identity suffices. (b) Whether a grant
whose `scope` lacks `dsip.invite` admits invites. (c) Whether a contact token is single-use.

**PoC choice.** A live grant admits an invite when matched by `grant` id **or** by grantee
identity; `scope` MUST contain `dsip.invite`; a token auto-grants once and is then consumed.
Vectors: `state/first-contact-responder-grant`, `state/first-contact-grant-scope`,
`state/first-contact-contact-token`.

**v0.7 disposition.** Adopt all three. §19.4 text: (a) "A live grant admits an invite when
the invite's `grant` names it **or** the inviting identity is the grantee; the `grant` field is
an optimisation for stateless relays, never a requirement." (b) "A grant admits only the
operations in `scope`; an invite requires `dsip.invite`." (c) "A contact token is single-use:
the first invite carrying it is auto-granted and the token is consumed; multi-use tokens are a
deployment extension." No vector change.

## 16. §12.12 / §16.3 — the WebRTC Media Binding document does not exist

**Gap.** §12.12 says the `info.data` structure for `transport:webrtc` "is normative in the
WebRTC Media Binding document" and §16.3 says SDP may ride as a transport binding object; no
such document is in the repository, and §26 step 8 still says candidates ride in `update`.

**PoC choice.** `transports[].sdp` on `invite`/`update`/`answer` carries the SDP offer/answer
(the descriptor keeps `id: transport:webrtc`, `ice: trickle`); trickle candidates ride in
`info.data.candidates[{candidate, sdp_mid, sdp_m_line_index}]` + `end_of_candidates`, exactly
the §12.12 example shape; `info` is ACTIVE-only so candidates gathered before the answer are
buffered by the endpoint. Implemented in `dsip-endpoint` and the browser client (`web/app.js`).

**Suggested fix.** Publish the binding document (or an appendix) with these shapes, fix §26
step 8 to say `info`, and state whether a forked invite's single SDP offer may be answered by
more than one leg (the PoC accepts only the first answer; later legs get `bye`).

**v0.7 disposition.** Adopt the PoC shapes and publish them as the **WebRTC Media Binding**
companion document — drafted at `v0.7/dsip-webrtc-media-binding-v0.7.md` (binding id
`transport:webrtc`, version 1.0). Spec edits: §12.12 "normative in the WebRTC Media Binding"
→ cite the document by id; §16.3 replace the `transport_binding: {type, sdp}` example with the
`transports[].sdp` descriptor form and the authority rule (descriptors govern *what* is
negotiated, SDP governs transport parameters); §26 step 8 `update` → `info`; §17.2 name the
binding. Forking: "exactly one answer is applied per invite; a later answer is released with
`bye session.already-answered`" moves into §12.7. ICE restart is explicitly out of scope for
binding 1.0. Vectors: the binding's `info.data` schema (Appendix A of the draft) becomes a
payload vector set in the v0.7 suite.

## 17. §13.2 / §13.3 — what a store-and-forward relay may call an unknown recipient

**Gap.** §13.2 requires `transport.unknown-recipient` when the relay "has no route"; §13.3
makes reaching offline devices the relay's job. A relay with store-and-forward therefore needs
a rule for *offline* versus *unknown*, and for what happens when a held envelope expires.

**PoC choice.** A recipient is *known* if any device has bound (`hello`) for it on this relay;
known-but-offline envelopes are queued until `min(expires_at, offline_retention_s)` and flushed
in order on the next binding (queued invites become tracked legs; a device binding while an
attempt is live becomes a leg mid-attempt, §12.7 rule 3). Expiry dequeues silently — the
initiator's §12.9 timers are the backstop — and an initiator `cancel` drops a still-queued
invite. Never-seen recipients still get `transport.unknown-recipient` (introductions excepted,
gap 14). Vectors: `state/relay-store-and-forward-known-offline`,
`state/relay-queued-invite-expires`, `state/relay-cancel-drops-queued-invite`,
`state/relay-leg-added-mid-attempt`, `state/relay-bye-queued-for-reconnecting-device`,
`state/relay-retention-cap`.

**Suggested fix.** Define "known" in §13.3, state that expiry of a held envelope is not
signaled (or define an `error` for it), and add the mid-attempt leg case to §12.7 explicitly.

**v0.7 disposition.** Adopt. §13.3 defines *known*: "an identity for which a device has
completed a verified `hello` at this relay within the relay's retention window"; store-and-
forward applies only to known identities, `transport.unknown-recipient` to all others (gap 14
excepted). Expiry of a held envelope is **not** signalled — the initiator's §12.9 timers are the
backstop; a held `invite` whose `cancel` arrives is dropped with no leg ever created. §12.7 rule
3 gains the mid-attempt leg sentence: "a device that binds while an attempt is live becomes a
leg of that attempt if the invite is still unexpired." Retention cap is a SHOULD with the PoC
default (24 h). No vector change.

## 18. §22.1 — who may publish a stream, and stream_id ownership

**Gap.** The record carries `from` and `publisher`; nothing says they must agree with the
signature, nor who may update or withdraw a stream, nor how `stream_id` relates to the publisher.

**PoC choice.** `publisher` MUST equal the verified identity (signer or its delegator); `stream_id`
MUST be the publisher DID or a colon-suffixed extension of it; a record with a lower ULID than the
held one is stale; `unpublish` MUST be signed by the same identity and name the held
`publication`. Vectors: `broadcast/publication-publisher-mismatch`,
`broadcast/publication-stream-outside-namespace`, `state/broadcast-authority-publisher-binding`.

**v0.7 disposition.** Adopt as §22.1 normative text: "`publisher` MUST equal the verified
signing identity (the signer, or the delegator of a delegated device); `stream_id` MUST be the
publisher DID or a colon-suffixed extension of it; a `publish` whose `id` is ULID-older than
the held record for the same `stream_id` is stale and ignored; `unpublish` MUST be signed by
the same identity and MUST name the held `publication`." No vector change.

## 19. §9.3 — presence subscriptions: what the authority knows

**Gap.** §9.4 defines signed presence records but not how an authority learns presence.
**PoC choice.** Presence for an identity derives from whether any of its devices is bound at the
authority (`available` / `offline`); presence bodies are authority-asserted, not subject-signed;
targets the authority has never seen get the uniform `policy.blocked`. Vectors:
`state/broadcast-authority-presence`, `state/broadcast-authority-caps-renewal-terminate`.

Also: §9.3 calls the per-event lifetimes "hard caps" without saying whether an over-cap
`expires_in` is refused or clamped. The PoC refuses it at the stateless boundary
(`subscription-lifetime-exceeded`, vector `semantic/subscribe-presence-over-cap`) and the
authority additionally clamps as defense in depth.

**v0.7 disposition.** Adopt, with the two models named. §9.4 keeps subject-signed presence
records as the privacy-preserving form; §9.3 adds: "An authority that has no subject-signed
record MAY assert presence from its own device bindings (`available` when any device of the
target is bound, else `offline`); such bodies are authority-asserted and clients MUST render them
as the authority's claim." Over-cap `expires_in` is **refused** at the stateless boundary with
`error policy.subscription-lifetime` — v0.7 registers that token (PoC verdict code
`subscription-lifetime-exceeded`); clamping is not permitted because it makes the caller's view
of its own subscription wrong. Vector change: none for the refusal; the new token lands in the
`dsip-reason` registry and `semantic/subscribe-presence-over-cap` gains the `reason` field.

## 20. §22.2 — where the integrity mode is stated

**Gap.** §22.2 defines `metadata-only` / `derivative-bound` but the `publish` schema is closed and
has no field for it. **PoC choice.** Variants carry `integrity` (variants allow extra
properties); a verified transcode statement makes the receiver display `derivative-bound`.

**v0.7 disposition.** Adopt-with-change. The PoC's per-variant `integrity` is a workaround
for a closed schema; v0.7 adds a **record-level** `integrity` field to `publish` (string,
registry `dsip-integrity-mode`, initial values `metadata-only`, `derivative-bound`) with an
optional per-variant override. Vectors change first: `broadcast/publication-valid-metadata-only`
and `broadcast/provenance-derivative-bound` move the field up a level; `generate_schemas.py`
gains the property; receivers treat an absent field as `metadata-only`.

## 21. §22.3 — how provenance statements reach receivers

**Gap.** §22.3 shows the statement but not its carriage. **PoC choice.** Processors send the
statement (type `broadcast.provenance`, extension `broadcast-provenance/1.0`, impl-local schema)
to the publisher's authority, which attaches processors to the record and lists them in
`notify.body.provenance`; the CLI receiver fetches statements alongside the record. Vectors:
`broadcast/provenance-*`, `state/broadcast-authority-provenance`.

---

**v0.7 disposition.** Adopt the carriage (processor → authority → `notify.body.provenance`)
and promote the statement to a spec message: `provenance` joins §22.3 with the PoC's impl-local
schema as its normative schema (`broadcast-provenance/1.0` stops being an extension id). Direct
receiver ↔ processor fetch remains permitted as an alternative path; either way the statement is
verified against the processor's identity and the publication's `policy` (§16.4). Vector change:
the `broadcast/provenance-*` vectors drop the extension declaration from `dsip.extensions`.

## 22. §7.5 — key rotation has requirements but no wire format

**Gap.** §7.5 says the protocol "defines, at minimum" a previous key, new key, rotation
timestamp, signature by the previous key (or a recovery signature), revocation reason, device
list update, and replay protection — but no message, record, or schema carries these, and no
section says how a verifier learns of a rotation. §7.6 (recovery models) is explicitly
deployment-specific and §7.7 (transparency) is optional, so nothing else fills the hole.

**Choices considered.** (a) Define a DSIP `KeyRotation` record (DSIP-JOSE envelope signed by
the previous key when available, else by a recovery key; carries the fields §7.5 lists; ULID +
`issued_at` give replay protection) and have DID methods / transparency logs publish it.
(b) Delegate rotation entirely to the DID method: the DID document *is* the rotation state
(§8.1 rule 4), and §7.5's list becomes guidance for what a method's update must capture.
(c) Both: the DID document is authoritative for verification (as today), and the record is the
audit artifact that §7.7 logs and that clients display as trust metadata.

**PoC choice.** The verifier-observable consequences only, derived from §8.1 + §7.4: after a
`did:web` document replaces `#key-1` with `#key-2`, signatures under the new kid verify, the
retired kid is `kid-unresolvable`, a delegation re-issued by the new key admits the device, and
a delegation signed by the retired key is `delegation-invalid`. No rotation record exists in
the PoC. Vectors: `envelope/rotated-did-web-new-key-signs`,
`envelope/rotated-did-web-retired-kid-rejected`, `envelope/rotated-did-web-new-key-delegation`,
`envelope/rotated-did-web-old-key-delegation-rejected`.

**Suggested fix.** (c). Keep the DID document authoritative — the vectors above then stand
unchanged — and define the record as the §7.5 artifact with a schema, so §7.7 has something to
log and clients have something to show. State explicitly that `did:key` identities cannot rotate
(the DID is the key) and that rotation for them means a new identity plus a signed
`identity.moved` pointer.

**v0.7 disposition.** **(c), decided 2026-08-21.** The DID document stays authoritative for
verification (§8.1; the vectors above stand unchanged) and v0.7 defines the `KeyRotation` record
with a schema as the §7.5 artifact — what §7.7 logs and clients show as trust metadata. `did:key`
identities cannot rotate; v0.7 says so and points to `identity.moved`.

## 23. §15.5 / §6.3 — the Gateway Profile does not exist

**Gap.** §15.5 gives an "informative initial mapping" and says "the normative table belongs to the
gateway profile"; §6.3 states the trust-downgrade principle but no mechanism. No Gateway Profile
document exists.

**PoC choice.** `impl/crates/dsip-gateway` implements the full B2BUA rule set — reason mapping both
directions, PSTN caller claims, SDP↔descriptor mapping, the downgrade rule, early media, the
controller state machine — all pinned by the 53 `gateway/` vectors. Written up as
**DSIP Gateway Profile 1.0** (`v0.8/dsip-gateway-profile-v0.8.md`).

**Suggested fix.** Adopt the profile draft as a named conformance piece (§24.4); make §15.5's table
normative there and leave §15.5 in core as the pointer.

## 24. §15.5 — the DSIP reason should stay visible across a SIP crossing

**Gap.** §15.5 says map foreign codes to DSIP reasons; it does not say the DSIP reason should be
preserved *on* the SIP message so a capture or downstream element can see the original token.

**PoC choice.** Every SIP crossing carries `Reason: DSIP;text="<token>"` (RFC 3326) in addition to
any `Q.850;cause=`. Vectors: `gateway/reason-outbound-*`, `gateway/trace-*`.

**Suggested fix.** State the `Reason: DSIP` convention in the Gateway Profile (G§3).

## 25. §18.1 — no claim type for a PSTN caller identity

**Gap.** §18.1 requires clients to display a verification *basis*; a gateway presenting a PSTN
caller has no registered claim shape to carry the number, STIR attestation, and verification
outcome.

**PoC choice.** A `tel` claim `{type, number, attestation, verified, verifier, cnam?}` in the
invite's `identity.claims`, rendered as "Gateway attested by <did> · STIR attestation <A|B|C>
(verified|unverified)" or "· no attestation"; a PASSporT whose `orig` ≠ `From` is discarded.
Vectors: `gateway/claims-*`.

**Suggested fix.** Register `tel` in a DSIP claim-types registry (§24.2) with this shape.

## 26. §12.12 — DTMF has no DSIP carriage

**Gap.** DSIP Core v1.0 has no DTMF semantics; a gateway bridging RFC 2833 telephone-event has
nowhere to put digits on the DSIP side.

**PoC choice.** Round one did not forward DTMF across the gateway. The natural vehicle is a signed
`info` (§12.12) with a registered `about`.

**Resolved by spec-gap 70:** `media:dtmf` is now a registered `dsip-info-about` value with its own
`data` schema, and G§9 maps it to and from SIP `INFO`.

## 27. §6.3 — `gateway.downgraded` trigger conditions are undefined

**Gap.** `gateway.downgraded` is a registered reason (§15.4) but §6.3 does not say when a gateway
emits it.

**PoC choice.** One informational `error` per crossing that loses a guarantee, naming each loss:
`no-srtp-on-trunk`, `identity-not-assertable`, `no-attestation`, `policy-unenforceable`. Vectors:
`gateway/downgrade-*`.

**Suggested fix.** State the trigger set in the Gateway Profile (G§7).

## 28. §15.5 / Appendix C — early-media handling needs a rule

**Gap.** §15.5 and Appendix C describe early media in prose ("classify announcements … otherwise
answer the DSIP leg and pass audio through") without a rule.

**PoC choice.** Per-trunk `pass-early-media` ∈ {auto, always, never}, default auto (classify to a
reason if possible, else answer `answered_by: gateway` and bridge). Vectors:
`gateway/trace-outbound-early-media*`.

**Suggested fix.** Adopt the rule in the Gateway Profile (G§8).

## 29. §12.7 — may a gateway forward SIP forking as DSIP forking?

**Gap.** SIP 3xx and parallel forking have no stated mapping to DSIP forking (§12.7 is a
relay-side, identity-addressed mechanism).

**PoC choice.** A gateway follows a single SIP contact and does **not** forward SIP 3xx as DSIP
forking in round one; glare (§12.6) cannot cross (the two sides are distinct sessions).

**Suggested fix.** State single-contact behaviour in the Gateway Profile; leave multi-contact
follow as a later extension.

## 30. §17.2 / §24.4 — the RTP/SRTP Media Binding does not exist

**Gap.** §17.2 names "RTP/SRTP binding for SIP and telecom gateways" and §24.4 lists
`DSIP RTP/SRTP Media Binding 1.0` as a conformance piece; no document defined it.

**PoC choice.** `transport:rtp` with SDES/DTLS keying, the §17.2 encryption floor plus a
plain-RTP exception behind an operator-vouched trunk (with `gateway.downgraded`), and the PSTN
codec set. Written up as `v0.8/dsip-rtp-srtp-media-binding-v0.8-draft.md`.

**Suggested fix.** Adopt the binding draft; align it with the WebRTC binding's descriptor/SDP
authority rule.

## v0.8 messaging worklist (gaps 31–58)

**Status (2026-09-17): every gap in this worklist and in the gateway worklist (23–30) is disposed in the v0.8
core (`v0.8/dsip_v_0_8_decentralized_session_initiation_protocol.md`, Appendix A.5) or in its companion profiles.
Spec-gap 26 (DTMF carriage), open until 2026-09-17, is closed by spec-gap 70. Gaps 58–72 are profile 1.0 errata
found by running the profile; each is carried into the profile text as it lands.**

**Status (2026-09-15):** filed with the **DSIP Messaging Profile 1.0** draft
(`v0.8/dsip-messaging-profile-v0.8.md`, cited M§n). Unlike gaps 1–30, these were not found
by implementing. They are the choices the profile draft makes before implementation, per the
decisions taken 2026-09-15: companion profile, MLS plus HPKE, SYNC history by default, groups in
1.0. Every row is **open** until the profile text and its vectors agree; "draft choice" is what the profile
text says today. Tranche 1 of `messaging/` (101 vectors, 2026-09-15: message/object rules, hub
and mailbox traces) pins gaps 34–36, 38, 40 and 43 at Rust/Python parity. Tranche 2 (46 vectors: voicemail offer, conversation and successor
convergence, client receipts/watermarks/activity, seq gaps) pins 41 and 42. Tranche 3 (38 vectors: MLS extension encoding, leaf authentication, `dsip_conversation`
bytes, AES-GCM formats) pins 33 and 39, and `impl/crates/dsip-mls` runs the profile on OpenMLS end to end. Gap 31 is a v0.7 defect in its own right and does not depend on messaging.

| # | sections | draft choice | pinned by |
|---|---|---|---|
| 31 | §12.9, §13.3, §19.4 | **adopted in the PoC** (2026-09-15): type-scoped validity for held introductions + enforced 7-day cap (**v0.7 defect**) | `envelope/introduction-held-*` (3), `envelope/introduction-future-rejected`, `envelope/introduction-validity-over-cap` |
| 32 | §3.2, §6.1, §12.1, §24.4 | adopt → **Messaging Profile 1.0** + **Mailbox 1.0** conformance pieces | `messaging/*` (101, tranche 1) |
| 33 | §6.2, §20.7 | MLS for conversations, HPKE for sealed introductions; non-repudiation stated | `messaging/mls-credential-*` (13), `dsip-mls` e2e (OpenMLS) |
| 34 | (new; M§6.5) | per-group hub orders MLS commits | `messaging/hub-*` (19) |
| 35 | (new; M§12) | archive key in the personal group; `sync` default, `queue` opt-out | `messaging/mailbox-archive-*`, `messaging/mailbox-sync-mode-retains-after-ack`, `messaging/mailbox-queue-mode-*` |
| 36 | §19.4 | `dsip.message` scope; `sealed` introductions; grant-gated group adds; invite-grantee voicemail | `messaging/mailbox-welcome-*` (11), `messaging/mailbox-key-package-fetch-unauthorized` |
| 37 | §8.1, §13.2, DHT Hints | `DSIPMailbox` service type; hint `service`; priority-ordered multiple mailboxes | `messaging/mailbox-select-*` (11), `messaging/mailbox-switch-*` (3), `messaging/mailbox-service-*` (3) |
| 38 | §15.1 | new reason category `mailbox` | `messaging/deposit-unknown-class-refused`, `messaging/mailbox-*` error tokens |
| 39 | §7.4, §24.2 | delegation capability `dsip.messaging` + a delegation-capability registry | `messaging/mls-credential-signaling-only-delegation`, `dsip-mls` e2e |
| 40 | §13.2 | `MAX_MLS_BYTES` = 24,576; blobs over HTTPS | `messaging/deposit-mls-at-cap-accepted`, `messaging/deposit-mls-over-cap-refused` |
| 41 | §12, §14 | caller-recorded voicemail; trigger set; no core field | `messaging/voicemail-offer-*` (16) |
| 42 | §12.6, §20.6 | duplicate direct conversations / successor groups: lower ULID wins | `messaging/direct-select-*`, `messaging/successor-*` |
| 43 | (new; M§11) | activity keyed by the MLS exporter, not the secret tree | `messaging/deposit-ephemeral-*`, `messaging/hub-ephemeral-*`, `messaging/mailbox-ephemeral-pushed-never-stored` |
| 44 | M§5.4, M§8.5 | **pinned** (2026-09-16): MLS state and delivery state (ack cursor, per-group seq positions) commit atomically per item; redelivered sequenced items collapse by seq, not content id | `messaging/resume-*` (9), `dsip-mls` `tests/persist.rs`, `demos/messaging-demo.sh` (restart + crash-before-commit) |
| 45 | M§5.2, M§6.6 | **pinned** (2026-09-16): a mailbox forwards only its owner's devices' deposits, only to the hub registered for the group (from the welcome's `hub`); hub identity from the header delegation | `messaging/mailbox-forward-*` (5), `demos/group-demo.sh` |
| 46 | M§14.2, §19.4 | **pinned** (2026-09-16): a hub-forwarded welcome's adder is proven only by `origin` (a `handshake` deposit, same group, ≤ 300 s); `policy.blocked` for a bad origin | `messaging/mailbox-welcome-hub-forwarded-*` (6), `demos/group-demo.sh` |
| 47 | M§6.5 | **pinned** (2026-09-16): a device's own fanned-back items are processed by the `accepted` seq (or recognised by their bytes), never decrypted | `messaging/resume-own-item-by-accepted-seq`, `demos/group-demo.sh` |
| 48 | M§5.6, M§16 | **pinned** (2026-09-16): blob endpoint statuses 401/403/400/413 in check order, idempotent 200 re-upload, 404 GET; new token `mailbox.blob-mismatch` | `messaging/blob-put-*` (10), `messaging/blob-get-*` (2), `demos/messaging-demo.sh` (voicemail) |
| 49 | M§5.4, M§11.2 | **pinned** (2026-09-16): pushed ephemeral item `{class, group, source, sealed, expires_at}` without cursor; originating `expires_at` carried unchanged and enforced by every hop; receivers clear at it | `messaging/items-ephemeral-*` (3), `messaging/items-stored-class-ephemeral-refused`, `messaging/mailbox-ephemeral-expired-dropped`, `messaging/client-activity-*` (4 receiver traces), `demos/receipts-demo.sh` |
| 50 | M§6.5, M§6.7 | **pinned** (2026-09-16): the hub sends a welcome to every identity that gains a device, including a member adding its own | `messaging/hub-commit-adds-own-device-sends-welcome`, `messaging/hub-commit-readds-existing-device-no-welcome`, `demos/multidevice-demo.sh` |
| 51 | M§12.1–M§12.3, M§8.5 | **pinned** (2026-09-16): held archive until its key; pre-join and unjoined-group MLS skipped; sibling welcome acknowledged, not a join; own sent content archived; current key = greatest created_at; archive items carry ref_group/ref_seq as group/seq | `messaging/history-*` (8), `messaging/resume-sibling-welcome-is-not-a-join`, `demos/multidevice-demo.sh` |
| 52 | M§10.5, M§8.1 | **pinned** (2026-09-16): a private read watermark in the personal group names the conversation it describes (exempt from the conversation match) | `messaging/receipt-read-in-personal-group-*`, `messaging/receipt-*-other-conversation-refused` (2), `demos/multidevice-demo.sh` |
| 53 | M§5.7, M§6.6, M§12.4 | **pinned** (2026-09-16): a removed device sends `left` only when no leaf of its identity remains | `messaging/registration-on-removal-*` (2), `demos/multidevice-demo.sh` |
| 54 | M§14.1, §19.4, M§5.2 | **pinned** (2026-09-17): introductions and grants as mailbox deposits (`envelope`, `recipient`, no group); §19.4 relay rules at the mailbox | `messaging/deposit-introduction-*`, `messaging/deposit-grant-valid`, `messaging/mailbox-introduction-*` (5), `messaging/mailbox-grant-stored-for-owner`, `demos/messaging-first-contact-demo.sh` |
| 55 | M§6.9, §7 | **pinned** (2026-09-17): did:key-style derivation of the X25519 key agreement key; did:web provisioning is deployment-defined | `messaging/x25519-key-agreement-from-ed25519`, `messaging/sealed-introduction-*` (10), `messaging/hpke-*` (4) |
| 56 | §7.4, §24.2 | **adopted in core v0.8** (2026-09-17), disposition (b): binding stays `dsip.signaling` for every envelope; messaging devices carry `dsip.signaling` and `dsip.messaging` | `envelope/hello-messaging-only-delegation-rejected`, `dsip-mailbox` `verify::tests` |
| 57 | §7.4, §8.1, M§4.3, M§5.7, M§12.4 | **adopted in core v0.8** (2026-09-17): `delegation-revocation` record (subject-signed, covers delegations issued ≤ `revoked_at`), found in the DID document or any verifier store; `delegation-revoked`; mailbox closes the binding | `envelope/delegation-revoked-*`, `envelope/delegation-revocation-*`, `envelope/hello-revoked-device-rejected`, `payload/delegation-revocation-*`, `semantic/delegation-revocation-*`, `messaging/mailbox-revoked-device-closed-and-forgotten`, `demos/revocation-demo.sh` |
| 58 | M§6.5, §15.3 | **pinned** (2026-09-17, profile 1.0 erratum): on commit-conflict or stale-epoch discard, sync past the winning commit, re-propose while still needed, at most 3 proposals; unknown `mailbox.*` retried once; other refusals surfaced | `messaging/commit-retry-*` (9), `demos/commit-conflict-demo.sh` |

## 31. §12.9 vs §13.3 / §19.4 — the replay window rejects held envelopes

**Gap.** §12.9 requires rejecting any envelope whose `issued_at` is more than 300 s old. §19.4
gives introductions up to 7 days of validity "because the recipient may be offline for days", and
§13.2/§13.3 have relays hold them until the recipient's next binding. A held introduction delivered
more than 300 s after signing therefore fails the recipient's replay check. The PoC confirms it:
`dsip-core::envelope::verify` applies `REPLAY_WINDOW_S` to every envelope with no type exemption.
No vector exercises recipient-side verification of a held introduction, which is why the suite is
green. Held `invite`s are unaffected in practice (their validity is 30 s).

**Choices considered.** (a) Type-scoped validity: for `introduction`, replace the age bound with
`now < expires_at` (keeping the future bound) and deduplicate its `id` until `expires_at`. Memory
stays bounded by the 7-day cap and the per-recipient inbox bound of 16. (b) The relay re-wraps held
envelopes in a fresh relay-signed envelope, which changes what the recipient verifies and makes the
relay a signer of third-party content. (c) Shorten introduction validity to 300 s, which defeats
store-and-forward.

**Draft choice.** (a). The Messaging Profile sidesteps the issue by construction: mailboxes deliver
stored bytes inside fresh `items` envelopes (M§5.1) and authenticate content with MLS. It does not
fix core.

**PoC choice (2026-09-15).** (a), plus enforcing the §19.4 cap, which nothing enforced before.
Without the cap the relaxed age bound would let an introduction claiming a year of validity stay
replayable, with its id tracked, for a year. Envelope stage 9 for `introduction`:
`expires_at − issued_at > 604,800` → `introduction-validity`; `issued_at > now + 300` →
`replay-window`; `expires_at < now` → `expired`. Receivers track the id until `expires_at`
(`dsip-endpoint::verify::SeenIds`). Every other type keeps the symmetric 300 s window. Vectors:
`envelope/introduction-held-accepted` (delivered at +2 days), `introduction-held-replayed`,
`introduction-held-expired`, `introduction-future-rejected`, `introduction-validity-over-cap`.
The existing `introduction-valid-7-day` pins the cap edge and `replay-window-too-old` pins that
invites are unaffected.

**Suggested fix.** State (a) and the enforced cap in §12.9 and §19.4 for v0.8.

## 32. §3.2 / §6.1 / §12.1 / §24.4 — no Messaging Profile exists

**Gap.** §6.1 defers messaging to "a future DSIP Messaging Profile, or reuse MIMI/MLS concepts";
§3.2 lists full messaging interoperability as out of scope for Core v1.0. No profile, message
types, or conformance piece exists.

**Choices considered.** (a) A companion profile with its own message types and conformance pieces,
like the Gateway Profile. (b) Fold a mailbox into core as a fourth core service. That reverses the
v0.5 scope correction (Appendix A.1) and §5.1.

**Draft choice.** (a): `messaging/1.0`, message types `deposit`, `accepted`, `sync`, `items`,
`key-packages`, `key-package-fetch`, `blob-put`, `mailbox-config` (outside the §12.1 session set,
as `reachability-hint` is), and conformance pieces `DSIP Messaging Profile 1.0` and
`DSIP Mailbox 1.0`.

**Suggested fix.** Add both pieces to §24.4. Add a §12.1 sentence naming profile message types
alongside `reachability-hint`. Replace §6.1's deferral with a pointer to the profile.

## 33. §6.2 / §20.7 — asynchronous traffic needs end-to-end encryption

**Gap.** §20.7: payloads are signed, not encrypted; a relay can read them. That is tolerable for
call signaling but not for stored messages. §6.2 says to consider MLS before inventing group key
management.

**Choices considered.** (a) MLS (RFC 9420): devices as leaves, groups, FS/PCS, IETF standard,
permissively licensed Rust implementations (OpenMLS, mls-rs), and the choice of MIMI and RCS
Universal Profile 3.0. It needs an ordering authority (gap 34). (b) The Signal Protocol
(PQXDH + Double Ratchet, sender keys for groups): excellent pairwise and deniable, but it is
implementation-defined rather than a standard (libsignal is AGPL-3.0), and multi-device and group
membership lean on central servers. (c) HPKE to each device: simple, but no FS and no group
machinery.

**Draft choice.** (a) for all conversations (M§6), with credentials bound to §7.4 delegations and
leaf signature key = device Ed25519 key. (c) only to seal introduction text (M§6.9). Messages are
non-repudiable, and the profile says so (M§6.10).

**Suggested fix.** In §20.7, keep the signaling limitation and add that the Messaging Profile's
content is end-to-end encrypted. In §6.2, record the MLS adoption.

## 34. MLS commit ordering needs an authority

**Gap.** MLS members must apply one commit per epoch. Concurrent commits fork a group, and forks
cannot be merged. RFC 9420 leaves ordering to a Delivery Service, which DSIP does not define.

**Choices considered.** (a) One hub per group, named in an authenticated GroupContext extension,
accepting the first valid commit per epoch (MIMI's hub model). (b) Leaderless: members pick among
conflicting commits deterministically (e.g. lowest hash), which needs fork detection and rollback
and still loses messages sent on the losing branch. (c) Consensus among member mailboxes, which is
too heavy for a profile and introduces Sybil questions.

**Draft choice.** (a) (M§6.5). The creator's primary mailbox is hub by default. The hub can be moved
by commit (M§7.4). If it dies, a successor group takes over (M§7.5). Hub powers and limits are
stated in M§15.3.

**Suggested fix.** Adopt in the profile; nothing in core.

## 35. New-device history versus forward secrecy

**Gap.** With MLS a device added today cannot decrypt earlier messages. The user requirement
(2026-09-15) is SYNC: history on new devices.

**Choices considered.** (a) An identity-level archive key, distributed in a personal MLS group, used
by devices to re-encrypt decrypted content into mailbox-stored archive records. This gives up
forward secrecy of stored history. (b) Device-to-device history transfer at add time, which needs a
surviving device online and holding the full history. (c) No history (`queue`). (d) Mailbox-side
plaintext (rejected: violates the untrusted-mailbox principle).

**Draft choice.** (a) as default `sync` mode, with (c) as opt-in `queue` mode (M§4.4, M§12). The
first archive per (group, seq) wins at the mailbox. The archive key is rotated on device removal.
The trade is stated normatively (M§15.2).

**Suggested fix.** Adopt in the profile; recovery-escrow of the archive key goes into §7.6
deployment guidance.

## 36. §19.4 — first contact for messaging

**Gap.** §19.4's grant scopes are `dsip.invite` and `dsip.subscribe`; nothing authorizes messaging.
Introduction `purpose` is plaintext to relays. Nothing says who may add an identity to a group.

**Choices considered.** For authorization: (a) new scope `dsip.message`; (b) reuse `dsip.invite`
for everything. For sealing: (a) optional HPKE `sealed` replacing `purpose`, keyed to the DID
`keyAgreement` key; (b) leave introductions plaintext. For group adds: (a) the adder must hold a
`dsip.message` grant from the added identity, or the added identity's mailbox admits `open`;
(b) any member may add anyone (spam vector).

**Draft choice.** (a) in each case (M§14). A `dsip.invite`-only grantee may create a conversation
so it can leave voicemail, and the recipient client restricts rendering to `voicemail` and
`callback-request` until `dsip.message` is granted. Grants are carried in full so mailboxes verify
them statelessly, and revocation is propagated by `mailbox-config.revoked_grants`.

**Suggested fix.** Register `dsip.message` in `dsip-grant-scope`. Add optional `sealed` to
`introduction.schema.json` (mutually exclusive with `purpose`). Add a §19.4 sentence pointing to
the profile.

## 37. §8.1 / §13.2 / DHT Hints — mailbox discovery

**Gap.** Only `DSIPSignaling` service entries exist (§13.2). The hint schema's `endpoints[]` have
no service discriminator. Nothing defines several mailboxes for one identity.

**Choices considered.** Discovery: (a) a `DSIPMailbox` DID service entry (authoritative) plus a
hint `service` field for `did:key`; (b) mailbox fields on the relay's `hello` capabilities, which
are not authoritative and are only visible after connecting. Multiple mailboxes: (a) `priority`
order for deposit, owner devices sync all and archive to all; (b) exactly one mailbox;
(c) mailbox-to-mailbox replication, a new trust relationship between operators.

**Draft choice.** (a) and (a) (M§4.2). Hint-sourced mailboxes never replace an established
conversation's mailbox on their own (M§15.4). Vectors (2026-09-15) settle what the prose left open: an
entry is usable only if it satisfies the `mailbox-service` shape and advertises `messaging/1.0`;
`priority` defaults to 0 and equal priorities keep document order; the selection is the first usable
entry that accepts a connection while devices sync every usable one; and a document that lists only
unusable entries yields **no** mailbox rather than falling back to a hint.

**Suggested fix.** Register the `DSIPMailbox` service type. Add optional `endpoints[].service` to
the DHT Hints Profile (default `DSIPSignaling`).

## 38. §15.1 — no reason category fits mailbox conditions

**Gap.** The §15.1 category set is closed in the grammar. Commit conflicts, stale epochs, cursors,
and KeyPackage exhaustion are neither `session` (no session exists) nor `transport`.

**Choices considered.** (a) New core category `mailbox`, with fallback "re-sync, retry once, then
surface". (b) Extension-prefixed `x-messaging.*` (§15.6), which receivers without the profile map
to `session.failed`, and whose `x-` wrongly suggests an unofficial extension. (c) Overload
`session.*` and `policy.*`.

**Draft choice.** (a), with eight tokens (M§16).

**Suggested fix.** Add `mailbox` to the §15.1 grammar and §15.3 table; register the M§16 tokens.

## 39. §7.4 / §24.2 — delegation capabilities have no registry

**Gap.** §7.4's example uses `dsip.signaling` and `dsip.media.interactive`, and verifiers require
`dsip.signaling`, but §24.2 lists no registry for delegation capabilities. Messaging needs a
capability so that an identity can delegate a device for calls but not messages, or the reverse.

**Choices considered.** (a) Create `dsip-delegation-capability` with the two existing values plus
`dsip.messaging`, and require `dsip.messaging` for messaging leaves and mailbox operations. (b)
Treat `dsip.signaling` as covering messaging, which gives no separation.

**Draft choice.** (a) (M§6.2, M§4.3).

**Suggested fix.** Add the registry to §24.2 and cite it from §7.4.

## 40. §13.2 — 64 KiB cap versus media messages

**Gap.** Voicemail, images, and files exceed the fixed 65,536-byte `ws/1.0` envelope cap, and
payload bytes are base64url-encoded twice (inside the payload and then as the payload).

**Choices considered.** (a) Cap every MLS value at 24,576 bytes so any envelope carrying one value
plus a header delegation fits, and move larger payloads to client-encrypted blobs over HTTPS with
signed `blob-put` upload and capability-URL fetch. (b) Chunk over `ws/1.0`, adding a reassembly
layer to a binding defined as one envelope per message. (c) A new binding version with a larger cap
(§13.2 forbids negotiating the constant).

**Draft choice.** (a) (M§5.1, M§8.4). Recipient mailboxes replicate blobs so devices never contact
the sender's mailbox.

**Suggested fix.** Adopt in the profile. Add a §13.2 note that profiles carry bulk data outside the
signaling binding.

## 41. §12 / §14 — voicemail

**Gap.** Core has `answered_by: service` for voicemail systems (§14.3), but no end-to-end model, and
no rule for when a caller may leave a message.

**Choices considered.** (a) The caller records locally and sends an E2EE `voicemail` content object.
The offer is gated on the callee's `DSIPMailbox.voicemail` advertisement and a fixed set of attempt
outcomes. (b) A mailbox service answers the call (`answered_by: service`) and records, which gives
the service plaintext audio. (c) (a) plus a new `reject` field to suppress or permit voicemail per
attempt, a core schema change.

**Draft choice.** (a) (M§13). (b) remains permitted outside the profile's guarantee. (c) is not
adopted in 1.0. Vectors (2026-09-15) added the unregistered-token rule the list left open: an
unregistered `endpoint.*` rejection offers by category fallback; an unregistered condition in any other
category does not, and registered tokens outside the list (e.g. `endpoint.capability`) never do.

**Suggested fix.** Adopt in the profile; no core change.

## 42. §12.6 / §20.6 — concurrent conversation creation

**Gap.** Two identities can create a direct conversation simultaneously, and two members can create
successor groups for a dead hub simultaneously. Both are glare in a new place.

**Choices considered.** (a) Lower ULID wins (conversation ULID for direct conversations, `group_id`
ULID for successors), mirroring §12.6, with clients merging histories into one thread. (b) Both
survive and the UI merges them. That leaves two hubs and doubles metadata exposure. (c) The
lexicographically lower identity DID wins, which is deterministic but permanently favors some
identities.

**Draft choice.** (a) (M§7.2, M§7.5). Backdating wins only hub hosting (metadata visibility), and
the §20.6 tripwire is restated for any future hosting privilege. Vectors (2026-09-15) pin two details:
a candidate failing the ULID/`issued_at` check cannot win, and successor `group_id`s compare as
decoded ULIDs, because base64url text does not sort like the ULID it encodes.

**Suggested fix.** Adopt in the profile; cite §20.6.

## 43. Ephemeral activity and the MLS secret tree

**Gap.** Sending typing refreshes as MLS application messages consumes sender ratchet generations.
A long-offline member then faces generation gaps that can exceed an implementation's maximum
forward distance, breaking decryption of real content.

**Choices considered.** (a) Seal activity with a per-epoch `MLS-Exporter("dsip activity", …)` key
and a device signature: no ratchet consumption, not forward-secret within an epoch, acceptable for
content-free indicators. (b) MLS application messages with a rate cap, which mitigates but does not
eliminate the problem. (c) Unencrypted activity, which leaks conversation activity to hubs and
mailboxes.

**Draft choice.** (a) (M§11.1), never stored, ≤ 10 s envelope lifetime.

**Suggested fix.** Adopt in the profile.

## 44. M§5.4 / M§8.5 — durable processing and redelivery of MLS items

**Gap.** M§5.4 lets a device acknowledge items it has "durably processed" but does not say what must
be durable. Processing an MLS item changes two things in different places: the MLS group state
(which deletes the secret it used) and the device's ack cursor. A crash between them either (a)
acknowledges an item whose MLS state change is lost — in `queue` mode the mailbox then deletes a
message the device never kept — or (b) keeps the MLS state change but not the cursor, so the item is
redelivered and can no longer be decrypted. M§8.5 deduplicates by content id, which needs a
decryption, so (b) surfaces as an undecryptable message rather than a silent duplicate. The same
redelivery happens with no crash at all after `mailbox.cursor-invalid` (re-sync from `null`) and when
a device syncs several mailboxes.

**Choices considered.** (a) Commit MLS state and delivery state (ack cursor, per-group seq positions,
joined groups) atomically per item, and recognise redelivered sequenced items by hub `seq`, welcomes
by joined group. (b) Acknowledge only after MLS state is flushed, and treat undecryptable items as
probable duplicates: silent loss of genuinely undecryptable content is indistinguishable from a
duplicate. (c) Leave it to implementations: interop is unaffected, but the queue-mode loss in (a)
above is a protocol-visible failure.

**Draft choice.** (a) — MUST NOT acknowledge ahead of durable MLS state; SHOULD commit atomically;
MUST keep per-group seq positions durably and collapse redelivery by seq. Vectors (2026-09-16,
`messaging/resume-*`) pin: the post-restart `since`/`ack_through` equal the last committed item;
an uncommitted item is redelivered and processed; duplicates are acknowledged; seq positions are per
group and include seqs processed beyond a gap; a welcome for a joined group is a duplicate;
`group-info` is re-applied. `impl/crates/dsip-mls` (`sqlite` feature) shows (a) is directly
implementable on OpenMLS: its SQLite storage provider opens no transactions of its own, so one
transaction spans the MLS writes and the delivery state. `tests/persist.rs` and the messaging demo
(a device killed after processing but before commit) exercise it, and both fail when the transaction
is removed.

**Not yet pinned.** How a device's durable state interacts with items held across a seq gap (M§6.5):
a held item is not processed, so the ack position must stop before it, while later items for other
groups may still be processed.

**Suggested fix.** Adopt the M§5.4 and M§8.5 text now in the draft.

## 45. M§5.2 / M§6.6 — mailbox-to-hub forwarding has no rules

**Gap.** M§5.2 says a device sends every deposit to its own mailbox, "which forwards it unchanged to
`to` when `to` names another service". It does not say how the mailbox reaches that service (a hub is
named by a DID, which for a service need not resolve to an endpoint), which deposits it may forward
(otherwise any client can use a mailbox as an open relay), or how the hub learns who deposited: the
connection it arrives on is the mailbox's `hello`, so the §13.2 binding names the mailbox, not the
member. The first group over the wire needed all three; a direct conversation never did, because only
its creator's device deposits and that device is bound at the hub.

**Choices considered.** (a) Forward only an owner device's deposit and only to the hub registered for
its group, at the `hub.uri` the registering `welcome` carried; the device carries its delegation in the
header and the hub takes identity from it. (b) Resolve `to` as a DID and forward anywhere it leads: an
open relay, and a service `did:key` has no endpoint. (c) Devices always connect to hubs directly (the
MAY): exposes device addresses to every hub and multiplies connections, which M§5.2 set out to avoid.

**Draft choice.** (a), with `policy.blocked` for another identity's device and `mailbox.unknown-group`
for an unregistered group or another service. Vectors pin the mailbox decisions; the group demo shows
the hub taking identity from the header (mutation: taking it from the connection makes the hub refuse
Bob's deposit with `policy.blocked`).

**Suggested fix.** Adopt the M§5.2 text now in the draft. Hub changes (M§7.4) will need the device to
update the registration's hub when it processes the GroupContextExtensions commit.

## 46. M§14.2 — `origin` on hub-forwarded welcomes

**Gap.** M§14.2 requires a mailbox to verify a hub-forwarded welcome's `origin` but does not say that
the adder identity is *taken from* it (rather than from the hub's connection or any other field), what
kind of deposit it must be, whether it must name the same group, whether its own replay window applies
(it cannot: it is presented after delivery), or what to answer when it fails.

**Choices considered.** (a) `origin` is verified as a credential, must be a `handshake` deposit for the
same group within 300 s of the hub deposit, and alone names the adder; failures are `policy.blocked`,
while a proven adder without authorization stays `policy.first-contact-required`. (b) Trust the hub to
name the adder: gives every hub the power to impersonate adders to first-contact controls. (c) Reuse
`policy.first-contact-required` for everything: conflates "who added you is unknown" with "they may
not add you".

**Draft choice.** (a). Vectors pin the 300 s bound as inclusive, a mismatched group, a missing origin,
and that a claim beside the origin cannot override it.

**Suggested fix.** Adopt the M§14.2 text now in the draft.

## 47. M§6.5 rule 5 — a device's own items come back to it

**Gap.** The hub fans every item out to the sender's own identity "which is how a user's other devices
see sent messages". The sending device receives that copy too, and MLS does not let a member decrypt
its own messages, so a device that simply processes its mailbox fails on everything it sent. The
profile does not say how the copy is recognised; content-id deduplication (M§8.5) needs a decryption.

**Choices considered.** (a) The `seq` in the hub's `accepted` marks the item processed (it joins the
device's durable seq positions, spec-gap 44), and a copy that arrives before the `accepted` is
recognised by its MLS bytes. (b) Recognise copies only by bytes: lost on restart, so a copy redelivered
after a restart fails. (c) Hubs skip the sending device: the hub knows identities, not which device's
mailbox copy serves which device, and the identity's other devices need the copy.

**Draft choice.** (a). The demo exercises both paths: the hub owner's `accepted` arrives before its copy
(`DUP`), and a forwarded deposit's copy can beat its `accepted` (`SELF`); removing both fails the demo.

**Suggested fix.** Adopt the M§6.5 text now in the draft.

## 48. M§5.6 — the blob endpoint has no refusals

**Gap.** M§5.6 defines the success of `PUT {blob_endpoint}/{sha256}` (`201` with a signed `accepted`)
and what the mailbox must verify, but no HTTP status or reason for any failure, no answer for a hash
already stored, and nothing for `GET`. No registered token fits a body that does not match its
authorization (`mailbox.object-too-large` is about size limits, `policy.blocked` about who may act).
It also leaves open whether the URL's hash must equal the envelope's, and whether an authorization
minted for one mailbox can be replayed at another.

**Choices considered.** (a) Statuses in the order a server can decide them — `401` credential, `403`
addressee and served identity, `400` URL/authorization mismatch, `413` declared size before reading the
body, `400` body mismatch with a new `mailbox.blob-mismatch` — with a signed `error` body, idempotent
`200 duplicate` for a stored hash, `404` for an unknown `GET`. (b) One `400` for everything: clients
cannot tell a retryable upload from a forbidden one. (c) Silent `201` for a stored hash: hides that
nothing new was stored, which quota accounting will need.

**Draft choice.** (a). Vectors pin the order and each status; the PoC serves blobs on the mailbox's own
TLS port beside `ws/1.0`, and its demo checks `401` for an unauthorized `PUT`, `404` for an unknown hash
and the stored ciphertext for a known one (mutation: accepting an unauthorized upload fails it).

**Suggested fix.** Adopt the M§5.6 table and the `mailbox.blob-mismatch` registry entry now in the draft.

## 49. M§5.4 / M§11.2 — ephemeral activity cannot reach a device

**Gap.** M§11.2 says hubs and mailboxes push `ephemeral` deposits to bound devices, never store them,
drop them at `expires_at`, and that a receiver clears an indicator at the last refresh's `expires_at`.
But the only message a mailbox pushes with is `items`, whose items require `cursor` and `stored_at` and
have no `sealed` field, so a pushed activity cannot be expressed. And because carriage is fresh on every
hop (M§5.1), each hop signs a new envelope with its own `expires_at`: nothing says whose expiry the
receiver clears at, and a hop that issues a fresh 10 s lifetime extends the activity at every hop.

**Choices considered.** (a) A second item form for pushes — `{class: ephemeral, group, source, sealed,
expires_at}`, no cursor — where `expires_at` is the originating deposit's, carried unchanged, never
extended by any hop (forwarded envelopes expire no later), enforced by each hop and by the receiver.
(b) Deliver activity in a separate message type: one more type for the same carriage. (c) Receivers clear
after a fixed 10 s from arrival: stale indicators after queueing delays, and hops can still extend.

**Draft choice.** (a). The item schema is a `oneOf` of the stored and pushed forms; vectors pin the
schema, a mailbox dropping an expired push, and the receiver's indicator (shown until the refresh's
expiry, extended by a refresh, cleared by `stopped`, ignored when already expired). The receipts demo
shows typing clearing at expiry; a hub that extends the lifetime gets its forward refused downstream by
the 10 s rule and fails the demo.

**Suggested fix.** Adopt the M§5.4 and M§11.2 text now in the draft.

## 50. M§6.5 rule 5 — a new device of an existing member never gets a welcome

**Gap.** Rule 5 sends a `welcome` "to each added identity". When a member adds its own new device
(M§6.7, M§12.3 step 4), the identity is already in the roster, so a literal reading sends no welcome —
and the device, which is not in the group yet, has no other way to join.

**Choices considered.** (a) Welcome every identity that gains a device the group did not have. (b) The
adding device delivers the welcome to its own mailbox directly: a second path for one thing, and it
bypasses the hub's ordering of the welcome after its commit. (c) The new device external-joins (M§6.8):
defeats "an existing device adds it", which is what carries the archive keys.

**Draft choice.** (a). Vectors pin it, and that a commit adding no new device sends none; the
multidevice demo fails without it.

**Suggested fix.** Adopt the M§6.5 text now in the draft.

## 51. M§12.3 — what a new device meets when it syncs from null

**Gap.** "The new device syncs from `null`. It decrypts archive records for history and MLS items from its
join epoch onward" leaves out what happens on the way. Items arrive in cursor order, so the device meets
archive records before the personal-group welcome that brings their key, MLS items of groups it has not
joined yet and of epochs before its join, and its sibling's welcomes, which hold none of its KeyPackages.
Read literally, it acknowledges and loses the archive, fails on the MLS items, and — because a committed
welcome counts as a join (spec-gap 44) — drops its own later welcome for the same group as a duplicate.
M§12.2 also archives only what a device "decrypts", so no device ever archives its own sent messages, and
"newest `akid`" does not say newest by what. Archive `items` carry neither `ref_group` nor `ref_seq`, which
the AAD needs.

**Choices considered.** (a) Hold unknown-key archive durably and open it on the key; skip unjoined-group and
pre-join MLS items; acknowledge a sibling welcome without joining; archive own sent content with the
`accepted` seq; current key by `created_at` then `akid`; file archive items under `ref_group` with `seq` =
`ref_seq`. (b) Delay acknowledgement of anything unreadable: a mailbox in `queue` mode then retains
items forever for a device that can never read them. (c) Put archive keys in the new device's welcome
(group context or a custom extension): mixes identity-level secrets into every group's state.

**Draft choice.** (a). `messaging/history-*` pins hold/release, per-key release, archive/MLS collapse,
seq-order display, pre-join skip, no-key no-archive, newest-key archiving and own-content archiving;
`resume-sibling-welcome-is-not-a-join` pins the welcome rule. The multidevice demo exercises hold, release,
sibling welcomes, pre-join skipping and history in seq order; removing the archive-key re-send, counting a
sibling welcome as a join, or skipping nothing before the join each fail it. The epoch-race variant of the
pre-join rule (an old-epoch message sequenced after the add) is pinned by vector only.

**Suggested fix.** Adopt the M§12.1–M§12.3 text now in the draft.

## 52. M§10.5 vs M§8.1 — a private read watermark cannot name its conversation

**Gap.** M§10.5 sends an undisclosed `read` watermark to the personal group. A `read` names its
conversation, but M§8.1 requires every receipt's `conversation` to equal the carrying group's, so a
sibling device must reject it — or the watermark cannot say which conversation was read.

**Choices considered.** (a) Exempt `read` receipts in the personal group from the conversation match; they
name the conversation they describe. (b) A new object type for synced watermarks: one more type for the same
content. (c) Per-conversation personal subgroups: multiplies groups.

**Draft choice.** (a), only for `read` in `kind: personal`; other objects there still must match. Vectors
pin both sides; the demo shows the laptop's private read reaching the phone, which then sends nothing.

**Suggested fix.** Adopt the M§10.5 text now in the draft.

## 53. M§5.7 / M§12.4 — a removed device unregisters the group for its whole identity

**Gap.** A device that learns it was removed from a group naturally tells its mailbox `left` (M§5.7). But
the registration is the identity's (M§6.6), so when one device is removed while a sibling stays (M§12.4),
that `left` makes the mailbox refuse the hub's fan-out for the sibling (`mailbox.unknown-group`). The first
multidevice run lost the phone's next message exactly this way.

**Choices considered.** (a) A removed device sends `left` only when no leaf of its identity remains (it can
see the remaining roster in the removing commit). (b) Per-device registrations: mailboxes would track
device membership they cannot verify. (c) Never send `left` on removal: registrations linger after an
identity is removed.

**Draft choice.** (a). Vectors pin both cases; sending `left` unconditionally fails the demo.

**Suggested fix.** Adopt the M§5.7 text now in the draft.

## 54. M§14.1 / §19.4 — where a messaging introduction goes

**Gap.** M§14.1 says messaging "reuses §19.4 unchanged in structure", but §19.4 delivers introductions
through relays, and a messaging identity's DID document may list only a `DSIPMailbox`. Nothing says how an
introduction reaches such an identity, how the grant comes back, or whether the relay rules (mandatory rate
limits, anti-enumeration, a bounded inbox, holding until expiry) apply to a mailbox. The PoC's messaging demos
passed grants between identities as files until now.

**Choices considered.** (a) Two deposit classes, `introduction` and `grant`, carrying the signed envelope
(no group), with §19.4's relay rules applied by the mailbox. (b) Require messaging identities to also run a
relay binding: every messaging device would need a second connection for requests. (c) A new profile message
type: the same carriage with another type.

**Draft choice.** (a). The mailbox verifies the envelope fresh at deposit (pipeline, delegation, 4,096-byte
cap, profile introduction rules); it rate-limits per sender identity and per recipient inbox
(`policy.rate-limited`, `retry_after`); an introduction for an unserved identity or past the bounded inbox
is accepted and not held (indistinguishable from delivery); held items leave at `expires_at`. Devices
render introductions as requests and verify delivered grants as credentials (signature and signer binding),
because a grant's delivery window has passed by the time it is read. Vectors pin the deposit shapes and the
mailbox rules; `demos/messaging-first-contact-demo.sh` exercises them end to end and fails without sealing,
without anti-enumeration, or without rate limiting.

**Found alongside.** The PoC mailbox accepted a presented grant after checking only its signature, not that
its signer was delegated by the grant's `from`, so any device could forge consent. Fixed
(`dsip_mailbox::verify::grant_credential`, unit-tested with an honest, a bare and a forged grant).

**Suggested fix.** Adopt the M§5.2 rows and the M§14.1 "Carriage" text now in the draft; §19.4 in the v0.8
core should say its relay rules apply to any service that holds introductions.

## 55. M§6.9 — the key agreement key of a delegated identity

**Gap.** M§6.9 seals introductions to the identity's X25519 `keyAgreement` key. For `did:key` it is derived
from the Ed25519 key. For a `did:web` identity whose messaging is done by delegated devices, nothing says how
those devices hold the private half, and the DID document shape for it is not given.

**Choices considered.** (a) Leave provisioning deployment-defined (like the controller key), publish an
embedded `Multikey` X25519 method under `keyAgreement`, and allow the `did:key`-style derivation as one
arrangement. (b) Seal to each device key: the sender does not know the device set, and every device would
see the others' requests anyway. (c) Seal to the mailbox: the mailbox would read requests.

**Draft choice.** (a). The PoC derives the key from the identity key and publishes it; vectors pin the
derivation (`x25519-key-agreement-from-ed25519`) and HPKE itself against RFC 9180 A.1.1, and `dsip-mls`
cross-checks the profile's HPKE against `hpke-rs` in both directions.

**Suggested fix.** Adopt the M§6.9 text now in the draft.

## 56. §7.4 — a messaging-only device cannot introduce or grant

**Gap.** Core §7.4 binds a device-signed envelope to its `from` identity through a delegation carrying
`dsip.signaling`. The Messaging Profile delegates devices with `dsip.messaging` (spec-gap 39), and M§14.1
has devices sign core `introduction` and `grant` envelopes. A device delegated for messaging only is
therefore refused when it introduces or grants, by every verifier following core. The PoC's devices carry
both capabilities, which hides the problem; `dsip-mailbox`'s grant test pins today's refusal.

**Choices considered.** (a) Core §7.4 names the capability per message type, with `introduction` and `grant`
accepting `dsip.messaging` as well as `dsip.signaling`. (b) Messaging devices always also carry
`dsip.signaling`: over-grants signaling authority to devices that do not call. (c) The identity key signs
first-contact messages: puts the controller key on every device.

**Disposition (v0.8 core, 2026-09-17).** (b), decided by the editor: binding every envelope keeps requiring
`dsip.signaling`, profile capabilities are added beside it, and a Messaging Profile device carries both. §7.4
states it with the `dsip-delegation-capability` registry (spec-gap 39); `envelope/hello-messaging-only-delegation-rejected`
pins it.

## 57. §7.4 — a device delegation cannot be revoked

**Gap.** Core §7.4 verifies a delegation by signature, subject key, capability and its own
`issued_at ≤ now < expires_at`. Nothing revokes one before it expires, and a device presents its own delegation
in every envelope header. Key rotation (§7.5) invalidates delegations only by retiring the identity key that
signed them, which takes every device down with it. The Messaging Profile's M§4.3 and M§12.4 assumed that a
lost device "stops being served at its next hello because its delegation no longer verifies" — it keeps
verifying for its full lifetime (a year in the PoC). The multidevice demo showed it: a removed laptop still
connected to its identity's mailbox.

**Choices considered.** (a) A `delegation-revocation` record signed directly by a key of the subject, covering
the device's delegations issued at or before `revoked_at` (so the device can be re-enrolled with a later one),
published in the subject's DID document (authoritative, §8.1) and honored from any other source too, because
it can only remove authority. (b) Short-lived delegations renewed continually: puts the identity key online for
every renewal and still leaves a window. (c) Delegations valid only while listed in the DID document: every
verifier needs a fresh document for every device, and `did:key` identities cannot list anything. (d) Rotate the
identity key: revokes all devices at once.

**Draft choice.** (a). Verification adds `delegation-revoked` after capability and expiry. A mailbox accepts
revocations from its owner in `mailbox-config.revoked_delegations`, keeps them for every later verification,
closes the device's live binding, and forgets its registration and KeyPackages. Vectors pin revocation in the
document and in a store, the `revoked_at` boundary, re-enrollment, other devices unaffected, revocations signed
by anyone other than the subject (including the device itself) ignored, the binding every envelope passes, the
record shape, and the mailbox's reaction. The revocation demo: the laptop is disconnected at once, refused by
its own and by Alice's mailbox (which reads Bob's document), removable by Alice only after revocation (M§7.3),
and removed by Bob's phone with the archive key rotated; it fails if verifiers ignore revocations, if the mailbox
keeps the binding, or if a member may remove a leaf that still verifies.

**`did:key` identities** have no document: their revocations reach verifiers only by distribution (their own
mailbox in the PoC). The v0.8 core should say where else they are carried.

**Suggested fix.** Add `delegation-revocation` as a core message type and verification stage in the v0.8 core
(§7.4), with the `dsipDelegationRevocations` document property; adopt the M§4.3, M§5.7 and M§12.4 text now in
the draft. The record schema is staged in `v0.8/dsip-messaging-schemas-draft/` until the core schema set moves.

## 58. M§6.5 — what a member does when the hub refuses its commit

**Gap.** M§6.5 says a member that gets `mailbox.commit-conflict` "syncs, processes the winning commit, and
re-proposes if still needed". It does not say whether `mailbox.stale-epoch` (the member was more than one
epoch behind) is handled the same way, how many times a member re-proposes under contention, what "still
needed" means, or how the new core `mailbox` category fallback (§15.3: re-sync, retry once, then surface)
applies to refusals the profile does not name. A device that retries without bound can loop against a busy
hub; one that merges a refused commit forks the group.

**Choices considered.** (a) Conflict and stale epoch alike: discard, sync past the epoch committed from,
re-propose while still needed, at most three proposals; unregistered `mailbox.*` retried once per the core
fallback; everything else surfaced without retry. (b) Retry until accepted: unbounded under contention.
(c) Never re-propose automatically: every conflict becomes a user-visible failure for what is routine
concurrency.

**Draft choice.** (a), stated in M§6.5 as a 1.0 erratum (the profile was published in v0.8). The
`commit-retry-trace` vectors pin the outcomes; the reference device runs every commit (add, remove, device
changes, rekey) through the pinned machine. `demos/commit-conflict-demo.sh` makes a member commit from a stale
epoch twice — one epoch behind (`commit-conflict`) and two behind (`stale-epoch`) — and shows the hub refuse,
the member sync and re-propose, and both members still reading each other; merging regardless of the answer
or re-proposing without syncing fails it.

**Suggested fix.** Carry the M§6.5 text into the next profile revision.

## 59. M§6.5 / M§6.6 — a restarted hub or mailbox, and redelivered fan-out

**Gap.** Rule 5 of M§6.5 makes the hub retry an unacknowledged fan-out, so a member mailbox receives the
same `(group, seq)` again whenever an acknowledgement is lost — on a dropped connection, or when the hub
restarts between the mailbox storing an item and the hub hearing so. M§6.6 does not say what the mailbox
answers: storing it again gives the owner's devices a second item for one `seq` (a duplicate they must
catch), and refusing it leaves the hub's queue stuck. Nothing says which hub or mailbox state must survive a
restart, either. A hub that forgot its epoch or `seq` counter would re-number items or accept a second
commit for an epoch — a fork; one that forgot its queues would silently lose fan-out. A mailbox that forgot
its counter would re-issue cursors devices already hold; one that forgot `ack_through` would delete in
`queue` mode too early or never; one that forgot its rate window or seen ids would reset §19.4 limits or
accept a replay.

**Choices considered.** (a) A `seq` at or below the highest stored for the group is a redelivery: `accepted`
with `duplicate` (and the original `cursor` while the item is held), not stored or pushed; all ordering,
queue and answer state durable; live bindings not state; a restarted hub re-sends every queue head at once.
(b) Deduplicate only against items still held: a redelivery after `queue`-mode deletion would be stored as
new. (c) Leave duplicates to devices (M§8.5 already makes them idempotent): correct for content, but the
mailbox grows and pushes the item again, and every restart re-delivers every in-flight item to every device.

**Draft choice.** (a), stated in M§6.5 and M§6.6 as a 1.0 erratum. The `mailbox-trace` and `hub-trace`
vectors gain a `restart` event (the machine's full state round-trips through JSON; bindings are dropped):
`mailbox-restart-*` (items, cursors, acknowledgements, registrations, pending age, KeyPackages, revoked grants,
archive index, rate window), `mailbox-hub-deposit-redelivered-*` (held and deleted), `hub-restart-*` (queue
heads re-sent; epoch, digests and `seq` kept). The service saves its full state after every change —
machines, the hub's public MLS view, payloads, fan-out still queued, revocations, seen ids — and reloads it;
queue heads left unacknowledged are re-sent at start and then with doubling delay (4 s up to 60 s).
`demos/mailbox-restart-demo.sh` kills a mailbox with a message waiting and the hub with fan-out to a mailbox
that is down, and shows nothing lost, replayed or reordered and the reloaded hub validating the next commit;
skipping the reload, the retries, or the public view's reload each fail it.

**Open.** A welcome is fanned out once, outside the queues (M§6.5 rule 5 queues only sequenced items): an added
member whose mailbox is down misses it until a later welcome or an external join. Queuing welcomes is left to
the next profile revision.

**Suggested fix.** Carry the M§6.5 and M§6.6 text into the next profile revision; consider queuing welcomes.

## 60. M§7.4 — moving a group to another hub

**Gap.** M§7.4 gives the move in four sentences: a GroupContextExtensions commit changes the hub, the old hub
orders it and then refuses the group, members deposit to the new hub, which initializes from the latest
GroupInfo. Running it needs answers the text does not give. (1) Numbering: devices track per-group `seq`
(M§6.5, M§8.5) and archive records are sealed to `(group_id, seq)` (M§12.2), so a new hub starting at 1 would
make new items look like redeliveries and collide archive records — but nothing tells the new hub where the
old one stopped. (2) Member mailboxes admit fan-out only from the registered hub (M§6.6) and forward only to it
(spec-gap 45): who changes the registration, and when, without letting the new hub's items overtake the old
hub's last ones? (3) What a member that missed the move does with the old hub's `mailbox.unknown-group`.
(4) Whether a GroupContextExtensions commit may change anything else in `dsip_conversation`.

**Choices considered.** Numbering: (a) continue — the committer carries the moving commit's `seq`
(`handover_seq`) to the new hub; (b) restart per hub — breaks the archive AAD and every device's
duplicate test; (c) the old hub hands over directly — nothing binds the old hub's identity for the new
hub to check, and a dying old hub strands the move. Registration: (a) the owner's device, after processing
the MLS-verified commit, names the new hub and `handover_seq` in `mailbox-config`; (b) the mailbox follows
the old hub's word — lets a hub redirect a group it no longer orders. Missed move: (a) sync, re-send if the
sync shows a move, else final; (b) surface every `unknown-group` — a routine move becomes a user error.

**Draft choice.** (a) throughout, in M§7.4 as a 1.0 erratum: only the hub may change; the old hub orders
the move then refuses the group while its queues drain; the new hub starts at `handover_seq + 1` and hosts
a group only if `dsip_conversation` names it; a mailbox switches on its owner's `mailbox-config` (new
fields `hub_uri`, `handover_seq`), keeps admitting the old hub through `handover_seq`, holds the new hub off
(`mailbox.unknown-group`, retried) until those items are stored, and refuses the new hub's items at or below
it (`policy.blocked`, so a wrong handover fails loudly instead of being dropped as duplicates); a device that
gets `unknown-group` syncs and re-sends only if the group moved. A wrong `handover_seq` from a member is
detected, not prevented: too low is refused by every mailbox, too high is a gap (M§6.5 rejoin).

Vectors: `hub-move-*` (ordered then refused, queues drain, numbering continues), `mailbox-hub-move-*`
(switch, old-hub redelivery, waiting for the handover, renumbering refused), `commit-retry-unknown-group-*`,
`conversation-update-*` (only the hub changes), and the new wire fields. Real MLS (`dsip-mls` e2e): the
public view recognises the move and refuses a commit changing `kind`. `demos/hub-change-demo.sh` moves a
three-member group from Alice's mailbox to Bob's while Carol's device is offline; Carol posts before syncing,
is refused by the old hub, syncs and re-sends. A mailbox ignoring the switch, a new hub restarting at 1, a
device not re-sending, and an old hub that keeps ordering each fail it.

**Open.** None; an old hub that dies before delivering the move to some mailbox is spec-gap 71.

**Suggested fix.** Carry the M§7.4 text into the next profile revision; register `hub_uri` and `handover_seq`.

## 61. M§7.5 — successor groups: re-adding members, checking, converging

**Gap.** M§7.5 lets any member recreate a group whose hub is gone, and says mailboxes admit the successor's
welcome without a grant, clients check creator and roster, and concurrent successors converge on the lowest
`group_id`. Building one over the wire needs more. (1) The creator must fetch every member's KeyPackages, and
M§5.5/M§14.2 demand a grant it may not hold (in a group, members hold grants only from whoever added them).
(2) Hubs fan welcomes out; nothing says the fanned-out welcome carries `successor_of`, which is what the
mailbox admits it by. (3) "The successor's creator": MLS has no creator field. (4) What "converge" does to a
device already in a higher successor, or that created one; and whether a member should create a successor when
one exists. (5) What a device does with an invalid one its mailbox admitted only as a successor.

**Choices considered.** (1) (a) a registered predecessor authorizes the fetch, mirroring the welcome; (b)
require grants — successors fail in exactly the groups that need them; (c) re-add only identities the creator
holds grants from — silently drops members. (3) (a) leaf 0, the creating leaf; (b) the committer of the
first Add — needs the commit history, which a joiner does not have. (4) (a) keep candidates, stay only in the
lowest, leave a higher one joined or created; (b) first successor wins — not convergent under concurrency.

**Draft choice.** (a) throughout, in M§7.5 as a 1.0 erratum: `key-package-fetch.successor_of`; the hub
carries `successor_of` on successor welcomes; creator = leaf 0; candidates per predecessor, lowest kept, a
device leaving the others with `mailbox-config left`; a member already converged uses that successor instead of
creating one; the reference device leaves an invalid successor (its mailbox admitted it only as one), which is
"new conversation under first contact" with no grant behind it. When a hub counts as dead stays the member's
call (the reference device acts on an explicit `successor` command).

Vectors: `successor-trace` (valid joined, invalid and unknown-predecessor as first contact, a lower successor
arriving later switches, a higher one declined, create when one exists, own successor losing or winning against
a concurrent one, non-member refused), `mailbox-key-packages-for-successor`, `key-package-fetch-successor-valid`.
`demos/successor-demo.sh` moves a three-member group to a dedicated hub service, kills it and deletes its state;
Bob and Carol create successors at the same moment; all three devices converge on the lower `group_id` and the
conversation continues there. A device keeping a superseded successor, a mailbox refusing successor KeyPackage
fetches, welcomes fanned out without `successor_of`, and joining every successor each fail it.

**Open.** A device that left a losing successor is still a leaf in it; its members can remove it once they
converge too (nobody is left to order anything there in practice). A dead hub that comes back finds its group
superseded; members ignore it (M§7.5 says nothing about the predecessor's future).

**Suggested fix.** Carry the M§7.5 text into the next profile revision; register `key-package-fetch.successor_of`.

## 62. M§6.8 — what an external commit may do, and who the joiner is

**Gap.** M§6.8 allows an external join when "its identity already has a leaf in the group" or the group is the
identity's personal group, with the commit removing "that identity's stale leaves it replaces", and requires hub
and members to check the same condition. Checking it needs definitions the text does not give. (1) Which leaf is
"its identity"? An external commit carries no Add proposal for the joiner (MLS installs the joiner's leaf through
the update path), so a hub looking at Add proposals sees nobody and cannot apply M§7.3 at all. (2) May the commit
add anyone else, or remove another identity's leaf? (3) What "stale leaves" means given MLS permits exactly one
Remove in an external commit — the resync of the joiner's own signature key — and that a returning device's old
leaf may no longer authenticate. (4) What a member does with an external commit that fails the check, and where
a device gets "the latest group-info" for a group it is not in. (5) The hub checks "the identity's own personal
group", but a hub machine built from a GroupInfo has no owner.

**Choices considered.** (1) (a) the path leaf, authenticated like any leaf (M§6.2); (b) the envelope's delegation
alone — a device could commit a leaf for another device. (2) (a) exactly the joiner's device, removals only of the
joiner's identity; (b) the M§7.3 member rules (whole-identity or lapsed removals) — an external joiner is not yet a
member and has no business removing anyone else. (3) (a) a removed leaf naming the joiner's device counts as the
joiner's even unauthenticated; (b) require it to authenticate — a device returning after its delegation lapsed
could never replace its leaf. (4) (a) not merged, surfaced; the latest group-info item the mailbox delivered is kept
per group. (5) (a) the mailbox hosting a personal group is its owner's (M§7.1).

**Draft choice.** (a) throughout, in M§6.8 as a 1.0 erratum. Vectors: `external-join-*` (new device of a member,
returning device replacing its own leaf, removing another own stale leaf, stranger, removing another identity,
adding another device, a leaf other than the sender's, personal-group owner and non-owner) and
`hub-external-commit-*` (removing another identity, bringing in another identity's leaf); the hub uses the same
check. Real MLS (`dsip-mls` e2e): a new device joins from a GroupInfo and the public view names it; a device with a
fresh store and the same key rejoins and the commit removes its old leaf; a stranger's external commit is refused.
`demos/external-join-demo.sh`: Bob's tablet joins his personal group and his conversation with Alice while his phone
is offline; then the phone loses its MLS state and rejoins, replacing its leaf; Alice and the tablet render both.
A hub view that misses the path-leaf joiner, a device that keeps no GroupInfo, members refusing valid joins, and a
check refusing any removal each fail it.

**Open.** None; rejoining on a gap that does not fill is spec-gap 69.

**Suggested fix.** Carry the M§6.8 text into the next profile revision.

## 63. M§13.3 — which devices send call events, and what the timeline does with them

**Gap.** M§13.3 has "a callee device that alerted and was not answered" send a `call-event` so "every device of
the identity shows one missed call", never for `session.answered-elsewhere`, and asks clients to interleave calls
with content by peer. Left open: whether every alerted device sends (then several events describe one call) or
only one does (which one, if the others are offline); what `outcome` a leg the user declined on this device gets;
how duplicates collapse, given `call-event` has no `id`; whether call events reach a device added later (M§12.2
archives only content and receipts); and how calls are placed among messages when M§8.5 forbids time from
reordering history.

**Choices considered.** Senders: (a) every alerted, unanswered device, collapsed by `session`; (b) one designated
device — none exists in DSIP, and it may be the one offline. Outcome: (a) `declined` for a local `user.declined`,
`missed` otherwise; (b) always `missed` — loses the difference the user sees. History: (a) archive call events;
(b) not — a new device has no call log. Placement: (a) content in `seq` order, each call before the first content
later than it; (b) sort everything by time — lets a backdated `sent_at` reorder content.

**Draft choice.** (a) throughout, in M§13.3 as a 1.0 erratum. Vectors: `call-event-*` (7 decisions),
`peer-timeline-*` (collapse, interleave, content order kept), `history-archived-call-event-applied`.
`demos/call-history-demo.sh`: a missed call on Bob's phone reaches a laptop added later via archive; with both
devices ringing, a call answered on the laptop leaves no event anywhere, a call both miss is reported by both and
recorded once on each, a call declined on the phone is `declined` on the laptop; the laptop's timeline with Alice
interleaves calls and messages. The reference device takes leg outcomes from a `call-ended` command (its messaging
process has no signaling leg); the decision is the pinned function.

**Suggested fix.** Carry the M§13.3 text into the next profile revision; register `outcome` values (`missed`,
`declined`) in a `dsip-call-outcome` registry.

## 64. M§12.2 — which receipts are archived, and what restoring them does

**Gap.** M§12.2 archives "a `receipt` that changes rendering" without defining the phrase, and says nothing
about what a device does when it opens archived receipts (or content) while restoring history: a device that
treats them as new items sends delivered receipts for weeks-old messages and archives everything again.

**Choices considered.** (a) Changes rendering = adds a delivered/played entry not held for that content and
identity, or advances that identity's read watermark; restored items update rendering state silently (no receipts,
no re-archiving). (b) Archive every receipt — duplicates and stale watermarks fill the archive. (c) Restore by
replaying records as live items — sends receipts for history.

**Draft choice.** (a), in M§12.2 as a 1.0 erratum. The receipt machine (`client-trace`) emits `archive {seq}`
exactly when a receipt changes its state (five existing vectors gain that emission where their receipts did; new
`client-receipt-archived-when-rendering-changes`), and gains a `restore` event that applies content and receipts
without emissions (`client-restore-from-archive-sends-nothing`); `history-trace` applies an archived receipt
instead of showing it (`history-archived-receipt-applied-not-shown`). In `demos/call-history-demo.sh` Bob's phone
archives Alice's delivered and read receipts; a laptop added later restores them (its receipt state shows Alice's
watermark) and sends no receipts for history. Mutation-checked: restoring like a live sync, never archiving
receipts.

**Open.** None; a device's own read watermark is archived under spec-gap 68.

**Suggested fix.** Carry the M§12.2 text into the next profile revision.

## 65. M§8.4 rule 6 — replicating blobs to member mailboxes

**Gap.** Rule 6 has a sync-mode member mailbox replicate "every manifest blob on receipt, verifying `sha256`, and
rewrite `uri` in `items`", with devices fetching from their own mailbox and "falling back to the original `uri`".
Unstated: whether size is verified too (the manifest carries it); what happens to a blob larger than the replicating
mailbox's own `max_blob_bytes`; whether a failed or mismatching fetch changes anything; which `uri` in `items` is
rewritten, given the content object's `uri` is inside MLS and cannot be; and how a device relates the unencrypted
manifest to the encrypted content — a manifest entry must not be able to point a device at a different blob.

**Choices considered.** (a) Replicate application items' manifest blobs in sync mode unless already held,
over the local limit, or not https; store only a 200 matching both hash and size; rewrite only held entries in
`items`; devices take a manifest entry as a source only for the exact `sha256` and `size` of the content's blob, try
it first, verify every source and fall through on mismatch. (b) Verify the hash only — sufficient on its own, but the
device checks both (rule 7), and one rule for mailbox and device is simpler to state and test. (c) Trust the rewritten `uri` alone — a damaged or malicious copy would make the
blob unplayable instead of falling back.

**Draft choice.** (a), in M§8.4 as a 1.0 erratum. Vectors: `blob-replicate-*` (9: fetch, queue mode, already
stored, too large, non-https, store verified, hash mismatch, size mismatch, unavailable), `items-blobs-rewrites-
held-blobs`, `blob-sources-*` (4). `demos/blob-replication-demo.sh`: Bob's mailbox replicates a voice message while
Bob is offline; Alice's mailbox crashes and Bob plays from his own mailbox; a damaged replicated copy fails Bob's
device's check and the original serves it; a message larger than Bob's mailbox's limit is not replicated and plays
from the original. A mailbox that never replicates, `items` not rewritten, a device ignoring its mailbox's copy, a
device that never falls back, and an ignored size limit each fail it.

**Open.** Replicated blobs are kept for as long as the items that reference them (no separate retention). Retrying a
failed fetch is spec-gap 67.

**Suggested fix.** Carry the M§8.4 text into the next profile revision.

## 66. M§6.5 rule 5 — a welcome is a fan-out too

**Gap.** Rule 5 queues sequenced items per member mailbox and retries an unacknowledged one before sending later
ones, but the welcome a commit sends to an added identity is not sequenced, so nothing said it is retried at all.
An identity whose mailbox is down when it is added therefore never learns of the group: the commit's `seq` goes to
the existing members, the welcome is sent once into the void, and the added member's devices wait forever (recorded
as the open item of spec-gap 59). Two further questions follow: what the hub does with items sequenced after the
add, since the added mailbox has no registration for the group until the welcome arrives and refuses them (M§6.6);
and what a mailbox does with a welcome it has already stored, once retries make duplicates possible — it cannot
simply drop a second welcome for a registered group, since that is how an owner's new device is let in (M§6.7).

**Choices considered.** (a) The welcome is queued in the added identity's own queue at the commit's `seq` and
retried like any fan-out; its items wait behind it; a mailbox answers a welcome whose MLS bytes it already holds
`accepted` with `duplicate` and that welcome's cursor. (b) Queue the welcome in the same queue as sequenced items — a
member adding its own device needs both the commit and the welcome for one `seq`, so one queue entry cannot carry
both. (c) Leave the welcome unretried and let the added member discover the group by external join (M§6.8) — it
cannot: an external join needs a `group-info` its mailbox would also have refused.

**Draft choice.** (a), in M§6.5 as a 1.0 erratum. A welcome has no `seq` on the wire (M§5.2), so its
acknowledgement is matched by the deposit it answers. Vectors: `hub-welcome-queued-and-retried` (queued, later items
held, released on acknowledgement), `hub-welcome-resent-after-restart`, `mailbox-welcome-redelivered-duplicate` (same MLS bytes),
`mailbox-welcome-for-another-device-stored` (different bytes, a sibling's invitation),
`mailbox-welcome-after-leaving-registers-again`; the two existing welcome vectors now show the queue.
`demos/welcome-retry-demo.sh`: Alice adds Carol with Carol's mailbox down (her KeyPackage fetched beforehand — new
`prefetch`, M§5.5 allows holding one), Alice and Bob carry on, and when Carol's mailbox returns the welcome lands,
her device joins once, and the messages that waited follow in order. A hub that sends the welcome once and never
queues it fails the demo.

**Suggested fix.** Carry the M§6.5 text into the next profile revision.

## 67. M§8.4 rule 6 — a replication that could not be made

**Gap.** Rule 6 replicates "on receipt". A member mailbox that receives an item while the sending mailbox is down —
or before the blob is readable there — fetches nothing, and nothing in the profile says whether it ever tries again.
The item then keeps the origin `uri` for good, which is exactly the case rule 6 exists to avoid. Retrying
indiscriminately is no better: a body that did not match the manifest will not match on the next attempt either.

**Choices considered.** (a) Retry only `unavailable` (no 200 to work with), with rule 5's backoff, bounded and
carried across restarts; never retry `mismatch`. (b) Retry everything — a mismatching or hostile origin is refetched
forever. (c) Retry nothing (the state before this gap) — a moment's outage costs the copy permanently.

**Draft choice.** (a), in M§8.4 as a 1.0 erratum, with 5 attempts RECOMMENDED. `blob-replicate` gains `attempt` and
answers `retry` on a discard. Vectors: `blob-replicate-unavailable-retried`, `-unavailable-bounded`,
`-unavailable-attempt-below-bound`, and the mismatch vectors now show `retry: false`. The service keeps failed
replications with their attempt count and next time, persists them, and runs them from the same timer as fan-out
retries. `demos/blob-replication-demo.sh` gains a stage: the blob is made unreadable at its origin while Bob's
mailbox is down, so its first fetch finds nothing; when the blob is readable again a later attempt stores it, and
Bob plays from his own mailbox. A mailbox that never retries fails it.

**Suggested fix.** Carry the M§8.4 text into the next profile revision.

## 68. M§12.2 / M§10.5 — a device's own read watermark is history too

**Gap.** M§12.2 archives what a device "decrypts": content, and (spec-gap 64) receipts that change its rendering. A
device's own `read` watermark is neither — it does not arrive, it is sent — so nothing archived it, and a device
added later had no idea where its user had read. The gap is plain in the personal group, which exists precisely so
an identity's devices share that watermark (M§10.5): the receipt is deposited, but only devices that were in the
group at the time ever see it.

**Choices considered.** (a) A device archives the `read` receipt it sends, under the group it sent it to and the
`seq` the hub accepted, and not its own `delivered`/`played` (those describe other identities' devices, which
siblings learn from those identities directly). (b) Archive every receipt a device sends — fills the archive with
`delivered` receipts that tell a sibling nothing. (c) Leave it: a new device re-reads everything as unread until
the user reads again.

**Draft choice.** (a), in M§12.2 as a 1.0 erratum. `history-trace`'s `sent` event takes an `object`: a `receipt` or
`call-event` is archived once and is not a timeline entry (`history-own-read-receipt-archived`).
`demos/call-history-demo.sh`: Bob's phone marks the conversation read (undisclosed, so the watermark goes to his
personal group), and the laptop added later restores it — its receipt state shows Bob's own watermark as well as
Alice's, and neither device shows a receipt as a conversation entry. Not archiving the watermark, and treating it as
timeline content, each fail the demo.

**Suggested fix.** Carry the M§12.2 text into the next profile revision.

## 69. M§6.5 / M§6.8 — re-joining when a gap will not fill

**Gap.** M§6.5 tells a device to hold a handshake beyond a `seq` gap and, if the gap does not fill within
`gap_timeout`, to re-join by external commit and treat every seq it has seen as passed. The rule was pinned
(`gap-trace`) but never wired into a device, and three things it leaves open decide whether it can be: what a device
does with a held item it cannot process (the mailbox may delete an item it has acknowledged, M§5.4); whether the
device's own deposits count towards its contiguous position, since their `seq` arrives in the hub's `accepted` and
never as an item (spec-gap 47); and whether `gap_timeout` is a protocol constant or the device's own choice.

**Choices considered.** (a) A held item is kept durably by the device and MAY be acknowledged — it has taken
responsibility for it, though it has not processed it — and is dropped on re-join; own deposits advance the gap
tracker exactly as they advance the resume position; `gap_timeout` is the device's (300 s RECOMMENDED). (b) Do not
acknowledge held items: the ack cursor is a single watermark, so one held item stalls acknowledgement for every group.
(c) Leave own deposits out of the tracker: a device then sees its own items as a gap and re-joins for nothing — which
is exactly what happened when this was first wired (Alice held Bob's re-join commit). A fourth question the wiring
answered the same way: a device counts gaps from where it starts — the first sequenced item a fresh member processes,
or the position an existing one committed — since everything before its welcome is history (M§12.3 step 5), not a gap
(every group demo failed until this was right).

**Draft choice.** (a), in M§6.5 as a 1.0 erratum. `gap-trace` takes `gap_timeout` in its context
(`gap-timeout-configurable`), and `resume-trace` gains `rejoined` (`resume-rejoin-passes-every-seq-seen`): every seq
up to the highest seen is passed, so a redelivery is a duplicate. The device holds items durably, advances its
trackers on a timer, and re-joins by external commit when one times out (`--gap-timeout` for the demo's sake).
`demos/auto-rejoin-demo.sh`: Bob is away while Alice rekeys, his mailbox loses an item he never acknowledged (what
`mls_retention_s` does), and on return he holds the rekey, re-joins by himself, and carries on from the current
epoch. A tracker that never times out, a device that does not hold beyond a gap, and a re-join that does not pass the
seqs behind it each fail the demo.

**Suggested fix.** Carry the M§6.5 text into the next profile revision.

## 70. §12.12 / G§9 — the DTMF binding

**Gap.** Spec-gap 26 left DTMF with nowhere to go: core has no DTMF semantics, and the gateway profile said a future
revision would define carriage, suggesting a gateway-defined `about` such as `x-gateway:dtmf`. That is the wrong
shape — DTMF is not gateway-specific (a DSIP callee may run an IVR, with no PSTN anywhere) — and "gateway-defined"
means every gateway invents its own, which G§9 itself forbids.

**Choices considered.** (a) A core binding: `media:dtmf` in `dsip-info-about`, `data` of `{digits, duration_ms?}`,
carried by `info` (§12.12) — ACTIVE-only, never critical, no reply, changes nothing negotiated; the gateway maps it
to and from SIP `INFO`. (b) `x-gateway:dtmf` as the profile suggested: private to gateways, so two DSIP endpoints
cannot send digits to each other. (c) A new message type: `info` exists for exactly this kind of in-session,
high-frequency, nothing-negotiated data.

**Draft choice.** (a), in §12.12 and G§9 as errata. `digits` is 1–32 RFC 4733 events (`0`–`9`, `*`, `#`, `A`–`D`) in
the order pressed; `duration_ms` (40–10,000) is each digit's tone length and is optional. Vectors: `payload/info-dtmf-*`
(7, through the binding data schema the harness validates per `about`), `state/info-active-only` (a `media:dtmf` info
is delivered like any registered one), `gateway/trace-dtmf-*` (both directions, ignored outside the call, other
`about` values not carried, and a digit arriving as an RFC 4733 event — a SIP-side event with nothing to answer). Mutation-checked: a gateway carrying any `about`, carrying DTMF before answer, an
unregistered `media:dtmf`, and an unconstrained `digits` each fail vectors.

**Open.** None. Both carriages are on the wire in the reference gateway (2026-09-17). INFO: one
`application/dtmf-relay` body per digit with an increasing CSeq, 160 ms when the DSIP `info` names no `duration_ms`;
inbound dtmf-relay on a known call is answered 200 and reported, other INFO payloads 415, unknown calls 481. RFC 4733:
the gateway offers `telephone-event` (payload type 101) and, when the trunk accepts it, sends each digit as a marked
start packet, 20 ms updates and the end packet three times on one timestamp, and reports a trunk's event once, on its
end packet, as the controller event `{"sip": {"event": "dtmf", …}}` (`trace-dtmf-rtp-events`), which answers nothing
on the SIP leg. RTP events are preferred when negotiated. `tests/round_trip.rs` proves both carriages both ways
against the SIP peer. Found on the way: the host re-sent the controller's `response` emission for a request the leg
had already answered — for INFO that would have been a second 200 to the INVITE.

**Suggested fix.** Register `media:dtmf` in `dsip-info-about` and carry the §12.12 and G§9 text into the next
revision.

## 71. M§7.4 — a move whose old hub never finishes delivering

**Gap.** Spec-gap 60 has a member mailbox hold the new hub off (`mailbox.unknown-group`, retried) until the old
hub's items through `handover_seq` are stored, so that items reach the owner's devices in `seq` order. It says
nothing about an old hub that dies after ordering the move and before every mailbox has those items. The
committer's own mailbox is the usual victim: the committer processes its own commit from `accepted` (spec-gap 47)
and names the new hub at once, so if the old hub's fan-out of that commit is lost, the mailbox waits for an item
that will never come and refuses its own hub forever. The reference service had a second problem underneath: a
hub delivered its own owner's fan-out in-process and acknowledged its queue unconditionally, so a refusal there
was never retried at all. (The other members are not stranded by this: their devices learn of the move only from
the old hub's fan-out, so their mailboxes have everything through `handover_seq` by the time they switch. A hub
that dies before fanning out to anyone is the dead-hub case, spec-gap 61.)

**Choices considered.** (a) Bound the hold: the mailbox waits `handover_wait` from the `mailbox-config` that
named the new hub, then admits it and leaves the missing seqs to the owner's devices, whose gap handling
(spec-gap 69) already covers a `seq` that never arrives; what the old hub still delivers after that, at or below
`handover_seq`, is stored out of order so a merely slow old hub fills the gap. (b) The committer tells its mailbox
it holds everything through `handover_seq` (a new `mailbox-config` field): true for the committer, false for its
sibling devices, and a device asserting what its mailbox should believe. (c) The new hub carries the old hub's
tail: it has nothing before `handover_seq + 1`, and the committer's `group-info` deposit is the wrong place for
other members' content. (d) Drop the hold and let devices sort every move out by gap handling: a routine move
would then cost every sibling device a `gap_timeout` and an external re-join.

**Draft choice.** (a), in M§7.4 as a 1.0 erratum. `handover_wait` is the mailbox's own (300 s RECOMMENDED,
`handover_wait` in the `mailbox` vector context, `--handover-wait` on the service), measured from the config
naming the new hub and durable across a restart. Expiry is an internal event of the mailbox machine
(`handover_expired`, naming the seqs given up on), not a wire message. After it, the old hub's items at or below
`handover_seq` are stored unless already stored, its items above it are refused as before, and the new hub's at or
below it are still `policy.blocked`. Vectors: `mailbox-hub-move-handover-wait-expires`,
`mailbox-hub-move-handover-wait-configurable`, `mailbox-hub-move-late-previous-items-stored`,
`mailbox-hub-move-handover-wait-survives-restart`. The service delivers its own owner's fan-out through the same
queue discipline as everyone else's (acknowledged only when the mailbox stored it, retried with backoff
otherwise), which the demo depends on. `demos/handover-wait-demo.sh`: a dedicated hub orders Bob's move, delivers
it to Alice and Carol, never to Bob's mailbox (`--drop-fanout-to`, fault injection), and dies; Bob's mailbox
refuses its own hub, the wait expires, the queued fan-out is retried, and Bob receives Alice's reply. A mailbox
that never releases (`HANDOVER_WAIT=100000`) fails it, as did the service's unconditional self-acknowledgement
before it was fixed (the refused fan-out was never retried).

**Open.** A sibling device of the committer, if the missing items included a commit, pays a `gap_timeout` and an
external re-join (spec-gap 69); so does the committer itself if other members' items were lost along with its
commit (the demo lets receipts land before the move for that reason); nothing shorter is available without the
old hub. The reference service's
mailbox clock (advanced before each message and every 2 s) now drives the machine's other timers too (§19.4
held-introduction expiry, M§6.6 pending groups), which no demo exercises yet.

**Suggested fix.** Carry the M§7.4 text into the next profile revision.

## 72. M§9.4 — the hub cannot be reached

**Gap.** M§9.4 says a client keeps content pending, retries with the §13.2 backoff, never deposits into members'
mailboxes directly, and treats a hub unreachable past a client-chosen threshold (24 h RECOMMENDED) as the M§7.5
successor trigger. Nothing pinned it: the reference device sent once, waited 20 s for an answer, and reported an
error with nothing kept; the mailbox, whose dial to the hub had failed, told the device nothing at all (a forward
queued behind a failed dial was dropped, and one in flight when the connection ended was forgotten); and the only
way a successor group ever came about was a person typing `successor`. Coverage found it: M§9.4 was the one
normative section of the profile with neither a module nor a vector (`docs/coverage.md`, spec-lint since PR #29).

**Choices considered.** (a) An explicit signal: the mailbox answers `mailbox.hub-unreachable` when it cannot hand a
forward to the hub, and the device also treats silence as an outage; the device's outbox is a machine with a
pinned backoff and threshold. (b) Silence only: the device infers the outage from its own answer timeout — slow
(20 s per attempt), and a mailbox that knows the hub is down would still say nothing. (c) The mailbox retries on the
device's behalf: it would have to hold content and re-sign nothing (the envelope is the device's), and M§9.2's
"pending" state is the device's to show; a mailbox is not the place for a device's outbox. Threshold: (a) counts
from the start of the current outage, reset by any `accepted`; (b) cumulative downtime — a flapping hub would then
be abandoned for no reason.

**Draft choice.** (a) throughout, in M§9.4 as a 1.0 erratum and `mailbox.hub-unreachable` in M§16. The outbox:
new content is encrypted at once and queued behind the pending items; the head is re-deposited as the same bytes
after 1 s, doubling to 60 s (the ceiling; a host adds jitter); an `accepted` ends the outage, flushes in order and
resets the backoff; any other refusal leaves the outbox for its own handling; at `hub_timeout` the device creates
the successor, re-encrypts the pending items for it, and abandons the dead group's outbox. Pending items and the
outage's start are durable. Vectors: `hub-outage-*` (6, `hub-outage-trace`) and
`mailbox-forward-hub-unreachable-answered`. Reference: `dsip-messaging::client::HubOutage`; the mailbox service
answers every forward a failed or lost hub connection left unanswered; `dsip-msg --hub-timeout`, `PENDING` /
`OUTAGE-SUCCESSOR` / `RESENT` lines. `demos/hub-outage-demo.sh`: the hub service dies; Alice's message is pending
and retried at 1, 2, 4, 8 s; a second one queues behind it; at 12 s her device creates the successor, re-adds Bob
and Carol and re-sends both; they converge and reply. A device that never gives up (`HUB_TIMEOUT=100000`) fails it,
and exactly one successor is created.

**Open.** A member that has nothing to send never notices the dead hub and creates no successor; it converges on
one another member creates. If nobody has anything to say, the group just stays dead until someone does, which is
what M§7.5 says. Whether receipts and typing (which also go through the hub) should count as content that keeps
the outbox alive is a host choice; the reference device queues application content only.

The hand-over to the successor can itself fail, and the reference device must not lose content to that. An item
leaves the dead group's durable outbox only once the successor's outbox has it. An item whose deposit failed after it
was encrypted for the successor is treated as a deposit with no answer (it stays pending in the successor's outbox
and is retried with the backoff, the later items queueing behind it — `RESEND-PENDING`); the successor's hub being
unreachable too is the same state reached through the ordinary answer. If the successor cannot be created at all, or
an item cannot be encrypted for it, the items stay in the dead group's outbox in order and the hand-over is tried
again with the §13.2 backoff (`SUCCESSOR-RETRY`); the dead group's outage stays abandoned with its start kept, so
nothing goes to the dead hub meanwhile and a restart resumes the hand-over. Delivery into the successor is therefore
at-least-once: a crash between the successor's `accepted` and the local save re-sends that item (same content `id`).
The item-level part is host behaviour built from the pinned `no_answer` event and the restart rule above. The retry
of the hand-over itself is the outbox's, and pinned: once `abandoned`, the event `{"handover_failed": {}}` (the host
could not create or find the successor, or could not move every item into it) is counted in `handover_attempt` — a
snapshot member, 0 until the first failure — and answered `{"handover_retry_in": d}`, where d is the §13.2 series
started afresh (1 s, doubling, 60 s ceiling), independent of `attempt`; the `advance` that reaches that time emits
`{"handover": "retry"}` once, and the next failure schedules the next. Every `handover_failed` counts, whether or not
a retry is already scheduled (the later schedule replaces the earlier). In any other state `handover_failed` emits
nothing and changes nothing; deposits stay refused (`group-abandoned`) throughout. Vectors: `hub-outage-handover-*`
(2). A host that completes the hand-over simply drops the dead group's outbox.

**Suggested fix.** Carry the M§9.4 text into the next profile revision; register `mailbox.hub-unreachable`.

## 73. §9.3 / §15.1 / §15.4 — reason tokens on `notify`

**Gap.** §9.3 says a terminal `notify` SHOULD carry a `reason`, "e.g., `session.expired` for lapsed subscriptions,
`policy.terminated` for revoked authorization". §15.1 lists the reason-carrying types as `reject`, `cancel`, `bye`
and `error` — not `notify` — and the §15.4 "valid on" column gives `session.expired` to `reject` only and
`policy.terminated` to `bye` only. An implementation that applies the column as written flags the spec's own
example. Found by the second implementation (`impl-ts/`, written from the spec and the vector README alone): it
accepted `semantic/notify-terminated-reason` with `warnings: ["reason-not-valid-on-type"]`, the Python harness and the
Rust runner with none. The vector README did not say how `actual` is compared with `expect`; read as "the members
`expect` names", the extra warning passed. (The existing runners compare for deep equality; the README now says so.)

**Choices considered.** (a) The column does not apply to `notify`: any registered token is warning-free there.
(b) Apply it and extend the registry: add `notify` to the "valid on" cell of each token a terminal notify may carry
(`session.expired`, `policy.terminated`, `policy.blocked`, `identity.not-in-service`, …) — precise, but it needs a
decided list the spec does not have. (c) Apply it as written: every reasoned `notify` warns, including the spec's own
examples.

**Draft choice.** (a) now, (b) as the spec fix. `notify` is named in the README's effective-reason rule, and the
README now states the deep-equality comparison (absent `warnings` = none), which is what pins this — the existing
vector needed no change. Reference: all three implementations agree; `impl-ts/src/semantic.ts` carries the `Impl:` note.

**Suggested fix.** §15.1: add `notify` to the types that carry a `reason`. §15.4: add `notify` to the "valid on"
cells of `session.expired` and `policy.terminated` (and whichever others §9.3 means), or state that the column
governs only `reject`/`cancel`/`bye`/`error`.

**Applied to the spec (2026-09-18).** The second form, which is what the vectors pin: §15.1 names a terminal `notify`
among the reason-carrying types, and §15.4 says the "valid on" column governs the four session types and not `notify`,
where any registered token is valid. A.5 errata. No vector or code change.

## 74. §19.4 — who an introduction's outcome is addressed to

**Gap.** §19.4 gives two signed outcomes for an introduction, `grant` and `reject`, and says nothing about their `to`.
Its `grant` example is addressed to `did:key:z6MkCarolPhone` — by its name a device — for an introduction `from` the
same DID. The vectors pin an asymmetry nobody chose on the page: the endpoint sends the `grant` to the introducing
**identity** (resolved through the delegation) and the `reject` to the introducing **device** (the introduction's
`from`). Found by the second implementation, which addressed both to the identity and failed
`state/first-contact-reject-and-silence`.

**Choices considered.** (a) Both to the identity: a grant is held by an identity (any of its devices may invite
under it), and a rejection is equally the identity's to know; the relay fans out. (b) Both to the introduction's
`from`: simplest, but a grant that reaches one device leaves the identity's other devices unable to cite it.
(c) As pinned: grant to the identity, reject to the device that asked.

**Decision (2026-09-18).** (a): both outcomes are addressed to the introducing identity. Applied: §19.4 says so and
its `grant` example names the identity; `state/first-contact-reject-and-silence` changed; all three implementations.

## 75. §12.5 rule 2 / §12.7 rule 3 — `session.answered-elsewhere` at the leg that answered

**Gap.** §12.5 rule 2: a `cancel` arriving after the responder's `answer`, with no initiator message since, "crossed
the answer: the responder MUST treat the session as ended … and MUST NOT treat the crossed `cancel` as an error".
§12.7 rule 3 has the initiator send `cancel session.answered-elsewhere` to the invited identity on accepting an
answer; a conformant relay delivers it only to the legs that did not answer, but a relay without leg tracking (or a
direct fan-out) hands it to the answering leg too — where, read literally, §12.5 rule 2 tears down the call that was
just established. The vectors pin the sane outcome (`error session.invalid-state`, session stays ACTIVE); the spec
text does not. Found by the second implementation, which followed §12.5 to the letter and ended the call.

**Choices considered.** (a) `session.answered-elsewhere` is never a crossed withdrawal: at an ACTIVE responder it is
`session.invalid-state`. (b) Silently ignore it there — no error traffic for what is a relay's shortcoming.
(c) Literal §12.5: end the session.

**Draft choice.** (a), as pinned by `state/race-responder-answered-elsewhere-at-answering-leg`.

**Suggested fix.** §12.5 rule 2 and the §12.4 responder table: except reason `session.answered-elsewhere` from the
crossed-cancel rule.

**Applied to the spec (2026-09-18).** §12.5 rule 2 carries the exception and its reason (the token is sent *because*
an answer was accepted, so the answered leg receiving it is the one that answered); the §12.4 responder table has the
row. A.5 errata. No vector or code change.

## 76. §12.7 rule 6 — the attempt outcome when no leg rejected

**Gap.** Rule 6 has the relay signal attempt completion by forwarding "that leg's `reject`", choosing the most
informative reason "if legs differed". When every leg expires there is no `reject` to forward and no reason to choose.
The vectors pin `reject endpoint.unavailable`, forwarded in the name of the first leg
(`state/relay-all-legs-expired`); the spec names neither the token nor whose name it goes out in — and a `reject`
the relay composes is not a leg's signed message at all.

**Choices considered.** (a) As pinned: `endpoint.unavailable`, attributed to the first leg. (b) Signal nothing and let
the initiator's T-Ring / T-Establish run out — rule 6 already calls them the backstop. (c) A relay-signed `error`
(`transport.*` or `identity.*`), which is honest about who is speaking.

**Decision (2026-09-18).** (c), with a token of its own: the relay sends a relay-signed `error` with reason
`transport.no-response` (new in §15.4, valid on `error`) and `session` naming the invite. It keeps "no device said
anything" apart from `endpoint.unavailable`, which a device says. An initiator in INVITING or PROCEEDING ends the attempt
on it and sends no `cancel`; in any other state it is an error like any other. Applied: §12.4 (initiator table), §12.7
rule 6, §15.4; `state/relay-all-legs-expired` changed (outcome `no-response`), `state/initiator-relay-no-response-ends-attempt`
and `state/relay-no-response-after-answer-only-surfaced` added; all three implementations; `dsip-relay` signs and sends it,
also from its timer, with no inbound frame in hand. The gateway maps it like any other `transport.*` (G§4.2: 503, cause 41).

## 77. §22.2 / §22.3 — the integrity mode of a statement that is not a transcode

**Gap.** §22.3: "`transcode` makes the output `derivative-bound` …; other operations list it under 'delivered by'."
The vectors report a per-statement `integrity_mode`, and it is `derivative-bound` for every verified statement — a
plain `relay` too (`broadcast/provenance-relay-operation`, `provenance-chain-two-processors`) — while the *displayed*
mode for the same relay-only stream is `metadata-only`. Two values for one stream, and the spec defines only one notion
of integrity mode. Found by the second implementation, which reported `metadata-only` for a relay statement and
failed three vectors.

**Choices considered.** (a) The per-statement value is the mode of the *statement* — by §22.2 any processor-signed
reference to the original record is a `derivative-bound` artifact — and only the displayed mode follows the operation.
(b) The per-statement value follows the operation: `derivative-bound` for `transcode`, the record's mode otherwise;
the vectors change. (c) Drop the per-statement field: it carries nothing the operation does not.

**Decision (2026-09-18).** (c): a statement has no integrity mode of its own. Applied: §22.3 says so (and that a
receiver MUST NOT present a `relay` or `repackage` statement as `derivative-bound`); five broadcast vectors lose the
member; all three implementations. No wire change: the field was only ever in the verification result.

## 78. G§4 — which tokens are "attempt" tokens

**Gap.** G§4: "Tokens describing a failed *attempt* (busy, declined, unknown, moved, cancelled, blocked) that arrive
after the DSIP leg is ACTIVE are reported as `gateway.mapped`." Read as a list, that is six tokens. The Rust and Python
implementations also map `endpoint.unavailable` and `identity.not-in-service`; no vector said so (the only one was
`endpoint.busy`). The second implementation took the list literally and a mid-call BYE with Q.850 18 came out as
`bye endpoint.unavailable` — a token §15.4 does not even list as valid on `bye`. A real three-way divergence, found by
adding the vector; the existing implementations' set was established black-box, with probe vectors, not by reading them.

**Choices considered.** (a) The eight tokens the existing implementations use: every mapped token that says why a call
could not be *set up*. (b) The six the profile names. (c) A rule instead of a list: any token §15.4 does not list as
valid on `bye` — tidy, but it would also rewrite `gateway.unreachable`, `media.unsupported` and `session.timeout`, which
are useful mid-call and which `gateway/inbound-bye-q850-41-unreachable` already pins as kept.

**Draft choice.** (a). Vectors `inbound-active-declined-becomes-mapped`, `-unavailable-becomes-mapped`,
`-not-in-service-becomes-mapped`, `inbound-active-media-token-stays`; all three implementations agree.

**Applied to the spec (2026-09-18).** G§4 lists the eight tokens and says every other mapped token is kept mid-call.
The §15.4 point below is **not** applied: it changes which `bye` reasons warn `reason-not-valid-on-type`, so it is a
registry decision with vector changes, not wording.

**Suggested fix.** G§4: replace the parenthetical with the eight tokens. Separately, §15.4's "valid on" for
`gateway.unreachable`, `media.unsupported` and `session.timeout` should admit `bye` if a gateway may send them there.

**Decision on the §15.4 point (2026-09-20).** All three admit `bye`. Applied: the §15.4 "valid on" column
(`session.timeout`: cancel, bye; `media.unsupported`: reject, bye; `gateway.unreachable`: reject, bye, error) and the
A.5 errata list; the three registries; vectors `semantic/bye-reason-gateway-unreachable`, `-media-unsupported`,
`-session-timeout` (accepted, no `reason-not-valid-on-type`). G§4.2's BYE-cause sentence used to say "the `session.*`
tokens valid on `bye`" for the cause-16 set; it now names `session.already-answered` and `session.cancelled`, because
`session.timeout` is valid on `bye` and keeps 102 (`gateway/outbound-bye-session-timeout-keeps-its-cause`).

## 79. G§4.2 — Q.850 causes the table does not give

**Gap.** G§4.2 maps an unregistered token "by its §15.1 category (`user`→603, `endpoint`→480, …)" — statuses only — yet
G§3 requires every crossing to carry a `Q.850;cause` where one applies, and the vectors pin one
(`outbound-unknown-token-category-fallback`: 603 **with cause 21**). Likewise an ACTIVE teardown is "BYE with the
cause", but the BYE rows name only `user.hangup`/`session.*` (16) and `media.failed` (47); `outbound-bye-policy-terminated`
pins 31, taken from the token's pre-answer row.

**Choices considered.** (a) A category fallback takes the cause of the category's representative row (`user` 21,
`endpoint` 18, `identity` 1, `session` 41, `media` 65, `policy` 21, `transport` 41, `gateway` 38); a BYE takes the
token's table cause when the BYE rows do not name it, else 16. (Settled by fuzz.py, 2026-09-18: "`session.*` → 16" in the
BYE rows means `session.already-answered` and `session.cancelled` — the `session.*` tokens valid on `bye` at the time;
spec-gap 78's later decision admits `session.timeout` on `bye` without moving it into this set. Any
other registered token keeps the cause of its own row, so a BYE for `session.timeout` is cause 102, which says more than
"normal clearing"; an unregistered token has no row and is 16, category fallback being a pre-answer rule. Vectors
`outbound-bye-session-timeout-keeps-its-cause`, `outbound-bye-unregistered-token-is-cause-16`.) (b) No cause on a fallback — the `Reason: DSIP` header
already carries the literal token.

**Draft choice.** (a), as the implementations already agreed; new vector
`outbound-unknown-endpoint-token-category-fallback` (480, cause 18) pins a second category.

**Suggested fix.** G§4.2: add the cause to each category fallback, and a sentence for BYE causes.

**Applied to the spec (2026-09-18).** G§4.2 gives each category fallback its cause and has a "BYE causes" paragraph.

## 80. M§5.2 — the deposit class field table

**Gap.** M§5.1 orders a deposit's refusals "… the class (unregistered → `mailbox.unsupported-class`), the class field
table below, and the size constant", and M§5.2's table has a "carries" column: what a class is *for*. It does not say
which of the other deposit fields a class may also carry, so `deposit-fields` — a refusal every mailbox and hub must
agree on — had no complete definition outside the two existing implementations. The second implementation wrote the
table from the prose and passed every vector; a differential probe (each class × each field, 87 temporary vectors run
through all three implementations) then found **seven** disagreements no vector covered: `recipient` on `application`,
`handshake`, `archive` and `group-info` (allowed — it is addressing, not class, and a hub's fan-out to a mailbox is an
`application` deposit with `recipient` and `seq`); `ratchet_tree_blob` on `welcome` and `group-info` (allowed, M§6.4);
`blobs` on `handshake` (refused — the manifest names what *content* references).

**Choices considered.** (a) The existing implementations' table, which the prose supports on each of the seven
points once read closely. (b) A looser rule — refuse only fields that contradict the class (an `ephemeral` with `mls`)
and ignore the rest — simpler, but then two services disagree about the same deposit.

**Draft choice.** (a). The table is now written out in the vectors README; vectors `deposit-application-fanout-valid`,
`deposit-handshake-with-blobs-refused`, `deposit-welcome-ratchet-tree-blob-valid`,
`deposit-group-info-ratchet-tree-blob-valid` pin the points that had none.

**Suggested fix.** M§5.2: replace the "carries" column with MUST-carry / MAY-carry columns, and say that `recipient`
is class-independent.

**Applied to the spec (2026-09-18).** M§5.2 keeps its descriptive table and gains "The class field table" beneath the
field list — MUST-carry / MAY-carry per class, `recipient` class-independent, `welcome` with `seq` per spec-gap 83 — the
same table the vectors README carries.

## 81. M§6.5 / M§7.4 / M§14.1 — orders and scopes the traces never exercised

**Gap.** Three places where the profile gives a list of rules and the services must pick one answer. None had a vector
with two rules in play, so the second implementation passed the whole suite (867 of 867) and still disagreed with Rust
and Python once random traces were run through all three (about 3,000 generated hub and mailbox traces; Rust and Python never
disagreed with each other):

1. **A hub's refusals** (M§6.5 rules 1–3 are a list, not an order). The reference order: moved → unsupported class →
   expired ephemeral dropped → *sequenced bytes seen before are `accepted duplicate`* → membership / M§6.8 → epoch →
   commit validity. The second implementation authenticated first, as rule 1's position suggests. The notable point is
   the fourth: a re-deposit is answered before membership and epoch, so a member removed since, or a retry arriving an
   epoch late, still learns its item was ordered — and so does anyone else who holds those bytes.
2. **The handover wait** (M§7.4, spec-gap 71) says the mailbox "refuses the new hub" until the old hub's items are
   stored. The reference holds off *everything* from the new hub, a `group-info` included, and answers "retry"
   (`mailbox.unknown-group`) before judging a wrong `seq` (`policy.blocked`); the second implementation held off only
   sequenced items and judged numbering first.
3. **First-contact rate limits** (M§14.1, §19.4) are stated for introductions. The reference counts, and limits, a
   `grant` deposit the same way.

**Choices considered.** (1) (a) the reference order; (b) membership first — but then a removed member's retry is
refused `policy.blocked` though its item *was* ordered, which M§9.3's idempotence exists to prevent. (2) (a) everything
waits; (b) only sequenced items — a GroupInfo from a hub the mailbox is not yet sure of would replace the stored one.
(3) (a) both kinds; (b) introductions only — a grant answers an introduction the *owner of the other mailbox* sent, so
limiting it with the stranger's budget can delay a legitimate answer; on the other hand an unlimited `grant` class is
an unmetered way to write into someone's mailbox.

**Draft choice.** (a) in all three, as pinned now: `hub-refusal-order-*` (4), `mailbox-hub-move-wait-covers-everything-
from-the-new-hub`, `mailbox-grant-counts-toward-the-rate-limit`, `mailbox-push-in-device-order`, and
`commit-retry-unknown-mailbox-condition-after-a-conflict` (the §15.3 fallback's one retry is its own, inside the bound
of three proposals). (3) deserves a second look: a separate, more generous budget for grants would answer both worries.

**Decision on (3) (2026-09-18).** Neither (a) nor (b): a **solicited** grant bypasses the limit. The owner's device
tells its own mailbox which introductions it sent — `mailbox-config` `introductions_sent` (new schema field, ≤ 256 ids per
message, durable) — before depositing each one. A `grant` deposit whose `session` names one is the answer the owner asked
for: not counted, not limited, and it consumes the entry (one introduction, one answer). Any other grant is an
unsolicited write and takes the introduction budget. It is the core's own `grant-unknown-introduction` test (§19.4),
applied where the abuse would land. Applied: M§5.7, M§14.1, the profile schema set; `mailbox-grant-counts-toward-the-rate-
limit` became `mailbox-unsolicited-grant-takes-the-introduction-budget`, plus `mailbox-solicited-grant-bypasses-the-rate-
limit`, `-bypass-is-single-use`, `mailbox-introductions-sent-survives-restart` and two `mailbox-config-introductions-sent-*`
message vectors; all three mailbox machines; the mailbox service passes a grant's `session` through and `dsip-msg`
announces an introduction to its mailbox before sending it.

**Suggested fix.** M§6.5: state the order. M§7.4: "refuses every deposit from the new hub".

**Applied to the spec (2026-09-18).** M§6.5 has "The order of a hub's refusals" (seven steps, the duplicate answer
before membership and epoch, with why); M§7.4 says the wait covers every deposit from the new hub and that the retry
answer comes before the numbering is judged.

## 82. §12.7 / §13.3 — session traffic for a session the relay never saw

**Gap.** Found by `impl/tools/fuzz.py` (the `relay` target: the implementations differ on most random traces, all
for this one reason). A relay tracks an attempt from the invite it forked. What does it do with session traffic —
`progress`, `answer`, `reject`, `cancel`, `bye`, `info`, `update` — naming a `session` it holds no attempt for? Rust and
Python drop it (`drop unknown-attempt`). The second implementation routes it by `to`, queueing for an unbound recipient,
because the vectors README says of the relay "`{"recv": any}` to a known but unbound identity/device: queued (§13.3)".
Neither the spec nor a vector says which. It is not an edge: a relay that restarts mid-call has no attempts, and under
the first reading it then drops every `bye` of every call set up before the restart; under the second, anyone can have
a relay carry session traffic for sessions that never existed.

**Choices considered.** (a) Attempt-scoped: drop what belongs to no known attempt (as Rust and Python). (b) Routed by
`to` like any envelope — pre-answer leg traffic needs the attempt (it is forwarded to the initiator, whom only the
attempt names), but anything carrying a device `to` is store-and-forward (§13.3). (c) (b), but only while the attempt is
unknown *because the relay lost it*: indistinguishable to the relay, so not really a choice.

**Decision (2026-09-18).** (b): route by `to`. The attempt record is for three things only — forwarding a leg's
pre-answer traffic to the initiator, delivering a `cancel` per leg, and signalling the outcome; everything else is an
envelope like any other: to the bound device it names, or every device bound for the identity it names (in device
order); held for a known, offline recipient; otherwise `error` `transport.unknown-recipient` to its sender, never a
silent drop. Applying it surfaced four neighbours, settled the same way and pinned with it:

- traffic from a device that is **not a leg** of a known attempt is routed by `to`, not dropped;
- a `cancel` whose `to` is one leg's **device** cancels that leg alone (§12.11), the attempt going on with the others;
  addressed to a device that is not a leg, it is routed by `to`; and it never takes the identity's queued invite with it;
- a leg can still be added in the invite's last second (`expires_at >= now`, as §12.10 counts it);
- when several queued invites expire together, the relay reports them in recipient order.

Applied to the spec (§13.3, A.5), the vectors (`state/relay-unknown-session-*`, `state/relay-device-addressed-cancel-*`,
`state/relay-cancel-addressed-to-a-device-that-is-not-a-leg`, `state/relay-traffic-from-a-device-that-is-not-a-leg-is-routed`,
`state/relay-leg-added-at-the-invites-last-second`, `state/relay-expiry-reports-in-recipient-order`) and all three
implementations; the `relay` fuzz target is back in `--target all`.

## 83. M§6.5 / M§8.5 — where a device starts counting a group's `seq`

**Gap.** Found by `fuzz.py` (the `resume` target). Spec-gap 69 says "a device that has just joined takes the first
sequenced item it processes as its position". In the durable delivery state (`resume-trace`), Rust and Python record a
group's first item as *seen beyond a gap* (`contiguous: 0, seen: [4]`); the second implementation records it as the
position (`contiguous: 4`). Every vector starts a group at `seq` 1, where the two are the same. They differ when a lower
`seq` arrives later: the first reading processes it, the second calls it a duplicate. Lower seqs are normally pre-join
history the device cannot decrypt — but after a hub handover wait (spec-gap 71) a mailbox does store the old hub's late
items out of order, so "lower and later" can be a real item.

**Choices considered.** (a) The first item is the position (spec-gap 69's words): what came before is history.
(b) The first item is merely seen: nothing is ever wrongly called a duplicate, at the price of a `contiguous` that never
reaches the items before the join. (c) (a), except that a welcome carries the `seq` of the commit that added the device,
and the position starts there — exact, but it needs the welcome's seq in the resume state.

**Decision (2026-09-18).** (c): from the welcome's `seq`. A hub-forwarded `welcome` carries the `seq` of the commit
that added the device (M§5.2: `welcome` MAY carry `seq`; `ephemeral` still may not); the device's position for the group
starts there, so anything at or below it is a duplicate and anything above it is processed or waited for, whatever order
the mailbox delivers in. A welcome with no `seq` keeps the old rule (the first sequenced item processed is the
position). A welcome for a sibling device sets nothing; a re-join by external commit is a join, positioned at its own
`accepted`. A mailbox never sequences a welcome by that `seq` nor echoes it in the acknowledgement (M§6.5, spec-gap 66).
Applied to the profile (M§5.2, M§6.5), the vectors (`messaging/deposit-welcome-with-seq-valid` — replacing
`deposit-welcome-with-seq-refused`, a reading the decision reverses — `deposit-ephemeral-with-seq-refused`,
`resume-welcome-seq-is-the-starting-position`, `resume-late-item-after-the-join-is-processed`,
`resume-welcome-without-seq-starts-at-the-first-item`, `resume-sibling-welcome-seq-sets-no-position`,
`resume-rejoin-is-a-join`) and all three implementations; the `resume` fuzz target is back in `--target all`.

## 84. §12.6 — glare with more than one attempt of our own

**Gap.** Found by `fuzz.py` as the first disagreement between Rust and Python themselves. An endpoint may have two live
attempts to the same identity (one addressed to the identity, one to a device). §12.6 speaks of "its outbound invite",
singular. On an inbound invite from that identity each implementation picked *one* rival — Python and TypeScript the
first placed, Rust whichever its map yielded — withdrew that one, and left the other ringing.

**Decision (2026-09-18, from the text).** "The invite with the lexicographically smaller `id` wins", over *all* the
invites between the two identities: if any of ours is older than theirs, theirs is rejected and ours are left alone;
otherwise each of ours lost, and each is withdrawn, in id order. Applied in all three; vectors
`state/glare-every-losing-attempt-is-withdrawn`, `state/glare-lowest-id-of-all-decides`.

**Suggested fix.** §12.6: say "each outbound invite to that identity".

## 85. §12.4 / §12.7 rule 4 — the `bye` a late answer gets once the call has ended

**Gap.** The §12.4 initiator table gives a late answer's `bye` in two ended states: after our `cancel`
(`session.cancelled`, §12.5 rule 3) and after an attempt "ended by `reject` or timeout" (`session.failed`, spec-gap 12).
It says nothing about the third: the session reached ACTIVE, ended with a `bye` (ours or the peer's), and another leg's
answer arrives after that — with forking that is an ordinary race, not an edge. Rust and Python send
`session.already-answered`; the second implementation, reading the table's two rows as exhaustive, sent
`session.failed`. Unpinned by any vector; noticed by reading, and confirmed by the vectors below before they were fixed.

**Choices considered.** (a) `session.already-answered`: §12.7 rule 4 says "exactly one answer is ever applied per
invite; any subsequent answer from another leg" gets it — a rule about the invite, not the state, and it is the truthful
reason. (b) `session.failed`: the fallback the table names for an ended attempt. (c) `session.cancelled`: wrong — nothing
was withdrawn.

**Decision (2026-09-20).** (a). The `bye` follows what the invite was: `session.cancelled` when we withdrew it,
`session.already-answered` when an answer was applied (however the call then ended), `session.failed` when the attempt
was never answered. Applied to §12.4 (a third ENDED row) and §12.7 rule 4; vectors
`state/fork-late-answer-after-the-call-ended`, `state/fork-late-answer-after-our-hangup`; the second implementation
now tracks whether an answer was applied.

## 86. §12.7 rules 3–4 / §13.2 — the relay must not withhold an `answer`

**Gap.** A forking relay marks a leg terminated when it delivers a `cancel` to it, when the invite expires at the relay,
or when the leg rejects. All three implementations then dropped *everything* the leg sent, `answer` included
(`drop leg-terminated`, pinned by `state/relay-user-cancel-all-legs`). But an answer can cross the cancel (§12.5 rule 3
exists for exactly that), and a device alerted just before `expires_at` can answer just after it: the device is then
ACTIVE, waiting for media, and the `bye` that §12.5 rule 3 / §12.4 make the initiator send never comes, because the
initiator never saw the answer. Silent on the wire, and at odds with spec-gap 82, under which a relay that has *lost* its
attempt record forwards that same late answer (`state/relay-unknown-session-routed-by-to`): a relay that remembered
more delivered less.

**Choices considered.** (a) Forward every `answer`, whatever the leg's state; the initiator alone ends an answered leg
(`already-answered`, `cancelled` or `failed` by §12.7 rule 4, §12.5 rule 3, §12.4). (b) Route it by `to` like unknown-
session traffic: same wire effect, but it is an attempt's own leg traffic and the record should not pretend otherwise.
(c) Keep dropping, and have the relay `bye` the leg itself: the relay speaking for the initiator (§15.2 forbids composing
in another's name). (d) Forward `progress` and `reject` from terminated legs too: no — the initiator cannot see legs, so a
stale `progress` or a second `reject` would read as the attempt's own, and nobody needs them.

**Decision (2026-09-20).** (a), with the leg record moving only for a leg that was still outstanding: a cancelled,
expired or rejected leg that answers is forwarded and stays recorded as cancelled, expired or rejected, and the attempt's
outcome is unchanged. `progress` and `reject` from a terminated leg are still `drop leg-terminated` — the relay screens
them because only it can. Applied to §12.7 rule 3 and §13.3; `state/relay-user-cancel-all-legs` reversed (the crossed
answer is forwarded), `state/relay-answer-from-an-expired-leg-is-forwarded`,
`state/relay-answer-from-a-rejected-leg-is-forwarded`; all three implementations.

## 87. M§6.5 rule 5 / spec-gap 66 — whose queue the welcome holds

**Gap.** Found by `impl/tools/fuzz.py` (seed 3, the `hub` target). The M§6.5 erratum for spec-gap 66 says that until
"that mailbox" — the added identity's — acknowledges its welcome, the hub sends it nothing else for the group, "it has no
registration yet". Read literally, "the added identity" includes a member adding its own device, whose mailbox is
registered and which the same paragraph says gets the commit *and* the welcome. Rust and Python used "has an
unacknowledged welcome" as the test: at the commit they fanned it out to the member (the welcome was queued after), but
on a restart they held that member's head back, and on the welcome's acknowledgement they sent it again. The second
implementation tracked the identities with no registration and held only those. Three readings of one paragraph.

**Choices considered.** (a) Hold the queue of an identity the commit brought in, and only that: the reason the text
gives. (b) Hold any identity with an unacknowledged welcome, consistently — at the commit too: a member's other devices
would then wait for its new device's mailbox acknowledgement for no reason. (c) Hold nothing and let the mailbox refuse
and the hub retry: what spec-gap 66 rejected.

**Decision (2026-09-20).** (a). The hold is by registration, not by welcome: an identity with no registration for the
group (brought in by the commit; an external joiner joins by its own commit and has one) has its sequenced queue held
until its welcome is acknowledged — at the commit, on retry and after a restart alike; a member that gained a device is
registered and its queue moves only on its own acknowledgements. The hold covers every send: an acknowledgement from
an identity still waiting for its welcome (seed 5 found Rust and Python answering it with the next item) moves its queue
and sends nothing. Applied to M§6.5, the README, Rust and Python (a durable `unregistered` set); vectors
`messaging/hub-member-adding-its-own-device-is-not-held-behind-the-welcome`,
`messaging/hub-acknowledgement-does-not-lift-the-welcome-hold`.

## 88. M§7.4 / spec-gap 71 — announcing the handover wait's expiry on a refused deposit

**Gap.** Found by `fuzz.py` (seed 3, the `mailbox` target). The expiry of `handover_wait` is noticed lazily, at the new
hub's first deposit after it (spec-gap 71's vectors). When that deposit is itself at or below `handover_seq`, it is
refused `policy.blocked` — and Rust and Python returned the refusal alone, discarding the `handover_expired` they had
just computed while keeping the released state, so the expiry was never announced at all. The second implementation
emitted both. An implementation defect in the two, not a reading; recorded because the profile text never says the
announcement is unconditional.

**Decision (2026-09-20).** The expiry is announced once, at the first deposit from the new hub after the wait ran out,
whether that deposit is then admitted or refused. Applied to M§7.4 and the README; vector
`messaging/mailbox-hub-move-handover-wait-expiry-announced-on-a-refused-deposit`; Rust and Python fixed.

## 89. §12.7 rule 3 / §12.11 — the order a relay reaches several legs in

**Gap.** Found by `fuzz.py` (seed 3, the `relay` target): the first disagreement of Rust with Python *and* the second
implementation. Nothing in the spec orders a fan-out, and the suite's rule ("device (DID) order wherever a relay or
mailbox fans out", spec-gap 82) was applied by Python and the second implementation to routing, but not to the two
fan-outs that walk the attempt record: a `cancel` to the identity reached the live legs in the order they were
delivered, and a device binding into several live attempts got their invites in the order the attempts were made. Rust
keeps both in ordered maps and so used DID order and id order. Only visible when delivery order differs from DID order,
which the suite's fork event, listing legs in DID order, never did.

**Decision (2026-09-20).** DID order and id order everywhere, as the suite already says: a real relay forks in DID
order anyway (its binding table), so the record's insertion order is an artefact of the harness's explicit leg list.
Applied to the README, Python and the second implementation; vectors `state/relay-cancel-reaches-live-legs-in-device-order`,
`state/relay-late-binder-gets-live-invites-in-id-order`. No spec text: emission order is the suite's contract, not the
protocol's.

## 90. §12.4 / §12.9 — a local `place_call` on a session the endpoint already holds

**Gap.** Found by `fuzz.py` (seed 3, the `endpoint` target). The harness's `place_call` names its session id. All three
implementations accepted one for an id already held — a PROCEEDING session went back to INVITING with a second
`invite` on the wire and a second T-Establish, while its T-Ring ran on; they then differed on what the timers did at
expiry. §12.4 has no transition on a local call request from any session state, and §12.9 makes the id a ULID the
replay check remembers: an id is used once.

**Decision (2026-09-20).** A `place_call` naming a session this endpoint holds, live or ended, is `refused
invalid-state` and changes nothing (the timers run on). A local-API rule, so README only; vector
`state/place-call-on-a-held-session-is-refused`; all three implementations.

## 91. M§6.6 / M§12.2 — what a pending group's expiry drops

**Gap.** Found by `fuzz.py` (seed 4, the `mailbox` target). M§6.6: an unconfirmed pending group "is dropped, with its
items". An archive deposit (M§12.2) names a group by reference and needs no registration for it — history outlives
leaving, and a later welcome for the same group makes a new, pending registration. Rust and Python kept archive records
through the drop (deliberately, unpinned); the second implementation dropped every item filed under the group, archive
records included, which would erase the owner's history of a group they left and were re-invited to, if the invitation
lapsed.

**Choices considered.** (a) Drop the hub deposits the pending group admitted, keep archive records: the records are the
owner's, stored by reference whatever the registration. (b) Drop everything filed under the group: the literal reading,
and it destroys history for a registration the owner never confirmed. (c) Refuse archive deposits for a group with no
confirmed registration: a device archives what it decrypted, and its `joined` config may arrive after its first archive.

**Decision (2026-09-20).** (a). Applied to M§6.6 and the README; vector
`messaging/mailbox-pending-group-expiry-keeps-archive-records`; the second implementation fixed.

## 92. M§6.6 / spec-gap 59 — which cursor a redelivery carries

**Gap.** Found by `fuzz.py` (seed 5, the `mailbox` target). Spec-gap 59: a redelivery is acknowledged as a duplicate
"with the original cursor while the item is still retained". After the owner leaves a group and registers it again at
another hub, a redelivered `seq` the mailbox still retains from the first registration got its cursor from Rust and
Python (which look items up by group and seq) and no cursor from the second implementation (which kept the seen map per
registration and had dropped it with the `left`). Reading all three showed a shared defect underneath: the lookup by
group and seq also matches an archive record (M§12.2), whose `ref_seq` is in the same seq space, and returns its cursor
if it was stored first.

**Choices considered.** (a) By group and seq among retained hub items: the group is the same group and its numbering
is the hub's; whether the owner's registration lapsed in between is no concern of the hub retrying. (b) Per
registration: a redelivery after re-registration is a duplicate without a cursor — true but less useful, and a mailbox
would have to remember which registration stored what. (c) Treat it as new and store it again: two items for one seq.

**Decision (2026-09-20).** (a), and an archive record is never the item. Applied to M§6.6 and the README, all three
implementations; vectors `messaging/mailbox-hub-deposit-redelivered-after-re-registration-carries-the-retained-cursor`,
`messaging/mailbox-hub-deposit-redelivery-cursor-is-never-an-archive-records`.

## 93. M§7.4 / spec-gap 71 — when an old hub's item is a fill and when a redelivery

**Gap.** Found by `fuzz.py` (seed 6, the `mailbox` target). Spec-gap 71: after the handover wait expires with items
missing, what the old hub still delivers at or below `handover_seq` "is stored rather than taken for a redelivery".
The second implementation switched to that treatment as soon as the new hub was admitted — with nothing missing, no
wait and no expiry — and then stored an old-hub item below the highest stored that Rust and Python, applying spec-gap
59's redelivery rule, acknowledged as a duplicate.

**Decision (2026-09-20, from the text).** "After that" is after an expiry: only a wait that ran out with items missing
makes the old hub's later items below the highest stored fills; a move with nothing missing changes nothing about
redelivery. Applied to the README and the second implementation; vector
`messaging/mailbox-hub-move-old-hub-item-below-the-highest-stored-is-a-redelivery`.

## 94. M§6.6 / spec-gap 66 — how long a welcome is "already held"

**Gap.** Found by `fuzz.py` (seeds 9, 11 and 12, the `mailbox` target, three probes of one shape). Spec-gap 66: a
mailbox answers a welcome "whose MLS bytes it already holds" as a duplicate with the first one's cursor. The second
implementation remembered every welcome's bytes for ever, so a welcome arriving after its pending registration had
expired — and taken the stored welcome with it (M§6.6) — was still a duplicate, answered with a cursor that no longer
existed, and the group was never registered again; and it matched the bytes across groups. Rust and Python looked
among the welcomes still held, but not by group either.

**Decision (2026-09-20).** "Already holds" is literal: among the welcomes the mailbox still holds, for that group. After
an expiry the same welcome is a new invitation — stored, registered pending again, its own cursor; the same bytes for
another group are that group's welcome. Applied to M§6.5, the README and all three implementations; vectors
`messaging/mailbox-welcome-after-pending-group-expiry-is-stored-anew`,
`messaging/mailbox-welcome-same-bytes-for-another-group-is-its-own`.

## 95. M§7.4 / spec-gap 71 — what "missing" means during a hub move

**Gap.** Found by `fuzz.py` (seed 9, the `mailbox` target). During a move the new hub is held off "while the old hub's
items through `handover_seq` are missing". Rust and Python judged that by the highest `seq` stored (nothing is missing
once it reaches `handover_seq`); the second implementation kept a map of the seqs it had seen since the registration and
called every unseen one missing, so with seqs 1 and 3 stored and `handover_seq` 3 it held the new hub's GroupInfo off
while the other two admitted it. Spec-gaps 59 and 93 already reason from the high-water mark: the hub delivers in order
and retries before sending later items (M§6.5 rule 5), so a stored `seq` says every lower one was delivered before it.

**Decision (2026-09-20).** By the highest `seq` stored, as everything else about redelivery is. Applied to M§7.4, the
README and the second implementation; vector
`messaging/mailbox-hub-move-nothing-missing-once-the-highest-stored-reaches-handover-seq`. The relay probe of seed 10
was a generator artefact — the same invite id introduced twice, which the replay stage never lets through — and the
generator now introduces an id once.

## 96. §12.9 / DHT profile §2, §4 — the replay window kills reachability hints after 300 s

**Gap.** Found on the WAN testbed (2026-10-02, `impl/tools/wan/README.md` Runs 1–2), invisible on localhost and
to the suite. The DHT profile applied "envelope rules unchanged: 300 s replay window on `issued_at`", at every hop
(§4: before a node stores, forwards or returns a record), while allowing `expires_at − issued_at` up to 3,600 s and
re-signing at ⅔ of the lifetime. Read together: a hint becomes unusable 300 s after signing whatever its TTL. With
the CLI's 600 s TTL, Bob re-signs every 400 s, so he is undiscoverable for 100 s of every cycle — measured: at
`issued_at + 321 s` all three copies returned `replay-window` and `hint none verified`, ~280 s before `expires_at`,
with Bob online and bound. Replication fails the same way: a node that joins or rejoins (Run 2's restarted
bootstrap) received the record twice by Kademlia replication and rejected both copies `replay-window`, so a node
that misses a hint's first 300 s can never hold it. This is spec-gap 31 again, for the other envelope type that is
stored and forwarded by design.

**Choices considered.** (a) As gap 31: for `reachability-hint`, the age bound is the record's own `expires_at`;
the future bound stays; `expires_at − issued_at` is capped (3,600 s, the existing SHOULD made a MUST so the
relaxation stays bounded). Replay is harmless — §8.3 already discards a lower `seq` and treats identical content
as a no-op, and the record is the signer's own claim about itself — so `id` deduplication does not apply. (b) Keep
the window and require re-signing every < 300 s: 3,600 s TTLs become meaningless, publish traffic rises ~8×, and
replication to late joiners still fails. (c) Exempt hints at storage but not at read: readers would still reject
what nodes serve.

**Decision (2026-10-02, user: "option (a), gap-31 style").** (a). Written into core §12.9 (second exception and
the errata line) and DHT profile §2. New reject code `hint-validity` (vectors README). Envelope stage 9 for
`reachability-hint`: `expires_at − issued_at > 3,600` → `hint-validity`; `issued_at > now + 300` →
`replay-window`; `expires_at < now` → `expired`. `dsip --hint-ttl` refuses values over 3,600. Vectors:
`dht/hint-held-accepted`, `hint-held-expired`, `hint-future-rejected`, `hint-validity-over-cap`,
`hint-held-newer-wins`, `hint-held-duplicate`; the cap edge is `dht/valid-self-signed-did-key` (TTL exactly 3,600).

## 97. §20.7 / §10.2 / §12.7 — signaling bodies are readable by every relay that routes them

**Status: decided 2026-10-02 — (a), static key accepted, padding 256 (user).** Raised 2026-10-02 after the WAN campaign ("what stops a bad
actor's relay from stealing user data?"). §20.7 already names "payload encryption to the recipient's
key-agreement key (sealed-sender-style delivery)" as a v1.x candidate and Appendix A lists "sealed-sender signaling
confidentiality" as forward work; this entry turns that into a concrete choice.

**Gap.** Core envelopes are signed, not encrypted (§10.2, §20.7). A relay cannot forge, alter, replay or splice
them, and cannot touch media (DTLS fingerprints ride in the signed SDP) or Messaging Profile content (MLS). But
it reads every field it routes. What a hostile relay learns today, per message (schemas, v0.8):

| Field | Carried by | What it reveals | Relay needs it? |
|---|---|---|---|
| `type`, `id`, `from`, `to`, `session`, `in_reply_to`, `issued_at`, `expires_at`, `dsip` | all | who, whom, when, which call | **yes** — routing by `to` (§13.3, spec-gap 82), attempt tracking and forking (§12.7), replay window (§12.9), store-and-forward expiry |
| `reason` (registry token), `retry_after` | reject, cancel, bye | coarse outcome (`user.busy`, `user.no-answer`) | **yes** — §12.7 rule 6 picks among leg rejects by reason; the relay itself emits `transport.no-response` (spec-gap 76) |
| `status` (progress registry token) | progress | ringing / queued | no rule uses it — the relay forwards it (`dsip-session` fork tracker records it in its emissions); T-Ring/T-Queue are the endpoints' timers |
| `transports[].sdp` | invite, answer, update | every ICE candidate (host, srflx, relay addresses: **the users' IP addresses**), codecs, DTLS fingerprint | no |
| `identity` (identityInfo: display name, claims) | invite | the caller's presented name and claims | no |
| `intent`, `policy` | invite, answer, update | why the call is placed, recording/screening policy | no |
| `answered_by` | answer, update | user / screening / gateway / service | no |
| `media` | invite, answer, update | what media is offered or selected | no |
| `data`, `about` | info | DTMF digits (§12.12, spec-gap 70), WebRTC trickle candidates — **IP addresses again** | no |
| `detail` | reject, cancel, bye | free text | no |
| `grant` | invite | id of a first-contact grant (§19.4) | only a stateless relay checking first contact; otherwise no |

The bottom half is the sensitive half: IP addresses (from SDP and trickled candidates), names, DTMF digits
(PINs typed into an IVR), and policy. None of it is used by any relay rule in §12–§13.

**Not in scope — sender anonymity.** A relay binds every connection to a device DID with `hello` (§13.2), and a
caller binds to the *callee's* relay to reach them, so the relay always knows who is talking to whom. "Sealed
sender" in the Signal sense needs anonymous binding plus a delivery token, which conflicts with per-device rate
limits and with `hello` anti-splicing. This gap is about **body confidentiality**, and the name should say so
("sealed signaling bodies"), not promise metadata privacy (§20.7 stays true).

**Choices considered.**

(a) **Seal the body to the peer identity's `keyAgreement` key; keep the routing header clear; encrypt then
sign.** The payload keeps the "relay needs it" fields above in clear and replaces the rest with
`sealed: {alg, enc, ct}` — the §19.4 / M§6.9 / M§14.1 HPKE construction (X25519 `keyAgreement` key from the
recipient's DID document, §7.2), with the clear header (`type`, `id`, `from`, `to`, `session`) as HPKE `info`/AAD so
a ciphertext cannot be cut from one message into another. The outer signature covers the payload bytes including
`ct`, so §10.2 (signature over bytes, no re-serialization) is unchanged, relays still verify, and the replay
window and dedup still apply to the clear `id`/`issued_at`. Encrypted to the **identity** key, not a device key:
the caller does not know the callee's devices (the relay forks to them, §12.7), and every device acting for the
identity can open it. Responses (`answer`, `update`, `info`) are sealed to the *caller's* identity key, which the
callee already resolves to verify the invite. Schema validation of sealed fields moves after decryption at the
recipient — a new pipeline stage between signature verification and payload schema (`impl/vectors/README.md`),
with new verdicts (candidates, in the style of `introduction-purpose-and-sealed`: `body-unseal-failed`,
`body-field-and-sealed` for a field present both in clear and in the seal, `routing-field-sealed`).

(b) **Encrypt the whole payload, routing fields included.** The relay can then neither route by `to` nor run
§12.7 forking, the §13.3 queue, or spec-gaps 75/76/86 — it would degrade to a blind byte pipe plus an outer
routing envelope, i.e. a second envelope format. Rejected: it rebuilds what (a) keeps clear, at the cost of a new
layer.

(c) **Status quo: hop-by-hop TLS, "run your own relay" (§20.7).** Correct and already stated, but the callee's
relay is the *callee's* choice: a caller cannot avoid exposing its IP addresses and name to whatever relay the
callee picked.

(d) **A two-member MLS group per call** (reusing the Messaging Profile). Gives forward secrecy, but needs key
packages fetched before the first `invite` (an extra round trip and a mailbox dependency for plain calling) and
does not fit forking to devices the caller cannot see. Better as the later upgrade for long-lived sessions than as
the base mechanism.

(e) **Per-device HPKE.** Needs the device list up front — conflicts with relay forking and leaks the device
count. Rejected.

**Draft choice.** (a), as an optional extension first (`dsip.extensions`, e.g. `sealed-body/1.0`), not a core MUST:
- A sender MAY seal when the recipient's DID document carries a `keyAgreement` key; it SHOULD when the recipient
  advertises the extension. Sealing is never inferred from a hint (DHT records are not authoritative, §8.1).
- A recipient that advertises the extension MUST accept sealed and clear bodies; one that does not MUST reject a
  sealed body with a registry token (candidate: `media.unsupported`-style new `signaling.sealed-unsupported`), so the
  sender can retry in clear only if its policy allows.
- `did:key` identities: the Ed25519 → X25519 conversion gives every `did:key` a key-agreement key with no document,
  so the flagship path works unchanged.

**Costs and open questions.**
1. **No forward secrecy.** HPKE base mode to a static identity key: whoever later obtains that key reads every
   captured sealed body. Mitigation: `keyAgreement` rotation (§7.5 already rotates keys) and (d) for long sessions.
   Is a static-key mode acceptable for v1.x?
2. **Relay content screening ends** for sealed bodies (as §19.4 already accepts for sealed introductions); rate
   limits still apply. Gateways (G§) are endpoints and unseal as the identity they act for.
3. **Size leakage.** SDP size varies with candidate count; RECOMMENDED padding of `ct` to 256-byte buckets, inside the
   65,536-byte cap (§13.2).
4. **Device key custody.** Every device of the identity must hold the identity's X25519 private key (as for sealed
   introductions today). Is that acceptable, or should delegation (§7.4) carry a device-scoped key-agreement key
   that the identity key wraps?
5. **Which header fields can still move into the seal?** `reason` on `bye` and `cancel`, and `progress.status`, are
   used by no relay rule (only `reject` reasons are, §12.7 rule 6) — candidates for sealing, at the cost of relay
   vectors that record them.

**Decision (2026-10-02).** (a), with: static-key HPKE base mode accepted (no forward secrecy; rotation is the
mitigation); plaintext padded with spaces to a multiple of 256 bytes, enforced by receivers; key custody as for
sealed introductions (identity key on every device); `bye`/`cancel` reasons and `progress.status` stay clear.
Settled while implementing:
- **Extension id `sealed-body/1.0`** — identifiers are `name/major.minor` (the schema rejected `sealed-body/1`).
  Marked in `dsip.extensions` *and* `dsip.critical`, so an addressee without it rejects with the existing
  `session.unsupported-critical-extension`; no new reason token.
- **Routers route regardless** (§10.4 "Routing"): §11.2's critical rule binds the addressee. Vector context
  `router: true`.
- **Recipient key = the DID in `to`**, which on a response is the caller's *device* (`to` = the invite's `from`);
  a device `did:key` opens with its own derived key. Found wiring the CLI: sealing to the caller's identity would
  have made every sealed `answer` unopenable on the device.
- **Pipeline stage 12b** after the version check, before schema: `sealed-not-critical` → `sealed-alg-unsupported`
  → `body-unseal-failed` → `sealed-plaintext-invalid` → `sealed-field-not-sealable` → `sealed-field-in-clear`;
  stages 13–14 run on the merged payload (`effective.sealed` on accept). Schemas admit `sealed` in place of a type's
  required sealable fields (`anyOf`).
- **Three edges the second implementation found** (its author could not decide them from §10.4 and the README):
  a payload whose AAD inputs (`type`/`id`/`from`/`to`) are not strings is not opened (Python and Rust had answered
  `body-unseal-failed`, impl-ts `schema-invalid` — a real divergence no vector covered; impl-ts's reading adopted);
  a non-array `critical` lists nothing; a type with no sealable fields admits none. Each pinned by a vector.

Written into core §10.4 (new), §20.7, the errata line; schemas (`SEALABLE` in `generate_schemas.py`); vectors README
(stage 12b, six codes, `unseal_key_hex` / `router`). Python harness, Rust (`dsip-core::hpke` — moved down from
`dsip-messaging` — and `dsip-schema::sealed`), impl-ts (written from the spec and README only). 26 vectors (25 `semantic/sealed-*`, `semantic/clear-invite-without-media-rejected`) → 963, three-way parity. CLI: `dsip call|answer --seal`;
inbound sealed bodies always open. Local check through a tracing relay (`RUST_LOG=dsip_relay=trace`): a clear call
exposed 2 SDPs, 10 ICE candidates and a display name; the sealed call exposed none (invite, answer and 8 trickle
`info`s sealed) and carried media both ways.

**Test plan (as adopted).** Vectors first (envelope/: sealed body accepted, tampered `ct`, `ct` moved between
messages, sealed field also in clear, wrong recipient key, unknown `alg`; state/: forking with sealed invites and a
relay reject choice unaffected); Python harness, Rust and impl-ts to three-way parity; then a WAN check that the
relay log and a packet capture on L2 show no SDP and no IP addresses.

## 98. §13.3 — the order a binding device receives what was queued for it

**Gap.** Found by CI's differential fuzz (seed 274, the `relay` target; first seen on PR #65's run, which changed only
a comment). A relay keeps store-and-forward queues per recipient, and a recipient is either a device or its identity
(§13.3, spec-gap 82). When the device binds, both queues are flushed to it. The README said only "`bind` flushes them
in order". Python and Rust flushed the identity's queue first, then the device's (two maps, walked in turn); the
second implementation, reading the README, flushed in arrival order. They differ when a device-addressed envelope
arrived before an identity-addressed one: the probe queued a `cancel` to the device, then one to the identity.

**Choices considered.** (a) Arrival order across both queues — what a relay that keeps one log per device does, and the
plain reading of "in order". (b) Identity queue first — an artefact of keeping two maps; no rule asks for it. (c) Id
order — would reorder envelopes from different senders by their own ULID clocks.

**Decision (2026-10-03).** (a), as spec-gap 89 did for fan-outs: the suite's own wording is the contract and the
implementations that diverged from it are fixed. README states it; Python and Rust record an arrival number when
queuing; the second implementation already complied. Vector
`state/relay-bind-flushes-device-and-identity-queues-in-arrival-order` (device, identity, device queued; delivered in
that order). No spec text: emission order is the suite's contract, not the protocol's — two `cancel`s for different
sessions mean the same in either order.

## 99. M§4.3 / M§4.4 / M§5.6 / M§9 / core §13.3 — storage limits: what `accepted` promises, and how quota is counted

**Status: decided 2026-10-04 (user: "yes to all four") — written into M§4.4, M§5.6, M§9.3 and core §13.3.** Raised by the
user: "if a relay is storing users' messages until they can be sent, what happens when it runs out of space?"

**Gap.** Four places where the profile assumes storage behaviour it never states.

1. **`accepted` and durability.** Senders stop retrying on `accepted` (M§9.2–M§9.4; spec-gap 72's outbox), so a
   mailbox that acknowledges an item it has not made durable loses it at the next restart while the sender believes it
   delivered. The PoC did exactly that: `dsip-mailbox` logged `saving state failed` and carried on. Nothing in the
   profile says `accepted` means "stored durably".
2. **What `quota_bytes` counts** (M§4.3 advertises it; M§4.4 and M§14.3 say quota is `mailbox.quota-exceeded`): which
   stored things count, when the check runs relative to the other refusals, whether a redelivery can be refused, and
   whether introductions — which §19.4 requires to be indistinguishable from an ignoring recipient — are counted.
3. **Blob uploads over quota.** The M§5.6 refusal table (spec-gap 48) has no row for quota.
4. **Relay memory.** §13.3 bounds nothing globally; a per-recipient cap alone lets traffic to many recipients grow a
   relay's store-and-forward memory without bound.

**Choices made (PoC).**
1. A deposit that stored a new item is acknowledged only after the mailbox state is written; if the write fails, the
   step is rolled back and the deposit refused `mailbox.quota-exceeded` with `retry_after` (60 s), so the sender keeps it
   pending. Proposed spec text (M§9): *"A service MUST NOT answer `accepted` for an item it has not stored durably; one
   that cannot store refuses with `mailbox.quota-exceeded`."* Live check: with the mailbox's state directory unwritable
   the fan-out was refused, and after it became writable the hub's retry delivered it exactly once.
2. Quota counts the bytes of retained items (welcomes, hub fan-out, archive records) plus stored blobs. The check runs
   after the duplicate checks — a redelivery is never refused — and after every other refusal of that deposit, before
   anything is stored or registered; a `group-info` that would replace the previous one is checked with the previous one
   still counted. Introductions are never counted or refused for quota (§19.4: they stay bounded by the inbox). Vectors:
   `messaging/mailbox-quota-*` (8).
3. `507 mailbox.quota-exceeded`, decided from the authorized size before the body is read, after `413`; a hash already
   stored is never refused. Vectors: `messaging/blob-put-*quota*`, `blob-put-over-max-and-quota-413`,
   `blob-put-stored-hash-at-full-quota-200`.
4. Relays: a memory budget for queued envelopes across all recipients (`dsip-relay --queue-budget-bytes`, default 64
   MiB), refused with a signed `transport.routing-refused` like the inbox cap (§13.3 forbids silent drops);
   introductions are dropped silently at either bound (§19.4); a `cancel` for an invite still queued is never refused,
   since it only shrinks the queue.

**Hub durability (2026-10-04, closes the known non-conformance).** The reference hub saves a newly accepted item before
answering the depositor or fanning out; if the write fails it restores the group's hub state (machine, public view,
conversation, kept payload) and refuses `mailbox.quota-exceeded` with `retry_after`. To the sender a hub's storage
refusal is the hub unavailable (M§9.4): the item stays pending under the outage backoff and counts toward
`hub_timeout`. The backoff governs; `retry_after` is advisory and not an input to the outbox (a finding of the second
implementation, which asked whether it replaces or floors the backoff). Vectors
`messaging/hub-outage-storage-refusal-is-an-outage`, `-reaches-the-threshold`. Live check: the hub's state directory
unwritable → Alice's message refused and kept PENDING (retry 1, 2, 4 s), sent once after recovery, received once.

**Open (next revision).** Relay store-and-forward is in memory, so a relay restart loses queued envelopes; §13.3 does
not say whether that is acceptable. (`retry_after` was decided: SHOULD on the refusal, advisory to the sender.)

## 100. core §13 — relay service scope: may a relay serve only some identities?

**Status: decided 2026-10-04 (user: "do both, the allowlist and the spec text") — written into core §13.6.** Raised by
the user: "can someone hosting their own relay keep it private, or do we make all relays participate to grow the
network?"

**Gap.** The spec says what a relay does for the identities bound to it, but never whether a relay may choose which
identities those are. Because a sender connects to the *recipient's* relay (the one its DID document names), a relay
that simply refuses outside devices also makes its own users unreachable, and one that binds anyone becomes a free
relay between strangers. Neither is stated.

**Choice made.** §13.6 names three deployments.
- *Open*: serves every identity that binds (the PoC default).
- *Private*: serves an operator-chosen set. It still binds any verified device. It routes only to or from a served
  identity, holds envelopes only for served identities, and is authority only for them. Everything else gets a signed
  `transport.routing-refused`. Introductions are dropped silently (§19.4).
- *Closed*: also refuses `hello` from outsiders. Conformant, but unreachable from outside.

No relay is obliged to serve or forward for anyone. Participation stays voluntary: the network grows with identities,
each bringing its own relay via its DID document, not with shared relays. Rejected: mandatory participation (cost and
abuse liability on hosts, and Sybil exposure that is out of scope per §3.2).

**PoC.** `dsip-relay --serve <DID>` (repeatable) / `--serve-file`; unset = open. `demos/private-relay-demo.sh`
covers an outsider reaching a served identity live and queued, outsider-to-outsider refused, nothing held for an
outsider, and an introduction between outsiders dropped silently. No vectors: this is routing policy outside the
relay state machine (`dsip_session::Relay`), checked before it.

**Open.** A relay cannot yet *advertise* its scope; a `hello` capability (`serves: "open" | "private"`) would let a
client know before it tries. Not needed for correctness, since refusals are explicit.

## 101. §7.2 / §8.1 / §8.4 — `did:webvh` in DSIP: what a resolver must check, and rollback

**Status: decided 2026-10-04 (user: "yes to all 4"; rollback: "cache required, watchers optional") — written into
v0.9 §7.2, §8.4, A.6; pinned by `impl/vectors/did-webvh/` (67 vectors).**

**Gap.** `did:webvh` (DIF Ratified v1.0) makes a domain-hosted DID document unforgeable by its host, but a resolver
that only verifies the log as served still accepts an *older* valid log. A host can roll an identity back to a key it
rotated away from. The method leaves rollback detection to resolver caches, watchers and witnesses. DSIP must also say
which versions it supports and how strictly it reads the log, so that three implementations agree.

**Choices made.**
1. **Rollback:** a resolver MUST cache the highest verified `versionId` per DID, and reject a log that ends before it
   (`rollback`) or differs at it (`fork`). Watchers MAY be consulted. Rejected alternatives: requiring watchers (an
   extra fetch per lookup, and they must exist) and requiring witnesses (a heavy deployment burden).
2. **Fail closed:** any invalid entry rejects the whole log. The method allows a versioned query to succeed below a
   later invalid entry; DSIP resolves only the latest version.
3. **Versions:** `did:webvh:1.0` only.
4. **I-JSON:** every line, and the witness file, must be I-JSON (RFC 7493): no duplicate names, no lone surrogates,
   integers within ±(2^53−1). This was found by probing the three implementations (a third finding of the second
   implementation's notes): an integer above 2^53 hashed differently in JavaScript, a duplicate key is a
   signature-confusion risk, and a lone surrogate crashed one runner. JCS assumes I-JSON anyway.
5. **Extra entry keys** are refused (`log-malformed`). The method lists the five entry properties without saying
   "only". See spec-gap 102 for why accepting them is unsafe in practice.
6. **DID syntax:** ASCII LDH domain labels (an IDN in its `xn--` form), the port separator `%3A` in upper case only,
   percent-decoded path bytes valid UTF-8, and Unicode White_Space at either edge of a segment refused.
7. **A deactivated DID** returns no document and has no keys (the method's MUST, which its implementations diverge on).
8. **The check order and reason tokens** are the suite's contract (`impl/vectors/README.md`, kind `did-webvh`).
9. **Boundary with CLAUDE.md rule 3:** JCS is used inside the method's own hashes and proofs. No DSIP envelope is
   ever canonicalized.

**Evidence.**
- The Python reference resolves all 76 positive logs of the DIF conformance suite
  (`didwebvh-test-suite` @ `703f97f`) and rejects all its log-level negatives.
- The vector logs were also run through `didwebvh-rs` 0.8.0 (41 of 43 applicable agree) and `didwebvh-ts` 2.8.0 (37
  of 43). Every disagreement is a case where the library is laxer than the spec text (spec-gap 102).

## 102. did:webvh v1.0 (upstream) — findings to report to the DIF working group

**Status: draft, for the user to send upstream.** The texts are in `impl/docs/upstream-reports.md`, rechecked on
2026-10-05: reports 1–6. Item 2's spec half is fixed upstream (the spec now rejects unknown `method` values with its
own negative example); the library half remains. Found while implementing spec-gap 101. These are not DSIP spec
issues; DSIP's resolution is pinned either way.

1. **Unknown entry properties are dropped before hashing by both reference libraries.** An entry with an extra key
   added *after* it was hashed and signed resolves as VALID in `didwebvh-rs` 0.8.0 and `didwebvh-ts` 2.8.0, so the
   extra content is covered by no signature. The spec lists the five entry properties but never says "only these".
   Suggest: "a log entry MUST NOT contain other properties; a resolver MUST reject one that does".
2. **`didwebvh-rs` 0.8.0 accepts `method: "did:webvh:9.9"`,** contrary to §Parameters ("MUST reject any `method`
   value that is not exactly one of the acceptable values") and to the spec's own negative example `did:webvh:99.0`.
3. **`didwebvh-ts` 2.8.0 (latest on npm) predates the 2026-06-06 hardening.** It accepts:
   - an entry after deactivation;
   - a portable move without `alsoKnownAs`;
   - an empty `proof` array;
   - an omitted `nextKeyHashes` under pre-rotation;
   - unknown parameters;
   - extra entry keys.

   The repository is at 3.0.0, unpublished.
4. **I-JSON is not stated.** JCS (RFC 8785) assumes I-JSON, but the method never requires it. Large integers,
   duplicate names and lone surrogates make implementations disagree (spec-gap 101 item 4).
5. **Schema versus prose** (`schemas/v1.0/log_entry.json`):
   - `minItems: 1` on `updateKeys`, `nextKeyHashes` and `watchers`, while the prose uses `[]` to deactivate and to
     end pre-rotation;
   - `proof` may be a single object;
   - `"type": "date-time"` is not valid JSON Schema.
6. **Smaller points:**
   - "one second" monotonicity in the security section versus "strictly greater" in the normative text;
   - a legacy base32 `nextKeyHashes` example;
   - metadata `ttl` and `witness.threshold` specified as strings while implementations emit integers;
   - `portable: false` together with a move in the same entry;
   - leading zeros in the `versionId` number;
   - fractional seconds in `versionTime`.

## 103. E§3–E§6 — Device Events Profile: re-raise, the syslog table, who escalates, SNMPv3 and syslog inputs

**Status: decided 2026-10-04 (user: "yes to all 4"; "reopen the same alarm"; "default table, configurable"; "an
escalation agent member") — written into `v0.9/dsip-device-events-profile-v0.9-draft.md`; pinned by
`impl/vectors/device-events/`.**

**Gap.** The new profile had three choices with no standard to defer to:

1. When a cleared alarm is raised again:
   - **reopen** the same alarm (RFC 8632: one alarm per key, with history);
   - **or open a new incident** (PagerDuty; an OpenNMS option).
2. How syslog severities map to alarm severities. RFC 5424 has eight levels and RFC 8632 five, and no standard
   bridges them.
3. Who runs the escalation timer: the NOC's mailbox/hub, or a member.

**Choices made.**
1. **Reopen**, with `reopened: true`. The operator state returns to `none`, so the alarm gets attention again, and the
   alarm can escalate again (once per raise). A flapping link is one alarm with a count.
2. **A default table, overridable per rule:** 0–2 `critical`, 3 `major`, 4 `warning`, 5–7 no alarm. It is a
   convention, so it is an `Impl` note.
3. **A member, the escalation agent.** Mailboxes and hubs stay storage and ordering services (M§4). The trigger is
   normative; the rota and timers are local policy.

**Also fixed while implementing.** Probing the three implementations on the second implementation's notes pinned:
- strict v1 fields (generic 0–6);
- a decimal-string sysUpTime;
- varbinds carried as exactly `{oid, type, value}`;
- a missing severity or `by` as null;
- gateway-silence processing in gateway-id order, not first-heartbeat order. impl-ts had read it the other way.

**Done (2026-10-05).**
- `device-event` and `alarm-ack` are registered content kinds (M§8.2; 4 vectors).
  - The kind check tests that the body fields are present.
  - Their contents are the alarm list's to judge (E§5).
- A reference gateway: `dsip-trapd` (BER decoding of SNMPv1/v2c traps, E§3 translation, E§4 rules, heartbeats)
  feeding the gateway's `dsip-msg`.
- `dsip-msg` keeps each group's alarm list and acknowledges with `alarm-ack`. As an escalation agent
  (`--escalate-min`, `--escalate-after`, `--escalate-cmd`) it runs the escalation command.
- `demos/device-events-demo.sh`, in CI. Real traps become signed events in an MLS alarm group, and:
  - every member keeps the same alarm list;
  - a repeat pages nobody;
  - an acknowledged alarm does not escalate;
  - an unacknowledged critical alarm rings the on-call phone through `dsip call`;
  - a silent gateway raises its alarm;
  - the community never leaves the gateway.

**Informs (2026-10-05).**
- The trap receiver moved into the gateway's `dsip-msg` (`--snmp-listen`, `--snmp-rules`, `--heartbeat`), which
  sees the hub's verdict. `dsip-trapd` is retired.
- An inform is answered (RFC 3416 §4.2.7 Response-PDU, echoing request-id and varbinds) only once its event is
  `accepted`, including when the outbox delivers it after a hub outage.
- An inform tracker gives one event per inform. Pinned by `device-events/inform-*` (9 traces), with the key order
  pinned numerically after a question from the second implementation.
- The demo kills the hub mid-inform: the device's 3 retransmissions go unanswered and deposit nothing more, and the
  next one after recovery is answered. There is exactly one event.

**SNMPv3 and syslog (2026-10-05).** E§2 gains the claims an authenticated basis adds: `usm: {engine_id, user}`
and `certificate_sha256`. E§3 gains USM processing and the syslog fields; E§4 gains syslog rules. The vectors README
pins the USM pipeline (10 reason tokens, in RFC 3414 §3.2 order), BER, the RFC 5424 / RFC 3164 grammar and the
syslog mapping. That adds 86 vectors (1309 total), with three-way parity and two new fuzz targets (`syslog`,
`snmpv3`).

Choices made (Impl):
- **Refused:** `noAuthNoPriv` (it proves nothing v2c does not), DES (RFC 3414 §8), and security models other than
  USM.
- **Wildcard users:** a password user may omit its engine ID and is then localized per message.
- **Trap time cache:** a trap engine's cache entry is seeded by its first authenticated message. RFC 3414 creates it
  by discovery, which a trap receiver never does.
- **Reports:** only `unknown-engine-id` (discovery) and `not-in-time-window` (time sync) are answered; every other
  failure is silent.
- **RFC 3164** is accepted. Its tag heuristic reads Cisco's sequence number as `app_name`, and a vector pins that.
- **Unmatched syslog:** an unmatched message that the table maps to a severity raises `(source, syslog, app_name)`.

Questions the second implementation raised, now pinned by README text and vectors:
- `<00>` is malformed.
- `resource_sd` searches only the first element with its `id` (E§4's wording was aligned).
- A userName that is not UTF-8 matches no user.
- An empty OID is malformed.
- NULL must have empty content (X.690 §8.8.2).
- Integer32 is bounded to ±2^31, and Counter32, Gauge32 and TimeTicks to 2^32−1 (RFC 2578).
- A PDU's constructed bit is not checked.
- Every SEQUENCE holds exactly its listed elements.
- Encodings need not be minimal (BER, not DER).

Outside oracles:
- RFC 3414 A.3's MD5 and SHA-1 localized keys.
- pysnmp 7.1.30's RFC 7860 SHA-2 keys.
- Three traps captured from pysnmp (SHA+AES, SHA-256, MD5+AES), kept verbatim as vectors.

The gateway (`dsip-msg`):
- New flags: `--snmp-users`, `--snmp-engine-id` (a persistent ID, with boots incremented at each start),
  `--syslog-listen`, `--syslog-tls-listen` (client certificates required, RFC 5425 octet-counted frames) and
  `--syslog-table`.
- Members render the basis with its verified identity.

`demos/device-events-v3-syslog-demo.sh` (in CI) uses real senders:
- **pysnmp:**
  - an authPriv trap arrives with its engine and user;
  - a wrong password is refused with `wrong-digest`;
  - after a reboot (boots + 1), a byte-for-byte replay of the pre-reboot trap is refused with `not-in-time-window`;
  - a v3 inform runs discovery against the gateway (a Report), is answered only once stored, and is deposited once.
- **logger:** RFC 5424 matched by a rule, and RFC 3164 through the table.
- **TLS:** a client with a device certificate gets `syslog-tls` and its fingerprint; one without is refused.
- No USM password leaves the gateway.

**v0.10, decided with the user 2026-10-06 ("Delay clears").**
- **Hold-down (E§4):** optional; the gateway delays clears by `H` s (0 = off). A raise of the same alarm while its
  clear is held cancels the clear, so members count a repeat, and a fast flap stays one alarm. A second clear keeps
  the first one's time. Events, and anything from an inform (answered only once stored, E§3), pass at once. Members'
  rules are unchanged.
- **Vectors:** `device-events/holddown-*` (8 traces), three-way. The second implementation's readings pinned key
  order (code points) and that other report fields pass through (`holddown-same-due-key-order`).
- **Certificate names (E§2):** an optional `source.name`, the gateway's configured name for the verified identity.
  It is a claim, and members render it only beside that identity.
- **Gateway:** `dsip-msg --hold-down`, `--syslog-tls-names`. In `demos/device-events-v3-syslog-demo.sh`, port 7 flaps
  (down, up, down, up) and Ann sees one raise and one clear; sw1 is shown as `name="sw1-core"` beside its
  fingerprint.

**SNMPv3 over TLS (v0.10, E§3; RFC 6353 TLSTM + RFC 5591 TSM).**
- **Basis and claim:** basis `snmpv3-tls`; the claim carries `certificate_sha256` and `tsm.security_name`.
- **Transport:** TLS over TCP only (DTLS left open), with a client certificate required.
- **The name table is pinned where RFC 6353 is loose:**
  - rows are tried in ascending `id`, matching the leaf or a CA in the verified path;
  - six maps, with only the first SAN of the type tried;
  - a name of 1–32 UTF-8 bytes, otherwise the next row;
  - no name closes the connection.
- **Framing:** BER self-delimited messages of at most 65,536 bytes; an unframeable stream is closed.
- **Per message:** `malformed`, `unsupported-security-model` (USM over TLS is refused), then `not-a-notification`. Any
  `msgFlags` level is accepted.
- **RFC 5343 discovery is required:** net-snmp's `snmpinform` probes `snmpEngineID.0` in context `8000000006` and
  gives up without an answer. The answer echoes that context (RFC 3412); only the varbind carries the engine ID. The
  first draft of E§3 put the engine ID in the context, and net-snmp discarded the Response. The real client caught
  it, and a unit test now pins it.
- **Vectors:** `tsm-*`, `tls-frames-*` and `tsm-name-*` (71), three-way. Of the second implementation's fifteen
  readings, three are now pinned in the README with vectors: first SAN only, IP hex in either case, and a single
  byte waits. Three new fuzz targets (`tsm`, `tls-frames`, `tsm-name`) ran 9,000 probes with no divergence.
- **Gateway:** `dsip-msg --snmp-tls-listen/-cert/-key/-ca/-map`. The certificate's fields come from x509-parser; the
  verified path's CA is matched by issuer against the configured CAs (an `Impl:` note). Informs are remembered by
  security name.
- **Demo:** `demos/device-events-snmp-tls-demo.sh` (in CI) uses net-snmp 5.9.5.2. 5.9.4, as shipped by Debian trixie
  and Ubuntu 24.04, caps its TLS client at TLS 1.0 and cannot connect; upstream report 11 asks for the backport.

**Signed syslog (v0.10, E§3; RFC 5848). Decided with the user 2026-10-06: "Hold, then deposit once".**
- **Basis and holding:** basis `syslog-signed`, with claim `signed` {hostname, app_name, procid, rsid, sg, spri,
  message_number, key_sha256}. A configured signer's messages are held up to `H` s (default 10); unsigned in time,
  they are deposited with their transport's basis.
- **What is pinned where RFC 5848 is loose or contradicts itself:**
  - **Keys:** configured per HOSTNAME (types C and K; §5.2.2 b end-entity matching), so every block, including each
    fragment, is authenticated on arrival.
  - **Versions:** `0111` and `0121` with OpenPGP DSA; the MPI bit count is only a length.
  - **The block** is the message's only SD element, which locates the signed bytes.
  - **FRAG** is the payload text (the example, against the table).
  - **Replays:** `old-session` per (HOSTNAME, APP-NAME).
  - **RSID 0:** a different payload resets the session.
- **Vectors:** `syslog-sign-*` (51), three-way, including RFC 5848's two examples verbatim, which verify. Python
  (OpenSSL) and Rust (RustCrypto `dsa`) agreed at first run. The second implementation verifies DSA with its own
  BigInt FIPS 186 code.
- **The new `syslog-sign` fuzz target found two real divergences:**
  - an unescaped `]` inside a quoted value: Python and Rust took the first `]` as the element's end;
  - waiting hashes when a session ends: the second implementation kept them.

  Both are fixed and pinned with vectors, along with five of its other readings. Afterwards 3,000 random probes showed
  no divergence.
- **Gateway:** `dsip-msg --syslog-signers`, `--syslog-sign-hold`; the transport of a held message is remembered for
  its unsigned deposit.
- **Demo:** `demos/device-events-syslog-sign-demo.sh` (in CI). No packaged signer exists (NetBSD's syslogd is the
  one implementation), so the demo's signer is `demos/syslog_sign_send.py`.
- **Upstream reports 12 and 13** draft RFC 5848 errata: FRAG's encoding, and the example's MPI bit count.

**Gap detection from signed syslog (v0.11, E§3).**
- **Opt-in** per signer (`gaps: true`), because RFC 5848 §4.2.3 expects gaps when a signer splits its messages
  across collectors.
- **Two gap kinds, per Signature Group:**
  - numbers no verified block covered: a block's FMN past the group's `covered`;
  - numbers signed but never arrived: a waiting hash expires.
- **Reporting:** each gap is a gateway event (`syslog_gap`, E§5) raising `(<signer>, dsip-syslog-gap,
  "<app>/<sg>/<spri>")`, warning. Later gaps re-raise it, so it is one counted alarm. A session's end drops its
  `covered`, waiting hashes and numbers.
- **Vectors:** `syslog-sign-gap-*` (11), three-way. The second implementation's two open readings were pinned: a
  run's identity comes from its lowest number's block, and `covered` resets with the session. The second of these was
  a real divergence, since Python and Rust kept `covered`.
- **Fuzzing:** the `syslog-sign` target now randomizes `gaps`; 4,000 probes found no divergence.
- **Demo:** `device-events-syslog-sign-demo.sh` shows both kinds raising one alarm.

**Key blob types N, P and U (v0.11, 2026-10-09).** RFC 5848 §5.2.1's remaining types, pinned by
`device-events/syslog-sign-blob-*` (19 traces), three-way.
- **`N`**: no key information sent; the session uses the configured key, whatever its type. Exactly two payload
  fields: a third is `payload-mismatch`.
- **`P`**: the OpenPGP KeyID and certificate. The collector reads the certificate as OpenPGP packets (old and new
  format headers, definite lengths only), takes the first packet, which must be a v4 DSA Public-Key packet whose
  MPIs fill its body, and checks the KeyID against the V4 fingerprint. Nothing else in the certificate is examined:
  the collector authorizes keys by configuration (RFC 5848 §5.2.2), so User ID packets and self-signatures add
  nothing it would act on. A configured `P` key that does not read leaves the signer without a key, and its blocks
  fail `bad-signature`.
  **Choices considered** for a bad `P` key: a configuration error at load (outside the vector contract), treating
  the signer as unknown (`unknown-signer`, which would hide a misconfiguration behind the same answer as a stranger),
  or `bad-signature`. **Chosen: `bad-signature`.**
- **`U`**: `unsupported-key-blob`, a new reason. Installation-specific key exchange has no interoperable reading.
- **Retired:** v0.10's `syslog-sign-payload-other-type` pinned `N` as `payload-mismatch` under the two-type rule; it
  is replaced by `blob-n-session` and `blob-unknown-type`.
- The `syslog-sign` fuzz target now draws `P` signers (one with a wrong KeyID) and `N`/`U`/unknown payloads.
- **Demo:** `device-events-syslog-sign-demo.sh` adds a signer whose certificate is OpenPGP (`P`) and a rebooted
  signer re-establishing with `N`.

**DTLS for SNMP (v0.11, 2026-10-09; RFC 6353 over UDP).** The last leftover. The transport model is the same: the
DTLS session's client certificate names the sender through the same table, and a session with no name is closed
(RFC 6353 §5.3.2). What differs is framing: a DTLS record carries exactly one message, pinned by
`device-events/dtls-record-*` (11, stateless, defined through the `tls-frames` split: one message, nothing pending,
no close). A record that is not one message is dropped and the session continues. The basis stays `snmpv3-tls`,
RFC 6353's one model; E§2's `tsm` claim gains `transport: "tls" | "dtls"`.
- **Choices considered** for a record that is not one message: close the session (as an unframeable TLS stream is
  closed) or drop the record. **Chosen: drop.** A stream that cannot be framed loses synchronization for good; a
  datagram does not, since the next record starts clean.
- **Host:** `dsip-msg --snmp-dtls-listen`, OpenSSL's DTLS server (rustls has no DTLS) with RFC 6347's cookie
  exchange, a session per peer address. A lost handshake flight is retransmitted by OpenSSL's DTLS timer, run from
  the session thread (`DTLSv1_handle_timeout`, reached through `SSL_ctrl` since the crate does not wrap it); a
  session silent for 300 s is shut down, and the peer's next datagram starts a new one. At most 64 handshakes are
  in flight at once (each unseen source address costs a thread until the cookie exchange and the certificate check
  are done), and a handshake has 10 s; past the cap, datagrams from new addresses are dropped until one ends.
- **Demo:** `device-events-snmp-tls-demo.sh` sends sw1's trap over net-snmp's `dtlsudp:` transport, and sw3's
  nameless session is closed.

**Closed:** every item of spec-gap 103 is now disposed.

## 104. T§2–T§5 / core §8.1–§8.2 — alias transparency: what DSIP adopts of KEYTRANS, and when

**Status: decided 2026-10-04 (user: "KEYTRANS-shaped, blinded"; "stage it") — written into
`v0.9/dsip-alias-transparency-profile-v0.9-draft.md`; stage 1 pinned by `impl/vectors/alias-transparency/`.**

**Gap.** §8.2 aliases (`alice@example.com → DID`) are the one place a provider can silently substitute someone's
identity. IETF KEYTRANS solves this, but it is a working-group draft whose lookup-proof format is changing:
- the editors' copy is not wire-compatible with -05;
- open issue #51 records an interoperability failure over `PrefixProof` contents.

**Choices made.**
1. **Shape:** KEYTRANS-shaped, with VRF-blinded labels, as a DSIP profile that tracks the draft. Rejected:
   - CT-style public log: it enumerates a provider's users;
   - adopting KEYTRANS verbatim: the draft is still moving.
2. **Staged.** Stage 1 is now: the profile choices and the building blocks, which are stable. Stage 2 follows -06:
   - lookup verification;
   - owner monitoring;
   - fork detection via `DistinguishedHead` in DSIP signalling;
   - credentials, in introductions.
3. **One suite, one mode:** `KT_128_SHA256_Ed25519` only, and `contactMonitoring` only.
4. **`validate_key = TRUE`.** KEYTRANS states no choice, and RFC 9381 §5.3 requires one.
5. **Canonical point decoding** (RFC 8032 §5.1.3) everywhere, and a one-byte encode-to-curve counter. Found by the
   second implementation's notes.
6. **Alias normalization (T§3)**, which §8.1 never defined:
   - split at the last `@`;
   - a printable-ASCII local part, case kept;
   - LDH domain labels, lowercased;
   - at most 255 bytes.

   Internationalized local parts are deferred, because Unicode normalization tables differ across implementations.
7. **Discovery:** a `DSIPAliasLog` service in the provider's `did:web` document, holding the TLS-encoded
   Configuration.
   - The Configuration's signing key must be one of that DID's verification methods.
   - The Configuration is pinned on first use; a change is a log migration.
8. **KT bytes are carried raw**, never re-wrapped in DSIP envelopes, so any KEYTRANS implementation can verify them.
9. **Configuration integers above 2^53−1 are refused**, so they survive JSON in every language.

**Evidence.**
- RFC 9381 Appendix B.3 Examples 16–18 are vectors.
- katie's commitment test vector is reproduced.
- The draft's own search-tree and ladder examples are vectors.
- Every computed hash and signature was confirmed with **katie**, the KEYTRANS editor's Go implementation (commit
  `e1640671`): indexes, commitments, prefix and log roots, the Configuration and tree heads.

**Findings for the KEYTRANS working group** (the user to send). The texts are in `impl/docs/upstream-reports.md`,
rechecked on 2026-10-05 against the editors' copy at `a214b15`:
- **Fixed upstream since:** items 1 (`leaf_public_key`), 2 (vector lengths) and 7's stray `UpdateRequest`.
- **Partly settled:** item 3 (the `nonInclusionParent` depth is now defined), sent as a question on #51.
- **Still open, sent as reports 7–9:** items 4 (empty root), 5 (`Kc`) and 6 (the VRF).

The original list:
1. **Mode-1 Configuration.** -05 §11.2 gives contactMonitoring a `leaf_public_key`. The editors' copy removed it
   (commit `b97f81d`, 2026-07-28), and katie follows the editors. Implementations of -05 and of the editors' copy
   compute different `TreeHeadTBS` bytes, so their signatures don't verify across them. DSIP follows the editors'
   copy.
2. **The -05 → editors' copy change to vector-length semantics** (element counts).
3. **`PrefixProof.elements` for `nonInclusionParent`** (#51), and the change to its depth.
4. **The empty prefix-tree root** is unspecified.
5. **`Kc`** is called a "hex-encoded string" but is used as raw bytes (katie agrees with raw bytes).
6. **The VRF `validate_key` choice** is unstated, as are canonical point decoding and the counter bound.
7. **Editorial:**
   - a stray `UpdateRequest request;` in -05 §15.1;
   - [KTA] -09 §7 cites the RMW as "[PROTO] §7.1"; in -05 it is §6.1.

**`tel:` labels (v0.12, 2026-10-09; for Number Attestation route 2).** T§3 gains the `tel:` alias: a global tel
URI (RFC 3966) with no parameters, visual separators removed, E.164 digits, lowercase scheme; the label is
`tel:+<digits>`. Pinned by `alias-transparency/alias-tel-*`. **Choices considered:** admit parameters (`;ext=`,
`;phone-context=`) and local numbers, or only global numbers. **Chosen: global numbers only**, matching the
profile's E.164 scope (spec-gap 110 item E); a local number has no identity without its context.

**Open (stage 2).**
- Lookups, monitoring and fork detection.
- Anti-enumeration at the query endpoint: identical answers for "no such alias" and "not permitted", plus rate
  limits.
- Credentials in introductions.

## 105. §8.5 / DHT Hints Profile §9 — reachability hints on Pkarr (the Mainline DHT)

**Status: decided 2026-10-04 (user: "yes to all 4"; "compact root-signed record") — written into the DHT Hints Profile
§9 and core §8.5; pinned by `impl/vectors/pkarr/` (40 vectors).**

**Gap.** v0.9 adds Pkarr as a second carrier for hints, putting them on a DHT far larger than DSIP's own overlay.
Pkarr does not fit DSIP hints directly:
- a BEP 44 item can be signed only by the key it is stored under, so a device cannot publish;
- values are capped at 1000 bytes, and a DSIP-JOSE hint with delegations does not fit;
- Pkarr has no signed expiry.

**Choices considered.**
- **(a) Compact `_dsip` TXT records signed by the identity key.** Chosen.
- **(b) A pointer to device-signed hints.** Deferred: it needs a new delegation conveyance (§7.4) and a freshness
  rule, because a withholding node can keep serving a pointer that still lists a revoked device.
- **(c) The whole JOSE hint in TXT.** Rejected: only an identity-signed, single-endpoint hint fits.

**What DSIP adds over Pkarr.** The pkarr crate accepts all of the following, which DSIP refuses or rejects:
- a timestamp in the future (DSIP allows at most 300 s ahead);
- a record outside the key's zone (DSIP ignores it);
- non-canonical z-base-32 (Pkarr accepts 16 encodings per key; DSIP requires the canonical one);
- any TXT content (DSIP requires exactly one `wss://` `uri=` and at least one `b=`).

DSIP also adds:
- a signed expiry of the timestamp plus the smallest TTL, each TTL at most 3600 s;
- §8.3 conflicts in place of "larger packet wins";
- owner names compared label by label without case (the crate's lookup is case-sensitive);
- `seq` at most 2^53−1, so it is exact as a JSON number.

**Evidence.**
- BEP 44's published test vectors are vectors.
- An independent Python codec produces packets byte-identical to the pkarr crate's.
- Every vector's payload was run through the crate (`SignedPacket::from_relay_payload`, v8.1.0). It agrees on every
  value and must-agree case, and every difference is one of DSIP's additions listed above.
- Probing the second implementation's notes pinned: label-by-label name matching, framing checked before content,
  the 2^53 bound, and non-hex payloads as `malformed`.

**Network (2026-10-05).**
- `dsip answer --publish-pkarr --pkarr-relay <url>` builds and signs the `_dsip` packet
  (`dsip_core::pkarr::build_payload`, with a round-trip unit test through the reader) and re-signs at 2/3 of the
  TTL. `dsip call --pkarr-relay <url>` asks every relay, reads each answer offline and takes the highest seq (§8.3).
- Relays only (Pkarr's HTTP `PUT/GET /<z32>`), since a relay writes to the Mainline DHT itself. Direct DHT access
  (the mainline crate) is not done.
- **Interoperability:** the real `pkarr-relay` (v8.1.0 source, `--testnet`: a 10-node Mainline DHT on localhost,
  nothing public) accepted 4 successive publishes, with its own signature and packet parsing. It served them back,
  the Python reader accepted the bytes, and a call was completed through it.
- **Demo** (`demos/pkarr-demo.sh`, in CI, against local stand-ins of the HTTP API): a hostile relay's forged newer
  packet is rejected (`signature`), the call reaches the real relay, the seq rises across re-publishes, and another
  application's record in the zone survives.
- **Decided (with the user, 2026-10-05): re-encode, never drop.** The publisher used to keep only TXT, A and AAAA.
  Now every IN record outside `_dsip` is carried:
  - names inside the rdata of the RFC 1035 types that RFC 3597 §4 lets compress are expanded;
  - every other type is copied as is, since RFC 3597 forbids compression in it, so SVCB and SRV are verbatim.

  It still ignores a previous packet that does not verify under its own key, so a hostile relay cannot push its
  seq. Pinned by `pkarr/carry-*` (12 vectors).
- **Decided (with the user, 2026-10-05): previous + 1, stated.** The timestamp is max(clock, previous + 1), and the
  profile names a clock stepped back as the one case signed ahead of the clock. A result above 2^53−1 (which readers
  reject) is not signed. Pinned by `pkarr/next-ts-*` (5 vectors).
- **The second implementation's questions,** settled in the README:
  - an excluded record's rdata is not examined;
  - which bytes of a name in rdata count as "in place";
  - the pointer rule inside rdata;
  - names keep their case;
  - the `_dsip` exclusion covers any type and exactly two labels, with class exactly IN;
  - only answer records are carried;
  - `dns` that is not hex is `malformed` (a vector), and the exhaustion case above.

**Mainline directly (2026-10-05).**
- `--mainline [--mainline-bootstrap host:port,…]` on `dsip answer`, `dsip call` and `dsip resolve` runs a Mainline
  node (the mainline crate, v8.0.1). It puts the same signed bytes as a BEP 44 mutable item (`seq` = ts, `v` = the
  DNS message, no salt), and gets every item a lookup returns.
- Relays and the DHT are sources of one candidate set. Every candidate is read offline by the DSIP reader, and the
  highest valid seq wins; the crate's own checks and "most recent" choice are not relied on. The put carries no
  CAS, since the seq order settles concurrent publishers.
- **Interoperability:** Pkarr's own client (v8.1.0 source, DHT only, `ResolvePolicy::NetworkOnly`) resolved the item
  DSIP put on a local testnet and parsed the `_dsip` TXT record intact.
- **Demo** (`demos/pkarr-mainline-demo.sh`, in CI): `dsip mainline-testnet` runs 10 nodes on 127.0.0.1. Bob puts to
  the DHT with no relay in his path, and Alice gets it from the DHT while a hostile relay's forgery is rejected. The
  seq rises over 3 puts, and a fresh node finds the newest packet after Bob left.

**Option (b), multi-device identities (v0.10, decided with the user 2026-10-06).**
- **Pointer:** the identity key signs `_dsip-devices` records (`dev=<did:key>`, TTL up to 604,800 s).
- **Device zone:** each device signs its own zone: the `_dsip` endpoint records (3,600 s cap) and one
  `_dsip-delegation` record holding the compact delegation. Readers resolve pointer → devices, in order, and verify
  each delegation as §7.4 does (§9.1).
- **Revocation is bounded, not immediate,** and the profile says so: by the delegation's expiry, the hourly hint, or
  the pointer's re-signing (7 days at most).
- **Vectors:** `pkarr/devices-*` (20) and `pkarr/carry-dsip-devices-and-delegation-replaced`, three-way.
- **The second implementation's twelve readings** were checked against Python and Rust. Ten matched and are now
  pinned in the README. Two were real divergences: a `null` payload (Rust) and an unsplittable delegation record
  (Python), now fixed and vectored.
- **Code:** `dsip_core::pkarr::{build_pointer_payload, build_device_payload, read_pointer, read_device}`; `dsip
  pkarr-pointer`; `dsip answer --publish-pkarr --pkarr-device`. Discovery falls back to the pointer when the identity
  zone has no `_dsip` hint.
- **Demo:** `demos/pkarr-multidevice-demo.sh` (in CI): one identity-signed pointer; the phone reached on R1; then, with
  the phone gone, the laptop on R2. Devices publish with their own keys only.

**HTTP access (v0.11, DHT Hints Profile §10; `dsip-node` stage 1, decided with the user 2026-10-06).**
- **Browsers** still join no DHT, but any `dsip-node` now serves them hints over HTTP, which they verify offline.
- **The routes:**
  - Pkarr's relay interface (`GET`/`PUT /<z32>`);
  - the overlay's `GET /dsip/v1/hints/<did>` and `POST /dsip/v1/hints`;
  - CORS on every answer.
- **A node serves every application's packets,** so a `PUT` passes only what every Pkarr packet must pass, then
  §8.3's `ts` rule (`check: "store"`, 16 vectors, three-way). `_dsip` content is judged by readers.
- **The second implementation's three open readings were pinned:**
  - a held packet is not re-verified;
  - "the same bytes" compares decoded bytes;
  - the path key is case-sensitive.
- **Demo:** `demos/dsip-node-demo.sh` (in CI). DSIP's unchanged clients publish through node A, and a call resolves
  through node C via the Mainline DHT. A browser (curl) reads the overlay hint from C, and forged and older packets
  are refused.

**Open.** None. Browsers stay off the DHT by design; HTTP access is their path.

## 106. M§8.4 "Fetching" — a device whose blob fetch finds nothing

**Status: fixed 2026-10-05 — M§8.4 text; vectors `messaging/blob-fetch-*` (7).** Found when #82 changed the
blob-replication demo.

**Gap.** M§8.4 says how a device orders a content's blob sources and verifies what it gets (rule 7). It says nothing
about a device for which **no** source served the blob, for example when the item arrives before its own mailbox has
replicated the blob and the origin is down. The reference device sent its "delivered" receipt, printed an error and
never fetched again, so a voice message could stay unplayable for good. That is the device-side twin of spec-gap 67.

**Choices considered.**
- **(a)** Retry like a mailbox's replication: only when some source had nothing to serve, with the same backoff and
  bound, across restarts; never when every source served other bytes.
- **(b)** Retry until success: a hostile or broken origin is refetched forever.
- **(c)** Hold back the "delivered" receipt until the media plays. That conflates delivery of the message with
  downloading its attachment, which M§10.2 does not do.

**Choice made.** (a). The receipt is unchanged: the message was delivered, and its media is fetched separately.

**PoC.**
- `dsip-msg` records each source's result, decides with `client::blob_fetch`, and keeps pending fetches persisted.
- It retries them from its ticker: 4 s, doubling, at most 60 s, for 5 attempts.
- It prints `AUDIO-PENDING`, then `RECV-AUDIO` on success.
- `demos/blob-replication-demo.sh` gains a stage where the device's only source has nothing to serve, then does.

## Already-flagged (schema README / plan §11)

- §15.3 codec example uses bare strings; §16.2 defines objects (schemas follow §16.2).
- `$id` base `https://dsip.org/schema/1.0/` is a placeholder pending §24.
- Prose ids like `01HZINVITEABC` are not valid ULIDs.
- §12.7 rule 6 reject preference order lists four tokens; the relay needs a rule
  for other tokens (PoC: first-seen).
- §26 step 8 says ICE candidates ride in `update` envelopes; §12.12/§16.3 say `info`.

## 107. §16.4 / Recording Profile C§1–C§7 (draft) — compliance recording under end-to-end encryption

**Gap.** §16.4's `policy.recording` says what a party accepts, but nothing says that a party **is** recording, who
records, or what a counterparty's client must do. Under end-to-end encryption, compliance recording can only happen
at an endpoint the organisation controls (research track C). Without a disclosure, it happens unannounced.

**Prior art (2026-10-05).**
- **SIPREC** (RFC 7866, RFC 7865): the recording client declares `a=record:on|off|paused`. A participant states
  `a=recordpref`, which the recorder may ignore, and refusing means leaving. The recorder is not a participant: the
  client forks media to it, at least as secure as the recorded session.
- **Wire legal hold** (MLS): a disclosed device on the subject's account, with an indicator in every conversation.
  Users who have not consented are kept out of conversations a legal-hold device is in (per team).

**Decided (with the user, 2026-10-05).**
- **Scope:** all three — disclosure, a recorder role, and a recorder leg for calls.
- **Consent:** render plus local acceptance. A callee does not answer, and a caller holds its media, until the user
  or a standing policy accepts. Declining is `reject` or `bye` with the new reason `policy.recording-declined`.
- **Recorder devices are receive-only:** members do not render their content.

**Choices made (Impl).**
- **The declaration** is a top-level `recording` member on `invite`, `answer` and `update`, signed with the
  envelope: `{state, recorder, purpose?}`. A mid-call change is an `update`, as SIPREC uses a re-INVITE or UPDATE.
- **Acceptance** is per session and per recorder. A resume with the same recorder needs none; a new recorder needs
  it again. A `paused` declaration holds nothing.
- **An unregistered state** reads as `on`, the safe reading.
- **The messaging recorder** is a device of the recorded identity carrying `dsip.record` (the Wire model), visible
  through its leaf's delegation (M§6.2). Acceptance is per conversation and per set of recorder devices.
- **The recorder leg** is an ordinary DSIP session to the declared recorder, carrying RFC 7865-shaped
  `recording_session` metadata and `sendonly` streams. The recording party checks the recorder's identity and
  capability first.

**Spec.**
- `v0.9/dsip-recording-profile-v0.9-draft.md`.
- Core: §15.4 adds `policy.recording-declined`; §16.4 separates the preference from the declaration; §24.2 adds
  `dsip.record` and the recording registries.
- Schemas: `recording` on invite/answer/update, and `recording_session` on invite, with samples.

**Vectors.**
- `recording/` (39): consent traces, recorded conversations, recorder-leg checks.
- `semantic/` (4): the reason token, and declarations with and without a recorder.

**The second implementation's questions, decided and pinned.**
- **Returning to an accepted recorder** while a new one is pending releases the hold. C§4's intent; the README had
  said "nothing more". Vector: return-to-accepted-recorder-releases-hold.
- **A caller's local `answer`** does nothing.
- **Any message type is processed for either role.**
- **The disclosure** holds only `state`, `recorder` and `purpose`.
- **Conversation acceptance** covers every recorder present: a new one asks again, one that leaves asks nothing.
  C§5's "set of recorder devices" wording was aligned with the README's subset test.
- **The recording-session check:**
  - at least one stream, each with an integer `media`;
  - a missing `direction` is not `sendonly`;
  - an unregistered state counts as declared;
  - the six refusal tokens are local results, and the leg is ended with `bye` and `policy.blocked`.

**On the wire (2026-10-05).**
- **New flags:** `dsip call/answer --recorded-by <recorder> [--record-purpose] [--record-later]`, and
  `--recording-accept ask|always|never`.
- **New commands:** `accept-recording`, `decline-recording`, `record on|pause|off`.
- The endpoint signs the declaration into every invite, answer and update.
- The console runs `dsip_recording::Consent`. It never auto-answers before acceptance, and holds the media leg
  (`hold_sending`) while acceptance is pending.
- A local decline may now carry a reason: `state/responder-declines-with-reason` (all three implementations).
- `demos/recording-consent-demo.sh` (in CI) runs four calls:
  - a caller holds all audio (0 frames) until acceptance;
  - a callee will not answer before acceptance, and its decline is `reject policy.recording-declined`;
  - a standing `never` policy declines at once;
  - recording begun mid-call by `update` and declined ends with `bye policy.recording-declined`.

**The recorder leg (2026-10-05).**
- `dsip recorder` is a recorder service. It answers only invites carrying `recording_session` (otherwise `reject
  policy.blocked`), records each stream to Ogg/Opus, and keeps the metadata.
- The recording party's console, with `--record-device <second device>`, forks the call from that device once media
  flows:
  - one `sendonly` recording session per voice;
  - the Opus is forwarded unchanged through taps on the call leg and a `Feed` source;
  - before any media, it runs `dsip_recording::recording_session` with the recorder's verified delegation
    (`peer_has_capability`).
- Supporting changes:
  - `identity init --capability` for extra delegated capabilities;
  - an invite patch for direction and metadata;
  - the answer selection maps an offered `sendonly` to `recvonly` and vice versa (§14.2 subset rule; it used to copy
    the direction).
- **Choices made (Impl), now in C§6:**
  - one recording session per stream (C§6 now says "one or more");
  - `paused` holds the legs' media rather than renegotiating them to `inactive` (C§6 now allows either).
- `demos/recorder-leg-demo.sh` (in CI; forge and webrtc-rs both pass):
  - a call yields two files, one per voice, plus metadata;
  - a counterparty who never accepted contributes 0 frames;
  - a "recorder" without `dsip.record` is refused before any media (`bye policy.blocked`).

**Recorder devices in messaging (2026-10-05).**
- A leaf's delegated capabilities are now part of `LeafIdentity` (`is_recorder`).
- `dsip-msg --recorder` delegates `dsip.record`. It sends no content or receipts, discloses nothing, and archives
  what it receives to `recorder-archive.jsonl`.
- Members run `dsip_recording::conversation` over the authenticated leaves:
  - they render a conversation becoming recorded, or no longer recorded;
  - they refuse to send content or receipts before `accept-recording` (`decline-recording` leaves);
  - they drop anything a recorder leaf sends.
- **Choice made (Impl, now in C§5):** a recorder of a member's own identity needs no acceptance from that member.
- **Choice made (Impl, now in C§5):** a recorder device joins conversations, never its identity's personal group.
  So it gets no archive key and records only what was sent while it was disclosed. Without this, the multi-device
  path would have handed it the whole history, including messages sent before anyone was told.
- `demos/recorder-device-demo.sh` (in CI) covers all of this, including a misbehaving recorder whose message both
  members drop.

**Acceptance across devices (v0.10, 2026-10-06).**
- Acceptance is now the person's, not one device's. The device on which the user accepts sends a
  `recording-acceptance` object (`{conversation, recorders, accepted_at}`) to the identity's personal group. Every
  device of the identity applies the union with its own acceptances (C§5, M§8.1 table).
- Vectors: `messaging/recording-acceptance-*` (3), three-way.
- **The second implementation's agent found a text contradiction.** M§10.5 called the private read watermark "the
  one object exempt" from M§8.1's `conversation` rule, yet the new object names the recorded conversation too. M§10.5
  now names both, and the vectors README states that `sender-mismatch` and `conversation-mismatch` apply to `content`,
  `receipt` and `activity` only, as all three implementations already did.
- `dsip-msg`: `accept-recording` shares the acceptance, and a sibling's acceptance is applied on receipt.
- The recorder-device demo now adds a laptop for Alice. Told of the recording, the laptop can't send until Alice
  accepts on her phone; the acceptance then reaches the laptop through her personal group, and it sends.
- Whether a party's `policy.recording: forbidden` should also be enforced by its relay. It is not: a relay never
  sees media and cannot know.

## 108. M§7.2 / Recording Profile C§5 — every device of an identity in a new conversation; a recorder never stands in

**Found (2026-10-05)** by testing whether conversations created after a recorder device exists pick it up. Neither
direction did:
- **Alice creates a conversation with Bob.** Bob's mailbox happened to hand out his **recorder's** KeyPackage. The
  conversation was Alice plus Bob's recorder; Bob's phone never joined.
- **Bob creates one.** Only his phone and Alice joined, so the conversation was not recorded at all.

**Cause: an implementation bug, not the spec.** M§5.5 has a fetch return one KeyPackage per device, and M§7.2 has the
creator add "its own other devices and the peer's devices in one commit". `dsip-msg` added only the first KeyPackage
it was given, and never its own other devices. A second ordinary device, such as a laptop, missed new conversations
the same way.

**Spec gap (recording-specific).** With every device added, a recorder joins every new conversation of its identity,
as it should. But if only the recorder had KeyPackages left, a conversation could hold the person's recorder without
the person.

**Decided (with the user).** C§5 now says:
- an adder adds a recorder device only together with at least one other device of that identity, unless that
  identity is the adder's own (the person is then present through the adding device);
- otherwise the identity is not added (`recorder-only`);
- the personal group never takes a recorder.

The rule is pinned by `recording/add-devices-*` (9 vectors, three-way parity). The second implementation's agent
found an ambiguity in the first wording (the adder's own identity), and the `self_identity` input settled it.

**Implemented.**
- `CommitOp::Add` carries every selected KeyPackage in one commit.
- `create` adds the peer's devices and the creator's own other devices.
- `add` and the successor re-add take every device of the peer.
- All of these go through `dsip_recording::add_devices`.

**Demo.** `demos/recorder-device-demo.sh` now creates a conversation from each side after the recorder exists:
- both include the recorder, and Alice is told each is recorded;
- 19 messaging demos pass with every-device adds.


## 109. DHT Hints Profile §10 — when a node holding a Pkarr packet looks for a newer one

**Found (2026-10-08, `dsip-node` stage 5, on the WAN).** §10 says a node serves "the Pkarr relay payload" for
`GET /<z32>`, and that serving an older packet is its only power. It does not say when a node holding a packet
should look on Mainline again. `dsip-node` never did. After Bob re-signed, Milan and Tokyo kept serving his first
packet, and once it expired Alice's call through Milan failed with `rejected (expired)`, while Mainline held the new
one. This was conformant, and useless.

**Choices considered.**
1. Leave it to implementations. The cost is honest nodes that look like withholding ones.
2. Re-read Mainline on every `GET`. Always current, but every lookup pays a DHT query: 2.8–3.3 s on the WAN, against
   0.25 s from what is held.
3. Serve a fresh held packet at once and re-read in the background, rate-limited; re-read before serving a packet
   past its TTL (its `ts` plus its shortest record TTL — a node can compute that for any application's packet).

**Implemented: 3** (`Impl:` on `pkarr_get`, `crates/dsip-node/src/lib.rs`). The background re-read runs at most once
a minute per key. Measured (`dht-findings.md`, "dsip-node on the WAN", finding 2): with a 120 s TTL, nodes followed
each re-sign 20–60 s behind and never served an expired packet.

**Proposed text (§10, under `/<z32>`), as first drafted:** "A node holding a packet SHOULD look for a newer one on Mainline before
serving it after its TTL has passed (its `ts` plus its shortest record TTL), and MAY look again while it is fresh. A
held packet is a cache, not a store of record." No vector change: freshness is node behaviour, outside `check:
"store"`.

**Decided (with the user, 2026-10-08): adopted in v0.11.** DHT Hints Profile §10 now says, under `/<z32>`, that a
held packet is a cache: a node SHOULD look for a newer packet on Mainline before serving one past its freshness
(`ts` plus its shortest record TTL), and MAY look while it is fresh without delaying the answer. Core A.8 notes it.
`dsip-node` already does both.

## 110. N§1–N§7 (draft) / G§11 / §19.1 — number-to-DID attestation

**Found (2026-10-08).** G4 recommendation 3 (`gateway-stir-findings.md` §5) and G§11 path (c) need a way for a DSIP
identity to be entitled to a phone number. The design study `impl/docs/number-attestation-design.md` proposed a
STIR-signed binding. It is now the draft Number Attestation Profile (`N§n`), and stage 1 (N§3, the binding and its
checks) is pinned by `impl/vectors/tn-binding/`. The design left five choices open. The user decided on 2026-10-08
to adopt it and start stage 1, with E.164 numbers only. Items B–E take the design's proposals; A was decided with
stage 4 and D with it (below).

**A. G§11 / SHAKEN: may a gateway attest `A` on a carrier's binding?**
- Choices:
  - (a) yes, with the binding standing in for the subscriber relationship;
  - (b) `B`;
  - (c) only under an RFC 9060 delegate certificate for the number.
- **Decided by the user (2026-10-09): (c).** A gateway signs `A` only under a STIR certificate that covers the
  number, normally an RFC 9060 delegate certificate, and signs nothing otherwise. Pinned by `tn-binding/assert-*`
  (stage 4).
  - Not (b): after a binding verified the number against the number authority's signature and the caller's proof of
    possession, `B` ("customer known, number not verified") states something false and discards the evidence.
  - Not (a): "A on a binding alone" has the gateway sign under a certificate that does not cover the number. A
    SHAKEN SP certificate holds only an SPC, so a verifier cannot check coverage, and this profile's own `passport`
    check refuses such an `A` unless the relying party's portability data lists the number. The profile encodes (c)
    structurally.
  - What (c) leaves open is practical, not a policy question: a subscriber crosses only through a gateway that
    already holds a delegate certificate for the number. The DSIP-shaped answer stays inside SHAKEN's machinery:
    a binding, with the subscriber's signed choice of gateway, as grounds for an RFC 9447 TNAuthList authority
    token, so the gateway obtains a short-lived RFC 9060 delegate certificate for the number by ACME (RFC 9448),
    the carrier still the issuer and revocation still its own. That is the stage 5 partner conversation, and the
    argument for it: a binding is a signed, expiring, revocable statement by the number authority with proof of
    possession, where today's letter of authorization is a document.

**B. N§3 / N§7: lifetime, certificate time, conflicts.**
- **Lifetime.** Choices: a 24 h, 7 d or 30 d cap. **Chosen: 7 d**, as `exp − iat` ≤ 604800, giving
  `lifetime-too-long`.
- **Clock skew.** `iat` may be up to 300 s ahead (the §12.9 tolerance), giving `not-yet-valid`. The design had no
  future rule.
- **Certificate time.** The design said "the certificate valid at `iat`". **Changed:** every certificate on the path
  is checked at the verification time, which is RFC 5280's practice. `iat` is the signer's own claim, so checking
  the certificate at `iat` proves nothing a signer could not choose.
- **Two verified bindings for one number.** The two-way rule decides first. When both DIDs claim the number, the
  newer `iat` wins, with the N§5 warning. Not vectored yet; it lands with stage 2.
- **Vectors:**
  - `tn-binding/lifetime-*`, `verified-lifetime-exactly-7-days`;
  - `not-yet-valid`, `verified-iat-at-tolerance`;
  - `cert-leaf-expired`, `cert-anchor-expired`.

**C. N§6: whether a number is discoverable by default.**
- Choices: opt-in, opt-out, or never published keyed by the number.
- **Chosen: opt-in.** Enumeration is a stated limitation, instrumented and not solved, like Sybil resistance
  (§3.2).
- Not vectored. It lands with stage 3, discovery.

**D. §19.1: the trust tier of a verified number.**
- Choices: Tier 1, Tier 3, Tier 4, or deployment policy.
- **Decided by the user (2026-10-09): Tier 3 by default**, domain-bound; a deployment may raise it for issuers its
  trust list vouches for more. Text in N§4 and §19.1.
  - Not Tier 4, although a binding is credential-shaped (a third party's signed statement under a trust list):
    §19.1 lets credential-backed identities bypass spam screening, and that is the one privilege a number must
    never buy. Robocalling is numbers rented in bulk from carriers who attest them honestly, and SHAKEN's
    attestation `A` has not stopped it. What a binding proves is control of a rented, transferable resource, which is
    what a domain proves.
  - Not Tier 1: the number authority and the port history are traceable in a way a self-issued key is not, and a
    self-issued tier would make the profile useless for first contact.
  - Not policy alone: every tier is policy at the privilege end already; refusing to name the evidence class gains
    nothing and leaves implementers to repeat the robocall mistake. The spec names the default; the trust list may
    raise it.
  - Consistent with G§2 (a gateway is Tier 3 toward DSIP callees). A binding never changes the identity's own basis
    line (stage 2), so the tier is a first-contact input and nothing else; the binding's larger value is continuity
    (N§5), which no tier captures.
  - Not vectored: nothing implements tiers; text only.

**E. N§1: short codes and toll-free numbers.**
- **Decided by the user: E.164 only for now.** `tn` matches `^\+[1-9][0-9]{1,14}$`.
- Short codes are not E.164 and are out of scope.
- Toll-free numbers written in E.164 pass the syntax checks. Their issuers (RespOrgs) and their STIR treatment
  are open.

**Decisions the vectors pin that the design did not discuss** (`Impl:` in `crates/dsip-number`):
- **Every TNAuthList on the path must cover the number,** not only the leaf's. A delegate certificate (RFC 9060)
  therefore cannot exceed its issuer's scope. Vectors: `delegate-beyond-issuer-range`,
  `tn-intermediate-list-does-not-cover`.
- **Recognized critical extensions.** Only basicConstraints, keyUsage and TNAuthList; any other critical extension
  is `untrusted-certificate`. SHAKEN's JWTClaimConstraints (RFC 8226 §8) is therefore refused when it is critical,
  until a later stage implements it.
- **An SPC entry covers a number** only through the relying party's SPC lookup (`spc_numbers`): the number
  portability data in SHAKEN.
- **Step 8 status** is a policy switch. `status-unavailable` covers both a missing URL and no answer; that token is
  new against the design.

**F. N§3.2 / README step 2: certificate parsing.** The impl-ts implementation, written from the text alone, probed
it with 41 temporary vectors and found 16 places where the three implementations disagreed. Each was decided and is
pinned with a hand-authored vector.
- **PEM.** Marker lines are whole lines, and lines end in LF or CRLF. A block left open fails the text. Only SP, HT,
  CR and LF are removed from a body. Non-zero unused bits are accepted. Vectors: `cert-pem-*`.
- **Every block parses, even after an anchor.** That means:
  - the tbs `signature` field equals `signatureAlgorithm` (RFC 5280 §4.1.1.2);
  - no extension appears twice (§4.2);
  - there is no pathLen without cA (§4.2.1.9);
  - basicConstraints and keyUsage decode, and any TNAuthList is well-formed.

  Vectors: `cert-duplicate-*`, `cert-pathlen-without-ca`, `cert-tbs-algorithm-differs`,
  `cert-unparseable-after-anchor`.
- **Trust anchors.** An entry that is not padded base64 of a certificate is ignored. Every qualifying issuing
  anchor is tried, in list order. Vectors: `anchor-*`.
- **Status.** A required check fails closed on an answer that is neither `good` nor `revoked` (`status-unknown-answer`).
- **`attested_by`.** A value whose bytes are not UTF-8 is passed over, never shown lossily
  (`attested-by-invalid-utf8-passed-over`).
- **Left unpinned, stated in the README.** Other DER and RFC 5280 encoding faults inside a CA-signed certificate:
  - a BOOLEAN `01`;
  - an encoded DEFAULT;
  - a non-minimal BIT STRING;
  - an empty `extensions` SEQUENCE;
  - GeneralizedTime before 2050;
  - an odd serial number;
  - a PrintableString outside its character set.

  The implementations differ here: `cryptography` and impl-ts are strict, and `x509-parser` is lenient. A CA signed
  those bytes, so leniency never admits an unsigned claim. Pinning them would mean writing a full strict-DER
  validator into every implementation. Vectors and fuzz avoid them. **Proposed text (N§3.2):** "Certificates are DER
  as RFC 5280 requires; a verifier SHOULD refuse one that is not."

**G. Stage 2 (N§4, N§5): the claim and the identity-change warning.** Pinned by `tn-binding/claim-*`,
`tn-binding/contact-*` and `trust/basis-tel-binding-*`. Exact rendered lines are the suite's.
- **A latent `trust` divergence, found and fixed.** Two `tel` claims, the first with no `verifier` (a binding claim)
  and the second a gateway's, were rendered differently:
  - Rust took the first `tel` claim and fell back to the identity's own basis;
  - Python took the first claim with a `verifier`;
  - impl-ts would have printed "undefined".

  **Decided:** the basis comes from the first `tel` claim whose `verifier` is a string, and `tel-caller` needs one
  too.
- **A claim with both a string `verifier` and a `binding`** is a gateway claim. The `claim` check ignores it.
- **A failed binding claim** is shown as `<number> (unverified)` (§18.2), and only when `number` is E.164.
- **The N§5 warning** is said only when no stored contact listing the number has the attested DID. It names the first
  contact that lists it, and dates the binding by its `iat` (UTC).
- **Left open** (client-local data; impl-ts's choices stand, no parity exposure on well-formed input):
  - dates outside the years 0000–9999;
  - malformed address-book entries;
  - an `attested_by` that is neither a string nor `null`.

**H. Stage 3 (N§6 route 1, N§7): discovery.** Pinned by `tn-binding/store-*` and `select-*`.
- **What a node checks.** A node resolves no DIDs, so before it stores a binding it checks steps 1–5 and that the
  path's number is the binding's (`tn-mismatch`). Steps 6–8 are the reader's.
- **The held set.**
  - At most 4 live bindings per number, one per DID.
  - For the same DID, a newer `iat` replaces the held binding. The same text is `same`; anything else is `older`.
  - When the set is full, the smallest `iat` is evicted (on a tie, the greatest text), and only by a newer
    binding.

  **Choices considered:**
  - (a) one binding per number, the newest winning. This lets a misissued binding displace the right one at the
    node.
  - (b) unbounded. Storage is then open to any holder of valid bindings.
  - (c) a small set, which leaves the conflict to the reader, who resolves DIDs. **Chosen: (c).**
- **Reader selection.** Every binding is verified fully, against its own DID. The greatest `iat` wins, and on a
  tie the smallest binding text. `others` lists the other DIDs that verified.
- **No replication between nodes** in this draft. Publishers PUT to several nodes, as with Pkarr relays.
  Overlay replication of bindings is open.
- **Enumeration (item C)** is unchanged. Publishing is opt-in (`dsip tn-publish`), and a node's HTTP rate limit
  applies.

**J. Route 2, the serving half (N§6; v0.12, 2026-10-09).** The number's authority serves its bindings at
`https://<authority>/.well-known/dsip/tn/<tn>`, `200 {"bindings": [...]}` or `404`. A client asks the authorities it
is configured with, pools their answers with route 1's, verifies and chooses as before, and keeps `served_by`: the
authorities whose answer held the chosen binding. Pinned by `tn-binding/authority-*`; `dsip call --tn-authority`;
the discovery demo's simulated carrier (`demos/tn_authority.py`).
- **What is staged:** the log entry (T§6, after KEYTRANS -06). The auditable half of route 2 is Alias Transparency
  stage 2's lookup verification applied to the label `tel:` + `tn`; T§3 now defines that label.
- **Choices considered** for how a client finds the authority: a lookup from number to carrier (number portability
  data, not available to a client), the binding's own `x5u` host (circular: the binding is what is sought), or a
  configured list. **Chosen: a configured list.** The relying party already configures its trust list and SPC data.
- **Pooling, not precedence.** N§6's "order of preference" names the routes; a client that has both a node's and an
  authority's answer pools them and lets N§7 choose, since both are verified the same way.

**I. Stage 4 (N§4.1, N§6.1, G§5, G§7): the gateway.** Pinned by `tn-binding/assert-*`, `passport-*` and `route-*`;
the wire demo is `demos/number-gateway-demo.sh` (two gateways over SIP between a DSIP caller and a DSIP callee).
- **The daemon carries media** (closing the deferrals, 2026-10-09): a forge-webrtc peer connection per call on the
  DSIP leg, SDP in `transports[].sdp`, candidates in signed `info` (§12.12), bridged to the trunk's G.711 RTP once
  both sides are up (§14.1). The demo's calls carry tones and both ends count what they received through two
  gateways. forge creates its event stream when the SDP exchange starts, so the pump that collects candidates and
  inbound Opus is attached after the offer or answer, never before.
- **From the review of the daemon (2026-10-09):** the engine holds one pending SDP, so the gateway's offer or answer
  is given to it right before the event that consumes it (`place_call`, `accept`), never at invite time; a
  retransmitted INVITE (same Call-ID and CSeq) gets its `100` again and nothing else; a re-INVITE (hold, a
  session-timer refresh) is refused `488` with `Reason: DSIP;text="media.unsupported"` and the dialog stands, since
  no mid-call offer crosses in this round; ended calls leave the table; a DSIP `destination` must carry its `+`
  (a local number is declined, never dialled under a guessed country code); the DSIP caller's DTMF `info` reaches
  the controller (G§9).
- **Outbound (`assert`).** The first attested `tel` claim gives the `From`. The gateway signs a SHAKEN PASSporT only
  under its own certificate: chained at `now`, every TNAuthList on the path covering the number, the key the
  leaf's. **Choices considered** for a caller with an attested number the gateway cannot sign for:
  - (a) refuse the call;
  - (b) present the number unsigned and cross downgraded (G§11 path b);
  - (c) sign `B` ("customer known").

  **Chosen: (b).** (c) is what item A rules out: `A` under a covering certificate, or nothing. A caller with no
  attested claim gets the gateway's own `From`: a number nobody proved is never presented.
- **The level is `A`** under an RFC 9060 delegate certificate (item A, decided: path c).
- **The signature is not pinned**, only the signing input (header and claims as decoded objects): ECDSA signatures
  differ between implementations, and RFC 6979 nonces are not something a spec may require of a gateway. Each
  implementation's own round trip (`assert` then `passport`) is tested in its unit tests and in the demo.
- **Inbound (`passport`), RFC 8224 §6.2 made exact.** The order: absent, malformed parameters, unsupported
  `alg`/`ppt` (ignored, §6.2.3), malformed token, `orig` against the `From` (discarded whole, G§5), then with the
  level kept: `dest`, freshness (60 s, §6.2.1), `x5u` against `info`, the path, the signature, coverage.
  - **Coverage is checked for `A` only.** `B` and `C` attest no authority over the number (RFC 8588 §3); a SHAKEN SP
    certificate holds only an SPC, so checking coverage would refuse every honest `B`. For `A`, an SPC entry covers
    through the relying party's `spc_numbers`, as for bindings.
  - **Canonical numbers** (RFC 8224 §8.3): the `+` and the visual separators `-`, `.`, `(`, `)`, SP removed; 1 to 15
    digits remain or nothing matches.
  - **An unsupported `ppt` is `none`,** not a refusal: the gateway renders "no attestation", as for an absent header.
  - **No status step**: a PASSporT has no status URL, and OCSP for STI certificates is out of scope.
- **Routing (`route`).** The operator's table first, then route 1, then `identity.unknown` (404, cause 1).
  **Choices considered:** a verified binding overriding the table (the binding is cryptographic evidence) or the
  table first (the operator's statement about its own trunk). **Chosen: the table first.** An operator that wants
  bindings to win configures no table.
- **From impl-ts, written from the text alone** (second implementation, this stage): a parameter value is everything
  after the first `=`; a trailing `;` is `malformed`; values compare exactly (`alg=es256` is unsupported); an empty
  `info` URI reads and fails `x5u-mismatch`; a SEC1 `EC PRIVATE KEY` PEM is `no-certificate` (the Python reference
  would have read it: fixed). Each is a vector now.

## 111. G§3.1 / invite schema — how a DSIP caller names the PSTN number a gateway should reach

**Found (2026-10-09, Number Attestation stage 4).** G§3.1 has the gateway dial `sip:+1555…@trunk` on a DSIP invite
whose `to` is the gateway's DID, and the invite schema is closed, so nothing in the message says which number. The
round-one daemon took the number from configuration; the stage 4 demo needs the caller to name it.

- Choices:
  - (a) an optional invite member `destination`, a tel URI (`tel:` + E.164), meaningful when `to` is a gateway and
    ignored by any other callee;
  - (b) a `to` that is a gateway-minted DID per number (a DID document per dialled number: absurd at scale);
  - (c) out of band (configuration, as in round one).
- **Chosen: (a)**, as a draft member of the Number Attestation Profile (N§4.1, N§9), in the core invite schema with
  the same precedent as `recording_session` (Recording Profile draft). The core registry (§24) should list it when
  the profile leaves draft. A client asked for `tel:+…` looks the number up first (N§6) and treats only a number no
  binding resolves as a PSTN number; `dsip call --to tel:+… --gateway <did>` does exactly that.
- Pinned by `payload/invite-destination-tel` and `payload/invite-destination-not-tel`.
- **Decided (2026-10-09, closing the deferrals):**
  - `destination` is a `tel:` E.164 URI only in this draft, as the profile's scope is (item E of spec-gap 110). A
    `sip:` target is a different feature, a SIP trunk selector, and would need its own trust story; it is not
    admitted by the schema until asked for.
  - A DSIP invite to a gateway with no `destination`, or one the gateway cannot dial (`bad-destination` in the
    `assert` check), is declined `identity.unknown`: nothing was named that the gateway could reach. No token of
    its own: §15's `identity.unknown` already means "no such party", and the Gateway Profile maps it to 404 on the
    other side. Stated in the README under `assert` rule 2.

## 112. §15 / error schema vs G§7 — `error.detail` is a string, and `gateway.downgraded` carries `{losses}`

**Found (2026-10-09, by the stage 4 wire demo).** G§7 makes `gateway.downgraded` an informational `error` whose
`detail` names each lost guarantee, and the conformance suite (`gateway/downgrade-error-*`) and the clients pin
that detail as the object `{"losses": [...]}`. The core error schema typed `detail` as a string (free text, 13C.3.2),
so a relay refused the first `gateway.downgraded` ever sent on the wire as `schema-invalid`. The error had been
vector-pinned but never sent until a daemon hosted both legs.

- Choices:
  - (a) `detail` is a string or an object a profile defines;
  - (b) G§7's detail becomes a string of tokens, and the vectors and clients change.
- **Chosen: (a)**: `detail` is `anyOf` a string (≤ 1024 characters) and an object (≤ 16 members). The core prose
  should say that a profile may define an object-valued `detail` for a reason token it registers, and §24 should
  list `gateway.downgraded`'s. Pinned by `payload/error-detail-object` and `payload/error-detail-number`.

## 113. §7.4 / §13.2 — how a `did:key` identity hands its relay a revocation

**Found (2026-10-10, by the client's stage 3).** §7.4 (v0.8) says a `did:key` subject's revocations "reach verifiers
only by distribution — to the identity's own services, or presented alongside", and that a service handed one for a
device it has bound "SHOULD end that binding at once". The Messaging Profile defines the carriage to a mailbox
(`mailbox-config.revoked_delegations`, acknowledged). ws/1.0 (§13.2) defines none to a relay: `delegation-revocation`
is a registered type with a schema, but a relay routes by `to`, which the record does not carry, and its signer (a key
of the identity, never the bound device) fails the "signer is the bound device" rule every routed frame meets.

- Choices:
  - (a) the record itself is sent as a frame on a bound connection; the relay recognises the type, requires the signer
    to be the subject, holds the record for every later verification and ends the named device's binding; no
    acknowledgement (an `error` only when it is refused);
  - (b) a relay configuration message like the mailbox's, carrying revocations in an array and acknowledged;
  - (c) the record presented "alongside": a `revocations` array in the protected header of any `hello`, so every relay
    an identity binds to learns it at the next hello of any of its other devices, with no new message flow.
- **Chosen: (a)** in the PoC relay (`dsip-relay`, `State::revoke`), accepted from any bound device: a validly signed
  record can only remove authority, so its source does not matter (§7.4). The client (`impl/web`) sends it and holds it.
  (c) suits identities bound to several relays and adds no flow; the core should pick one and say whether a relay
  acknowledges. Pinned by the client's headless test (`web/test/devices.mjs`: the revoked device is dropped and its next
  hello refused `delegation-revoked`, after a relay-side hold too); no vector yet, because the relay tracker has no
  revocation event, which is the next gap once the carriage is decided.
- **Text:** in v0.12 (§7.4 and §13.2), 2026-10-11.

## 114. §13.2 / B§ — how ICE servers, TURN credentials and hints nodes reach a client

**Found (2026-10-11, by the client's stage 5).** A browser client needs three things no message carries: the ICE
servers for its calls (B§: the binding assumes ICE, and a call across two NATs needs TURN), credentials for a TURN
server (short-lived, so they cannot be static configuration), and the nodes of the hints tier it looks up and
publishes on (DHT Hints Profile §10: "pointing a client at a node is configuration"). The client plan (§12) listed
the first two as an expected gap: whether a relay may advertise ICE servers in its `hello` capabilities.

- Choices:
  - (a) the relay's `hello` capabilities carry `ice_servers` (with credentials minted per hello) and `hints_nodes`;
  - (b) the origin that serves the client carries them beside it: a `config.json` of operator defaults and a `/turn`
    that mints TURN REST API credentials (username `<expiry>:<name>`, password `HMAC-SHA1(secret, username)`, the
    convention coturn implements), both outside the protocol;
  - (c) manual configuration only.
- **Chosen: (b), with (c) as the override** in `dsip-relay` (`--client-config`, `--turn-uri --turn-secret-file`) and
  `impl/web` (Settings → Network shows what is in effect and where it came from; `none` overrides an operator
  default). `hello` is untouched: capabilities describe the relay's own protocol behaviour (§13.2), and a relay is not
  the only origin a client can be served from. (a) would tie credentials to the binding lifetime and give every relay
  an opinion about media, which the core keeps out of signaling. The core could say in §13.2 that a relay MUST NOT be
  needed for ICE configuration, and the binding could cite the TURN REST convention as the way short-lived credentials
  are expected to reach a client. Pinned by `web/test/deploy.mjs` (served defaults in effect, minted credentials verify
  under the secret, a call through the relay another operator's hint names); no vector, because nothing is a message.
- **Text:** in v0.12 (§13.2, WebRTC Media Binding §4, DHT Hints Profile §10), 2026-10-11.

## 115. M§4.1 / M§4.2 — how an identity with no document comes to be served by a mailbox

**Found (2026-10-11, by the client's stage 6).** M§4.1 says a mailbox is a service identity and M§4.2 how an
identity advertises the mailbox that serves it (a document entry, or for `did:key` a `DSIPMailbox` endpoint in its
reachability hint). Nothing says how a mailbox comes to serve an identity: the reference mailbox served one
configured owner, which a `did:key` identity made in a browser can never be ahead of time. The relay has the same
question answered in §13.6 (open, or private to listed identities; spec-gap 100).

- Choices:
  - (a) static configuration only (`--owner`, repeatable);
  - (b) enrolment at first use: an identity whose device binds with a verified `hello` under a delegation carrying
    `dsip.messaging` (M§4.3) is served from its first owner operation (`sync`, `key-packages`, `mailbox-config`),
    bounded by an operator cap; a binding alone enrols nothing (another identity's device binds to fetch
    KeyPackages or deposit a welcome);
  - (c) an operator-issued token presented in the first `mailbox-config`.
- **Chosen: (a) and (b) together** in `dsip-mailbox` (`--owner` repeatable, `--serve-any <n>`). (b) is the relay's
  open mode for mailboxes: the identity is what the delegation proves, the cap is the abuse bound, and what the
  mailbox holds for it is bounded by its quota (spec-gap 99). (c) is deployment and can be added without touching
  the profile. An enrolled identity is served exactly as a configured owner (its own machine, store and quota). The
  profile could say in M§4.1 that a mailbox MAY serve identities that enrol by binding, that enrolment is an owner
  operation and never a binding alone, and that the identity's hint, not its enrolment, says which mailbox it uses
  (see 116). Pinned by `web/test/messaging.mjs` (two browsers enrol at two mailboxes); no vector, because the
  decision is the host's policy, not a message rule.
- **Text:** in v0.12 (M§4.1), 2026-10-11.

## 116. M§4.2 / M§6.5 — which mailbox a hub delivers to for a member that enrolled here but advertises another

**Found (2026-10-11, by the client's stage 6).** A hub fans out to each member's mailbox, selected per M§4.2. The
reference hub short-cut this for identities it served itself (in-process delivery). With enrolment by binding
(115), an identity can be served by the mailbox it first bound to and advertise, in its hint, the one it moved to:
the hub delivered to itself, its own mailbox refused `mailbox.unknown-group`, and the member never received the
welcome. M§4.2 says hints never override a document and a client never moves an established conversation's mailbox
on a hint alone; it does not say what a hub does when its own view (an enrolment) and the member's hint disagree.

- Choices:
  - (a) the hub delivers to every mailbox it believes serves the member (its own and the hinted one);
  - (b) the hub delivers to the mailbox the member advertises — document, else the newest verified hint (§8.3) —
    and to itself only when that resolution names it; the hint is looked up again after a bounded reuse time and at
    once when its own mailbox does not hold the group for the member;
  - (c) enrolment is withdrawn when a newer hint names another mailbox.
- **Chosen: (b)** in `dsip-mailbox` (every fan-out is routed through the resolution, `HINT_REUSE_S` = 60 s, a local
  `mailbox.unknown-group` drops the cached hint). (a) duplicates traffic and stores for a mailbox the member no
  longer syncs; (c) makes a hint change registration state, which §8.1 rule 6 forbids. The profile could add to
  M§6.5 rule 5 that the member's mailbox is resolved per M§4.2 at each delivery attempt, never taken from where the
  member once bound. Pinned by `web/test/messaging.mjs` (Bob binds at mailbox A first, moves to B, and the welcome
  reaches B).
- **Text:** in v0.12 (M§6.5 rule 5), 2026-10-11.

## 117. §10.2 / §19.4 / M§14.2 — `from` on a grant: the identity, or the device acting for it

**Found (2026-10-11, by the client's stage 6).** The core engine (`dsip-endpoint`, the CLI and the browser) sets
`from` to the device DID on every message and the receiver learns the identity from the delegation in the header
(§13.2: a device acts for the identity it is bound as). The messaging console sets `from` to the identity and signs
under the device with the delegation inline. Both verify under §10.2 and §7.4. A mailbox checking a presented grant
(M§14.2: "a live grant from the owner whose `to` is that identity") compared `from` with the owner identity and
refused every grant the core engine had issued — the grantee held a valid grant and could not fetch KeyPackages.

- Choices:
  - (a) `from` MUST be the identity on `introduction` and `grant` (the device signs, the delegation binds);
  - (b) `from` MAY be the device; a verifier takes the granter as the identity the header delegation binds the
    signer to, as it does for `hello`'s `on_behalf_of` and for every session message;
  - (c) grants carry an explicit `granter` field.
- **Chosen: (b)** in `dsip_messaging::verify::grant_credential` (the payload's `from` is replaced by the bound
  identity when it names the signing device). (a) would make the core engine's existing grants invalid and split the
  `from` rule by type; (c) adds a field for what the delegation already proves. §10.2 could state the rule once:
  `from` names the device or the identity, and a receiver that needs the identity takes it from the delegation
  binding, whatever the type. Pinned by the `verify` unit test in `dsip-messaging` and by `web/test/messaging.mjs`
  (a grant issued by the browser's calling engine admits the KeyPackage fetch); a `messaging/` vector for the grant
  check with a device `from` is the next step.
- **Text:** in v0.12 (§10.2), 2026-10-11.

## 118. M§14.2 / M§6.5 — a hub-forwarded welcome re-sent after an outage fails the `origin` freshness bound

**Found (2026-10-11, on the WAN testbed by the client's stage 6).** M§14.2 has the member mailbox verify a
hub-forwarded `welcome` by its `origin` — the adder's signed `handshake` deposit — with `issued_at` within 300 s of
the hub deposit's `issued_at` (spec-gap 46). The hub re-signs the `welcome` deposit at every retry (M§6.5 rule 5,
spec-gap 66: a fresh envelope, since the receiver's replay window and the profile's 60 s lifetime refuse an old
one). When the first delivery fails for longer than 300 s — here a TLS trust problem between two mailboxes for five
minutes — every later retry carries an `origin` too old for the bound and is refused `policy.blocked`, forever:
the member never joins, and the hub keeps retrying. The welcome-retry and hub-outage demos pass because their
outages are shorter than the bound.

- Choices:
  - (a) the hub stops retrying a welcome after 300 s and surfaces the failure to the adder, who re-adds (a new
    commit, a new welcome): the conversation's creation depends on every member mailbox answering within five
    minutes;
  - (b) the bound compares `origin.issued_at` with the welcome's own `seq`-time as the hub recorded it, carried in
    the deposit: a new field that only the hub attests, which the member mailbox cannot verify;
  - (c) the bound is one of age, not skew: `origin.issued_at` MUST NOT be later than the hub deposit's `issued_at`
    plus 300 s (no origin from the future), and MUST be within the pending-group retention
    (`pending_group_ttl`, RECOMMENDED 604,800 s) before it — a welcome is held for that long anyway (M§6.6), so
    an `origin` of the same age proves the same thing: that this adder, under a delegation live when it signed,
    committed the add the welcome belongs to. The replay guarantee the 300 s skew gave (a stale welcome cannot be
    re-presented much later) is already given by the group's registration: a second welcome for a registered
    group is a duplicate (spec-gap 66).
- **Chosen: (c)** (2026-10-11, after PR #137): the M§14.2 text now in the draft; the three runners agree on the
  new vectors `mailbox-welcome-hub-forwarded-origin-{after-outage-accepted, older-than-retention-refused,
  at-retention-bound, at-future-bound, from-the-future-refused}` beside the kept `at-skew-bound` (300 s before:
  accepted); `origin-stale-refused` (301 s before) is gone, since that is exactly the delivery the bound broke.
  Found by `tools/wan/browser-message.mjs`; recorded in `impl/docs/dht-findings.md`.

## 119. M§6.5 rule 5 / M§6.6 — a hub's fan-out queue for a member that has gone has no bound

**Found (2026-10-11, on the WAN testbed by the client's stage 6).** M§6.5 rule 5 has the hub retry an
unacknowledged fan-out before sending later ones, and spec-gap 59 has it re-send every unacknowledged head after a
restart with backoff. Nothing bounds how long. A member whose device is gone for good and whose hint has expired
(`did:key`, no document) is retried once a minute forever: the hub keeps its queue, its welcome and its payloads,
and logs a failed resolution each time. Mailboxes have `mls_retention_s` and `pending_group_ttl` (M§4.4, M§6.6);
the hub has nothing comparable.

- Choices:
  - (a) no bound: a queue lives as long as the group (today);
  - (b) a queue whose head has been unacknowledged for `mls_retention_s` (RECOMMENDED 2,592,000 s, 30 days) is
    dropped, welcome and payloads included; a member that returns later re-joins by external commit from the
    group's GroupInfo (M§6.8), which is what the same bound already means at its mailbox;
  - (c) the hub removes the member from the group (a commit of its own): the hub is an ordering authority, never a
    member, and must not change membership (M§6.10, M§15.3).
- **Recommended: (b)**. (a) is a resource leak an operator sees in the log; (c) crosses the line the profile draws
  for hubs.
- **Implemented (2026-10-12), (b).** Vectors first: `hub-queue-dropped-at-retention`,
  `hub-queue-clock-restarts-on-acknowledgement`, `hub-welcome-dropped-at-retention-member-rejoins` (the `hub-trace`
  row of `impl/vectors/README.md` states the rule, `mls_retention_s` in the context, `dropped {identity, pending,
  welcomes}` emitted). The clock is per member identity: it runs while anything, items or welcome, is queued for it,
  and restarts at every acknowledgement of a head, so a slow mailbox that keeps acknowledging is never dropped. A
  dropped identity stays in the roster and loses its welcome hold; later items are queued for it afresh under the same
  bound. The three machines agree, and `fuzz.py`'s hub traces now advance time; the probes found that `impl-ts`
  judged ephemeral expiry against the starting clock, now the vector `hub-ephemeral-expiry-judged-at-the-hubs-clock`.
  `dsip-mailbox --mls-retention` sets the bound (2,592,000 s by default), and the service advances every hub's clock on
  its retry tick; `demos/hub-retention-demo.sh` shows it on the wire. One case the text should say: an identity whose
  welcome was dropped never joined, so it has no GroupInfo to re-join from and must be added again.
- **Text:** in v0.13 (M§6.5 "How long a queue is kept", M-B), 2026-10-13, with the dropped-welcome case.

## 120. M§6.8 / M§12.3 — when a device decides no sibling will add it

**Found (2026-10-12, by the browser client's round 2C).** M§6.8 lets a device join by external commit "a new device
with no surviving sibling online", and M§12.3 has a sibling add a new device. Neither says how the new device tells
the two apart: it cannot see whether a sibling is online, and a sibling that is online adds it within seconds, while
one that is not may never. M§7.5 settles the same question for successor groups in a sentence ("when a hub counts as
permanently unreachable is the member's decision (this profile sets no timer)"); M§6.8 has no counterpart. Nothing
on the wire depends on the answer: an external join of a device whose sibling then also adds it is two valid
commits, the later of which loses its conflict and is not re-proposed because it is no longer needed (spec-gap 58).

- Choices:
  - (a) say it is the device's decision, as M§7.5 does, with no timer;
  - (b) set a wait (say 30 s after the first sync) before a device that knows of siblings joins on its own;
  - (c) require the user to ask for it.
- **Recommended: (a)**, one sentence in M§6.8. The browser client waits 30 s after binding when it knows of a
  sibling and then joins every group its mailbox holds a GroupInfo for, personal group first (an `Impl:` note in
  `impl/web/app.js`); a device that knows of no sibling creates the personal group at once (M§7.1), as before.
- **Text:** in v0.13 (M§6.8), 2026-10-13.

## 121. C§6 / M§8 / §20.7 — an organisation's call records have no endpoint-side path, and a recording leg cannot carry metadata alone

**Found (2026-10-12, asked how an enterprise collects call detail records for compliance).** DSIP has no central
switch. The records an organisation can collect today come from infrastructure it runs: its relay sees every
session message of the devices bound to it (§10.4, §20.7), its gateway sees PSTN legs, its mailboxes see deposits.
The draft core Appendix D (then `impl/docs/v0.13-cdr-appendix-draft.md`, now in the v0.13 core) describes that. Two things it cannot cover:

- **Calls the organisation's relay never sees.** A device MAY hold connections to several relays (§13.2), a
  roaming device may bind elsewhere, and nothing in the protocol pins a delegated device to its organisation's
  relay. Those calls leave no record anywhere the organisation runs.
- **A disclosed record at the organisation's recorder without media.** The Recording Profile's recorder leg (C§6)
  carries RFC 7865-shaped metadata, but only beside media: "At least one stream is required", and an `invite`
  requires at least one media descriptor (`invite.schema.json`, `media` `minItems: 1`). A party that must log every
  call but record none has no profile path to its recorder.

Choices:

- **(a)** Records at infrastructure only (Appendix D); no change. Coverage depends on deployment policy pinning
  devices to the organisation's relay, which the protocol cannot enforce.
- **(b)** A metadata-only recording session: C§6 allows `streams: []`, and the invite schema admits an empty `media`
  for an invite carrying `recording_session`. Live: the recorder must be online at every call's start, each call
  costs a second session, and `media` loses a core invariant for one profile's sake.
- **(c)** A `call-record` object (M§8.1), sent by the recording party's device after every session it took part in,
  to a direct conversation with the organisation's recorder identity (C§1: a service identity whose devices carry
  `dsip.record`). Store-and-forward through the mailboxes, so a recorder that is down loses nothing; encrypted end to
  end; authenticated by the device's MLS leaf; covering calls on any relay. Shape, mirroring `call-event` (M§13.3) and
  RFC 7865's participants:

  ```json
  {"object": "call-record", "session": "01J…", "direction": "outbound", "peer": "did:web:carol.example",
   "device": "did:key:z6Mk…", "relay": "did:web:relay.acme.example",
   "invited_at": 1790000000, "answered_at": 1790000004, "ended_at": 1790000310,
   "outcome": "answered", "reason": "user.hangup", "ended_by": "remote", "media": ["audio"],
   "recording": {"state": "off"}, "evidence": ["<sha-256 of each signed envelope, hex>"]}
  ```

  `outcome` is `answered`, `missed`, `declined`, `rejected`, `cancelled` or `failed`; `reason` is the token that
  ended it (§15); `evidence` lets a record be checked against the signed envelopes the relay or the peer kept
  (Appendix D.4). The recorder's client verifies the object like any content and renders nothing to anyone.

Disclosure, for (b) and (c): the C§3 declaration covers the sender's **recording**, and the record holds what the
sender's own relay already sees (who, when, how it ended). The recommendation is that metadata records need no
per-call declaration, as SIP CDRs do not, and that the organisation discloses them as a standing policy (its
privacy notice); content recording keeps C§3–C§6 unchanged. A profile that wants a per-call disclosure adds a
`purpose: compliance-metadata` declaration instead.

- **Recommended: (c)**, with (a) as the baseline Appendix D describes. Like all endpoint-side compliance in the
  Recording Profile, it trusts clients the organisation controls (C intro): a modified client can omit records, which
  is why the infrastructure records stay the cross-check. (b) is the smaller text change but the worse protocol: it
  needs the recorder online at call time and weakens a core schema invariant. Not implemented; a `call-record` vector
  set (object shape, the recorder-conversation rule, `evidence` matching) comes first if adopted.
- **Text and implementation:** in v0.13, 2026-10-13, (c) with (a) as the baseline. Core Appendix D (informative) from
  the draft; Recording Profile C§9 (appended after C§8 so nothing is renumbered) defines the record-keeper, one
  record per leg, the outcome order and `evidence`; M§8.1 lists the object; `call-record.schema.json` in the messaging
  set. Vectors first: 16 `messaging/call-record-*` (`check: "object"` with `context.leaf_device`: `sender-mismatch` →
  `recorder-conversation-only` → `call-record-invalid` → kept, never rendered), 17 `recording/call-record-outcome-*`
  and 7 `recording/call-record-evidence-*` (SHA-256 of the frame's bytes as kept; a re-serialised frame does not
  match). The Python harness, `dsip-messaging`/`dsip-recording` and `impl-ts` agree (2,000 vectors); `fuzz.py` gains
  `call-record` and `call-record-outcome`. The browser client sends records (spec-gap 123).

## 122. M§4.1 / M§6.6 — what a device does when its identity moves to another mailbox

**Found (2026-10-12, by the browser client's round 2D).** M§4.1 says "which mailbox an identity uses is what it
advertises (M§4.2), never where it enrolled", so an identity may move: its operator closes, or its old mailbox is
gone for good, which is the case M§7.5 exists for. Nothing says what its devices do on arrival:

- **Registrations.** Hubs resolve a member's mailbox at each fan-out (M§6.5 rule 5, spec-gap 116), so they find the
  new one. But the new mailbox has none of the identity's groups registered, so it refuses their fan-out (M§6.6), and
  it cannot serve a successor's `key-package-fetch` or admit its `welcome` without a grant, since both rest on the
  predecessor being registered for the target (M§7.5, spec-gap 61).
- **Cursors.** A sync cursor is the old mailbox's (M§5.4); the new one does not know it.
- **Answers in flight.** A deposit sent through the old mailbox and not yet answered gets no answer.

Choices:

- **(a)** On its first binding at the new mailbox, a device registers every group it is in with one `mailbox-config`
  (`state: joined`, each group's `hub` and `hub_uri`), syncs from the start (as after `mailbox.cursor-invalid`), and
  re-deposits what it had pending (M§9.3: same bytes, so a duplicate is harmless);
- **(b)** a hand-off between the two mailboxes (an export of registrations and stored items): needs the old one alive,
  which is exactly when it matters least;
- **(c)** treat the move as a new device: re-join every group by external commit (M§6.8) from the new mailbox's
  GroupInfo, which it does not have yet.
- **Recommended: (a)**, a paragraph in M§4.1 or M§6.6. The browser client implements the registration and the fresh
  sync (an `Impl:` note in `dsip-wasm`'s messaging engine), and re-deposits everything pending under fresh
  envelopes: application items from the outbox, a GroupInfo as a new export, a commit as the same MLS bytes, an
  archive record to the new mailbox; a pending `mailbox-config` at the old one is superseded by the registration.
  Pending deposits are kept across a restart too, so a reload does the same (`impl/web/test/messaging-pending.mjs`
  loses the personal group's GroupInfo, then reloads one identity and moves the other). Its outbox for the dead hub's groups then runs M§9.4 as usual, and the
  successor's creator fetches the moved identity's KeyPackages from the new mailbox on the strength of that
  registration (`impl/web/test/messaging-successor.mjs`).
- **Text:** in v0.13 (M§4.1 "Moving to another mailbox", M§5.7 `joined` with a `hub` registers), 2026-10-13.

## 123. C§9 / C§5 — a party cannot open the conversation to its record-keeper

**Found (2026-10-13, building the browser client's call records).** C§9 makes the record-keeper "a service identity
whose devices carry `dsip.record`" and has "the party's devices keep a direct conversation with it (M§7.2)". But C§5
says a device adds a recorder only together with at least one of that identity's other devices, unless that identity
is the adder's own: "If only recorder devices are available, the identity is not added (`recorder-only`)", pinned by
`recording/add-devices-recorder-only`. Every device of a record-keeper is a recorder, so the party's attempt to open
the conversation is always refused, and C§9 does not say who else opens it.

Choices:

- **(a)** The record-keeper opens it: its device creates the direct conversation at its own mailbox and adds every
  device of the party, which C§5 allows (the targets are not recorders). It asks for the party's grant (M§14.2) like
  any first contact. The party's client sends records only to the conversation with the record-keeper its
  organisation names, and holds them until that conversation exists. No rule changes.
- **(b)** An exception in C§5's add rule for the identity the party's organisation names as record-keeper; the party
  opens the conversation. This changes a pinned rule: `add-devices` takes a new input, so new vectors and changes in
  all three implementations.
- **(c)** The record-keeper's devices do not carry `dsip.record`. The conversation is then not recorded in C§5's
  sense, and the party's client stops naming who keeps the records.
- **Decided (the user, 2026-10-13): (a).** Text in v0.13 C§9 ("Who opens the conversation") and A.10. It also says
  that a `call-record` is not content, so a party sends it without the acceptance C§5 asks before content. Two
  vectors pin both directions: `recording/add-devices-party-cannot-add-record-keeper` (refused, `recorder-only`) and
  `recording/add-devices-record-keeper-opens` (the keeper's recorder device adds every device of the party).
- **Implementation (browser client).** The browser sends a record after each leg to the record-keeper named in
  Settings, holding records while no conversation exists. A browser identity can be a record-keeper: its device is
  re-delegated with `dsip.record`, never makes a personal group (C§5), and lists the records it receives. A
  conversation with a recorder of another identity is shown as recorded and takes no content or receipt until the
  user accepts its recorders; the acceptance is sent to the personal group (C§5). Test:
  `impl/web/test/call-records.mjs`.

## 124. T§6 / §8.1 / §19.4 — alias transparency stage 2 without KEYTRANS -06: the DSIP side

**Found (2026-10-13, KEYTRANS -06 still unpublished).** T§6 staged five things for after -06. Four of them are
DSIP's own, and none needs KEYTRANS's proof bytes: how the provider's endpoint keeps aliases from being enumerated,
how an owner authenticates to monitor, how tree heads travel between peers, and what a lookup result counts as. The
draft named them but did not say how. The user chose to do this half now (2026-10-13).

Choices, and what the user decided:

- **Tree-head carriage:** (a) a claim `{"type": "alias-log-head", provider, tree_head, root}` in `identity.claims` of
  `invite` and `introduction`, as N§4's number claims ride; (b) a new optional top-level field, a core schema change;
  (c) an `info` frame, which only works inside a session. **Decided: (a).**
- **Monitor authentication:** (a) an `alias-monitor` message as `Authorization: DSIP` beside the raw KEYTRANS
  request, as `blob-put` (M§5.6); (b) a DSIP envelope whose payload carries the request, which re-wraps KEYTRANS
  bytes, against T§2. **Decided: (a).** Any identity that is or was the alias's value may monitor, so an owner whose
  alias was rebound can still see it.
- **Anti-enumeration:** (a) one `not-found` (404, empty body) for an absent alias, a hidden one and a non-owner's
  monitor request, never a proof of absence, after a rate limit that counts every query; (b) a proof of absence to
  permitted callers, which makes the provider's "permitted" part of the profile. **Decided: (a).**
- **What a lookup counts as:** T§6 already decided the rule (a pending version is not authority, `[KTA]` §7.1). It is
  written as `audited` / `unaudited` (`fork`, `unverifiable`, `pending`) / `not-found`, in that order.

**Text:** v0.14 T§7–T§10, T§6 trimmed to what still waits for -06, A.11. **Schema:** `alias-monitor` in the core set.
**Vectors:** 58 `alias-transparency/` vectors, with `check: "alias-query"`, `"alias-monitor"`, `"alias-head"` and
`"alias-lookup-result"`, plus 5 `payload/alias-monitor-*`, all hand-authored; 2,065 in all. The Python harness,
`dsip-kt` and impl-ts agree. `fuzz.py` gains `alias-query`, `alias-monitor`, `alias-head` (signed heads, then field and
byte mutations) and `alias-lookup`: 6,000 random probes, 0 divergences. A head's `tree_size` above 2^53−1 is
`malformed`, as `configuration-accept` treats durations, so every implementation can return it as a JSON number.

## 125. M§7.3 — "any identity MAY leave (commit removing all its own leaves)" is impossible in MLS

**Found (2026-10-13, adding a way to decline a recorder by leaving, C§5).** M§7.3 says an identity leaves by a
commit removing all its own leaves. RFC 9420 forbids a commit that removes its committer (§12.4), so no device can
leave that way. Nothing else in the profile says how to leave. The browser client had no leave at all; a local
"forget the group" would leave the device's leaf in the group, with every member still encrypting to it.

Choices:

- **(a)** The leaver deposits MLS Remove proposals for all its identity's leaves, and any other member's device
  that receives them commits them; first commit wins at the hub (M§6.5). The leaver re-proposes at each new epoch
  until it is removed.
- **(b)** The leaver sends an application object asking to be removed, and other members commit an ordinary removal.
  Simpler to pin, but the request is content: it can be lost or ignored, and it is not MLS's own mechanism.
- **(c)** Leave it out of 1.0; fix the text only.
- **Decided (the user, 2026-10-13): (a).** Text in v0.14 M§7.3 "Leaving", A.11, M-B. The members' decision is pinned
  by `check: "leave-proposals"` (messaging vectors): `not-a-leave`, `not-own-leaves`, `wait` (only some leaves
  proposed so far), `left` (a device of the leaving identity), `commit`. The hub needed no change of rule: it
  already sequences standalone proposals and orders removals of a whole identity. The mailbox, though, handed every
  handshake to its commit observer, which refused a proposal as an invalid commit; it now stores the proposal in its
  view of the group, so the commit that references it validates.
- **Implementation:** `dsip-messaging` `leave_proposals`, the Python harness and impl-ts agree (14 vectors; fuzz
  target `leave-proposals`). `dsip-mls`'s hub view stores a standalone proposal (`observe_commit` →
  `{proposal: true}`), and `tests/e2e.rs` `leave_on_real_mls` runs the whole path on OpenMLS: two proposals, the hub's
  view across a reload, wait then commit, a sibling's `left`, a whole-identity removal at the hub. The browser
  Messenger has `leave()`, re-proposes at each new epoch, and commits others' leaves; "Leave" and "Decline and leave"
  in the client; `impl/web/test/call-records.mjs` step 10 (Bob declines Kim's recorder by leaving).

## 126. M§7.3 — members "MUST enforce all of M§7.3 themselves", and no member did

**Found (2026-10-13, scoping group conversations in the browser).** M§7.3 makes the hub's roster check defense in
depth: "Members MUST enforce all of M§7.3 themselves." Only the hub enforced it (`dsip-messaging` `hub.rs`, the
`hub-add-*` / `hub-remove-*` vectors). The console (`dsip-msg`) and the browser merged any commit the hub ordered,
so a faulty or hostile hub could have a member add a device to another identity, or cut one of its devices out,
and every member would follow. The text also leaves two things to infer: what exactly a member checks (the hub's
rule is not written as a member check), and what a member does with an ordered commit that fails it.

Choices:

- **What is checked.** (a) The hub's rule, as one check the hub and every member make: an add of a device of
  another member identity is refused; another identity's leaves are removed all together, or each because its
  delegation no longer verifies (M§6.2); the committer's own identity is unconstrained. (b) Also M§14.2
  authorization of each added identity at the member: a member cannot see the grant the adder presented at the
  hub's mailbox, so it is not checkable there.
- **On failure.** (a) The commit is not merged and is surfaced, as an external join failing M§6.8 (spec-gap 62 (4)).
  The member then cannot follow the group past that epoch: a hub that orders a commit its members refuse has forked
  the group, and the members' later recovery is a successor (M§7.5). (b) Merge and warn: the rule would not be
  enforced.
- **Draft choice: (a) and (a).** Pinned by `check: "roster-change"` (messaging vectors, 16): `roster-adds-other-devices`
  before `roster-removes-part-of-identity`, the committer's identity empty when its leaf no longer authenticates.
  The hub now calls the same check, so the rule has one definition. A leaver's proposals committed by another
  member remove a whole identity and pass.
- **Implementation:** `dsip-messaging` `check_roster_change`, the Python harness and impl-ts agree (fuzz target
  `roster-change`). `dsip-mls` `roster_change` describes a staged commit for the check; the console and the browser
  Messenger run it on every commit before merging and drop one that fails (`commit refused: <code>`). Real MLS
  (`dsip-mls` `tests/e2e.rs` `roster_rules_enforced_by_members_on_real_mls`): removing one of Bob's two devices and
  adding a device of Bob's are refused at Alice, removing all of Bob is accepted.

**Fix, transcribed into v0.15 (Appendix A.12).** In M§7.3, after "Members MUST enforce all of M§7.3 themselves": "A member checks each
commit before merging it: no add of a device of another member identity than the committer's, and for each other
identity, the commit removes all of its leaves or only leaves whose delegation no longer verifies. A commit that
fails is not merged (as M§6.8)."

## 127. M§8.5 / M§7.3 — a removed device is never told the group is over, so adding it back fails

**Found (2026-10-13, group conversations in the browser: Alice removes Carol, then adds her back).** M§8.5 and the
pinned resume rule (spec-gap 44) make a welcome for a group the device has joined a duplicate: a redelivered welcome
must not be processed twice. Nothing says what removal does to that. A device whose identity a commit removed kept
the group as "joined" and kept its seq-gap tracking there, so a member adding it back (M§7.3: any member identity
MAY add another) got nowhere: the new welcome was dropped as a duplicate, and once that was fixed, MLS refused it
because the device still stored the old group under the same group id, and then the device held every later item
behind the seq gap of the items sent while it was out.

Choices:

- **(a)** Removal ends the join: the group is no longer joined, so a later welcome for it is a join from its own seq
  (spec-gap 83); the seq positions stay, so items already processed stay duplicates; the device deletes the group's
  MLS state and its gap tracking. **Chosen.**
- **(b)** A re-add must use a successor group (M§7.5) with a new group id. Works with no change, but turns an ordinary
  re-add into the outage machinery and loses the conversation's group id.
- **(c)** Forget the group's positions as well. A redelivery of the old items would then be processed again; MLS can no
  longer decrypt them, so they fail rather than duplicate.

**Draft choice: (a).** Pinned by a new `resume-trace` step `{removed: {group}}` (4 vectors: re-add is a join,
positions kept, survives a restart, other groups untouched); the Python harness, Rust and impl-ts agree; the
`resume` fuzz target draws `removed` steps. The browser Messenger and the console call it when a commit removes their
identity, and drop the group's MLS state and gap tracking with it. Real MLS: `dsip-mls` `tests/e2e.rs`
`readd_after_removal_on_real_mls` (Carol removed, her group state deleted, a new welcome into the same group id joined,
the adder named by the welcome's GroupInfo signer, a message after read). Browser: `impl/web/test/messaging-group.mjs`.

**Also found here (implementation, no spec change):** the mailbox daemon checked a welcome against the first grant in
the deposit's `grants` that verified, not the one from the welcome's recipient; with two identities added in one
commit, the second was refused `policy.first-contact-required`. It now picks the grant whose `from` is the recipient
(M§14.2).

**Fix, transcribed into v0.15 (Appendix A.12).** In M§8.5, after the duplicate rule: "A device whose identity a commit removes from a group
is no longer joined to it: a later welcome for the group is processed as a join. Seq positions are kept."

## 128. M§7.4 — a group cannot move back to a hub it left

**Found (2026-10-14, moving a hub from the browser: Bob hosts Alice's conversation at his mailbox, then Alice moves it
back to hers).** M§7.4 has the old hub refuse "every later deposit for the group with `mailbox.unknown-group`", and
says a hub hosts a group only if `dsip_conversation.hub.did` names it. It never says what happens when the group
names the old hub again. The hub at A still held its state for the group, marked moved, so the committer's handover
`group-info` was refused `mailbox.unknown-group`. Nobody could deposit anywhere: hub B had ordered the move back and
refused the group, and hub A refused it as gone. Moving a conversation to your own mailbox and back is an ordinary
thing for a person to do.

Choices:

- **(a)** The committer's handover `group-info` brings the group back. The GroupInfo names this hub, and its depositor
  is in the GroupInfo's roster. The hub takes the GroupInfo's epoch and roster and numbers on from `handover_seq` + 1.
  It keeps the queues it still holds for the group, which drain as before. A `handover_seq` below the hub's next seq
  would give a seq twice (M§12.2: `(group, seq)` is unique), so it is refused `policy.blocked`. **Chosen.**
- **(b)** Forget the group entirely once it moves away, so that a return is a first bootstrap. This loses the queues
  still draining, and with them the old hub's last items for a slow mailbox (spec-gap 71). It also lets a stale
  `handover_seq` restart the numbering below seqs the hub already gave.
- **(c)** Never: a group that left a hub cannot return, and a move back needs a successor group (M§7.5). This turns an
  ordinary action into the outage machinery and loses the group id.

**Draft choice: (a).** In `hub-trace`, a `group-info` deposit carrying `handover_seq` and `view {epoch, roster}`
(the GroupInfo as the daemon reads it) returns a moved group. Three vectors pin it:

- `hub-move-back-returns-the-group`: the old queues drain first, then the new seqs.
- `hub-move-back-renumbering-refused`: a `handover_seq` below `next_seq` is refused `policy.blocked`, and a group-info
  with no `handover_seq` is still `mailbox.unknown-group`.
- `hub-move-back-by-a-non-member-refused`.

The Python harness, Rust and impl-ts agree, and the `hub` fuzz target starts a third of its traces moved and draws
returns. The mailbox daemon gives the machine the view only when the GroupInfo names it. Browser:
`impl/web/test/messaging-hub-move.mjs`.

**Fix, transcribed into v0.15 (Appendix A.12).** In M§7.4, after "The old hub": "A group may come back to a hub it left. The committer's
`group-info` with `handover_seq`, whose GroupInfo names that hub, returns it: the hub takes the GroupInfo's epoch and
roster, keeps the queues it still holds, and numbers on from `handover_seq` + 1. It refuses a `handover_seq` below a
seq it has already given."

## 129. M§7.4 — a member can reach the new hub before the GroupInfo that sets it up

**Found (2026-10-14, CI on the browser hub-move test, Chromium; one run in two).** M§7.4 bootstraps the new hub from
the committer's `group-info` with `handover_seq`, which the committer sends once the old hub has accepted the move.
Every other member processes the moving commit when the old hub fans it out, and deposits to the new hub from then on.
Nothing orders those two. A member's deposit can reach the new hub first. The new hub does not host the group yet, so
it answers `mailbox.unknown-group`. M§7.4 has a member sync on that refusal and treat it as final unless the sync shows
the group moved. Here it did not move again, so the member gave up: Bob's message, re-sent to the new hub after he had
missed the move, was dropped. A re-proposed commit is lost the same way. The window is a second wide when the old hub
is on the same machine as the new one. Over a WAN, or with a committer that is slow to send its GroupInfo, it is
wider.

Choices:

- **(a)** A member waits for the new hub. From processing the move (or, for the committer, its `accepted`) until the
  new hub accepts a deposit, that hub's `mailbox.unknown-group` means "not set up yet". The member re-sends the same
  deposit with the §13.2 backoff (1 s, doubling, 60 s ceiling; the same bytes, M§9.3) for at most `arrival_wait` from
  the move: 300 s, as the mailbox's `handover_wait`. At or past the bound the refusal is handled as M§7.4 already
  says. A committer that never sets the hub up leaves the group to M§7.5. **Chosen.**
- **(b)** The new hub answers a different reason for a group it does not host yet. It cannot tell such a group from
  one that never existed, so the reason would carry no information.
- **(c)** The committer sets the new hub up before committing. The GroupInfo needs `handover_seq`, which exists only
  once the old hub has ordered the commit.

**Draft choice: (a).** A new vector-pinned machine, `move-arrival-trace` (7 vectors), with events `moved {hub}`,
`answer {hub, reason?}` and `advance`:

- `move-arrival-new-hub-retried-until-it-hosts`: the backoff, `hosted` on an accepted, and a move back (spec-gap 128).
- `move-arrival-wait-expires`: the bound, and `expired` emitted once.
- `move-arrival-backoff-ceiling-and-default-wait`: the 60 s ceiling and the 300 s default.
- `move-arrival-old-hub-is-not-an-arrival`, `move-arrival-other-answers-keep-waiting`,
  `move-arrival-another-move-restarts`, `move-arrival-no-move-no-wait`.

An answer is judged against the hub the deposit was addressed to, not the group's current hub: the old hub's refusal
can arrive after the move was processed. The Python harness, Rust and impl-ts agree, and the `move-arrival` fuzz
target draws moves, answers from three hubs, and time across the bound. `CommitRetry` is unchanged: a deposit the new
hub is waited for never reaches it. The browser Messenger re-sends on its tick (the item's bytes under a fresh
envelope; a commit's same MLS bytes), and the console (`dsip-msg`) waits in `hub_deposit`. Browser:
`impl/web/test/messaging-hub-move.mjs` step 6 holds the mover's GroupInfo, so the other member always arrives first.

**Fix, transcribed into v0.15 (Appendix A.12).** In M§7.4, after "Members then deposit to the new hub, which initializes its state from the
latest `group-info`": "A member can reach the new hub before that `group-info`. Until the new hub accepts one of its
deposits, a member treats the new hub's `mailbox.unknown-group` as not yet set up: it re-sends the same deposit with
the §13.2 backoff, for at most 300 s (RECOMMENDED) from processing the move. Past that, the refusal is handled as
below."

## 130. M§4.1 / M§5.7 / M§15.5 — an enrolled identity can never leave a mailbox, and a full mailbox says nothing

**Found (2026-10-15, while reviewing the browser welcome screen, #168).** Spec-gap 115 let a mailbox serve identities
that enrol by binding, "within a bound the operator sets". Nothing ends an enrolment. An identity cannot say it is
done with a mailbox: M§4.1 "Moving to another mailbox" changes what the identity advertises, and nothing passes to
the old mailbox. The mailbox has no rule for when to stop serving it. So each place in the bound is used once and held
for good, with whatever the mailbox stores for the identity: retained items, KeyPackages, blobs, group registrations,
grants. A browser identity made and thrown away, or one that moved, keeps its place. The testbed's mailboxes (L1, L2,
`--serve-any 32`) had used 11 of their 32 places each on 2026-10-15, almost all of them by test identities.

Once the bound is reached, the next identity's owner operations (`sync`, `key-packages`, `mailbox-config`) are not
refused. The reference mailbox hands them to its drop box, the §19.4 anti-enumeration sink. The device gets an empty
`items` or an `accepted` for something that is never kept. Then its group creation fails, and nothing says why.
M§15.5 already lets a mailbox say `transport.unknown-recipient` for an identity it does not serve. An owner operation
from the identity's own device is not a stranger probing, so there is nothing to hide from it.

Choices:

- **(a) The owner releases its enrolment.** A new `mailbox-config` field, `release: true`, sent by a device of the
  identity. The mailbox answers `accepted`, then deletes everything it holds for the identity (items, KeyPackages,
  blobs, registrations, grants, held introductions), closes the identity's bindings, and frees the place. A configured
  owner (operator-listed) cannot be released this way: the operator listed it, and `release` is refused
  `mailbox.not-enrolled`. A device sends `release` only once the identity advertises another mailbox, or no longer
  uses one. The hubs of its groups then find the new mailbox, or none, at their next delivery (M§6.5 rule 5). A
  release is final: binding again later enrols afresh, with nothing kept.
- **(b) Idle enrolments expire.** An enrolled identity with no *registered device* (M§4.4: no verified `hello` from
  any of its devices within `mls_retention_s`, RECOMMENDED 30 days) MAY be released by the mailbox, with the same
  effects as (a). The bound is the one M§4.4 already uses: past it, every device of the identity has to rejoin its
  groups by external commit (M§6.8) anyway, so the mailbox drops nothing a device could still use. Configured owners
  never expire.
- **(c) A full mailbox refuses, with a reason.** An owner operation from an identity the mailbox does not serve, and
  cannot enrol because the bound is reached, is refused `mailbox.not-served` (new token, `error`). Before the bound is
  reached, enrolment is unchanged (spec-gap 115). M§15.5 gains a line: an owner operation is answered truthfully,
  because only a device delegated by the identity can send one (M§4.3).
- **(d) Leave it to deployment.** The operator raises the bound or clears the state by hand. This is what happens
  today, and it does not scale past a test bed: the operator cannot tell a dead enrolment from a quiet one.

**Draft choice: (a), (b) and (c) together.** (a) is the polite path, (b) collects what nobody releases (a cleared
browser profile can never send (a)), and (c) makes the bound visible instead of silent. (c) uses its own token rather
than `mailbox.quota-exceeded`: no quota is involved, and retrying later only helps once places free up through (a) or
(b).

**Open points for the decision:**

1. Should (b) be MAY (operator policy) or SHOULD? MAY keeps a paid mailbox free to hold a quiet customer.
2. Should a release also send `left` for every registered group (M§5.7) so hubs stop fanning out at once? Or is M§6.5
   rule 5 at the hub's next delivery enough? The draft relies on rule 5 and sends nothing extra.
3. Should a device about to release first check that its identity's hint or document no longer names this mailbox?
   Releasing while still advertised turns every later delivery into `transport.unknown-recipient`. The draft says
   SHOULD.

**Vectors first (when decided).** The release and the expiry are mailbox state transitions, so they are pinned before
any code: `mailbox-config-release-valid` / `-configured-owner-refused` (schema and semantic), and mailbox-machine
traces for: release deletes and frees the place, release of a configured owner refused, expiry after `mls_retention_s`
without a registered device, a `hello` inside the bound keeps the enrolment, an owner operation at a full bound
refused `mailbox.not-served`, and a release freeing a place for the next identity. The bound itself and the enrolment
stay host policy (spec-gap 115). The vectors pin only what a device can observe, plus the deletion.

**Decided (2026-10-15, user: "go with your choices on all three"): (a), (b) and (c), with the three open points as
drafted** — expiry is a MAY; a release sends nothing extra to hubs; a device SHOULD release only once its identity no
longer advertises the mailbox.

**Pinned.** A new vector-pinned machine, `enrolment-trace` (11 vectors), with events `owner_op`, `release`, `hello` and
`advance`: the bound and `mailbox.not-served` at it, enrolment closed, release freeing a place, release of a configured
identity refused `mailbox.not-enrolled`, release of an identity not served refused, idle expiry strictly past
`mls_retention_s`, a `hello` keeping an enrolment alive, an owner operation not counting as a `hello` (found by
impl-ts: the text did not say), expiry being the operator's choice, configured identities never expiring, and the
default retention. Plus `mailbox-config-release-valid` / `-not-boolean-refused` and the two `reason-mailbox-not-*`
semantic vectors. Python, Rust (`dsip_messaging::enrolment`) and impl-ts (written from the spec and the README row
only) agree on all 2,124; the `enrolment` fuzz target drew 5,000 traces with no divergence. `dsip-mailbox` drives the
machine (`--release-idle`; a blob-uploader index so a release deletes the blobs only that identity had), `dsip-msg`
gains `release`, and `demos/mailbox-enrolment-demo.sh` (CI) checks it on the wire. The browser surfaces
`mailbox.not-served`.

**Proposed text, as transcribed** (M§4.1 gained a fuller paragraph, "When an enrolment ends"). M§4.1, after "Whom a mailbox serves": "An enrolled identity's device MAY release the
enrolment with `mailbox-config` `release: true` (M§5.7); the mailbox deletes everything it holds for the identity
and stops serving it. A mailbox MAY release an enrolled identity that has had no registered device (M§4.4) for
`mls_retention_s`. A configured identity is released only by its operator. An owner operation from an identity the
mailbox neither serves nor can enrol is refused `mailbox.not-served`." M§5.7 gains `release`. The M§16 registry
gains `mailbox.not-served` and `mailbox.not-enrolled`. M§15.5 gains the owner-operation line of (c).

**Fix, transcribed into v0.16 (Appendix A.13).** M§4.1 "When an enrolment ends", M§5.7 `release`, M§15.5, M§16.

## 131. §12.7 / §13.3 — a relay is never told when it may forget an attempt, or how long a recipient stays *known*

**Found (2026-10-16, while adding the relay's status page, #176).** The page counts what the relay holds, and two of
those counts only ever grow. The reference relay kept every attempt it forked (legs, outcome, the invite) and every
device and identity that had ever bound, for the life of the process. Live, that is memory proportional to every call
and every browser profile the relay has seen.

The spec half-answers both questions:

- **Attempts.** §12.7 says what the attempt record is for (pre-answer `progress`/`answer`/`reject`, per-leg `cancel`,
  the outcome) and §13.3 (spec-gap 82) says what happens to a session the relay holds no attempt for: it is routed by
  `to`, "as after a restart", and "a relay therefore loses no call signaling by restarting". Nothing says when a relay
  that did not restart may let an attempt go, or that it may at all. A relay that drops one early changes what
  happens to a late `answer`: it is delivered by `to` instead of forwarded, and stale `progress` is no longer screened.
- **Known recipients.** §13.3 (v0.7, from spec-gap 17) defines *known* as "a device has completed a verified `hello` for
  it at that relay within the relay's retention window". It does not say whether the window runs from the `hello` or
  from the end of the binding. Taken literally, a device bound for longer than `offline_retention_s` is unknown the
  moment it disconnects, and the next envelope for it is refused instead of held. The reference relay sidestepped it:
  "ever bound" (the spec-gap 17 PoC choice, never revisited after the v0.7 disposition).

Choices for attempts:

- **(a) Forget once the invite's `expires_at` is more than the replay window (300 s, §10.3) past.** Tempting, because
  an endpoint does not answer an expired invite (§12.9). But a queued call (§12.10) is answered long after its invite
  expired: the reference endpoint signs invites for 30 s and waits up to 1,800 s on a `queued` progress. Rejected.
- **(a′) Forget once more than the T-Queue hard cap (1,800 s, "a core constant", §12.10) passes with nothing for the
  attempt**: no fork, no leg added, no attempt-scoped message from a leg or the initiator. Every pre-answer wait in the
  core (T-Establish, T-Ring ≤ 300 s, T-Queue ≤ 1,800 s) ends within that of the last `progress`, so the record is gone
  only when nothing the record exists for can still come.
- **(b) Forget at the outcome.** Drops the record that screens stale `progress` and forwards a late second `answer`
  (spec-gap 86) while those are still likely.
- **(c) Leave it to the implementation.** Every relay has to make one of these up anyway, and conformance vectors cannot
  pin it.

Choices for *known*:

- **(d) The window runs from the end of the binding.** Known while bound, and for `offline_retention_s` after the last
  device of the identity (or the device itself) unbound; and while anything is held for it, so a held envelope is
  never stranded behind an unknown recipient. Past that it is never-seen again.
- **(e) From the `hello`, literally.** A long-lived binding makes its recipient unknown at the moment it disconnects.
- **(f) Ever bound** (the PoC so far): unbounded, and not what §13.3 says.

**Draft choice: (a′) and (d).** Implemented as an Impl choice pending a decision (#177).

**Decided (2026-10-16, user: "go with your choice on gap 131"): (a′) and (d).** `Relay::forget` (Rust),
`Relay.forget` (Python) and impl-ts run it on every clock advance, after queue expiry, and emit nothing.

**Pinned.** `state/relay-attempt-forgotten-after-the-queue-cap`: a `queued` progress 1,000 s in restarts the count; the
attempt is still held exactly 1,800 s after it (2,800 s after the invite) and forwards the answer; it is gone 1,801 s after
that answer, when a late `answer` is delivered by `to`, not forwarded, and a device binding becomes no leg. `state/relay-known-identity-forgotten-after-retention`: a device bound for twice the retention
stays known after it unbinds; at exactly `offline_retention_s` after that an invite is still queued; once the queue has
expired and the window passed, an invite to the identity and a `bye` to the device are refused
`transport.unknown-recipient`; binding again makes it known again. `state/relay-known-identity-default-retention`: with no
`offline_retention_s` configured the window is the §13.3 RECOMMENDED 86,400 s (impl-ts had applied none; the README now
states the default).

**Proposed text.** §13.3, after the *known* paragraph: "The retention window runs from the end of the recipient's last
binding: an identity or device is known while a device is bound for it, for `offline_retention_s` after its last binding
ended, and while the relay holds an envelope for it. A relay MAY discard an attempt (§12.7) once more than the T-Queue cap (1,800 s) has
passed since it forked the invite, added a leg, or received an attempt-scoped message for it; traffic for the session is
then routed as for a session the relay holds no attempt for."

**Also found, not part of the choice.** The reference relay binary never told the tracker a leg had expired, so it
never sent `transport.no-response` (§12.7 rule 6, a MUST) when every leg rang out. That has to wait for a decision on
*when* a leg expires: an invite's `expires_at` can be shorter than the callee's ring time, and expiring legs at
`expires_at` would end calls that are still ringing.

**Fix, transcribed into v0.16 (Appendix A.13).** §13.3 gains "What a relay forgets", the proposed text above; the core
document's A.13 now lists one core change. The vectors README marks 131 decided; the `Impl:` notes in the three
implementations became `Spec: §13.3` citations.

## 132. §12.7 rule 6 / §12.9 — a relay is never told when a leg has expired

**Found (2026-10-16, while fixing the relay's memory, #177).** §12.7 rule 6 says a relay MUST signal the attempt's
outcome, and spec-gap 76 decided what it sends when every leg expired and none rejected: its own `error`
`transport.no-response`. Rule 3 lists "expired" among a leg's terminal states. Nothing says when a leg expires. The
reference relay's tracker took expiry as an outside event (`leg_expired`), and the relay binary never produced one: it
never sent `transport.no-response`, and the conformance vectors could not notice, because they feed the event in.

The obvious clock is the wrong one. The reference endpoint signs an invite for 30 s; T-Ring-Local runs 120 s by default
(30–300 s). Expiring every outstanding leg at the invite's `expires_at` would end calls that are still ringing.

Choices:

- **(a) A leg that has sent nothing once the invite has expired is expired.** No `progress`, `answer` or `reject` by
  `expires_at` (expired is `expires_at < now`, §12.9). A responder acts only on an unexpired invite, and acts at once:
  it alerts and sends `progress`, or answers, or rejects. So a leg still silent past the expiry never processed the
  invite: a frozen or vanished device. A leg that rang is left alone; it ends itself with `reject user.no-answer` at
  T-Ring-Local, which the relay already forwards as the outcome.
- **(b) Expire every outstanding leg at the invite's expiry.** Simple, and wrong for any ring longer than the invite's
  lifetime (above).
- **(c) A relay timer of its own** (say T-Ring's 300 s upper bound). Adds a constant the spec does not have, and is
  slower than (a) for the case that matters (a dead device) without being more correct for a ringing one.

**Draft choice: (a).** Implemented as an Impl choice pending a decision (#179).

**Decided (2026-10-16, user: "go with your choice on gap 132"): (a).** The tracker expires silent legs on every clock
advance (after queue expiry, before forgetting): attempts in id order, legs in device order, then rule 6 for each attempt
that changed. It applies after an answer too (a silent leg becomes `expired`; nothing is emitted). An attempt forked
without an invite on record (the suite's `{"relay":"invite"}` event) still expires legs only by `leg_expired`. The relay
binary advances its clock every second, without traffic too, and acts on what that emits; the tracker's forwarded
emissions now name their attempt (`Emission::Forward.session`, not part of the vector shape) so an outcome reached on a
tick finds its initiator.

**Pinned.** `state/relay-silent-legs-expire-with-the-invite` (still outstanding at `expires_at`, expired one second
later, `transport.no-response`), `relay-ringing-leg-outlives-the-invite` (the leg that rang outlives the expiry and ends
the attempt with its own `reject user.no-answer`; the silent one beside it expires), `relay-silent-leg-expires-after-an-answer`.
Two older vectors had legs that never spoke past the invite's expiry; they gain the ringing `progress` a real leg sends,
so they keep testing what they were written for (`relay-leg-added-at-the-invites-last-second`,
`relay-attempt-forgotten-after-the-queue-cap`). `demos/relay-no-response-demo.sh` (CI) checks it on the wire: a frozen
callee (SIGSTOP) and the caller ends on `transport.no-response` 31 s after the invite; a ringing callee rings on past 40 s.

**Proposed text.** §12.7 rule 3, after "(answered, rejected, or expired)": "A leg is expired when the invite has expired
(§12.9) and the leg has sent the relay no `progress`, `answer` or `reject` for the attempt; a leg that has is ended by
its own `reject` (T-Ring-Local) or by the initiator."

**Fix, transcribed into v0.16 (Appendix A.13).** §12.7 rule 3 gains the sentence proposed above; A.13 lists it. The
vectors README marks 132 decided; the `Impl:` notes in the three implementations became `Spec: §12.7` citations.

## 133. C§4 / G§3 / G§7 — a gateway is never told what to do with a recording the DSIP side declares

**Found (2026-10-18, dsip-rs stage 2c, moving the gateway onto the call glue).** C§4 binds "a counterparty's client":
it MUST render a declaration that is not `off`, a callee MUST NOT answer before acceptance, and a caller MUST hold its
media until acceptance. A gateway is the DSIP counterparty of every call that crosses it, but the party being recorded
is on the PSTN, behind a trunk that carries no declaration (SIP has SIPREC's `a=record` indication, RFC 7866 §7.1.2,
which few trunks pass). The Gateway Profile says nothing about `recording`: G§3 maps the crossing events, and G§7
names what a crossing loses, with no loss for "the other side records and the PSTN party was not told". The reference
gateway never read `recording`, so it answered and bridged as if nothing were declared. When its calls ran on the
glue, the glue's consent would have held its answer (a DSIP caller declaring recording) or its media (a DSIP callee
declaring it) for an acceptance no one can give.

Choices:

- **(a) The gateway accepts by policy (`always`) and says nothing.** What it did before; the PSTN party is recorded
  without being told.
- **(b) The gateway accepts, and the crossing is downgraded:** a G§7 loss (say `recording-not-disclosed`) in the
  `gateway.downgraded` error, so the recording party knows the disclosure did not cross. Needs a loss token.
- **(c) The gateway passes the declaration on:** SIPREC's `a=record:on` in the SDP toward the trunk (RFC 7866 §7.1.2),
  or an announcement played to the PSTN party before media, and accepts once that is done. Needs trunk support, or
  media the gateway plays.
- **(d) The gateway declines (`policy.recording-declined`)** unless its operator's policy says otherwise. Safe for the
  PSTN party, and breaks every recorded call centre that dials out.

**Draft choice: (b)** as the minimum: the recording party learns that the disclosure stopped at the gateway, in the
same place a crossing reports what else it lost. (c) is the full answer where trunks carry `a=record`. (Stage 2c first
shipped (a), unchanged behaviour, #202.)

**Decided (2026-10-18, user: "go with your choice on gap 133"): (b).** The gateway accepts the declaration on the PSTN
party's behalf (`CallsConfig.recording: AcceptPolicy::Always`) and names the loss `recording-not-disclosed`, last in
the G§7 order: in its outbound downgrade error when the DSIP caller's invite declares recording (fact
`recording_declared`), and in a `gateway.downgraded` of its own, once per call, when a declaration first arrives later
(an inbound call's answer, an `update`). The trust summary renders it as "the PSTN party was not told this call is
recorded".

**Pinned.** `gateway/downgrade-outbound-recording-not-disclosed`, `downgrade-inbound-recording-not-disclosed`,
`downgrade-outbound-recording-after-the-other-losses`, `trust/downgrade-recording-not-disclosed`.
`demos/number-gateway-demo.sh` (CI) cases 4 and 5: a recorded caller dials out and is told; a recorded callee answers a
PSTN call and is told by the far gateway, and its media is bridged.

**Fix, for the next spec version (v0.16 is final).** The proposed text below goes into G§7 and G§3 when v0.17 is
assembled; until then the three implementations cite this gap.

**Proposed text.** G§7, a loss: "`recording-not-disclosed`: the DSIP side declared recording (C§3) and the PSTN side
was not told." G§3 (or C§4): "A gateway is not the recorded party's client. It accepts a declaration on the PSTN
party's behalf only as its operator's policy says, and when the declaration does not cross, the crossing is
downgraded with `recording-not-disclosed`."

## 134. §9.3 / §9.4 — a device's signed presence record has no way to reach the authority

**Found (2026-10-19, reviewing a presence proposal against v0.16).** Spec-gap 19 named two ways an authority can know
presence. v0.7 adopted only the second: the authority asserts presence from its own connection bindings, `available`
when any device of the target is bound and `offline` otherwise. The first way is the subject-signed record of §9.4,
which §9.3 RECOMMENDS whenever the notifier is not the subject. Nothing defines how that record gets to the
authority. No message carries it from a device to the relay, no rule says how long the relay keeps it, and no rule
says what replaces it once it expires. A deployment that follows the RECOMMENDED form therefore can't, so every
implementation (the PoC included) sends only authority-asserted presence. That presence is two states, and the relay
can forge it.

Choices:

- **(a) A `publish` of the record.** A device sends the signed §9.4 record to its relay over its existing binding.
  The relay answers `accepted`, keeps the record until its `expires_at`, and sends it as the `body` of every
  authorized `notify`. A new message type, plus a `dsip-subscription-event` rule for presence.
- **(b) The record in the device's `hello`/binding refresh.** No new message, but presence changes, such as going busy
  in the middle of a binding, then need a re-hello, and the binding and the presence record get a lifetime in common.
- **(c) Leave it to a profile.** The core keeps authority-asserted presence, and a Presence Profile defines the
  publish path.

**Draft choice: (a), defined in a Presence Profile (c)** (`impl/docs/presence-profile-outline.md`, P§3). The core
needs one line in §9.3: "how a subject's record reaches its authority is defined by the Presence Profile; an authority
holding a valid record MUST send it rather than its own assertion." When a record expires the authority falls back to
assertion, so a subscriber always knows which kind of presence it is looking at.

**Decided (2026-10-19, user: "go with your choices on 134–137"): (a), in a Presence Profile.** A device sends its signed record by `publish`; the authority keeps it until `expires_at` and sends it rather than its own assertion, falling back to assertion when no valid record is left.

**Pinned** (2026-10-22, v0.17 draft `v0.17/dsip-presence-profile-v0.17-draft.md` P§3, P§8): `envelope/presence-*` (age bounded by `expires_at`, cap 3,600 s, §12.9), `state/presence-*` (the authority's refusal order, silent acceptance, notify on body change, expiry, T-Presence-Grace, publish interval), `semantic/reason-presence-*`. The outline's `publish` message became the §9.4 `presence` record itself (`publish` is §22's), under `dsip.signaling`, so `presence.not-delegated` is the pipeline's existing `delegation-capability`; refusals use the new `presence` reason category.

**Fix, for the next spec version (v0.16 is final).** §9.3 gains: "How a subject's record reaches its authority is defined by the Presence Profile. An authority holding a valid subject-signed record MUST send it rather than its own assertion." The publish path goes into the Presence Profile draft (P§3) in `v0.17/`.

## 135. §9.4 — an identity with several devices has no single presence record

**Found (2026-10-19, with 134).** §9.4's record has `subject` (the identity) and one `seq`. Presence records "must be
signed by the DID or delegated keys" (§8.1 rule 5), so each device can sign one for the identity. Two
devices then publish records with the same `subject` and unrelated `seq` counters. The receiver rule from §9.3
("discard lower-than-seen `seq`") then drops one device's state whenever the other's counter happens to be higher, so
the laptop going idle can hide the phone's call. The record has no `device` field, so a receiver can't keep the two
apart even if it tried. Combining them would need a signer that speaks for every device. The identity key is that
signer, and §7.3 keeps it off devices.

Choices:

- **(a) Per-device records, combined by the subscriber.** The record gains `device` (the signing device's DID, which
  must match the signer). `seq` is ordered per `(subject, device)`. The authority sends each device's current record,
  and the subscriber's client computes the identity's state with a fixed precedence rule (P§4). No new signer is needed.
- **(b) The authority combines them and signs.** The result is the authority's claim, like today's assertion, so
  the reason for subject-signed presence is gone.
- **(c) One device is the presence primary.** The other devices report to it, and it signs for the identity. That
  needs device-to-device signalling and a choice of primary, and the primary going offline loses everyone's presence.

**Draft choice: (a).** Each device's record carries the device's own signature, the combining rule is deterministic,
so every subscriber computes the same answer, and the authority stays a carrier. A record without `device` (v0.16
form) is treated as one that comes from a single unnamed device.

**Decided (2026-10-19, user: "go with your choices on 134–137"): (a).** Records carry `device` (= the signer), `seq` is ordered per `(subject, device)`, and the subscriber combines the records by the P§4 precedence rule; a record without `device` is one unnamed device.

**Pinned** (2026-10-22, P§4): `presence/aggregate-*` (the combining rule, with its tie-breaks: registered before unknown, code-point order, a record before the assertion), `state/presence-seq-per-device`, `semantic/presence-signer-mismatch`, `envelope/presence-signer-mismatch`.

**Fix, for the next spec version (v0.16 is final).** §9.4's record gains `device`; §9.3's `seq` rule reads "per `(subject, device)`". The combining rule goes into P§4.

## 136. §9.3 / §9.4 — presence `state` has no registry, and "invisible" has no defined wire form

**Found (2026-10-19, with 134).** `state` appears in §9.3 and §9.4 only as examples (`available`, `offline`). It isn't
in the §24.2 registry list, and the schema checks its shape only. Two implementations can't agree on `busy` or `dnd`,
and nothing says what a receiver does with a value it doesn't know. User-facing "invisible" mode also has no defined
form on the wire. If it were a state, it would tell the subscriber the very thing it is meant to hide.

Choices:

- **(a) A `dsip-presence-state` registry** with fallback for unknown tokens, as for reason tokens (§15). Initial values:
  `available`, `busy`, `away`, `dnd`, `offline`. Unknown `state` is rendered as `available` with the token shown raw.
  "Invisible" is not registered: an invisible device publishes `offline`, or nothing.
- **(b) A closed enum.** Contrary to the registry rule every other DSIP state follows, and to CLAUDE.md.
- **(c) Free text.** No interoperability.

**Draft choice: (a).** Registered in the Presence Profile (P§5). The fallback is `available` rather than `offline` so
that a newer state such as `in-meeting` doesn't make a reachable person look unreachable. §9.2's privacy default is
not touched.

**Decided (2026-10-19, user: "go with your choices on 134–137"): (a).** Registry `dsip-presence-state` (`available`, `busy`, `away`, `dnd`, `offline`), open, unknown tokens shown and ranked as `available`; "invisible" is publishing `offline` or nothing.

**Pinned** (2026-10-22, P§5): `payload/presence-*` (the token shape, at most 64 characters), `semantic/presence-unknown-state-fallback` (`effective.state` `available` with warning `presence-state-unknown`), `presence/aggregate-unknown-*`.

**Fix, for the next spec version (v0.16 is final).** §24.2 lists `dsip-presence-state` (Presence Profile P§5, draft); §9.4 says `state` is registry-governed.

## 137. §9.1 — reachability is not required to depend on presence, but nothing forbids it

**Found (2026-10-19, with 134).** §9.1 says "an endpoint can initiate a DSIP session without global public presence"
and lists "no presence" as a valid exposure. That protects the caller. Nothing protects the callee: a relay, mailbox
or gateway may refuse to deliver an `invite` or deposit to an identity that publishes no presence, or route by
presence state (dropping calls to `offline` without trying the binding). In the same way, a refusal whose reason or
timing depends on presence state (`dnd` rejected at once, `offline` after T-Ring) turns calling into the presence
oracle §9.3's anti-enumeration rule closes for `subscribe`.

Choices:

- **(a) A MUST in §9.1:** "No relay, mailbox or other service may require presence publication as a condition of
  delivery or reachability. Delivery decisions use bindings (§13.2), never presence records." The anti-enumeration
  rule of §9.3 is extended to every response sent to a party not authorized for the target's presence: such a
  response MUST NOT vary with presence state.
- **(b) A SHOULD,** leaving enterprise deployments free to gate.
- **(c) Leave it implicit.**

**Draft choice: (a).** An enterprise that wants presence-gated routing can do it in its own clients, for its own
identities, which the MUST doesn't reach. A rejection a callee's client sends is its user's choice and is not
covered. What the MUST covers is a service deciding on the callee's behalf from presence.

**Decided (2026-10-19, user: "go with your choices on 134–137"): (a).** No service may require presence publication as a condition of delivery or reachability, and responses to a party not authorized for the target's presence MUST NOT vary with its presence state. A callee's own client rejecting is not covered.

**Pinned.** Not yet: the vectors in `impl/docs/presence-profile-outline.md` P§2 come first (rule 1), then Rust and `impl-ts`.

**Fix, for the next spec version (v0.16 is final).** §9.1 gains: "No relay, mailbox or other service may require presence publication as a condition of delivery or reachability; delivery decisions use bindings (§13.2), never presence records." §9.3's anti-enumeration paragraph gains: "This extends to every response to a party not authorized for the target's presence: it MUST NOT vary, in reason or timing, with the target's presence state."

## 138. M§5.4 / M§8.5 — an item that can never be processed: acknowledged or not

**Found (2026-10-20, dsip-rs stage 3i-3).** M§5.4 lets a device acknowledge what it has "durably processed", and
spec-gap 44 made the MLS effect and the delivery state commit together. Neither says what happens to an item whose
processing fails: a handshake or application message that does not decrypt or validate, or a welcome that cannot be
joined. Such an item fails again on every redelivery. The two clients differed. dsip-msg rolled back and recorded the
item as handled, so it was acknowledged and its seq counted as processed. The browser did neither, but its cursor
moved past the item with the next one that was processed, so unless the item came last it was acknowledged anyway, without its seq
being recorded and without its partial MLS writes being undone.

Choices:

- **(a) Roll back, then commit as handled:** the device MUST NOT keep any MLS state change from a failed item, and
  SHOULD then record it as processed (cursor and seq) so it is acknowledged and later copies collapse as duplicates
  (M§8.5). In `queue` mode the mailbox may then delete it, as for any processed item.
- **(b) Roll back, never acknowledge:** the item stays at the mailbox until it expires. In `queue` mode, a cursor
  that cannot pass it holds back the acknowledgement of everything after it, so the mailbox keeps every later item.
- **(c) Leave it to the device.**

**Draft choice: (a).** The failure is permanent: it does not depend on time or on later items. An item behind a seq
gap is the only case processing might later succeed, and M§6.5 already holds those (spec-gap 69). A device that wants
to keep the bytes for diagnosis can do so locally. (b) costs storage at the mailbox for nothing. The rollback is
spec-gap 44's rule applied to the failure path: without it, an MLS group may keep a partial change the device's
delivery state never recorded.

**Decided (2026-10-20, user: "138 (a)"): (a).** A failed item leaves no MLS change; the device SHOULD then treat it
as processed, so it is acknowledged and later copies are duplicates.

**Pinned.** Not by a vector: the rule is about a device's local state, which the vector harness does not model.
`dsip-messaging-device`'s `Inbound::commit_processed` implements (a) behind `Config::roll_back_unprocessable`
(dsip-msg on; the browser keeps its old behaviour until the option is turned on with a web test), and
`tests/inbound.rs` covers both settings.

**Fix, transcribed into v0.17 (M§5.4, Appendix M-B; 2026-10-26).** M§5.4 gains, after the `ack_through` rule: "An item
whose processing fails leaves no change to the device's MLS state. Since that failure recurs on redelivery, the device
SHOULD then treat the item as processed: it advances its cursor and seq positions past it, and later copies are
duplicates (M§8.5)."

## 139. M§7.5 — the roster recorded for the successor checks: does a lapsed leaf's identity count?

**Found (2026-10-21, dsip-rs: the last `Config` options).** M§7.5 has a receiving device check that a successor group
adds nobody outside "the predecessor's last roster", and spec-gap 61 made that "the roster the checking device last
processed". The roster is by identity, and M§6.2 says the identity a leaf belongs to is its delegation's `subject`. It
does not say whether a leaf whose delegation no longer verifies (expired, or its subject's key rotated as compromised
or lost) still counts. Such a leaf is common: a phone offline for longer than its delegation lasts. The two clients
differed. dsip-msg recorded no roster while any leaf failed to authenticate, so the recorded one went stale and could
refuse a successor that re-adds someone added since. The browser recorded only the identities of leaves that
authenticate, so a member whose only leaf had lapsed dropped out of it, and a valid successor re-adding them was
treated as first contact.

Choices:

- **(a) Only leaves that authenticate now.** A lapsed member drops out of the roster, and out of every successor.
- **(b) Nothing while any leaf fails.** The roster stays as it was before the lapse; it misses changes made since.
- **(c) Every leaf's delegation subject, live or not.** A leaf was authenticated when it entered (M§6.2), and only a
  commit ends a membership (M§7.3 lets any member remove a lapsed leaf, which is that commit).

**Draft choice: (c).** Membership is a commit's to change; a delegation lapsing changes what a leaf may say (M§6.2: its
content is unauthenticated), not who is in the group. (a) lets the clock remove members from successors; (b) loses
changes that were made properly. The successor's creator uses the same roster for whom it re-adds, so it adds nobody a
checker would refuse.

**Decided (2026-10-21, user: "go with all three recommendations"): (c).**

**Pinned.** Not by a vector: `successor-check` takes `predecessor_roster` as input, and which roster a device records
is its local state. `dsip-messaging-device`'s `commits::roster` (over `dsip_mls::leaf_subject`) implements (c) for both
clients, the recorded roster and the successor's re-adds alike; `tests/commits.rs` covers a lapsed leaf.

**Fix, transcribed into v0.17 (M§7.5, Appendix M-B; 2026-10-26).** M§7.5 spec-gap 61 "The check", after "the roster the
checking device last processed", adds: "by identity: the `subject` of every leaf's delegation, whether or not that
delegation is still live (M§6.2). A lapsed leaf stays in the roster until a commit removes it."

## 140. M§12.1 — an `archive-key` under an `akid` already held, with another key

**Found (2026-10-21, dsip-rs: the last `Config` options).** M§12.1 has devices keep every archive key by `akid`, a
ULID, but does not say what a device does when an `archive-key` arrives naming an `akid` it already holds with a
different `key`. Only the identity's own devices send to the personal group, so this happens only through a bug or a
compromised device. dsip-msg replaced the held key; the browser kept the first.

Choices:

- **(a) Keep the first, ignore the other, and surface it.**
- **(b) Replace it with the newer.**
- **(c) Keep both and try each when opening an archive record.**

**Draft choice: (a).** An `akid` names one key: archive records already sealed under it were sealed with the first, so
replacing it makes them unreadable to this device (b). (c) makes an `akid` ambiguous for every reader. A compromised
sibling gains nothing from (a) it does not already have, since it can read the archive anyway; surfacing the conflict is
what tells the person.

**Decided (2026-10-21, user: "go with all three recommendations"): (a).**

**Pinned.** Not by a vector: archive keys are a device's local state. `dsip-messaging-device`'s `archive::take_key`
implements (a) for both clients, and the `Messenger` reports the conflict as `{ui: dropped}`; `tests/history.rs` covers
it.

**Fix, transcribed into v0.17 (M§12.1, Appendix M-B; 2026-10-26).** M§12.1 gains, after "Devices keep all prior keys": "An
`archive-key` naming an `akid` the device already holds with a different `key` is ignored: the first key under an
`akid` stays, so archive already sealed under it stays readable. The device SHOULD surface the conflict."

## 141. §12.9 — the `expires_at` boundary, and id deduplication for records kept past the replay window

**Found (2026-10-22, the Presence Profile vectors; the independent TypeScript reading).** Two inconsistencies, older
than presence, that presence makes visible:

1. **The boundary.** §12.9's exceptions for `introduction`, `reachability-hint` and now `presence` say a record is
   accepted "while … `now < expires_at`", so at `now == expires_at` it is expired. The pipeline (all three
   implementations, and the vectors README `expired` row) rejects only when `expires_at < now`, so it accepts at
   equality. P§3/P§4 (a record is valid while `expires_at` is after now; the authority drops it when `expires_at` ≤
   now) use the strict reading. The envelope pipeline therefore accepts a presence record that the authority drops at
   its next `advance`. No vector sits on the boundary.
2. **Id deduplication.** §12.9 says a `reachability-hint`'s `id` "is not deduplicated", and the `presence` exception
   says `seq` decides a re-observed record. Stage 10 (`duplicate-id`) still runs for every type in all three
   implementations whenever the id is in `context.seen_ids`. A subscriber that verifies each record carried in
   successive `notify` bodies, with ordinary replay tracking, would reject the second sight of the same record.

Choices:

- **(a) Strict everywhere, and no id dedup for records kept past the window:** `expired` when `now ≥ expires_at`
  (README row and pipeline change; a boundary vector per type), and stage 10 skipped for `reachability-hint` and
  `presence` (their `seq` decides).
- **(b) Keep the pipeline as it is and fix the text:** "while `now ≤ expires_at`", and say stage 10 applies to every
  type; P§3/P§4 move to the same inclusive bound.
- **(c) Split:** (a) for the boundary, (b) for dedup.

**Draft choice: (a).** An `expires_at` is the first instant a record is no longer good (as for the authority's drop
and P§4), and the text has said so since v0.8; the pipeline is the outlier. A record that is forwarded many times by
design must not trip replay tracking, which the hint text already says.

**Decided (2026-10-22, user: "141 (a)"): (a).** Applied wherever an `expires_at` is judged, not only at stage 9, so one
reading holds throughout: v0.17 §12.9 gains an **Expiry** paragraph (valid while `now < expires_at`, expired when
`now ≥ expires_at`), the invite row says "at or after", and the `presence` exception says its id is not deduplicated.

**Pinned.** Stage 9 `expired` at `expires_at ≤ now`, stage 10 skipped for `reachability-hint` and `presence` (vectors
README rows). New vectors: `envelope/invite-at-expiry`, `envelope/invite-one-second-before-expiry`,
`envelope/introduction-held-at-expiry`, `envelope/presence-at-expiry`, `envelope/presence-id-already-seen`,
`dht/hint-at-expiry`, `dht/hint-one-second-before-expiry`, `dht/existing-at-expiry-ignored` (§8.3's existing record),
`dht/hint-id-already-seen`, `state/invite-at-expiry-before-alerting`, `state/invite-alerting-a-second-before-expiry`,
`messaging/hub-ephemeral-at-expiry-dropped`, `messaging/mailbox-ephemeral-dropped-at-expiry`. Four vectors that pinned
the inclusive reading were re-authored to the exclusive one, each still showing both sides of the edge:
`state/relay-silent-legs-expire-with-the-invite` and `state/relay-leg-added-at-the-invites-last-second` (spec-gap 132
had taken its boundary from the pipeline row), `messaging/client-activity-shown-until-expiry` (M§11.2) and
`messaging/mailbox-introduction-dropped-at-expiry` (§19.4).

## 142. §9.4 / P§3 — the profile a `presence` record names in `dsip.profiles`

**Found (2026-10-22, the presence clients).** §11.2 has a receiver reject a payload with `session.unsupported-profile-version`
when none of the `profiles` it names is one the receiver supports. The §9.4 example record names
`interactive-media/1.0`; P§ calls itself `presence/0.1` but never says a record names it. The first record the CLI sent
named `presence/0.1`, and the relay, which implements P§3 but listed only the two 1.0 profiles, refused it.

Choices:

- **(a) A record names `presence/0.1`,** and an authority or subscriber that implements P§ lists it among its supported
  profiles; the §9.4 example changes to it.
- **(b) A record names no profile** (`profiles: []`, which §11.2 accepts); presence stays a core message whose processing
  P§ describes.
- **(c) A record names `interactive-media/1.0`,** as the example does.

**Draft choice: (a).** The profile is what tells a receiver how to process the record (P§3's authority rules, P§4's
combining); a receiver that does not implement it refusing the record is correct, and (c) would claim a profile the
record has nothing to do with.

**Decided (2026-10-22, user: "142 (a)"): (a).** v0.17 §9.4: the example names `presence/0.1`, and the text says a
record names it and a processor of records lists it as supported (§11.2); P§3 says the same; A.14 entry.

**Implemented.** `dsip_broadcast::presence::PROFILE` = `presence/0.1` in every record the clients send;
`Supported::all_known()` lists it, so the relay and the endpoints accept it. No vector depends on it (vectors pin
negotiation with explicit contexts).

## 143. §9.3 — how a subscriber reaches the target's authority

**Found (2026-10-22, the presence clients).** §9.3: `to` is "the authority answering for the target (the target's relay
or domain endpoint per its DID document)". Two things are unsaid:

1. **A `did:key` target has no DID document,** so its relay is known only from its reachability hint (§8.3), which is
   not authoritative (§8.1). A hint-located authority is fine for presence records, which the subscriber verifies itself
   (P§3), but its own assertion (§9.3) is then a claim from a relay the target only says it uses.
2. **A relay routes frames from connections that bound to it** (§13.2). A subscriber bound elsewhere has to bind at the
   target's relay to send the `subscribe` and to receive the notifies. That binding also makes the subscriber reachable
   through that relay, and an authority that counts bound devices sees it.

Choices:

- **(a) The subscriber binds at the target's relay,** found through the target's DID document or, failing one, its
  hint; the text says so, and that the binding has the same effects as any other (§13.2).
- **(b) A relay forwards a `subscribe` for a target it does not serve to the target's relay, and the notifies back,**
  relay to relay; nothing in the core defines relay-to-relay forwarding yet.
- **(c) Only identities with a DID document can be watched** across relays.

**Draft choice: (a).** It is what an introduction already does (§19.4, the browser opens a connection to the relay the
target's hint names) and needs no new machinery; records are verified end to end whatever relay carries them.

**Decided (2026-10-22, user: "143 (a)"): (a).** v0.17 §9.3's `to` bullet: the subscriber binds at the target's
authority, the relay or endpoint its DID document names or, without one, the one its hint names; a hint-located
authority's assertion is hint-sourced, the records it carries are verified end to end; the binding has the effects of
any other. A.14 entry.

**Implemented.** The browser subscribes at its own relay, or, when the contact's hint names another, over its one
connection to that relay (`peerRelay` in `impl/web/app.js`), shared with the calls and introductions routed there: a
second binding of the device would replace the first, and the two would keep replacing each other. The CLI subscribes
at the relay it is given.

## 144. §9.2 / §9.3 / P§6 — who may watch: the subject's policy, and how its authority learns it

**Found (2026-10-23, drafting P§6; the WAN presence check).** §9.2: "DSIP clients default to private presence." §9.3
makes authorization the authority's policy decision, but no message lets a subject tell its authority that policy,
so an authority has only local configuration. The PoC relay has none: with no policy for a target, every
`subscribe` is admitted (`Authority::authorized`, the `None` arm), so anyone who knows a DID can watch it. Before
#236 that showed only the relay's assertion (bound or not); since #236 it also shows the records a user publishes from
the browser picker. The deployed L1/L2 relays behave this way now. Private-by-default is not yet implementable, since
nothing tells the authority who is allowed.

§19.4 already has the consent receipt this needs: a `grant` whose `scope` may include `dsip.subscribe` (already
registered, used by nothing yet), signed by the target's device, held by the grantee, with `valid_until`.

Choices:

- **(a) A grant admits a subscriber.** A `subscribe` for presence is admitted when the subscriber's identity holds a
  live grant from the target whose `scope` includes `dsip.subscribe`. The subscriber presents the signed grant
  envelope in `claims` (an entry `{"type": "dsip-grant", "grant": <envelope>}`); the authority verifies it against the
  target's identity (signature, delegation, `to` is the subscriber's identity, `valid_until` after now) and does not
  need to have seen it before. With no admitting grant and no other policy, the answer is the uniform
  `policy.blocked`. An authority MAY also admit by local policy (an organisation's directory, `public` for a
  broadcaster); a client that grants contact includes `dsip.subscribe` unless the user said otherwise.
- **(b) A new signed `presence-policy` message** from a subject's device to its authority, listing who may watch
  (and, with 145, in which audience). The authority keeps it per identity.
- **(c) Local configuration only,** as today; the text says that an authority with no policy for a target MUST refuse.

**Draft choice: (a).** It is private by default with no new message, it reuses consent the user already gives (the
grant), it works when the subscriber's relay never saw the grant (the grantee presents it), and a presented grant
cannot be forged by the authority or another subscriber. (b) would duplicate the grant list at the authority and
need its own revocation. Separately from the choice: (c)'s MUST-refuse rule is needed under any choice, so a relay
with no policy and no grant never serves presence publicly by accident.

**Interim (not a spec choice):** until this is decided and implemented, the PoC relay could refuse presence
subscriptions for targets with no policy, except for the subscriber's own identity (its other devices). The browser
contact badges would then show nothing for contacts, which would also make the WAN presence check fail.

**Decided (2026-10-23, user: "144 (a)"): (a).** v0.17 §9.3 gains "Presence is private by default": a grant from the
target with `dsip.subscribe`, presented in `claims` as `{"type": "dsip-grant", "grant": <envelope>}`, admits; an
authority with no policy and no admitting grant or capability refuses, except the target's own devices. P§6 gives the
admission order: own devices, a grant, a capability, the authority's policy. A presented grant is verified as the
mailbox already verifies one (M§14.2): signature and delegation now, not its delivery window (`dsip_core::grant`).

**Pinned.** `state/presence-private-by-default`, `-grant-admits`, `-grant-not-admitting`, `-first-admitting-grant`,
`-policy-admits-with-its-audience`, `payload/subscribe-with-grant-claim-valid`.

**Implemented.** The authority in all three implementations; the relay verifies presented grants and has
`--presence-public DID` for its own policy; the CLI and the browser present held grants when watching and grant
`dsip.subscribe` with contact; the interim stopgap was not needed.

## 145. P§6 — audiences: what a record is for and who sees it

**Found (2026-10-23, drafting P§6).** P§6 sketches one record per audience, named by `audience` (in the §9.4 schema
since v0.17, unconstrained), and "the authority sends each subscriber only the records for that subscriber's
audience". Unsaid: what an audience token is, how the authority puts a subscriber in one, what a record without
`audience` means, and how P§3's per-device rules (`seq`, `presence.stale`, the 5 s interval) apply when one device
publishes several records at once.

Choices:

- **(a) Audiences are named in the grant.** A grant with `dsip.subscribe` MAY carry `presence_audience`, a token
  (`[a-z][a-z0-9-]*`, at most 64 characters) that the subject chooses (`family`, `work`, …). A subscriber admitted by a
  grant sees the records whose `audience` equals its grant's `presence_audience`, and the records with no
  `audience`. A subscriber admitted by local policy sees only records with no `audience`, unless the policy names an
  audience. A record's `seq`, staleness and publish interval are per `(subject, device, audience)` (no `audience`
  counts as one audience of its own).
- **(b) Three fixed audiences** equal to the detail levels (`basic`, `standard`, `detailed`); the grant says which
  level.
- **(c) One audience per subject:** no `audience` field; a reduced view is out of scope for 0.1.

**Draft choice: (a).** The subject chooses who sees what, the grant already identifies who, and the authority only
compares two tokens. A record with no `audience` stays the default view, so a client that never uses audiences works
as now. Making the rules per `(subject, device, audience)` lets a device publish its `family` and `work` records
together without tripping its own rate limit or `seq`.

**Detail levels** (P§6's `basic`/`standard`/`detailed`, the `activity` registry and `note`). **Draft:** not in 0.1.
Audiences already let a device publish a coarser state to some people (for example `available` to `work` while
`family` sees `busy`). New fields can come in a later version without changing the audience rule.

**Decided (2026-10-23, user: "145 (a)"): (a).** P§6 Audiences; §19.4 `presence_audience`; the record's `audience` is a
token (schema pattern). Detail levels are out of 0.1 (P§1, P§6 Detail).

**Pinned.** `state/presence-audiences`, `-seq-and-interval-per-audience`, `-expiry-per-audience`,
`-grace-drops-every-audience`, `payload/presence-audience-*`, `payload/grant-presence-audience-*`. The clients do not
publish per-audience records yet.

## 146. P§4 / P§6 — a device with no record for a subscriber's audience (P§11 question 3)

**Found (2026-10-23, drafting P§6).** Under 145, a subscriber sees some of a device's records and not others. When a
device has records for other audiences but none this subscriber may see, P§4 has two readings: the device counts in
the authority's assertion (it has "no record" for this subscriber), or it is left out.

Choices:

- **(a) It counts in the assertion, per subscriber.** The body's assertion `S` is computed over the subject's devices
  that hold no record *visible to this subscriber*. The body therefore differs between subscribers, and each
  subscription is notified when its own body changes.
- **(b) It is left out:** a device with any record is never asserted, whoever is watching.
- **(c) The authority sends nothing for that device and no assertion at all** to subscribers outside every audience
  it publishes to.

**Draft choice: (a).** It gives the same answer as P§4 already gives for a device that publishes nothing: bound means
`available (relay says)`. It also keeps P§2.2: under (b), a subscriber shown `offline` while the subject is bound learns
that the device publishes to some other audience, which is a presence oracle in a small way. Under (a), what a
subscriber sees depends only on what it may see.

**Decided (2026-10-23, user: "146 (a)"): (a).** P§6 "The body per subscription". **Pinned:**
`state/presence-assertion-per-subscription`.

## 147. P§7 / §19.4 — time-boxed shares, and ending a share early

**Found (2026-10-23, drafting P§7).** P§7 sketches a share as an authority-issued `capability` token for one
subscriber and an audience, with an expiry. That needs a way for the subject to ask its authority to mint one, which
does not exist. Under 144 (a) a share is simply a grant with `dsip.subscribe` and a short `valid_until`. What is still
missing is how a share ends: when `valid_until` passes during a subscription, and when the subject withdraws it
early. §19.4 calls revocation "local policy at the granting side, optionally propagated as a signed revocation"
without defining one.

Choices:

- **(a) A share is a grant; the authority enforces `valid_until` on live subscriptions; early withdrawal is a new
  signed `grant-revocation`** (`grant`: the grant's id, `grantee`: its identity) that a device of the subject sends to
  its authority. The authority keeps it until the grant's `valid_until`. A subscription admitted by a grant that
  expires or is revoked gets a `terminated` notify with reason `policy.terminated`, and a later `subscribe` presenting
  that grant gets `policy.blocked`. The revocation also binds the subject's relay for invites (§19.4).
- **(b) The same, but early withdrawal is local only:** the subject's device tells nothing to the authority, and a
  share ends only at `valid_until` (short shares make that acceptable).
- **(c) The capability-token design as sketched,** with a new subject→authority request to mint tokens.

**Draft choice: (a).** Ending a share early is the reason to have a share at all ("stop showing my presence to this
person"). (a) does it with one small message that also fills the gap §19.4 has left open for invites. Expiry is
enforced where the subscription lives, so the subscriber's client does not have to cooperate. Revocation stops
future notifies only; what was already shown stays shown, as P§7 says.

**Decided (2026-10-23, user: "147 (a)"): (a).** P§7 rewritten; §19.4 defines `grant-revocation` (new core message,
schema `grant-revocation.schema.json`), kept by the authority until the grant's `valid_until`; `grantee` is
informative (the match is by grant id and the revoking identity).

**Pinned.** `state/presence-share-ends-at-valid-until`, `-lapse-before-share-end`, `-revocation-ends-subscriptions`,
`-revocation-by-another-identity`, `-revoked-before-subscribe`, `payload/grant-revocation-*`,
`envelope/grant-revocation-accepted`.

**Implemented.** The browser revokes the grants it issued when a contact is removed; the CLI console's `revoke` sends
the revocation to the relay.

## 148. P§11 question 4 — presence in messaging groups

**Found (2026-10-23, drafting P§6).** M§11 activity already travels inside a conversation's MLS group, encrypted to
its members. P§11 asks whether a member's presence should also travel there.

Choices:

- **(a) Not in `presence/0.1`:** presence has one path, through the authority, under 144–147's policy. A client MAY
  show messaging activity (M§11) beside presence; the two are not combined.
- **(b) Members also send their presence as an M§11 activity,** combined with P§4.

**Draft choice: (a).** Two paths with different audiences would make a person's presence depend on which path a
watcher used. Encrypted presence (P§11 question 1) is the better reason to revisit this, and it waits for P§6 to
settle.

**Decided (2026-10-23, user: "148 (a)"): (a).** P§1 out of scope, P§11 question 3.

## 149. §9.3 — which targets an authority has "seen", for the uniform reject

**Found (2026-10-23, the independent TypeScript reading of P§6).** §9.3's anti-enumeration rule refuses targets the
authority "has never seen" exactly as unauthorized ones, but "seen" is not defined. The PoC (README authority rules)
counts a presence target as known when it is an identity the authority holds a device for, has a bound device, or has
a policy. A target named only by a capability the authority issued is not known, so the capability cannot admit
until that identity has bound once. impl-ts first read it otherwise and diverged both ways; it now matches.

Choices:

- **(a) Seen = has bound here (now or within the relay's retention, §13.3 spec-gap 131), or has a policy or an issued
  capability here.** A capability or policy the authority holds for a target is itself knowledge of it.
- **(b) Seen = has bound here, or has a policy here** (the PoC's rule; a capability alone does not count).
- **(c) Leave "seen" to the authority,** only requiring that the answer for an unseen target equal the one for an
  unauthorized target.

**Draft choice: (a).** An authority that issued a follow token for a target plainly knows it, and refusing the token's
holder until the target binds is surprising. The retention link keeps "seen" from growing forever.

**Decided (2026-10-23, user: "149 (a)"): (a).** §9.3 defines a seen presence target after the anti-enumeration rule
(bound within the §13.3 retention, or a policy or issued capability held for it); a publication target is seen while
published (unchanged). P§6 rule 3 points to it. Vector `state/presence-capability-makes-target-seen` (a capability
admits a target that never bound; nothing or another token is still `policy.blocked`); the harness, the Rust authority
and impl-ts count an issued capability. The authority trace keeps `context.identities` and current bindings as its
stand-in for retention: it models no retention clock.

## 150. §19.4 / P§7 — changing a grant, or ending a share and keeping calls

**Found (2026-10-23, the browser's grant controls).** A grant is issued only in answer to an introduction (§19.4
outcome 1; P§7: a share "is issued as any grant is"), and it is withdrawn whole. The browser grants
`dsip.invite` and `dsip.subscribe` in one grant, so a user who wants to stop sharing presence also stops the contact's
calls, and changing a share's audience or length means asking the contact to introduce again. Nothing in §19.4 says
whether a grantor may issue a grant without a fresh introduction, or answer one introduction with more than one grant.

Choices:

- **(a) Status quo.** One grant per introduction, withdrawn whole. A client that wants presence and calls separable
  must say so before granting; any change needs a new introduction. No spec change.
- **(b) A grantor MAY issue a further grant to an identity it holds a live grant for, without an introduction.** The
  new grant's `session` names the grant it follows (not an introduction). The grantor then revokes the old one if it
  replaces it. One mechanism covers narrowing (an invite-only grant, then revoke the old), a new audience and a new
  length. Needs §19.4 text, a schema change to the grant's `session` and vectors; the anti-spam bound is that the
  grantee already holds a grant from the same identity.
- **(c) An introduction MAY be answered by more than one grant.** Clients issue calls and presence as separate grants,
  so a share can be revoked alone. Changing an audience or length still needs a new introduction.

**Draft choice: (b).** It is the only choice that lets a user change a share without involving the contact, which is
what a share's controls are for; (c) helps only with the first of the two cases and (a) with neither. The bound keeps
it from becoming unsolicited contact: a grant can only follow a grant.

**Decided (2026-10-23, user: "150 (b)"): (b).** §19.4 "A grant that follows a grant": the new grant's `session` names
the live grant it replaces (no schema change; ids are ULIDs, so an introduction id and a grant id never collide), the
grantor withdraws the old one and SHOULD send its authority a `grant-revocation` for it, and the grantee holds the new
grant in place of the old one only when it holds a live grant with that id from the same identity; any other grant
whose `session` names neither is dropped. P§7 "Changing a share". Vectors `state/first-contact-regrant`,
`-regrant-expired`, `-initiator-regranted`, `-initiator-regrant-of-expired`, `semantic/grant-follows-held-grant`,
`-follows-unknown-grant` (context `held_grants`); the endpoint's local event `regrant`; fuzz endpoint target extended.

## 151. §19.4 — which grant admits an invite, and which one an invite names

**Found (2026-10-23, probing the three implementations while implementing spec-gap 150).** §19.4: "A live grant admits
an invite when the invite's `grant` names it **or** the inviting identity is the grantee — the `grant` field is an
optimisation, never a requirement". The three readings differ, and no vector separates them:

- Python and Rust admit when the inviting identity is the grantee of a live `dsip.invite` grant **and**, when the
  invite names a grant, it names that one. An invite naming a replaced or unknown grant is refused even though its
  sender holds a live grant: after a regrant (spec-gap 150), an invite in flight naming the old grant is refused.
- impl-ts admits when the invite names **any** live issued grant **or** the identity is a grantee. Bob's invite naming
  the id of a grant issued to Carol is admitted; so is Carol's naming a grant that does not exist.
- The sender side differs too: Python and Rust reference only a held grant that is live and has `dsip.invite`; impl-ts
  references any grant held from the callee, expired or presence-only.

Choices:

- **(a) Admission is by grantee only; `grant` is a hint.** An invite is admitted when its identity is the grantee of a
  live grant with `dsip.invite`; the `grant` field never admits and never refuses (a stateless relay may use it to find
  the grant). A sender names only a live `dsip.invite` grant it holds.
- **(b) Grantee, and the reference must match when given** (Python and Rust today): `grant` can refuse but never admit.
- **(c) The literal "or"** (impl-ts today): a reference to any live grant admits, whoever sends it.

**Draft choice: (a).** It is what "an optimisation, never a requirement" means; (b) makes the optimisation a way to be
refused (exactly the regrant race), and (c) lets anyone who learns a grant id call as its grantee.

**Decided (2026-10-26, user: "151 (a)"): (a).** Written into v0.17 §19.4. Vectors
`state/first-contact-grant-reference-is-a-hint` (an invite naming a replaced or unknown grant from the grantee is
offered; one naming another's live grant from an ungranted identity is refused) and
`state/first-contact-initiator-references-only-a-live-invite-grant` (an expired or presence-only grant is not named).
Python and Rust dropped the reference match, impl-ts the "or" and the sender's unfiltered reference; the endpoint fuzz
now also delivers presence-only grants. The vectors README said "matched by the invite's `grant` reference or by
grantee", which is what impl-ts followed; it now says grantee only.

## 152. P§11 question 1 / P§6 — presence encrypted to subscribers: how the key reaches them, and rotation

**Found (2026-10-23, the authority reads every record).** P§6's last paragraph accepts that the authority sees every
audience's states, and P§11 question 1 leaves encryption open, naming an MLS group per audience as one route.
`impl/docs/presence-encryption-design.md` worked the options (D1) and the rotation that removal needs (D3).

Choices (D1): **(a)** an MLS group per audience (removal is a Remove commit; presence then needs the messaging stack:
a hub, mailboxes, key packages per grantee device); **(b)** the audience key HPKE-sealed into the grant that admits
the subscriber (no new message; rotation is a new grant to each remaining grantee, which needs spec-gap 150 (b));
**(c)** a separate `presence-key` message (rotation leaves grants alone; adds delivery, retry and an admitted-but-no-key
window). D3: rotation **(i)** never, **(ii)** on removal, **(iii)** on a schedule and on removal.

**Draft choice: D1 (b), D3 (ii).** The key travels with the permission; rotation on removal is the only defence when
a former subscriber colludes with the authority, and removal is rare next to publishing.

**Decided (2026-10-23, user: "encryption now with (b) and D2–D6 as drafted"): D1 (b), D3 (ii).** P§12.3: a grant MAY
carry `presence_keys`, `{alg, enc, ct}`, HPKE to the grantee identity's key agreement key, info `dsip presence keys
v1`, AAD `id ‖ 0x00 ‖ from ‖ 0x00 ‖ to`, plaintext `{"keys": [{kid, key}]}` padded to a multiple of 256 bytes, holding
`main` and the grant's audience at the grantor's current epoch. P§12.5: rotation when a grant ends (revoked or past
`valid_until`), at most once per T-Presence-Rotate (P§8, 60 s, 0–3,600 s), and a grant that follows each remaining
grant (§19.4, spec-gap 150) carries the new keys without revoking it. Core §19.4 and §9.4 name the field. **Pinned**
(E1): `presence/grant-keys-*` (opening, splicing, scopes, padding), `payload/grant-presence-keys-*`. Rotation and
re-granting are E2 (state vectors, with spec-gap 159).

## 153. P§6 / P§12 — the audience on the wire when records are sealed

**Found (2026-10-23, same note, D2).** An audience label (`family`) tells the authority how the subject sorts its
contacts even when no state can be read. Choices: **(i)** keep the label; **(ii)** an opaque tag per audience.

**Draft choice: (ii).** **Decided (2026-10-23): (ii).** Working out D7 (a) (spec-gap 157) refined it: the subject's
devices must agree on the tag without exchanging anything, so it is derived, `k-` + base32 of 10 bytes of HKDF from the
identity's key agreement secret, the subject and the label (P§12.1), and stays the same across rotations (the epoch, in
`kid`, is what changes). **Pinned:** `presence/audience-tag`, `-per-label`, `-per-subject`, `-from-clamped-secret`.

## 154. P§4 / P§12 — a record the subscriber cannot read

**Found (2026-10-23, D4).** A subscriber without the key (or with an old one) holds a record it cannot read; the
authority cannot tell. Choices: **(i)** it counts as holding no record (the authority's assertion rule unchanged);
**(ii)** it counts as unknown, shown as "presence hidden".

**Draft choice: (i)**, and a client MAY say it holds presence it cannot read. **Decided (2026-10-23): (i).** P§12.4:
unreadable, in order, when no key is held for the `kid`, the decoded `sealed_state` is not 156 bytes, it does not open,
or the plaintext is not exactly `{"state": S}` with `S` a P§5 token; such a record takes no part in combining (P§4).
**Pinned:** `presence/open-record-*`, `presence/view-*` (`unreadable` lists the devices).

## 155. P§12 — what timing and size still say

**Found (2026-10-23, D5).** A sealed state's length would say which state it is, and a new record's timing says that
something changed. Choices: **(i)** accept both; **(ii)** pad (MUST) and refresh on a steady cadence (SHOULD).

**Draft choice: (ii).** **Decided (2026-10-23): (ii).** P§12.2: the plaintext is padded with spaces to exactly 128
bytes, so every `sealed_state` is 156 bytes; P§10 says a steady refresh keeps a change from showing in a record's
timing. Writing the vectors fixed the sealer's bytes (`{"state":"busy"}`, no whitespace) while a reader accepts any
JSON text of that one key. **Pinned:** `presence/seal-record` (the exact bytes), `presence/open-record-truncated`.

## 156. P§12 / §11.2 — versioning sealed records, and who is given them

**Found (2026-10-23, D6).** A subscriber that does not implement sealing cannot read a sealed record, and a subject
moving to sealing may still have such subscribers. Choices: per audience, or per record, or all at once.

**Draft choice:** sealed records name `presence/0.2`; a subject chooses per audience; no record is published in both
forms; a subscription whose `subscribe` does not list `presence/0.2` is given plain audiences only. **Decided
(2026-10-23): as drafted.** P§12.6: such a subscription is given no sealed record, and in its assertion their devices
count as holding none it sees; this applies to the subject's own devices too. P§12.2: a sealed record MUST name
`presence/0.2`, its `audience` is never `main`, and its `kid`'s scope is its audience (`main` without one): otherwise
`presence-sealed-invalid`, reason `presence.sealed-invalid` (P§9). Writing the record turned up that the field cannot
be `sealed`, as the design note had it: a record is addressed to its authority, and an addressee implementing
`sealed-body/1.0` refuses `sealed` without that extension in `dsip.critical` (§10.4); it is `sealed_state`. **Pinned:**
`state/presence-sealed-by-profile`, `-sealed-audience-beside-plain`, `-sealed-checked-as-plain`,
`semantic/presence-sealed-*`, `semantic/reason-presence-sealed-invalid-registered`, `payload/presence-sealed-*`,
`payload/presence-kid-*`, `envelope/presence-sealed-accepted`; fuzz targets `presence-admission` (sealed records,
subscriber profiles) and `presence-sealed` (opening).

## 157. P§12 — how the subject's own devices share the keys and the epoch

**Found (2026-10-23, working the construction).** Every device of the subject publishes, so all need the same key per
audience and epoch, and must agree on the epoch; the design note's D1–D6 did not say how.

Choices: **(a)** derive every key from the identity's X25519 key agreement secret, which every device of the identity
holds and no grantee does (§10.4), with the epoch in clear in `kid`, each device publishing at the highest epoch it has
seen; **(b)** random keys sent to sibling devices, sealed to the identity, through the authority or the mailbox (a new
message, its delivery and retry); **(c)** only one device publishes sealed records.

**Draft choice: (a).** No new message and no coordination beyond what P§6 rule 1 already gives; the authority learns
how many rotations each audience has had.

**Decided (2026-10-24, user: "157 (a)"): (a).** P§12.1: `s` is the secret after RFC 7748 clamping; tags as spec-gap
153; `kid` = scope (`main` or the tag) ‖ `.` ‖ epoch (decimal, no leading zeros); `key = HKDF-SHA256(s, "dsip presence
key v1" ‖ 0x00 ‖ subject ‖ 0x00 ‖ kid)`. P§12.2: AES-256-GCM, AAD `dsip presence v1 ‖ 0x00 ‖ subject ‖ 0x00 ‖ device ‖
0x00 ‖ audience ‖ 0x00 ‖ kid ‖ 0x00 ‖ u64be(seq) ‖ u64be(expires_at)`. P§12.5: a device's current epoch per scope is
the highest it has seen in its own identity's records or reached by rotating; every device re-grants the live grants
*it* issued when an epoch rises, its own rotation or a sibling's, since a device knows only its own grants (an offline
sibling's grantees cannot read the new epoch until it returns). **Pinned:** `presence/key-*`, `presence/seal-record`,
`presence/open-record-spliced-*`; the epoch rules are E2.

## 158. §13.2 — a replaced connection cannot tell it was replaced, so it reconnects

**Found (2026-10-24, the presence-audiences demo failing on main; PR #246).** §13.2 makes simultaneous connections from
one device to the same relay "undefined behavior in `ws/1.0`", and lets a relay "treat a new verified `hello` from an
already-bound device as replacing the prior connection" and "close the old one". The relay that closes it had no way to
say why, and the client no way to tell a replacement from any other drop; §13.2 "Keepalive and reconnection" then says it
SHOULD reconnect, with a fresh `hello` — which replaces the other connection, and the two connections of one device
replace each other in turn for as long as both processes live. Observed with two `dsip answer` processes of one device:
a replacement about every 0.5 s (each loss is a new outage to the client, so its backoff restarts at 1 s); and two tabs of
one browser profile (one device key) bound 11 and 10 times in 6 s. The browser had worked around it for peer relays by
sharing one connection per relay; the mailbox keeps a second connection as a standby beside the binding instead of
replacing it. #246 fixed a separate relay bug on the same path (the replaced connection's cleanup closed the new one too).

Choices:

- **(a) Name the replacement.** A relay that replaces a connection MUST send on it, before closing it, an `error`
  `transport.replaced` (a new `transport` token, valid on `error`). A client that receives it MUST NOT reconnect to that
  relay by itself — its device is bound there already — SHOULD tell its user, and MAY reconnect on the user's word. A
  client that does not know the token falls back to the category default, "reconnect/retry per binding rules", so old
  clients keep the loop; the registry entry says the token is the exception.
- **(b) Refuse the second hello.** The relay keeps the first connection. Locks out the common legitimate case, an old
  connection that is dead and not yet noticed (network change, NAT rebinding): refused until the 90 s Ping/Pong timeout.
- **(c) Leave it undefined; clients mitigate** (a client whose connection drops within seconds of binding keeps growing
  its backoff). Slows the loop, does not end it, and never tells the user why.
- **(d) Define several connections per device** (a standby, as the mailbox has, or delivery to the newest): which
  connection gets a frame, duplicates and session moves all need rules. A feature, not a `ws/1.0` fix.

**Draft choice: (a).** It keeps replacement, which a relay needs for a stale connection, and tells the replaced side the
one thing it cannot work out by itself, with the mechanism §13.2 already relies on (no silent drops on a live connection).

**Decided (2026-10-24, user: "158 (a), transport.replaced"): (a).** §13.2 Connection model gains the rule (relay MUST
send `transport.replaced` on the replaced connection before closing it; the client MUST NOT reconnect by itself, SHOULD
tell its user, MAY reconnect when asked), "Keepalive and reconnection" says such a close is not an unexpected loss, §15
registers `transport.replaced` (error; the client does not reconnect, unlike the category default), A.14 lists it.

**Pinned.** `semantic/reason-transport-replaced-registered` (registered on `error`, no fallback) and
`semantic/reason-transport-replaced-on-reject` (outside its valid-on column: accepted with `reason-not-valid-on-type`,
spec-gap 10). Reconnection is not modelled by any vector kind, so the wire behaviour is pinned by
`demos/relay-rebind-demo.sh` (CI: a frozen client, resumed, reads `transport.replaced` and stops; two live processes of
one device give one rebinding, and the older stops) and `web/test/relay-replaced.mjs` (two tabs of one profile: the first
says it was replaced and binds once, the second stays bound). Implementations: the relay sends the error and closes the
old connection cleanly; `dsip-transport`'s agent returns `Error::Replaced` instead of reconnecting (the CLI stops with
it); the browser's `Relay.replaced()` stops reconnection, for its relay (status line and a notice) and for peer relays.
The mailbox does not replace a connection (its second connection is a standby) and is unchanged.

## 159. P§12.5 / P§7 — a rotation grant leaves its predecessor admitting

**Found (2026-10-24, writing P§12.5).** A rotation re-grants every remaining grantee with a grant that follows theirs
(spec-gap 150) and does not revoke the old one, so nobody watching is cut off. The authority then holds two grants that
admit the same grantee, and the subscription it already has was admitted by the old one. When the share later ends,
the grantor revokes the grant it holds now, the newest: the subscription the old grant admitted keeps running, and the
old grant still admits a renewal, until its `valid_until`.

Choices:

- **(a) Ending a share revokes its whole chain.** The grantor revokes every grant of the chain still before its
  `valid_until` (rotation keeps `valid_until`, so the chain is the grants that followed one another by rotation, and the
  grantor's devices know them because each issued its own). Nothing changes at the authority.
- **(b) A rotation grant revokes its predecessor**, and the grantee re-subscribes with the new grant at once: one short
  gap in its notifies per rotation, and a rotation burst becomes a burst of re-subscriptions.
- **(c) The authority links them:** a grant whose `session` names a grant stands in for it, so revoking either ends
  what both admitted. The authority must keep the chain, from grants it was shown in `claims`.

**Decided (2026-10-25, user: "159 (a)"): (a).** It keeps the authority as it is and costs one revocation per link, at a
moment that is already rare (a share ending). P§12.5 gains "Rotation chains"; P§7's ending and changing a share revoke
the chain. In the endpoint traces (`impl/vectors/README.md`), `revoke` and `regrant` emit `{"revoke": [ids]}`: the grant,
then its chain newest first.

## 160. P§8 — a publisher that waits exactly the publish interval is refused

**Found (2026-10-25, CI on PR #248: web test `presence`, "no record of Bob's was refused").** P§8 measures the publish
interval between two records the authority *accepted*, on its own clock in whole seconds. A publisher can only measure
from when it *sent*. A record that crosses a second boundary in transit, followed by one that does not, arrives 4 s
after the first by the authority's clock although the publisher waited 5 s, and is refused `policy.rate-limited`
(it is sent again after `retry_after`, so presence recovers, but a conforming publisher was refused). The same holds
for a retry at exactly `retry_after`.

Choices:

- **(a) Editorial note in P§8:** the interval is the authority's, so a publisher leaves a margin for transit and
  whole-second clocks (the reference publisher waits interval + 1 s, and `retry_after` + 1 s). No wire change.
- **(b) Measure at the record:** the authority compares the records' `issued_at`, which the publisher controls. A
  publisher could then backdate within the replay window to send a burst, which the interval exists to prevent.
- **(c) Tolerance at the authority:** the authority accepts at interval − 1 s. It moves the margin, but a publisher
  still cannot know what the authority will allow.

**Decided (2026-10-25, user: "160 (a)"): (a).** P§8 gains the note after its table. The reference publisher
(`dsip_broadcast::presence::HOLD_BACK_S`) waits the interval + 1 s, and `retry_after` + 1 s; the authority rule and its
vectors are unchanged.

## 161. P§12.5 — which scopes an ending grant rotates

**Found (2026-10-25, writing the E2 endpoint traces).** P§12.5 rotated `main` and the audience whenever "a grant that
admits presence ends". Two cases read badly. A grant issued before its scopes were sealed carried no keys: its grantee
holds nothing to lose, yet every grant would be re-granted. A share changed by a following grant (P§7, spec-gap 150)
ends the old grant, so `main` rotates and every grantee is re-granted, although the following grant gives the same
grantee `main` again at once.

Choices:

- **(a) Rotate what the grantee loses:** the scopes whose keys the ended grant carried, except a scope the grant that
  changed the share carries too. Moving a grantee from `family` to no audience rotates `family` only; a change of
  length rotates nothing.
- **(b) As written:** `main` and the audience of every ended grant that admits presence, keys or not.
- **(c) Never on a change:** a changed share rotates nothing. A grantee moved out of an audience then keeps reading it.

**Decided (2026-10-25, user: "161 (a)"): (a).** P§12.5 keeps the text as drafted; the E2 endpoint traces pin it.

## 162. P§12.3 — a grant whose `presence_keys` cannot be sealed or opened

**Found (2026-10-25, writing the E2b core).** P§12.3 says a grant that admits a presence subscriber to a sealed record
MAY carry `presence_keys`, and P§12.4 says how a record fails to open, but neither says what becomes of the grant when
its keys cannot be sealed (the grantor cannot resolve the grantee identity's key agreement key) or cannot be opened (an
unknown `alg`, a failed HPKE open, a plaintext naming a foreign scope).

Choices:

- **(a) The grant stands without keys:** a grantor that cannot seal sends the grant without `presence_keys`; a grantee
  that cannot open them holds the grant as if it carried none. The grant still admits at the authority (P§6), and the
  subject's sealed records stay unreadable to the grantee (P§12.4, `presence-key-unknown`) until a following grant
  (P§12.5) carries keys it opens.
- **(b) The grantee refuses the grant:** it drops the whole grant, so it holds no admission it cannot use. The grantor
  is not told, and the grant still admits at the authority.
- **(c) The grantor does not issue it:** a grant for a sealed scope is refused locally when its keys cannot be sealed.

**Decided (2026-10-25, user: "162 (a)"): (a).** Every reason a grant exists other than presence (`dsip.invite`) is unaffected by its keys, and
the failure shows where P§12.4 already shows it. Written into P§12.3 as drafted; `dsip-endpoint` `Core` implements it
(`Impl:` notes in `core.rs`, `tests/presence_keys.rs`).

## 163. §11.2 / §11.4 — what a 1.x revision may add, when the schemas are closed

**Found (2026-10-27, assembling 1.0).** §11.2 says minor versions are backward-compatible, and 1.0 promises that a
later 1.x keeps every conformant 1.0 implementation conformant. But every core payload schema is closed
(`additionalProperties: false`), and the vectors pin it (`payload/invite-unknown-top-level-field` and seven more
`*-extra-field*` vectors expect `schema-invalid`): a 1.0 receiver rejects a field it does not know. A 1.x that adds
an optional field to an existing core message would therefore break 1.0 peers — as v0.17's `grant`
`presence_audience` and `presence_keys` would have broken a v0.16 receiver.

Choices:

- **(a) Closed schemas; new fields negotiated.** No wire change. A 1.x may add message types (a 1.0 receiver refuses
  them as unknown types, §12.1), registry entries (category fallback, §15), profiles and extensions. A field added to
  an existing core message is defined by an extension or profile, and a sender includes it only for a receiver known
  to support it: its `dsip.profiles` or `dsip.extensions` in a message it sent, its `hello` capabilities, or its DID
  document. Anything else — a field every receiver must accept, a changed rule, a removal — is 2.0.
- **(b) Must-ignore unknown fields.** 1.0 opens the schemas' top level; 1.x adds optional fields freely. A wire
  change at 1.0: the extra-field vectors flip to accept, all three implementations change, and an unknown field no
  longer fails loudly.
- **(c) Closed schemas; any new field is 2.0.** 1.x adds only message types, tokens, profiles and extensions.

**Decided (2026-10-27, user): (a).** Written into 1.0 as §11.4 "Stability of Core 1.0"; no schema or vector changes.

## 164. M§4.1 — whether a mailbox's operator may end an enrolment

**Found (2026-10-29, service nodes S5 in dsip-rs: `dsip-mailbox admin release`).** M§4.1 names two ways an enrolment
ends: the identity's `release` and, at the operator's choice, idle expiry. An operator who wants a place back now (a
full mailbox, an abusive identity, a test account) has neither: a release comes only from a device of the identity, and
idle expiry waits `mls_retention_s` after the last `hello`.

Choices:

- **(a) The operator MAY end an enrolment**, with the same effects as a release: everything held for the identity is
  deleted, its bindings closed, its place freed. No message is sent. A configured identity is not ended this way; the
  operator removes it from the configuration.
- **(b) Only the two ways.** An operator who wants a place back closes the mailbox's bindings and waits for idle
  expiry, or enlarges the bound.

**Decided (2026-10-30, user: "164 (a)"): (a).** It is a local action of the mailbox and changes nothing on the wire,
so §11.4 allows it in 1.0 (A.16). M§4.1 gains "By its operator". The `enrolment-trace` gains the event
`{operator_release: {identity}}`, which emits `released {cause: "operator"}` for an enrolled identity and nothing for
any other (`enrolment-operator-ends-an-enrolment`, `enrolment-operator-end-spares-configured-and-unserved`).

## 165. E§2 — a `device-event` from a device without `dsip.events`

**Found (2026-10-31, auditing the Device Events Profile for 1.0).** E§2 delegates a gateway with the capability
`dsip.events`, but says nothing of what a member does with a `device-event` whose sender's device lacks it. No
implementation checked it, so any member device of the alarm group could raise an alarm, and an escalation agent
(E§6) would call someone for it.

Choices:

- **(a) Refuse it.** The member's content check refuses it with the existing token `delegation-capability`; it never
  reaches the alarm list. An `alarm-ack` needs no capability: any member may acknowledge.
- **(b) Render it, marked as not from a gateway, and keep it out of the alarm list and escalation.**
- **(c) Informational.** The capability is advice to operators; members do not check it.

**Decided (2026-10-31, user): (a).** E§2 gains the rule. Kind `messaging`'s `check: "object"` gains
`context.leaf_capabilities`, the capabilities of the sender leaf's device delegation (absent is none), and a
`device-event` without `dsip.events` there is `delegation-capability`, after `content-body`
(`content-device-event-without-capability`, `content-device-event-capabilities-absent`).

## 166. E§5 — the shape of a `device-event`'s and an `alarm-ack`'s body

**Found (2026-10-31, auditing the Device Events Profile for 1.0).** M§8.2 requires `event` on a `device-event`, and
`alarm` and `state` on an `alarm-ack`, and the vectors checked only that they were present. What `event` holds
(`source`, `alarm`, `heartbeat`) and what a member does with an `alarm-ack` whose `state` is neither `ack` nor
`closed` were not stated.

Choices:

- **(a) A minimal shape.** Required members and their types only; members not named are ignored; tokens keep their
  registry fallbacks; an unknown `alarm-ack` `state` is accepted and ignored by the alarm list.
- **(b) The full shape.** Every member E§2 and E§5 list (`raw.snmp`, `raw.syslog`, `usm`, `tsm`, `signed`,
  `syslog_gap`, …), each as a body rule.
- **(c) Presence only**, as before.

**Decided (2026-10-31, user): (a).** E§5 gains **Bodies**; `impl/vectors/README.md` states them exactly (kind
`device-events`, **Content bodies**), and a broken one is `content-body`. `source` is required unless `heartbeat` is
present: E§5 never gave a heartbeat one, and its sender is the gateway itself. The alarm list ignores an `ack` with an
unknown `state` (`alarm-ack-unknown-state-ignored`), so a later revision can register one.

## 167. E§4 — an inform's clear when a clear for the same alarm is held

**Found (2026-10-31, auditing the Device Events Profile for 1.0).** E§4's hold-down deposits an event from an SNMP
inform at once, so an inform's clear is never held. It did not say what happens to a clear already held for the same
alarm: left alone, it is deposited when due, a second clear that members count as a repeat.

Choices:

- **(a) The inform's report drops it**, as a raise for the same alarm does: the alarm's state is settled by the
  inform's report.
- **(b) It stays, and is deposited when due.**

**Decided (2026-10-31, editor's proposal, to be confirmed): (a).** It matches the raise rule and deposits one clear
for one state. The hold-down traces' `report` gains `inform: true` (`holddown-inform-clear-not-held`,
`holddown-inform-clear-drops-held-clear`).

## 168. E§3 — the bytes of the gateway's SNMPv3 Reports and Responses

**Found (2026-10-31, auditing the Device Events Profile for 1.0).** E§3 named what the gateway answers (a Report for
discovery and for an inform outside the time window, a Response once an inform's event is stored) but not its bytes,
and the vectors only said whether a Report was sent. A device that cannot read the Response retries the inform
forever. RFC 3412, 3414 and 3416 settle most fields: `msgID` copied (RFC 3412 §6.2, §7.1 step 2b); a Report at
noAuthNoPriv for discovery and authNoPriv for the time window (RFC 3414 §3.2 steps 3b, 7a; RFC 3412 §7.1 step 3d),
never reportable (§6.4); its contextEngineID the local engine's and contextName "" (§7.1 step 3d); the local
engine's boots and time (RFC 3414 §3.1 step 6); the counter after it was incremented; a Response with the inform's
request-id and variable bindings, error status and index 0 (RFC 3416 §4.2.7), at the inform's security level; the
AES salt the sender's own (RFC 3826 §3.1.2.1). They leave open:

1. a Report's request-id when, as always for a USM error, the PDU was not read: RFC 3412 §7.1 step 3c4 gives 0, but
   step 3a says "if possible";
2. `msgMaxSize` ("implementation-dependent", §7.1 step 7c);
3. a Response's contextEngineID and contextName (supplied by the application, RFC 3413);
4. the encoding, which BER lets vary;
5. which `msgFlags` bits besides auth and priv a Response carries.

**Decided (2026-10-31, user: pin the bytes before 1.0; values chosen by the editor, to be confirmed):**

1. request-id 0, the literal reading; a Report is matched by its `msgID` (RFC 3412 §6.2);
2. 65507, the largest UDP payload;
3. the inform's, as E§3 already says for TSM;
4. the shortest lengths and integers, and the inform's VarBindList copied as received, never re-encoded;
5. only the auth and priv bits (`& 0x03`).

`check: "snmp-answer"` (README, kind `device-events`) pins them for USM Reports and Responses and for TSM Responses
and discovery answers (`snmp-answer-*`).

## 169. W§4 — how a waker is authorized to wake a device

**Found (2026-10-31, app plan stage A1; `impl/docs/wake-profile-outline.md`).** §13.3 makes waking a sleeping device
the relay's job and says push is centralized, but not who may ask a push gateway to wake whom. RFC 8599 hands the
server a bearer token: whoever holds it can push. In DSIP the token goes to relays and mailboxes run by anyone, so a
bearer token lets any of them, or anyone it leaks to, wake the phone.

Choices:

- **(a) A device-signed registration** naming the waker, the gateway and the handle, with a `not_after`. The waker
  shows it to the gateway with every wake; the gateway checks it is signed by the key the handle names and that the
  waker signed the wake. Offline: no gateway round trip per waker, and the gateway keeps no table.
- **(b) Per-waker tokens issued by the gateway.** The device asks the gateway for a token for each waker. The gateway
  keeps them, and adding a relay or mailbox needs the gateway.
- **(c) A bearer token**, as RFC 8599.

**Decided (2026-10-31, user: "all (a)"): (a).**

## 170. W§4 — where a device gives a waker its push address

**Found (2026-10-31, as 169).** The app plan put the address "in its `hello` or its `mailbox-config`". A binding
ends with its connection, and a sleeping device has none, so the address must outlive what it rides in; and a field
in `hello` or `mailbox-config` is a new field in a closed core or profile message (spec-gap 163).

Choices:

- **(a) A new message, `wake-register`**, the same to a relay and a mailbox, answered `accepted` or `error`; the
  waker holds the registration until it ends (spec-gap 174).
- **(b) Fields in `hello` and `mailbox-config`**, negotiated as §11.4 allows, held past the binding by rule.

**Decided (2026-10-31, user: "all (a)"): (a).**

## 171. W§6 — what a wake may carry

**Found (2026-10-31, as 169).** §13.3: "the push payload need carry nothing but a wake signal". iOS needs a call
reported the moment a VoIP push arrives, before the app can bind, so a bare signal rings as "unknown" until the invite
arrives. APNs and FCM bound a payload at 4 KB, under an invite with its offer.

Choices:

- **(a) Kind and session, plus a hint sealed to the device**: HPKE (M§6.9's suite) to a key in the registration,
  holding the invite's `from` and `on_behalf_of`. The app shows the contact it already holds; neither the gateway nor
  the provider sees the caller. The hint is the relay's claim, replaced by the verified invite.
- **(b) Kind and session only.**
- **(c) The held envelope sealed to the device.** Does not fit for an invite.

**Decided (2026-10-31, user: "all (a)"): (a).**

## 172. W§5 — when a waker wakes, coalescing and retries

**Found (2026-10-31, as 169).** Nothing says which held traffic wakes a device, how a woken call that is cancelled
before the device binds is ended on its screen (Apple requires the call reported), how often messages may wake it,
or whether a failed wake is retried.

Choices:

- **(a)** `call` once per held invite per device, including legs of an identity-addressed invite; `call-ended` when
  the relay drops a held invite it woke for before the device bound (cancel or expiry); `message` for a stored item
  while the device is unbound, at most once per W-Coalesce (60 s) per device, never for an `ephemeral` deposit; one
  retry for a transport failure, before the wake's `expires`; none for an answered wake. Call timing is untouched:
  T-Establish ends an attempt whose device does not bind in time.
- **(b)** As (a) without `call-ended`: the app ends a call whose invite does not arrive.
- **(c)** Wakes for calls only; messages wait for the next time the app runs.

**Decided (2026-10-31, user: "all (a)"): (a).**

## 173. W§3, W§5 — how wakers and devices reach the gateway

**Found (2026-10-31, as 169).**

Choices:

- **(a) HTTPS POST of a signed envelope** to the `DSIPWake` service endpoint in the gateway's DID document, answered
  with a signed envelope: verified with the same code as every envelope, stateless for the gateway.
- **(b) A `ws/1.0` binding** with `hello`: a connection held from every waker to the gateway.

**Decided (2026-10-31, user: "all (a)"): (a).**

## 174. W§4 — when a registration ends

**Found (2026-10-31, as 169).**

Choices:

- **(a)** At its `not_after` (at most W-Registration cap, 30 days, after `issued_at`); when replaced by the device's
  next registration (one per device per waker); on `wake-register` `remove: true`; when the gateway answers
  `wake.registration-ended` or `wake.not-authorized`; when the device's delegation is revoked or expires; and when
  the waker forgets the device (§13.3 retention, M§4.4).
- **(b)** As (a) without a lifetime: a registration lasts until one of the other events.

**Decided (2026-10-31, user: "all (a)"): (a).**

## 175. W§3 — what identifies a device to the push gateway

**Found (2026-10-31, as 169).** The gateway must tie a handle to whoever may sign registrations for it. Using the
device DID tells the app's publisher every device that runs the app and, through delegations, its identity.

Choices:

- **(a) A per-enrolment wake key**: an Ed25519 key the device makes for the enrolment, signing the enrolment and the
  registrations. The gateway never learns the device's DID; the waker sees the registration arrive on the device's
  binding, so it needs no link either.
- **(b) The device DID.** One key fewer.

**Decided (2026-10-31, user: "all (a)"): (a).**

## 176. W§4.2 — whether `wake-register` at a mailbox is an owner operation

**Found (2026-11-01, implementing the mailbox's `message` wakes in dsip-rs).** W§4.2 says a waker needs no capability
beyond binding's (§13.2; M§4.3 for a mailbox), and lists four checks, all on the registration. Any device can bind to
a mailbox with a verified `hello`, whether or not the mailbox serves its identity (M§4.1). A registration from an
identity the mailbox does not serve can never be used, since nothing is stored for it, but the mailbox would keep it
for up to W-Registration. The Messaging Profile has a rule for this case already: an owner operation (`sync`,
`key-packages`, `mailbox-config`) from an identity not served either enrols it, while the operator's bound has room,
or is refused `mailbox.not-served` (M§4.1, spec-gaps 115, 130).

Choices:

- **(a) An owner operation.** Before W§4.2's checks, a mailbox treats `wake-register` as M§4.1 treats an owner
  operation: an identity it serves registers; one it does not serve enrols by it, or is refused `mailbox.not-served`.
  A relay is unchanged (§13.6 decides whom it serves at binding).
- **(b) As drafted.** Any bound device registers; a registration of an identity the mailbox does not serve is kept
  and never used.

**Decided (2026-11-01, user: "176 (a)"): (a).** W§4.2 says so; dsip-rs's mailbox implements it (`dsip-mailbox`'s
`service.rs`, `crates/dsip-mailbox/tests/wake.rs`). No vector changes: the `wake/` vectors' register checks are the
profile's own, run after the binding's.

## 177. §9.3 — whose subscription a renewal replaces

**Found (2026-11-01, sealed presence on the native phone, dsip-rs #30).** §9.3: subscriptions "expire unless renewed
by a fresh `subscribe` for the same `target`+`events` (which replaces the prior subscription)", and `expires_in: 0`
"terminates a matching subscription". Neither says the same *what*: the subscriber's identity or the subscribing
device. dsip-rs's authority (`dsip-broadcast` `authority.rs`) matches per subscriber identity, so a second device of
one identity that subscribes to the same target replaces the first device's subscription, and only the second is
notified (the authority notifies the subscription's `device`). Two cases break:

- P§12.5: each device of a sealing subject watches its own identity (P§6 rule 1) to learn the epochs its siblings
  reach. With two devices, only the last to subscribe holds that watch; the other never moves to a sibling's epoch,
  and grantees given only the new key cannot read it (`presence-key-unknown`).
- A user's phone and laptop following the same contact: each renewal moves the subscription to the device that
  renewed, and the other's view goes stale until it renews in turn.

Choices:

- **(a) Per subscribing device.** A subscription belongs to the device that sent the `subscribe` (its `from`). A
  renewal or `expires_in: 0` matches the same device, `target` and `events`. Each device of an identity holds its
  own, and is admitted, counted and notified on its own. A grant presented by one device admits that device's
  subscription only. A revocation (P§7) ends every subscription the grant admitted, whichever device holds it.
- **(b) Per subscriber identity, notified to every bound device.** One subscription per `(identity, target, events)`,
  as now, delivered to each of the identity's devices bound at the authority. This needs a bound-device fan-out the
  authority does not otherwise do. A device bound elsewhere (a subscriber reaching a hint-located authority, §9.3)
  is not bound there, so it is still missed.
- **(c) Per subscriber identity, as implemented.** The last subscribing device holds it. P§12.5's own watch then
  works for one device only, so the profile would have to say that siblings learn epochs some other way.

**Decided (2026-11-01, user: "(a) Per device"): (a).** §9.3 says so, in place (A.16). Vector
`state/broadcast-authority-renewal-per-device`: two devices of one identity subscribe to one target, both are
notified, and one's renewal and termination leave the other's in place (the Python harness matching per identity
fails it). The Python harness, impl-ts and dsip-rs's authority match on the subscription's device.

## 178. W§3, W§5.3 — a `message` wake to an iOS device has no token APNs will take

**Found (2026-11-06, iOS PushKit in the app, dsip-app A5d-3).** W§2 says an iOS device holds "a PushKit VoIP token",
W§3 enrols one token per enrolment with `app` "the APNs topic (the bundle ID with `.voip`)", and W§5.3 sends a
`message`-class push as `apns-push-type: alert` with `mutable-content: 1` on "the app's bundle ID" topic to the
**same** token (dsip-push strips `.voip` from `app`). APNs refuses that: a PushKit VoIP token is issued for the `.voip`
topic only. An alert push needs the separate device token from `registerForRemoteNotifications`, and APNs answers a
VoIP token on the bundle topic with 400 `DeviceTokenNotForTopic`. So no iOS device can get a `message` wake as the
draft stands. Android is not affected, because FCM has one token for both classes.

A `message` cannot move to PushKit. Apple ends VoIP delivery to an app that does not report a call to CallKit for
every VoIP push.

Choices:

- **(a) Two enrolments per iOS device.** One token per enrolment (W§3 unchanged): the VoIP token enrolled with
  `app` `<bundle>.voip`, the alert token enrolled with `app` `<bundle>`. Each gives its own handle and registration.
  The device registers the `.voip` one with relays (`call`, `call-ended`) and the bundle one with mailboxes
  (`message`). W§5.3's `message` row then uses the handle's `app` as its topic, not one derived from it. Nothing new on
  the wire. The cost is two enrolments and two refreshes for one iOS device.
- **(b) Two tokens in one enrolment.** `wake-enrol` gains an optional `message_token` (APNs only). The handle stands
  for both, and the gateway picks one by class. One registration serves both wakers. This is a schema change, and
  the handle grows.
- **(c) Calls only on iOS.** iOS devices get no `message` wakes. The mailbox is fetched on open, or on the user's own
  background refresh. W§5.3's `message` row becomes FCM only. This is simplest, and it drops iOS message wakes.

**Decided (2026-11-06, user: "(a) for gap 178"): (a).** It keeps one token per handle, which every other rule
assumes (a registration ending on APNs 410, W§5.3's `wake.registration-ended`). In place in the draft:

- W§2: an iOS device holds two tokens.
- W§3: `app` is the topic of the token, the `.voip` topic or the bundle ID. An enrolment is one token, each under its
  own wake key.
- W§4.2: the VoIP handle is registered with relays, the alert handle with mailboxes.
- W§5.3: the `message` row's topic is the handle's `app`.

Vectors: `wake/enrol-apns-alert-token` (a gateway pushing for both topics accepts the alert token's enrolment) and
`wake/gateway-message-apns-alert-token` (a mailbox's `message` wake is forwarded on the alert handle, its `app` as
given). Python, impl-ts and dsip-rs at c31b392 already agree: the gateway check forwards the handle's `app`
unchanged. dsip-rs's `dsip-push` APNs adapter derived the message topic by stripping `.voip`; it now takes the
handle's `app`. The iOS app's alert token and notification service extension follow in dsip-app.

## 179. §7.3, §19.4, M§6.9, P§12 — a `did:key` identity's key agreement secret is its signing key

**Found (2026-11-06, dsip-app A6c, adding a second device).** Sealed introductions (§19.4, M§6.9), sealed bodies
(§10.4) and sealed presence (P§12) are sealed to the identity's X25519 key agreement key. "Every device acting for an
identity holds that identity's key agreement private key" (§10.4). For `did:key` that key is the one the method
derives from the Ed25519 key. Its private half is the first 32 bytes of SHA-512 of the Ed25519 seed, clamped. That is
exactly Ed25519's secret scalar, and that scalar is all an Ed25519 signer needs: a verifier never checks how the
nonce was made. So a device that can open what is sealed to a `did:key` identity can also sign as that identity:
delegations, revocations (§7.4, §7.5), grants. Nothing in the spec says so.

Decision 5 (a) of the app plan, the identity key on one device and later devices holding only device keys and
delegations, is therefore impossible for a `did:key` identity whose later devices take first contact or follow
sealed presence. §7.3's separation of identity and device keys holds for signing only. M§6.9 lets a `did:web`
identity publish an independent X25519 key (spec-gap 55). A `did:key` identity has no document to publish one in.

Choices:

- **(a) A key agreement delegation.** The identity signs a credential naming an independent X25519 public key:
  `{"type": "KeyAgreementDelegation", "subject": "<identity>", "key": "<multibase X25519>", "issued_at", "expires_at"}`,
  in the delegation's envelope form. Its private half goes to every device acting for the identity, and no device
  then needs the identity key to open anything.
  - A sender seals to it in place of the derived key when it holds a verified one for the recipient. It finds one
    where it finds the recipient's devices: in the recipient's signed reachability hint (a new optional member,
    verified against the identity like the hint's delegation, §8.3), and in a grant (P§12).
  - With none, the sender seals to the derived key as now, and only devices holding the identity key open it.
  - A `did:web` identity's document `keyAgreement` stays authoritative (§8.1). The credential is for `did:key`
    identities, and is ignored for an identity whose document names one.
  - Rotation: a new credential replaces the old one, as a key-rotation does (§7.5).
  - Costs: a credential type, a hint member, sender logic, and vectors. It is a 1.x addition (§11.4).
- **(b) State it, and leave the arrangement.** §7.3 and M§6.9 say that for `did:key` the key agreement secret is
  the signing key. A `did:key` identity's every device that opens sealed content holds the identity key in effect,
  and separation needs `did:web` with an independent `keyAgreement` key. No wire change. The app's decision 5 (a)
  then holds only for `did:web`.
- **(c) Seal to devices.** The sender seals once per device of the recipient, using device keys from the hints, so
  no shared secret exists. Devices the sender does not see (no hint, or hints withheld) never get it. Each sealed
  item grows with the device count, and an introduction to a newly added device is lost. Spec-gap 55 (b) rejected
  this for introductions.

**Decided (2026-11-06, user: "(a) KA delegation"): (a), with (b)'s statement.** In place:

- **Core §7.3:** the derived secret is the signing scalar, stated. The `KeyAgreementDelegation` credential: its form,
  its verification, which delegation is current, and the key agreement key of a DID (document, else delegation, else
  derived).
- **§10.4 rule 3:** the recipient key in that order. A delegation a hint carries is the subject's own credential, not
  hint data.
- **M§6.9 and P§12.1:** the delegation's key. A new key is a rotation (P§12.5).
- **DHT Hints Profile:** the optional `key_agreement` member, and the hint refused when it does not verify.
- **Schemas:** `key-agreement-delegation` in the core set; the hint's member.
- **A.16:** a line.

Vectors: `key-agreement/` (credential verification in order `credential-invalid` → `schema-invalid` →
`not-subject-signed` → `subject-mismatch` → `validity-invalid` → `not-yet-valid` → `expired`; the recipient key) and
`dht/key-agreement-*` (`key-agreement-invalid`). Carrying the delegation in an introduction or a grant is left for
when a sender needs it beyond hints.

## 180. M§5.4, §13.2 — an `items` page too large for the cap: nothing tests it, and a device cannot recover

**Found (2026-11-11, dsip-app on Android).** The phone showed "Not connected to your mailbox" once a second. Its
mailbox (dsip-mailbox 0.4.0) held 54 items and answered `sync` (`since: null`) with all of them in one `items`
envelope of about 80 KB. The phone closed with 1009 (§13.2), reconnected, synced from the same cursor, and got the same
envelope, forever. dsip-mailbox paged by item count only. M§5.4 already says a mailbox MUST paginate so every `items`
envelope fits the cap; the implementation broke that, and two things let it ship:

1. **Nothing in the suite can see it.** Mailbox traces state which items an `items` carries and its `next`, never its
   encoded size, so no vector checks that a page fits 65,536 bytes, and three implementations agreed on a mailbox
   that does not.
2. **A device has no way out.** When its own mailbox sends an envelope over the cap, the spec's only response is
   closing (1009) or `transport.envelope-too-large`, and the device's only next step is the same `sync`. `limit` is
   the device's, but nothing says to lower it, and lowering it does not help if one page of `limit` items is still
   too large.

The dsip-mailbox fix (dsip-rs #56, released in v2026.11.11.1, mailbox 0.4.1) fills a page with the longest prefix of
items that fits, and sets `next` to the last cursor it carries.

Choices:

- **(a) Test the MUST.** Mailbox traces gain an encoded-size check: every `items` an implementation emits is
  serialized and signed as it would go on the wire, and a trace fails when one exceeds 65,536 bytes. A vector
  deposits enough items near `MAX_MLS_BYTES` that `limit` items cannot fit, and expects two or more pages, each
  `next` the last cursor carried. No spec change.
- **(b) A device recovery rule (M§5.4).** A device whose mailbox sends an envelope over the cap SHOULD sync again with
  a smaller `limit` (halving, down to 1, which `MAX_MLS_BYTES` guarantees fits), and MUST NOT retry the same `sync`
  unchanged at once. Gives interoperation with a mailbox that pages by count. A 1.x clarification (§11.4).
- **(c) Both.**
- **(d) Neither:** the MUST stands, and the fix is the implementation's.

**Recommended: (c).** (a) catches the next implementation that pages by count; (b) keeps a device from looping on a
mailbox that does anyway, at the cost of one sentence.

**Decided (2026-11-11, user: "(c) for gap 180"): (c).** In place:

- **M§5.4:** the cap is on the encoded envelope, signature included, so a page may hold fewer than `limit` items and
  paging by count alone does not satisfy the MUST. A device sent an envelope over the cap SHOULD sync again from the
  same `since` with half the `limit` it last sent, at least 1 (one that sent none sends a `limit` of its choosing), and
  MUST NOT send the same `sync` unchanged at once; at a `limit` of 1 the mailbox is at fault (`MAX_MLS_BYTES`) and the
  same `sync` waits out the §13.2 reconnection backoff. The reduced `limit` holds until the device restarts.
- **Core A.16** and **M-B** (within 1.0): a line each. Nothing on the wire changes (§11.4).

Vectors: `messaging/items-pages-*` (5: the check `items-pages` signs and measures real frames; the expectation is what
every conforming paging shares, never where it splits) and `messaging/resume-too-large-*` (3: `resume-trace`
`too_large`, `context.limit`, `backoff`). A mailbox paging by count sends 220 KB, 71 KB and 178 KB frames on three of
them. Python, impl-ts and dsip-rs agree; `fuzz.py`'s resume traces carry `too_large`.

In dsip-rs the `items-pages` runner calls the function the mailbox service pages with (`dsip_messaging::wire::fit_items`,
moved from `dsip-mailbox`), so the vector tests the code that sends the frames: the mailbox trace model, which the
vectors had tested before, never paged by bytes. A device that sent no `limit` sends 100 after the first refusal
(`Impl:`, `LIMIT_AFTER_TOO_LARGE`).

## 181. B§3.4, §17.1 — no video codec is mandatory, so two endpoints doing video may share none

**Found (2026-11-13, planning video for dsip-app).** B§3.4 makes only Opus mandatory. Video codecs are listed with
no requirement, and Core §17.1 asks for "at least one audio codec" only. The platforms the reference app runs on
encode different sets: Apple (VideoToolbox) and Windows (Media Foundation) H.264 only; Android (MediaCodec) and Linux
(libvpx, OpenH264) H.264 and VP8. Two conformant endpoints that both do video can offer disjoint codecs, and the call
falls back to audio with nothing to say why.

Choices:

- **(a) H.264 constrained baseline MUST for an endpoint that offers or accepts video, VP8 SHOULD.** Every platform
  meets it; browsers (RFC 7742: H.264 CB and VP8) interoperate.
- **(b) H.264 and VP8 both MUST** (RFC 7742 parity). Apple and Windows need a software VP8 encoder to conform.
- **(c) Leave it open, H.264 SHOULD.**

**Recommended: (a).**

**Decided (2026-11-13, user): (a).** In place, B§3.4: an endpoint that offers or accepts video MUST support
`codec:video/h264` constrained baseline (`profile-level-id=42e01f`, `packetization-mode=1`) and SHOULD support
`codec:video/vp8`; the table marks them. Core A.16 records it. It is a capability, not a wire rule: no message, field
or token changes, and no vector can see it (an offer listing only VP8 is still well-formed).

## 182. B§3.4 — the codec table is shorter than the mappings implementations check

**Found (2026-11-13).** B§2.1 requires an `a=rtpmap` "for the mapped codec (§3.4)" for every descriptor codec. B§3.4
maps Opus, H.264, VP8 and AV1. The Python harness and dsip-rs also map PCMU, PCMA, G722 and VP9 and reject a
descriptor naming one of them with no matching `rtpmap`; `impl-ts`, written from the table, did not check them. No
vector exercised the difference, so the suite agreed while the implementations did not.

Choices:

- **(a) Add the rows** (`PCMU/8000`, `PCMA/8000`, `G722/8000`, `VP9/90000`), and say a codec with no row is not
  checked.
- **(b) The table is exhaustive:** only listed codecs may be used over `transport:webrtc`; the others leave the code.

**Recommended: (a)**, which is what the reference implementations do.

**Decided (2026-11-13, user): (a).** In place, B§3.4 gains the four rows (G722's clock rate 8000, RFC 3551) and a
paragraph: every row is checked by §2.1, a codec with no row has no mapping in binding 1.0 and is not checked.
`impl-ts`'s map gains the rows. Vectors: `media-binding/offer-codec-{vp9-valid,vp9-missing,pcma-valid,g722-missing,
unmapped-unchecked}` (5).

## 183. M§8.2 — video content SHOULD be WebM, which cannot carry the one codec every platform encodes

**Found (2026-11-13).** M§8.2: `video` content, "`video/webm` SHOULD be supported". WebM carries VP8, VP9 and AV1, not
H.264, and H.264 is the only codec Apple and Windows encode (181). A video message from an iPhone either breaks the
SHOULD or needs a software VP8 encoder. Nothing names a format every client can play. Video size has no guidance
beyond `max_blob_bytes`, with chunked blobs deferred (M§19).

Choices:

- **(a) `video/mp4` with H.264 constrained baseline and Opus:** a client that renders video MUST play it, and it is
  what clients send; WebM becomes MAY. A note on fitting `max_blob_bytes`.
- **(b) MP4 and WebM both SHOULD.** Two clients may still not play each other's messages.
- **(c) Keep WebM:** Apple and Windows clients ship a VP8 encoder.

**Recommended: (a).** Unverified: Opus in MP4 on older Apple releases (playback is the client's to arrange).

**Decided (2026-11-13, user): (a).** In place, M§8.2's `video` row, and after M§8.4's rule 8 a note: a recording is
one blob, bounded by the sender's mailbox `max_blob_bytes`, so a client recording video SHOULD pick a bitrate at
which its longest recording fits (180 s at 1 Mbit/s is about 22.5 MB). Messaging M-B and Core A.16 record it. The
content check (`blob`, `duration_ms`) is unchanged, so no vector changes; the format is a client capability.

## 184. M§13.2 — when a voicemail may be video

**Found (2026-11-13).** M§13.1 lets a voicemail be `audio` or `video`; M§13.2 says when a caller may offer one and
that `audio/ogg; codecs=opus` MUST be supported, but nothing says when it may be video. A client could record video
after an audio-only call, or to a callee whose clients cannot render it (`accepts`, M§4.2).

Choices:

- **(a) Video only when the attempt offered video and the callee's entry `accepts` `video`; else audio.**
- **(b) Video whenever the callee accepts it**, even after an audio-only call.
- **(c) Audio only for now.**

**Recommended: (a).**

**Decided (2026-11-13, user): (a).** In place, M§13.2: a voicemail MAY be `video` only when the attempt's `invite`
offered video and the callee's entry lists `video` in `accepts`, else `audio`; a client offering a video voicemail
also offers a voice one. The `voicemail-offer` check gains inputs `call_video` and `accepts` and answers `kind`
(`audio` or `video`) with every offer; the 7 vectors that offer now expect `kind: audio`, and 6 new ones
(`voicemail-offer-{video-call-accepts-video,video-call-accepts-no-video,video-call-no-accepts,
audio-call-accepts-video,video-call-busy,video-call-blocked}`) pin the rule. Python, impl-ts and dsip-rs
(`dsip_messaging::client::voicemail_offer`, and `dsip-wasm`'s `voicemail_offer` with an optional `call_video`) agree.

## 185. M§4.1, M§5.7, M§14.3 — enrolment is open to anyone or to no one: an operator cannot admit only the identities it chose

**Found (2026-11-15, reviewing the hosted mailboxes).** M§4.1 (spec-gap 115) lets a mailbox serve the identities its
operator configures, and MAY let others enrol by binding "within a bound the operator sets". Those are the only two
admissions: a list the operator writes ahead of time, or anyone. Identities cost nothing to mint (§19, M§14.3: "minting
new identities is still cheap"), so an open mailbox's bound is a race. Anyone who knows its URI and DID (both public:
they are in every served identity's document or hint, M§4.2) can enrol fresh `did:key` identities until the bound is
reached. Each one gets its own quota (M§4.4), and the operator's real users are then refused `mailbox.not-served`.
Nothing is read or forged: owner operations need the identity's own delegated device (M§4.3) and content is MLS. What is
taken is storage and the operator's places.

A hosted mailbox (one operator, many users who sign up, a person's app enrolling at first run) needs a third
admission: **enrolment by an operator's say-so, given out of band** (a sign-up page, a purchase, an invitation from an
organisation). The configured list cannot do it, because a `did:key` made in a browser or an app does not exist
until first run (spec-gap 115). Per-identity rate limits (M§14.3) do not help, because each new identity is a new
sender. Spec-gap 115 set aside option (c), "an operator-issued token presented in the first `mailbox-config`", as
"deployment, can be added without touching the profile". That holds for a mailbox and the operator's own client, not
for interoperation. A client cannot tell why it was refused (`mailbox.not-served` says only "no"), cannot know a code
is wanted, and has no field to send one in. Every client and every mailbox would invent their own.

The relay has the same shape (§13.6: open, private or closed, nothing between). It is not part of this gap, but a
mechanism chosen here should be one the relay could take later.

Choices:

- **(a) An admission code.** An opaque string the operator issues out of band, presented once in `mailbox-config`
  (new optional field `admission`) by a device of an identity the mailbox does not yet serve. A valid code enrols the
  identity (counting against the bound, M§4.1) and is spent. Codes are single-use unless the operator issues them
  otherwise (as §19.4's `contact_token`, whose rules this follows), and expire at the operator's discretion. A mailbox
  that wants one refuses an owner operation from an identity it does not serve with a new reason
  `mailbox.admission-required`, and a code that is unknown, spent or expired with `mailbox.admission-refused`. The
  `hello` `mailbox` capabilities gain an informative `enrolment` ∈ {`open`, `admission`, `closed`}, so a client can ask
  for a code before it tries. The operator ends an admitted enrolment as any other (release, idle expiry, by the
  operator, spec-gap 164). A plan or quota the code stands for is the operator's.
- **(b) An admission grant.** The mailbox's service identity signs a core `grant` (§19.4) to the identity, with a new
  scope `dsip.mailbox` (registry `dsip-grant-scope`) and `valid_until` as the paid-for term, presented in
  `mailbox-config`. It is bound to one DID, so it cannot be passed on, revocable with `grant-revocation`, and checkable by
  any instance of the mailbox from the signature alone. But the issuer must know the DID before issuing, which
  needs an issuance step of its own (a page that takes the DID with proof of control, or a code exchanged for the
  grant, which is (a) again). Its expiry also duplicates what the operator can already do (end an enrolment at any
  time, spec-gap 164).
- **(c) No profile change: admission stays deployment.** Operators keep `serve_any` closed and add owners through
  their own sign-up API (the configured list, written by a program). Each operator's client and mailbox are then one
  product, a third-party client cannot sign up anywhere, and the open/closed race above remains for everyone else.
- **(d) Proof of work, or cost, per enrolment.** It slows the race but does not stop it, and tells the operator nothing
  about who it admitted.

**Recommended: (a).** It is the smallest addition that interoperates: one optional field, two reason tokens, one
informative capability. It follows a mechanism the core already has (`contact_token`, §19.4), and it works for an
identity that does not yet exist when the code is issued, which (b) cannot do without becoming (a). Binding to a DID
adds little. A code is spent at its first use, so one passed on admits one identity, the same as a person signing
up twice. (b) can come later as a second kind of admission if an operator needs stateless checks across instances.

**Proposed text and conformance, if (a):**

- M§4.1 "Whom a mailbox serves": a mailbox MAY require an admission code for enrolment. The code is issued by its
  operator out of band, presented in `mailbox-config` `admission` (M§5.7), and spent when it enrols an identity.
  Codes are single-use unless the operator issues them otherwise, and expire at its discretion.
- M§5.7: `admission` (string, 1–256 characters, opaque). Only an identity the mailbox does not serve sends it. A
  served identity's `admission` is ignored and not spent. With `release: true` it is not applied (as for every other
  field).
- M§4.1 refusals: an owner operation from an identity the mailbox does not serve, at a mailbox that requires a code,
  is refused `mailbox.admission-required`. One presenting a code that is unknown, spent or expired is refused
  `mailbox.admission-refused`. A valid code with the bound reached is still `mailbox.not-served`, and the code is
  not spent. M§15.5 needs no change, because only the identity's own device sees these answers.
- M§4.3: the `mailbox` capability gains `enrolment` ∈ {`open`, `admission`, `closed`} (informative, §13.2).
- M§14.3: admission codes are the operator's bound on enrolment, the abuse control for a mailbox open to sign-ups.
- Registries: reason tokens `mailbox.admission-required`, `mailbox.admission-refused` (the `mailbox` category
  exists). Messaging schema: `mailbox-config.admission`, and the capability's `enrolment`.
- Vectors (the `enrolment-trace` family of spec-gap 130):
  - `admission-required` refuses an unserved identity's `sync`;
  - a valid code enrols it, and later owner operations are served;
  - the same code from a second identity is `admission-refused` (spent);
  - an expired code is `admission-refused`;
  - a valid code at a full mailbox is `not-served`, and the code is still usable afterwards;
  - a served identity's `admission` is ignored and not spent;
  - `admission` with `release: true` is not applied;
  - schema: `admission` empty, or over 256 characters, is rejected.
  Then Python, impl-ts and dsip-rs (`dsip-mailbox`: an `admission` store, codes issued with
  `dsip-mailbox admin admission new [--uses n] [--expires t]`), and dsip-app (asks for a code on
  `mailbox.admission-required`, or takes one from a sign-up link).

**Decided (2026-11-15, user): (a).** In place:
- M§4.1 "Admission codes": the order is the bound first (`mailbox.not-served`, no code looked at), then no code
  (`mailbox.admission-required`), then a code not issued, used up or expired (`mailbox.admission-refused`).
- M§4.3: the capability `enrolment` ∈ {`open`, `admission`, `closed`}.
- M§5.7: `admission` (1–256 characters), sent only where the `hello` says `admission` (§11.4).
- M§14.3: refusals are rate-limited per binding. M§16 registers the two tokens; Messaging M-B and Core A.16 record it.
- Vectors: `enrolment-trace` takes `context.admission` (`[{code, uses?, expires_at?}]`), `admission` on `owner_op` and
  `release`, and `codes` in the state. The six `enrolment-admission-*` traces, and four `mailbox-config-admission-*`
  schema vectors. `fuzz.py` `enrolment` presents codes.
- Python, impl-ts and dsip-rs (`dsip_messaging::enrolment`; `dsip-mailbox --admission`, `admin admission-new`,
  `admissions`, `admission-revoke`) agree.

## 186. §19.4, §18.2 — an identity cannot give the party it introduces itself to, or accepts, its name and picture

**Found (2026-11-20).** A client can show a picture for a contact only when its own user picked one. §18.2 says
avatars and display names are claims, and an `introduction` carries the introducer's `identity.display_name`, but
nothing carries a picture, and nothing carries either from the accepting side. A user sending an introduction cannot
show the recipient who is asking; a user accepting one cannot say what to show for them.

What an answer has to meet:

- The picture is not public: not in the DID document, and not readable by a relay or mailbox holding the message.
- A picture on a request is persuasive, so it is an impersonation tool: it is rendered as the sender's claim, never as
  verified.
- The accepting side may have no right to message the introducer (M§14.2 admits by a grant from the mailbox's owner),
  so Messaging content cannot be the only carriage.
- The introduction cap (4,096 bytes) is deliberately small; a sealed, encoded picture does not fit under it.

Choices (carriage):

- **(a) Sealed on the first-contact messages themselves.** A profile card, `{display_name, picture?}` with
  `picture` = `{content_type, data}`, travels sealed with HPKE to the other identity's key agreement key. On an
  `introduction` it is a member `profile` of the `sealed` plaintext, beside `purpose` (so an introduction carrying a
  card seals its purpose too, and its schema does not change). On a `grant` it is a new member `profile`:
  `{alg, enc, ct}`, bound to the grant's `id`, `from` and `to` as `presence_keys` is (P§12.3). A changed card is sent
  with a grant that follows a grant (spec-gap 150).
- **(b) Messaging content**: a `contact` content object with a new purpose `profile` in the pair's conversation. End
  to end by MLS and easy to update, but nothing before consent, and the accepting side may not be allowed to create
  the conversation.
- **(c) A new sealed message type** delivered like a grant: both directions without Messaging, at the cost of a type,
  its routing, holding and rate limits.
- **(d) The DID document, or a link to fetch.** Public, or tells the sender the recipient's address and that it
  looked. Rejected.

**Recommended: (a)**, with (b) left open as a later addition for updates inside an existing conversation.

**Decided (2026-11-20, user): (a), on the introduction and on the grant, sent only where it is known to be
supported.** §11.4 settles how: the schemas are closed, so a 1.0 receiver refuses a grant with an unknown member, a
sealed plaintext that is not exactly a purpose, and an introduction over 4,096 bytes, and an introduction is never
answered, so the sender would not learn of it. The user chose to keep the card on the two messages and gate it,
over a separate message type that 1.0 would drop harmlessly and over breaking compatibility.

In the text (core §19.4 "Profile cards", §18.2, §11.4, A.16; M§14.1), as the extension `profile-card/1.0`:

1. **The card**: `display_name` (1 to 256 characters) and `picture` (`image/jpeg` or `image/png`, `data` unpadded
   base64url of at most **4,096** bytes), each optional; unknown card members are ignored. The picture bound is 4,096
   and not the 8,192 first proposed: the card is encoded three times over (plaintext, ciphertext, envelope), so 4,096
   bytes of picture are about 9,700 bytes of envelope, and 8,192 would not fit under the cap.
2. **Carriage**: `profile` in the `sealed` plaintext of an introduction, beside `purpose`; a new sealed member
   `profile` of a grant (`info` `dsip profile card v1`, AAD `id ‖ 0x00 ‖ from ‖ 0x00 ‖ to`, plaintext
   `{"profile": {…}}`). Both list the extension in `dsip.extensions`.
3. **Size**: an introduction that carries `sealed` and lists the extension may be up to **16,384** encoded bytes;
   any other stays at 4,096.
4. **Known support**: the receiver listed the extension in `dsip.extensions` of an introduction or grant it sent;
   or its DID document lists it in `dsipExtensions`; or it said so out of band with the address it gave (the
   deployment's link or QR code). §11.4's list of sources gains "a means the extension or profile itself defines"
   for the last. A larger introduction goes only through a holder whose `hello` advertises
   `introduction_max_bytes`.
5. **Opt-in**, off by default; with introductions sent and with grants given are separate choices.
6. **A claim, attributed**: shown labelled unverified, an introduction's card in the requests surface only; the
   receiving user's own picture for a contact wins; a client MAY let its user hide pictures on requests.
7. **Replacement and removal**: a later grant's card replaces; a card without `picture` removes the picture; a grant
   without `profile` leaves what is held. After revocation or expiry the receiver SHOULD stop showing it.
8. **A card that fails** is ignored and never invalidates the message that carries it.

Open:

- **`did:key` identities**: closed by spec-gap 189 (the hint's own `dsip.extensions`).
- Whether a card may also travel as Messaging content ((b)) between identities that already share a conversation.
- A recorded video greeting on an introduction (asked 2026-11-20): too large for any inline cap, so it would be an
  encrypted blob by reference. Its own gap if wanted.
- The endpoint traces (kind `state`) do not carry cards: a card rides the grant or introduction the application
  builds, and the checks below are what a client is measured by.
- Not yet done: the app (two switches under Me, and its share link stating support).

**Fixed while writing the vectors (2026-11-21), each now in §19.4 or the vectors README:**

- A card on an introduction or a grant that does not list `profile-card/1.0` is **ignored** (considered: taken
  anyway, which leaves the MUST to list it without effect; refusing the carrier, which contradicts rule 8).
- The picture's bytes are counted from the length of `data`, ⌊3n/4⌋. Decoding it would make the verdict depend on
  whether a base64 decoder tolerates unused trailing bits, which differs between libraries.
- A mailbox reads the payload of a carried compact envelope for `sealed` and the extension to pick the cap; one it
  cannot read stays at 4,096.
- `introduction_max_bytes` is an integer of at least 4,096 (`hello` schema).
- The sealed plaintext of an introduction, and of a grant's `profile`, is parsed as §10.3 JSON, as a sealed body's
  already was (§10.4). Before this the Python harness read a sealed purpose with a byte-order mark, or in UTF-16,
  and dsip-rs and impl-ts did not: found by probing the three with generated cards.

**Vectors (70, hand-authored):** `payload/grant-profile-*`, `payload/hello-relay-introduction-max-bytes*`,
`semantic/introduction-card-size-*`, `semantic/introduction-sealed-unlisted-size-over-4096`,
`semantic/introduction-listed-unsealed-size-over-4096`, `envelope/introduction-card-*`,
`envelope/introduction-sealed-unlisted-too-large`, `messaging/sealed-introduction-profile-card-*`,
`messaging/sealed-introduction-extension-listed-no-card`, `messaging/grant-profile-*` (check `grant-profile-open`),
`messaging/profile-card-send-*` (check `profile-card-send`, the sender's rule) and
`messaging/deposit-introduction-card-*`, `-sealed-unlisted-`, `-listed-unsealed-`. Python, impl-ts and dsip-rs agree.

## 187. §13.3 — whether a cancel the attempt does not act on keeps the relay holding the attempt

**Found (2026-11-21, `fuzz.py` seed 1164, in CI).** §13.3 lets a relay discard an attempt once more than 1,800 s
have passed since it "received an attempt-scoped message for it from a leg or the initiator". A `cancel` from the
initiator, naming the attempt's session but addressed to a device that is no leg of it, is routed by `to` (§12.11:
a device address is a targeted cancel of one leg, and this is no leg) and changes nothing in the attempt. Python and
dsip-rs restarted the count on it; impl-ts did not. The trace: bind one device, an invite, a cancel to another
device one second later, 1,800 s: Python and Rust still held the attempt, TypeScript had forgotten it.

Choices:

- **(a) It does not count.** Attempt-scoped means the attempt acts on it; a message the relay only routes onward is
  not the attempt's.
- **(b) It counts**: any message of the session from the initiator, read literally.

**Recommended: (a).** The Python model already called that cancel "not the attempt's business" and restarted the
count only by the order of two statements.

**Decided (2026-11-21, user): (a).** In place, §13.3: a message is attempt-scoped when the attempt acts on it, and a
`cancel` from the initiator addressed to a device that is no leg of the attempt does not restart the count. Vector
`state/relay-cancel-to-no-leg-does-not-keep-the-attempt` (hand-authored) pins the trace. Python changed
(`dsipvec/relay.py`); impl-ts already read it so; dsip-rs follows with the pin.

## 188. §10.3 — whether JSON holding a lone surrogate is a payload

**Found** 2026-11-21, probing the three implementations with generated profile cards (spec-gap 186). **Decided (2026-11-21, user): (a).**

§10.3 says a payload is UTF-8 JSON and says nothing of a string that holds a lone surrogate, which JSON's grammar
allows as an escape: `{"display_name": "\ud83d"}`. The three disagree. dsip-rs (serde_json) refuses the text, so the
payload is `payload-not-json`, and a sealed plaintext `sealed-plaintext-invalid`. The Python harness and impl-ts
parse it and carry the unpaired code unit on. Observed on sealed plaintexts (a sealed purpose, a card), which use
the §10.3 parse; the same parse reads every envelope payload, so a signed message with such a string is accepted by
two implementations and refused by the third. No vector holds one, which is why the suite did not see it.

A raw lone surrogate (bytes `ED A0 80`) is not UTF-8 and all three already refuse it. The question is the escape.

Choices:

- **(a) Refuse.** A payload, or a sealed plaintext, in which any string or member name holds a lone surrogate,
  escaped or not, is not JSON for §10.3: `payload-not-json`. This is I-JSON's rule (RFC 7493 §2.1), what did:webvh
  log lines already get (spec-gap 101 item 4), and what the deployed Rust does. Python and impl-ts change.
- **(b) Accept.** The text is JSON by RFC 8259, and the string is carried as it is. dsip-rs changes, and needs a
  JSON parser that keeps unpaired surrogates, which Rust strings cannot hold.

Recommended: **(a)**. A string that cannot be encoded as UTF-8 cannot be shown, compared or re-sent faithfully, and
(b) is not implementable in every language.

**Decided (a)**, in place in §10.3: such a text is `payload-not-json`, checked before `payload-float`; a sealed
plaintext that holds one is `sealed-plaintext-invalid`. Vectors (hand-authored): `envelope/payload-lone-surrogate-*`,
`envelope/payload-lone-low-surrogate-escape`, `envelope/payload-surrogate-pair-escape` (a pair is accepted),
`messaging/sealed-introduction-plaintext-lone-surrogate`, `messaging/grant-profile-plaintext-lone-surrogate`,
`messaging/mls-conversation-bytes-lone-surrogate`. The Python harness and impl-ts changed; dsip-rs already read it so.
The harness's §10.3 parse also stopped accepting `NaN` and `Infinity`, which are not JSON and which the other two
never accepted.

## 189. §19.4, DHT Hints Profile §3 — an identity with no document cannot tell a stranger it supports an extension

**Found** 2026-11-21, building profile cards into the app (spec-gap 186). **Decided (2026-11-21, user): in the hint.**

A card may be sent only to an identity known to support `profile-card/1.0`: it listed the extension on a message it
sent, its DID document lists it, or it said so out of band. An app identity is a `did:key`: no document. The app
gives out bare DIDs, so nothing is said out of band. A first introduction to someone never met, which is the case
the extension exists for, could therefore never carry a card.

Choices:

- **(a) A new member of the hint** (`extensions: [...]`). The hint schema is closed, so this is a schema change that
  a 1.0 hints node refuses.
- **(b) The hint's own `dsip.extensions`.** Every payload has the list, an unknown non-critical entry is ignored
  (§11.2), and spec-gap 186 already reads the list on an introduction or grant as "this identity supports it". No
  schema changes and a 1.0 node stores the hint.
- **(c) A marker in the address the app gives out.** Works only for addresses given in the new form.

**Chosen: (b).** §19.4: a reachability hint that the sender verified (§8.3) and that has not expired counts as the
identity listing the extension. It is the identity's own signed statement, as its key agreement delegation in a hint
is (spec-gap 179), and it decides nothing but whether a card may be sent: a false or stale listing costs a refused
introduction. The authority order of §8.1 is untouched. Hints profile §3 says a publisher lists what it supports
there.

Vectors (hand-authored): `dht/hint-lists-extension` (a node stores it, knowing the extension or not),
`messaging/profile-card-send-hint-lists-it`. No implementation changed: all three already accepted both.

## 190. §19.4, P§7 — the receiver of a grant's card is never told that the grant was revoked

**Found** 2026-11-22, building profile cards into the app (spec-gap 186). **Decided (2026-11-22, user): inferred from presence.**

§19.4 "Keeping it": when the grant that carried a card is revoked or expires, the receiver SHOULD stop showing the
card. Expiry is the grant's own `valid_until`. A revocation is a `grant-revocation` sent to the grantor's authority
and not answered: nothing is sent to the grantee, so the SHOULD named an event the receiver could not see. The app
kept a revoked grant's card until the grant's `valid_until`.

Choices:

- **(a) Infer it from presence.** P§7 already has the authority end every subscription a revoked grant admitted with
  a `terminated` notify, reason `policy.terminated`. A grantee whose subscription presented the grant sees that
  before the grant's `valid_until`. No message changes, and a grantor who blocks someone tells them nothing more
  than today. It reaches only a grantee that watches the grantor's presence, and `policy.terminated` is also what
  another withdrawn authorization looks like, so it is an inference.
- **(b) Send the grantee the revocation.** Exact and immediate, but a new wire behaviour in all three
  implementations, and it tells a person they were revoked or blocked, which M§14 lets a client do silently.
- **(c) Leave it.** The card stays until `valid_until`.

**Chosen: (a).** §19.4: a presence subscription that presented the grant and ends `policy.terminated` before the
grant's `valid_until` is taken as the grant's revocation, for the card only. A wrong inference costs a card that is
no longer shown, which the grantor's next grant with a card restores; nothing else is decided by it. A receiver that
does not watch learns nothing and keeps to `valid_until`.

No vector: nothing on the wire changes, and "Keeping it" is the receiver's own display, with no vectors of its own.
Implemented in dsip-rs (`dsip-phone` says when a watch that presented grants was ended by policy before they
expired) and in the app (the card that came on a grant from that identity is dropped).

## 191. §12.8, §12.9 — an `update` that is never answered stays outstanding until `bye`

**Found** 2026-11-23, adding video to a call under way in dsip-rs (#75) and the app (dsip-app #102). **Decided (2026-11-23, user): (b), the update's `expires_at`.**

§12.8 rule 1 has an `update` answered with `answer` or `reject`, and rule 2 holds the sender in RENEGOTIATING
"while an update is outstanding (sent but not yet answered or rejected)", one per session across both directions.
§12.9 has no timer for it: T-Establish, T-Ring and T-Queue all stop at the invite's answer. Nothing says what
happens when neither reply comes: the peer's reply is lost, the peer is an implementation that does not answer
updates, or a person never decides. The sender then cannot send another `update` (rule 2), its local offer is
never rolled back (B§5.2 names only a rejected update), and the session stays that way until one side sends `bye`
(rule 6). The update's own `expires_at` bounds its delivery (§12.9 "Expiry") and says nothing of the reply.

Seen: an app that adds video to a call with an app that predates it shows "Asking for video…" for the rest of
the call.

Choices:

- **(a) A sender's timer (T-Update).** Started on sending `update`, stopped by its `answer` or `reject`. On expiry
  the sender treats the update as rejected (`session.timeout`), rolls back (B§5.2) and may offer again. Only the
  sender knows it fired: a receiver that answers afterwards has applied a selection the sender no longer holds,
  so the rule must also say what the sender does with that late `answer` (most simply, `bye`, or an `error` the
  receiver rolls back on), and the two sides disagree about the session's media until it arrives.
- **(b) The update's `expires_at` bounds its answer.** An `update` is outstanding only while `now < expires_at`:
  after it the sender treats it as rejected and rolls back, and the receiver MUST NOT answer it (a reply at or
  after `expires_at` is discarded by the sender). Both sides read the same instant from the signed message, and
  no new timer or message is needed. The usual 30 s validity is short where a person must consent, so the
  sender would choose a longer one for such an update, within the 300 s replay window.
- **(c) Leave it.** `bye` is the only way out of an unanswered update; a client shows that the request is
  pending and offers to hang up.

**Chosen: (b).** §12.8 rule 7 (a 1.0 erratum): an update is outstanding only while `now < expires_at`. Unanswered
at that instant it lapses for both sides: the sender treats it as rejected, `session.expired`, and may offer again;
the receiver must no longer answer or reject it. §12.9 names the update's validity (30 s by default; above 300 s
not recommended). Rule 2 counts the outstanding update across both directions, and only (b) lets both sides know
when it stopped being one.

One race is left, and the rule says so: an `answer` sent just before the lapse can arrive after it. The sender
discards it and SHOULD send a new `update`, which states its whole offer again (B§5.1), so that the two agree.
An update that arrives already expired was never a question: the pipeline refuses it (`expired`).

Vectors (hand-authored): `state/renegotiation-update-lapses-unanswered`, `state/renegotiation-inbound-update-lapses`,
`state/renegotiation-ended-session-update-does-not-lapse`. The trace format gains `validity` on `local update`,
`expires_at` on a received `update`, and the emission `ui update_lapsed` (vectors README, "Update expiry").

## 192. §19.4, P§7 — sending a changed profile card makes its receiver drop it

**Found** 2026-11-28, on devices: a picture added after two identities were already contacts never reached the other
side (the app sent a card only with an introduction and with the grant answering one). **Decided (2026-11-28, user):
(a), a following grant that does not revoke.**

§19.4 "On a grant" sent a changed card "with a grant that follows a grant". A grant that follows a grant
(spec-gap 150) revokes the followed grant at the grantor's authority, and P§7 has the authority end every presence
subscription that grant admitted with `policy.terminated`. Spec-gap 190 made exactly that, before the grant's
`valid_until`, the grantee's sign that the grant was revoked, on which it stops showing the grantor's card. So the
two rules together had the new card dropped as it arrived whenever the grantee watched the grantor, and every
contact's watch ended and began again each time a picture changed. Read from the text and from dsip-rs
(`dsip-session` `Regrant`, `dsip-phone` presence); not run on devices.

Choices:

- **(a) A following grant for a card does not revoke.** Same `scope`, `valid_until` and `presence_audience`; the
  followed grant heads the new one's chain, as a re-grant for a key rotation does (spec-gap 159). Nothing on the wire
  is new, presence is untouched, and the three implementations already keep chains.
- **(b) Keep revoking; the grantee ignores the termination** when it holds a grant following the one it presented,
  and subscribes again. Presence still ends and begins on every change, and it depends on the new grant arriving
  before the `terminated` notify.
- **(c) A message of its own for a card.** No grant involved, but a new type, schema and vectors in all three
  implementations.

**Chosen: (a).** §19.4 "A changed card"; P§12.5 "Rotation chains" says such a grant joins the chain.

Vectors (hand-authored): `state/first-contact-card-regrant`, `state/first-contact-card-regrant-then-changed`,
`state/presence-keys-card-regrant-rotates-nothing`. The trace format gains the local event `regrant_card` (vectors
README). The card is not in a trace: sealing it is covered by the `profile-card` vectors of spec-gap 186.

The app (user, same day): a changed picture or name, or turning on sharing with accepted requests, sends the card
by such a grant to every identity holding a live grant from this one that supports the extension.

## 193. §19.4, M§14.3 — a changed profile card is counted as a first contact

**Found** 2026-11-28, on devices, the day spec-gap 192 shipped: one identity changed its picture nine times in
twenty minutes; the other saw the first five and then none. Its mailbox's log shows the five grants held and the
next four refused `policy.rate-limited`. **Decided (2026-11-28, user): (1), the card goes in the direct
conversation.**

Spec-gap 192 sends a changed card on a grant that follows the grant. A grant reaches a messaging identity as a
first-contact deposit (M§14.1, spec-gap 54), and a mailbox counts every first-contact deposit that does not answer
an introduction its owner sent (spec-gap 81) against the limits of §19.4 and M§14.3: per sender identity and per
recipient inbox (the reference mailbox: 5 in 3,600 s). The limit is per sender across the mailbox, so an identity
with more grantees at one mailbox than the limit cannot send one changed card to all of them within the window,
and each card it does send takes from what its real introductions may use.

Choices:

- **(1) The card goes in the direct conversation**, as an object of its own. The two are contacts and have an
  authenticated channel that is ordered, delivered while a device is away and not metered as a stranger's write;
  every device of the receiver gets it, and so does one added later. A new object, schema and vectors; no service
  changes, and a receiver that does not know the object ignores it (M§8.1).
- **(2) The mailbox does not count a grant from an identity its owner knows.** Keeps spec-gap 192's carriage, but the
  mailbox must be told who its owner's contacts are (more than spec-gap 81's one answer per introduction), and
  every mailbox must be upgraded.
- **(3) The sender queues and retries** after `retry_after`. No protocol change; still the limit's pace, and still
  at the cost of the sender's introductions.

**Chosen: (1).** M§8.1 (the table), M§8.6 (new), §19.4 "A changed card" (when it goes there). Spec-gap 192's grant
stays for two identities with no direct conversation and no means to make one.

Open in the text, decided here: a receiver takes such a card only when it holds a live grant from the sender, and
keeps it as that grant's card, so that §19.4's lifetime ("Keeping it", spec-gap 190) has one anchor whichever way
the card came. Between a grant's card and a conversation's, the one taken last stands: nothing orders the two
channels against each other.

Vectors (hand-authored): `messaging/profile-card-object-*` (19, check `object`, with `context.grant_from_sender`
and the verdict `direct-conversation-only`), `messaging/history-profile-card-is-state`. The schema set gains
`profile-card` (an object).

## 194. M§8.1, M§12.2 — the history trace does not say what a device does with an object that is none of the four it names

**Found** 2026-11-28, writing the `profile-card` object into the history model (spec-gap 193); confirmed 2026-11-29 by
probe vectors, actual against actual. **Decided (2026-11-29, user): (a), ignored.**

The `history-trace` check (vectors README, M§12.2, M§12.3, M§8.5) gives each `mls`, `sent` and `archive` event an
`object`, the type of the object it carries, and says: absent or `content` is a timeline entry; `receipt`,
`call-event` or `profile-card` is state, archived and applied once by `id` and never in the timeline. It says nothing
of any other value. M§8.1 names three more objects (`archive-key`, `recording-acceptance`, `call-record`) and rules
that an unknown `object` "MUST be ignored (not rendered, not an error)". M§12.2 archives an item "carrying `content`,
or a `receipt` that changes rendering" (and, by spec-gaps 63, 68 and 193, a call event and a profile card): of the
others it says neither that they are archived nor that they are not.

The implementations read the silence two ways. `messaging/history-profile-card-is-state` with every `object` set to
`recording-acceptance`, `call-record`, `archive-key` or an unknown `sticker` (four probes, received, repeated, sent
and restored):

| | received or sent | restored from the archive | timeline |
|---|---|---|---|
| Python harness, dsip-rs | `show`, `archive` | `show` | holds it |
| impl-ts | `archive` | `apply` | empty |

Python and Rust take the two named cases as the exceptions and everything else as content; impl-ts takes `content`
as the exception and everything else as state. No vector carries another value and `fuzz.py`'s `history` generator
draws only from the four, so the suite and the differential fuzz both pass. Neither reading is M§8.1's: one renders
an object the device does not know, the other archives and applies it.

Choices:

- **(a) Ignored.** An event whose `object` is none of the four emits nothing and changes nothing: not shown, not
  archived, not applied, not counted as a duplicate later. This is M§8.1's rule for an unknown object, and M§12.2
  read as a closed list of what is archived. The three known objects have their own handling outside this trace
  (`archive-key` has its own event; the Recording Profile's two are C§5 and C§9). All three implementations change.
- **(b) State**, as impl-ts does: anything that is not content is archived and applied once. A later device then
  holds, and can apply, an object an older sibling did not understand; but a device archives what it cannot read
  the meaning of, and "applied" has no meaning for an unknown object.
- **(c) Timeline**, as Python and Rust do. Contradicts "not rendered" in M§8.1.
- **(d) The trace's vocabulary is closed**: the README says `object` is one of the four and a vector carrying
  another is malformed. Removes the divergence from the contract without saying what a device does; the question
  returns with the next object the profile adds.

**Chosen: (a).** It is the only one that follows from text already in the profile, and it makes the rule for the
next new object the default one: until a spec-gap says an object is state, an older device does nothing with it.
M§12.2 gains "Nothing else is archived"; the README's `history-trace` row says what such an event does.

Decided with it, because a device learns what an item carries only by reading it: an `mls` event from before the
join epoch is `prejoin` whatever its `object` (the device cannot open it), and an archive record under a key the
device does not hold is held whatever its `object`, and emits nothing when the key arrives. Such an event emits
nothing even when its `id` is one already shown or applied: it is not a duplicate of it, it is nothing.

Vectors (hand-authored): `messaging/history-other-object-ignored` (an object the profile handles elsewhere and one
no device knows: received, sent and restored; content with the same `id` afterwards is shown, and such an object
with the `id` of content already shown emits nothing), `messaging/history-other-object-held-then-skipped`.
`fuzz.py`'s `history` generator draws the other values too.

## 195. §13.2 — the keepalive is the client's Ping alone, and nothing asks a service to end a connection that went silent

Found on the public relays and mailboxes (2026-11-29): connections silent for up to 17 days, each still a binding.
A device that loses its network without closing (a phone going from Wi-Fi to the mobile network, a computer put to
sleep, a NAT that forgot the flow) leaves its connection open at the service for ever. The service then

- delivers to nothing: a relay sends the device's `invite` down the dead connection instead of holding it (§13.3);
- never wakes the device: W§5.1 sends no wake while the device is bound, and it is bound for ever;
- at a mailbox, keeps the dead connection as the device's binding beside each new one (M§5.4), so every later
  connection of the device ends as "bound again" on the dead one.

§13.2 says: "RECOMMENDED: client Ping after 30 s of inactivity; either side MAY close after 90 s with no traffic and
no Pong." Two things are missing.

1. **The close is a MAY, with nothing depending on it.** Store-and-forward (§13.3) and the Wake Profile (W§5.1) are
   only as good as the service's knowledge that a device is gone, and a silent connection is how a mobile device
   usually goes. The reference relay and mailbox never closed one; the reference client sent its Pings and never
   looked for an answer.
2. **Only the client's Ping is named, and a browser cannot send one.** The browser's WebSocket answers a Ping with a
   Pong and offers no way to send a Ping. A service that applied the 90 s rule on the client's silence alone would
   close every idle browser client, however alive.

Choices:

- **(a) The service pings too, and SHOULD close.** A relay (and a mailbox, whose connections are §13.2's) sends a
  Ping of its own after 30 s without a frame from the client, and SHOULD close a connection from which nothing came
  for 90 s, not even a Pong; the closed connection's binding ends as on any loss. A client SHOULD treat a connection
  as lost (and reconnect, §13.2) when nothing came for 90 s, its own Pings unanswered. Any client stays connected by
  doing what its WebSocket already does: answering Pings.
- **(b) A keepalive envelope.** A DSIP message a browser can send. Contradicts §13.2's "not DSIP envelopes", costs a
  signature every 30 s per device, and every service must verify it.
- **(c) Leave the MAY.** A service that never closes is conformant, and the Wake Profile silently does not work for
  the devices that need it most.

**Decided (2026-11-30, user): (a), and a MUST for a waker.** In place: §13.2 "Keepalive and reconnection" carries
the text below with the browser's case said, Appendix A lists it, and the Wake Profile's W§5.1 makes the Ping and the
close a MUST for a relay or mailbox that wakes (W-Ping, W-Silent in W§7), since W§5.1 wakes only a device that is not
bound. Core keeps SHOULD: a relay that wakes nobody loses little by a dead binding, and a MUST there would make a
conformant 1.0 relay non-conformant (§11.4). The Wake Profile is a draft and may ask more.

Draft choice was (a), implemented as an Impl choice before the decision (dsip-rs: `dsip_transport::liveness`, the
relay's and the mailbox's connection loops, `Connection::recv`): the numbers are §13.2's, and a service that pings
and closes is within today's text ("either side MAY close"), so no implementation that follows §13.2 as written is
broken by it. The proposed text, for §13.2 "Keepalive and reconnection":

> A relay SHOULD send a Ping of its own after 30 s without a frame from a client, and SHOULD close a connection from
> which no frame, Ping or Pong arrived for 90 s; the binding ends with it (§13.3, W§5.1). A client SHOULD treat a
> connection on which nothing arrived for 90 s as lost.

No vector: the suite has no connection clock (the `transport/` vectors are frame verdicts). dsip-rs tests it
(`dsip-relay/tests/liveness.rs`, `dsip-mailbox/tests/wake.rs`).

## 196. DHT Hints Profile §2, M§4.2, W§5.1 — a sleeping device's hint lapses within the hour, and then nothing finds it to wake it

Found on the public mailboxes (2026-11-30). A message was sent to a phone that had been asleep for 16 hours. The
mailbox holding the conversation's hub logged `no mailbox for did:key:…: no document held and no verified hint`,
re-sent the fan-out every few seconds, stored nothing for the phone and so sent no wake.

A `did:key` identity has no document: its mailbox (M§4.2) and its relay (§8.1) are found through its reachability
hint. A hint lives at most 3,600 s (Hints Profile §2, spec-gap 96) and is signed by the subject or a device it
delegated, so only a device that is awake keeps one alive. The Wake Profile wakes a device when something is held
for it (W§5.1), but nothing can be held for a device nobody can find. The two profiles do not meet: an hour after a
phone sleeps it is unreachable for messages from another mailbox's hub and for calls from another relay, until its
user opens the app. A `did:web` identity is not affected (its document names both).

Two parts.

**(i) The mailbox the identity is enrolled at.** M§4.2 gives two sources for an identity's mailbox, its document and,
without one, its hint. A mailbox that serves the identity (M§4.1) and finds neither had "no mailbox" for a member
enrolled at itself.

*Impl choice (dsip-rs `dsip-mailbox`, `resolve_mailbox`):* with no document and no verified hint, a mailbox takes an
identity it serves as its own. A document or a live hint naming another mailbox is followed first, so an identity
that moved is not held back; an enrolment is released when idle (M§4.1), which bounds how long a mailbox the identity
left goes on answering. Proposed for M§4.2: "A mailbox that serves an identity (M§4.1) for which it finds neither a
document entry nor a verified hint delivers to itself."

*The same for a hint that names no mailbox (2026-12-08).* A device signs a hint when its relay binds it and another,
naming its mailbox, when its mailbox does. A hub that looked in between found a verified hint with no `DSIPMailbox`
endpoint and had "no mailbox" for an identity enrolled at itself. A GroupInfo fanned out then has no `seq` and is not
sent again, so the identity's next device found no personal group to join (M§6.8). Found by dsip-rs's browser test
`messaging-rejoin`, once its services ran fast enough to lose the race. dsip-rs now treats such a hint as it treats
none: delivered to itself, and not cached. The proposed sentence would read "neither a document entry nor a verified
hint that names a mailbox".

*Narrowed the same day.* The same in-between hint is signed by a device on its way to another mailbox, and then
delivering to itself is wrong: a welcome for the identity was accepted at the mailbox it had just left and never
reached it (dsip-rs's browser test `messaging-hub-move`, Firefox, once). What a hub sends again — anything with a
`seq`, and a welcome — loses nothing by waiting for the hint that names a mailbox; only what it sends once does. So
on a verified hint that names no mailbox dsip-rs delivers to itself only what the hub does not send again, and leaves
the rest to the hub's retry, which resolves anew. For the proposed sentence: "…nor a verified hint that names a
mailbox delivers to itself; on a verified hint that names none, only what it would not send again."

**(ii) Everyone else.** A hub at another mailbox, and a caller's relay or device, still find nothing. Decided
(2026-11-30, user): **the identity's mailbox keeps the hint alive while its devices sleep**, rather than services
remembering an expired location (contradicts Hints Profile §4 rule 4, and mis-routes an identity that moved) or a
longer hint life for wakeable devices (a stale hint points at the wrong place for as long as it lives). The
mechanism is open:

- **(a) A schedule of pre-signed hints.** Before it sleeps (in practice, whenever it publishes), a device signs the
  hints of the coming days, one for each ⅔ hour, each with its own `issued_at`, `seq` and `expires_at`, and gives
  them to its mailbox in an owner operation. The mailbox publishes each when its `issued_at` comes (a node refuses a
  hint more than 300 s ahead). A device that wakes replaces the schedule; a mailbox that learns the device's
  revocation (M§12.4) drops it.
  - Nothing about a hint changes: every one is signed by the device under its delegation and lives an hour. The
    mailbox signs nothing and can only publish or withhold, which is what any node can do already (Hints Profile
    §10). Works from every device, with or without the identity key.
  - Costs: about 1 kB a hint, 36 a day (a week is about 250 kB, sent once per wake and not per hint). The horizon is
    bounded (proposed: at most 7 days, the pointer's bound in Hints Profile §9.1, and never past the device's
    delegation or its wake registration). A schedule names the relay and mailbox the device had when it slept,
    which is where it is woken from, so that is the right answer while it sleeps.
  - The scheduled `seq` values are in the future. A device that wakes and publishes signs `max(clock, previous + 1)`
    as today, which is below the schedule's later entries, so it MUST replace or cancel the schedule before it
    publishes anything that differs; otherwise the mailbox's next scheduled hint overrides the device's own.
- **(b) A delegation to the mailbox.** The identity delegates to its mailbox a new capability (`dsip.hints`), and the
  mailbox signs the hourly hint itself.
  - §7.4 has no chains: a delegation is signed directly by the identity key, so only a device that holds it can give
    one. A device that joined without the key (the usual second device) cannot, and neither can an identity whose
    key is offline.
  - The mailbox gains a power: it can sign a hint naming any relay or mailbox for the identity. A hint is never
    authority (§8.1) and sessions verify end to end, so the cost is misdirection and denial, not impersonation; but
    today a mailbox can only withhold.
  - Changes Hints Profile §2 ("a device delegated by the subject") and §4, and every verifier.

**Decided (2026-11-30, user: "go with the schedule"): (a)**, with a horizon of 7 days. It needs one new message and
no change to what a hint is or who may sign one, and it does not depend on which device holds the identity key.

As adopted (Wake Profile W§4.5; M§4.2 and Hints Profile §2 point to it):

- The message is `hint-schedule`, from a bound device to a waker (a relay or a mailbox) that advertises
  `hint_schedule` in its `wake` capability: at most 64 hints a message (the frame cap), `replace: true` to drop what
  is held first, answered `wake-accepted`.
- The waker's checks, in order: every hint verifies as a hint with the clock at its own `issued_at` and is of the
  bound device's identity, and the hints are in increasing `seq` and `issued_at` order (`wake.schedule-invalid`);
  none is more than W-Schedule (604,800 s) ahead and the device holds at most 256 (`wake.schedule-too-long`).
- The waker publishes each at its `issued_at`, the highest `seq` only when several are due, none that has expired,
  and drops a device's schedule on `replace`, on the device's revocation, and when it forgets the device.
- A device spaces its hints at most ⅔ of their lifetime apart, replaces the schedule before it publishes a hint
  naming other endpoints, and renews it when less than half is left.

Not taken: tying a schedule to a wake registration (a device that cannot be woken still gains from being found:
what is sent to it is held until it opens the app), and a waker skipping scheduled hints while the device is bound
(the device's own hint and the scheduled one say the same thing, and a rule about bindings would make the trace
depend on them).

Vectors (hand-authored): `wake/schema-hint-schedule-*`, `wake/schedule-*` (the checks and their order),
`wake/schedule-trace-*` (publishing, several due at once, expiry, replace, revocation, forgetting).

## 197. §7.2, §10.2 — 1.0's signatures and self-certifying DIDs fall to a quantum adversary

**Found** 2026-12-05, reviewing DSIP's algorithms for post-quantum readiness. **Decided (2026-12-05, user: "make
updates now when nobody is using it"): a 2.0 with one hybrid algorithm and `did:dsip`.**

Every envelope, delegation, revocation, rotation, hint and presence record is Ed25519 (ES256 MAY). `did:key` embeds the
Ed25519 key, and its X25519 key agreement key is derived from it.

Choices for the signature:

- **(a) Pure ML-DSA-65.** Smallest post-quantum option with a final standard; no protection if ML-DSA or an
  implementation of it breaks.
- **(b) Composite ML-DSA-65 + Ed25519** (RFC 10073 `id-MLDSA65-Ed25519-SHA512`). 64 bytes more than (a); forging
  needs both broken.
- **(b′) Composite `ML-DSA-44-Ed25519`.** The one Ed25519 composite draft-ietf-jose-pq-composite-sigs (-07)
  registers for JOSE. About 1.2 KB less per encoded signature and 640 bytes less per key, at NIST category 2.
- **(c) Negotiated agility** (a list of algorithms). Rejected: §10.2's own reason, and a list is a downgrade surface.

**Chosen: (b), as the only `alg`.** EdDSA and ES256 are rejected. Dropping the Ed25519 half is a 2.x question once
ML-DSA implementations have a record.

**Revised 2026-12-05 (user: "go with all recommendations"), after a spike.** The first text cited the JOSE draft
for `ML-DSA-65-Ed25519`; that draft registers no such `alg` (only `ML-DSA-44-Ed25519`, and ML-DSA-65 with ECDSA).
(b) stays over (b′) because a `did:dsip` commits to its key for good, so the stronger parameter set is worth its
bytes there. The `alg` string is DSIP's own, and §10.2 now states the construction in full (prefix, label, the
SHA-512 pre-hash, the label as ML-DSA context) so that neither document's later revisions change 2.0. §10.4 does
the same for X-Wing. The spike signed and verified this construction across Python (`cryptography` 49),
TypeScript (`@noble/post-quantum` 0.7.1) and Rust (`ml-dsa` 0.1.2, `ed25519-dalek`), every pair agreeing. Also
stated: composite ML-DSA is EUF-CMA, not SUF-CMA, so nothing may identify a message by its signature's octets.

Choices for the self-certifying method:

- **(a) `did:key` with an ML-DSA multicodec.** Identifiers of ~2,700 characters in every `from`, `to` and `kid`, and
  still no independent key agreement key.
- **(b) `did:dsip`: SHA-256 of a key record** (`0x02 ‖ composite key ‖ X-Wing key ‖ next`, 3,233 bytes), base32, 52
  characters; the record is presented in the protected header `dsip_keys` and in a hint's credential bundle
  (spec-gap 205).
- **(c) `did:peer`.** Pairwise only (§19.4 note); no discovery.

**Chosen: (b).** It binds the key agreement key without deriving it, which retires 1.x's warning that a `did:key`'s
derived X25519 secret is its signing scalar (spec-gap 179). Open: whether `did:dsip` should be registered with the
W3C DID method registry.

**Pre-rotation, decided 2026-12-05: the commitment now, the protocol later.** The key record ends in `next`, 32
octets: SHA-256 of the record that may succeed it, or zeros. 2.0 verifiers ignore it. Choices were (a) nothing,
so rotation is a new identity for ever; (b) the commitment alone; (c) a full succession protocol in 2.0 (a log of
records and rotation statements to present, which is `did:webvh` without the web). (b): the DID is a hash of the
record, so the field cannot be added once identities exist, and it costs 32 bytes. Open for 2.x: the succession
protocol itself.

**When `dsip_keys` may be left out, decided 2026-12-05.** The first text let a sender omit records "the receiver
is known to hold". Services restart and held envelopes reach receivers that never saw the sender, so the rule is
now two cases: within one signaling connection after an accepted envelope carried the record, and within one
session after the counterparty answered. Everything that can be held or forwarded always carries its records.

Vectors: to be regenerated. Every vector that holds a key, signature or DID changes; `envelope/alg-*` pins
`ML-DSA-65-Ed25519` alone; new `envelope/dsip-keys-*` (record present, absent, wrong hash, wrong length, more than 4).

## 198. §7.2 — how a DID document carries a 2.0 key, and what `did:webvh` proofs are worth

**Found** 2026-12-05, with spec-gap 197. **Decided (2026-12-05): AKP JWKs; webvh proofs stated, not solved.**

1.0 read Ed25519 multikeys and X25519 `keyAgreement` methods. 2.0 reads `JsonWebKey` methods with `kty` `AKP`
(RFC 9964), `alg` `ML-DSA-65-Ed25519` or `X-Wing`, and ignores others. `alg` `X-Wing` for an AKP JWK is not registered;
until JOSE/HPKE work registers one, DSIP uses that string. `did:webvh` log entries are signed with the method's own
Data Integrity suite (Ed25519 today), so a `did:webvh` document is only as quantum-safe as that suite. DSIP states the
dependency (§7.2, §20.9) and does not define a suite.

## 199. §10.4, §19.4, M§6.9, P§12, W§6 — sealed values recorded today open when X25519 falls

**Found** 2026-12-05. **Decided (2026-12-05): X-Wing everywhere DSIP seals.**

Sealed bodies carry SDP with SDES `a=crypto` lines, so a recorded sealed `invite` would decrypt its recorded media.
Choices: (a) ML-KEM-768 alone; (b) X-Wing (ML-KEM-768 + X25519); (c) a generic combiner over DHKEM(X25519) and
ML-KEM. **Chosen: (b)**, `hpke-base-xwing-sha256-aes256gcm` (KEM `0x647a`, HKDF-SHA256, AES-256-GCM): the same KEM as
the MLS suite (spec-gap 203), one code path, and the KEM IANA registers as X-Wing at `0x647a`. (Revised
2026-12-05: draft-ietf-hpke-pq-05 names that codepoint `MLKEM768-X25519` and derives key pairs differently, so
§10.4 cites the registry and the X-Wing draft and states the KEM in full. The spike opened each implementation's
seals in the other two, and in the HPKE of `cryptography` and of `hpke-rs`.) AES-256 because the
symmetric half is free to strengthen. Presence's sealed-record secret `s` becomes the 32-byte X-Wing seed (P§12.1).

Vectors: `sealed-alg-unsupported` now names the 2.0 `alg`; `messaging/hpke-*` regenerated from X-Wing test vectors.

## 200. §19.4, M§5.1, M§5.5, M§6.4, DHT Hints §2–§3, W§6 — 1.0's size caps do not hold 2.0 keys

**Found** 2026-12-05, with spec-gap 197. **Decided (2026-12-05).**

- Introductions: 4,096 / 16,384 bytes cannot hold a 4.5 KB signature, a delegation and two key records. **Raised to
  24,576 / 36,864**, the 1.0 caps plus 20,480 bytes for keys and signatures. **Revised 2026-12-07 to 32,768 /
  45,056** (the 1.0 caps plus 28,672): 24,576 was an estimate made before an implementation sent one. Measured in
  dsip-rs, the plain introduction of a delegated `did:dsip` device is 25,468 bytes, and 28,632 when it also
  presents its messaging delegation (M§6.2, whose payload carries the 1,312-byte `mls_key`). Choices: (a) raise the
  cap; (b) have an introduction name a credential bundle by hash as a reachability hint does, which makes a
  stranger's first contact unverifiable from the mailbox alone; (c) drop the messaging delegation from an
  introduction, which still leaves it over. **Chosen: (a).** The card's cap rises by the same amount, so a card's
  4,096-byte picture still fits beside the larger credentials.
- The envelope cap and `MAX_MLS_BYTES`. First decided: keep 65,536 and 24,576 and send larger MLS values by blob
  (`mls_blob`, `welcome_blob`, `group_info_blob`), one KeyPackage a message. **Revised 2026-12-05 (user: "go with
  all recommendations"): the binding becomes `ws/2.0`, `ws/1.0` with a 262,144-byte cap, and `MAX_MLS_BYTES`
  becomes 131,072.** Measured with openmls 0.9.2 under the chosen suite, before DSIP's leaf extension: a
  KeyPackage is 8.7 KB, an update commit 10 KB in a group of 2, 23 KB of 10 and 73 KB of 50 (worst case, no path
  yet updated). With the delegation in each leaf nearly every commit passed 24,576, so the blob path would have
  been the normal one and the inline one the exception. §13.2 already said that changing the cap takes a new
  binding version, and 2.0 breaks compatibility anyway. The three blob forms and the one-KeyPackage rule are
  gone; `remaining` stays, only for a fetch whose KeyPackages do not fit one envelope (more than about six
  devices). Open: commits of groups past about 80 members in the worst case exceed the constant.
- Hints: a hint carrying its keys and delegations was 36 KB. See spec-gap 205: hints no longer carry them. **The
  overlay becomes `/dsip/hints/2.0` and nodes accept 65,536-byte messages**, for a credential bundle.
- Wake: the sealed caller hint grows to ~1.9 KB; the push data stays within APNs and FCM limits. No change.

First not taken, then taken (above): raising the 65,536-byte cap.

## 201. §8.5, DHT Hints §9–§10, N§3.3 — Pkarr cannot carry a 2.0 hint

**Found** 2026-12-05. **Decided (2026-12-05): withdrawn.**

BEP 44 fixes Ed25519 and 1,000-byte values. Keeping Pkarr would leave one classical-only, forgeable record type. A
forged hint costs misdirection, never impersonation (§8.1), but there is no 2.0 way to sign one. §9, §9.1 and the
`/<z32>` HTTP interface go; Number Attestation's `did:key` back-reference through Pkarr goes with them (spec-gap 204).

Vectors: the `pkarr` kind is removed.

## 202. §11.2, §11.4 — 2.0 and 1.0

**Found** 2026-12-05. **Decided (2026-12-05): not negotiated.**

No 1.0 envelope verifies under 2.0 or the reverse. Negotiating would hand an attacker a classical-only downgrade. A
2.0 receiver rejects any `dsip.core` or `dsip.min_core` other than `2.0` (`session.unsupported-core-version`). DSIP 1.0
had no deployments, which is what made the break affordable.

## 203. M§6.1, M§6.2 — the MLS suite, and which key signs a leaf

**Found** 2026-12-05, with spec-gap 197. **Decided (2026-12-05).**

1.0's leaf `signature_key` was the device's Ed25519 DSIP key. No MLS suite signs with a composite, and a composite's
component MUST NOT be used alone. Choices for the suite, with their values in draft-ietf-mls-pq-ciphersuites-08:
X-Wing + ML-DSA-44 (`0x0020`), ML-KEM-768 + ML-DSA-65 (`0x0021`), X-Wing with Ed25519 signatures (`0x0011`).
**Chosen: X-Wing + ML-DSA-44**: the same hybrid KEM as the core, post-quantum signatures, smaller leaves than
ML-DSA-65. Stated cost: inside a group, member authentication rests on ML-DSA-44 alone.

**Revised 2026-12-05 (user: "go with all recommendations"), after a spike.**

- The value is the draft's `0x0020`, not a private-use `0xF0D9`: -08 has concrete values and is with the IESG,
  and a group can never leave the suite value it was created under. Not yet in the IANA registry; 2.0 follows
  IANA if it assigns another. openmls 0.9.2 runs the suite behind its feature `draft-ietf-mls-pq-ciphersuites`,
  at an older value (`0x0052`), and builds for wasm32. dsip-rs first shipped that value as a recorded deviation;
  since 2026-12-07 it patches `openmls_traits` (its `vendor/`, one enum value) and writes `0x0020`. The value is
  inside every KeyPackage and GroupContext, signed and hashed, so it can only be changed in the library; a
  workspace that builds on dsip-rs's crates has to carry the same patch.
- Measured cost of ML-DSA-44 over Ed25519 in the same KEM: every MLS message is 2,506 bytes where it was 150, a
  KeyPackage 8.7 KB where it was 2.7 KB. Kept all the same: `0x0011`'s groups would have to be created again once
  forging Ed25519 is practical, and 2.0 exists to avoid a second migration.
- The leaf key is named by the device's DeviceDelegation, in a new member `mls_key` (core §7.4), required with
  `dsip.messaging`. The LeafNode extension `dsip_leaf_key` (`0xF0D3`) and its `LeafKeyBinding` are gone: one
  composite signature and one key record fewer in every leaf, about 10 KB encoded. Cost: a device gives the
  identity its MLS key when it is delegated, and a new MLS key needs a new delegation.

## 204. §20.9, T§, N§10, §7.2 — what stays classical in 2.0

**Found** 2026-12-05. **Open: stated, waiting on other bodies.**

- Alias Transparency: KEYTRANS has no post-quantum suite; `KT_128_SHA256_Ed25519` stays.
- Number Attestation: STIR/SHAKEN is ES256; DSIP follows STIR. A `did:dsip` has no number back-reference since Pkarr
  went (spec-gap 201); a signed claim on hints nodes is a candidate.
- `did:webvh` log proof suites (spec-gap 198).
- TLS (`ws/1.0`, HTTPS) and DTLS-SRTP key exchange are their stacks'; §20.9 tells endpoints to negotiate hybrid key
  exchange where offered, or use SDES inside a sealed body.

## 205. DHT Hints §2–§5, §10, W§4.5 — a hint that carries its own keys is 36 KB, every hour

**Found** 2026-12-05, reviewing the 2.0 draft. **Decided (2026-12-05, user: "go with all recommendations"): a hint
names a credential bundle published once.**

A 2.0 hint signed by a device of a `did:dsip` identity carried two key records, the device's delegation and the key
agreement delegation: 36 KB, where 1.0's was about 2.3 KB. A hint is signed every 40 minutes and a sleeping
device leaves 252 of them with its waker (W§4.5), each a whole envelope: 9 MB for a week, sent again every day by a
device that renews daily, and held per device by every relay and mailbox. At that size one hint also fills a
`hint-schedule` message under the 1.0 frame cap.

Choices:

- **(a) As drafted.** Simple; 9 MB a device.
- **(b) Thin hints and a credential bundle.** A hint's header carries only `alg` and `kid`; its payload names, by
  SHA-256, a bundle (the key records, the delegation, the key agreement delegation) that is published once, stored
  under its own hash, and changes when a delegation is renewed. A hint is 5.5 KB and a bundle 23 KB.
- **(c) Longer-lived scheduled hints** (fewer of them). Weakens the hour's bound on a stale hint (spec-gap 96).
- **(d) One signature over a week's hints** (a Merkle root). Smallest, and a new kind of envelope for every node
  and reader to verify.

**Chosen: (b)**, and the device adds to its schedule each day instead of replacing it. A week's schedule is then
about 1.4 MB at the waker and a day's addition about 200 KB. The bundle is not signed as a whole: each part verifies
by itself. A node that lacks the bundle a posted hint names answers 424 and the publisher posts it; nobody assumes a
node still holds one. New: Hints §2.1, the hint member `credentials` (and `key_agreement` leaves the hint), the
8,192- and 32,768-byte caps, `POST /dsip/v1/credentials`, `credentials` in the `GET` answer and in `hint-schedule`,
verdict codes `credentials-missing` and `credentials-invalid`.

The sizes are measured on envelopes built with real keys and signatures (the spike of spec-gap 197), with a relay
and a mailbox endpoint in the hint. Open: the bound of 4 bundles a subject; whether a node should keep a
bundle some time after its last hint expires, for a waker's next scheduled hint.

Vectors: the `dht/` hint vectors gain a bundle and its checks (missing, wrong hash, a foreign key record, a
delegation of another subject, over the cap); `wake/schedule-*` gain `credentials` held, given and missing.

## 206. §11.4 — "not 2.0" refuses 2.1, and says nothing of a 1.0 floor

§11.4 said a 2.0 receiver rejects a payload "whose `dsip.core` or `dsip.min_core` is not `2.0`". Read literally that
refuses `core` `2.1` from a later 2.x sender, against §11.2 and against the paragraph that follows it ("the rule that
follows is 1.0's, carried to 2.x"). The sentence was written to keep 1.0 out, not to freeze the minor version.

Choices: (a) literal: exactly `2.0`; (b) the major version: `core` and `min_core` are both 2.x, and `min_core` is not
above the receiver's own version.

**Chosen: (b).** `core` `2.3` / `min_core` `2.0` is accepted; `core` `1.0`, and `core` `2.0` with `min_core` `1.0`
(a sender that says it would accept 1.0), are refused with `session.unsupported-core-version`. §11.4's sentence now
says "is not a 2.x version". Vectors: `semantic/version-core-1-0-rejected`, `version-min-core-1-0-rejected`,
`version-minor-newer-accepted`, `version-min-core-above-ours`.

## 207. Vectors for 2.0 — what the suite had to decide

Found while moving `impl/vectors` to 2.0 (2026-12-06). Each is a choice the spec text left open; all are in
`impl/vectors/README.md`, and the spec text where it had a sentence to fix.

1. **A hint's pipeline order (Hints §4).** A hint names its bundle in its payload, so the payload is parsed before
   the signature is checked, which no other envelope does. Order chosen: shape and header, `hint-header`, payload
   parse, `hint-too-large`, `credentials-missing`, the bundle check, then the usual pipeline from `kid` resolution.
   New codes `hint-header` and `hint-too-large` (the text said "refused" and "MUST NOT exceed" without a code).
2. **`credentials` that is not a hash** (a number, a wrong length) is `credentials-missing`, since it is read before
   the schema; the schema would refuse it later.
3. **A bundle's `key_agreement`** is verified with the clock at its own `issued_at`, which is how "expiry is not
   checked here" is given a definite meaning: its lifetime cap is still checked, its expiry and start are not.
4. **A bundle's key records** are matched against the `device` of its `delegation` before that delegation is
   verified, so a stray record is `credentials-invalid` even beside a bad delegation.
5. **`dsip_keys` that is not an array of at most 4 strings** is `header-invalid`, before `alg-unsupported`. An entry
   that is not a key record of a DID the envelope needs is ignored, well-formed or not.
6. **The `mls_key` rule is core's** (§7.4). A delegation that breaks it is `delegation-invalid` wherever a delegation
   is verified, a call's included, before `delegation-capability`. Choices were: only where MLS reads it (M§6.2), or
   everywhere. Everywhere, because §7.4 states the MUST and a delegation is one credential.
7. **A `did:dsip` in upper case** resolves to the same record and is reported as it was written
   (`envelope/did-case-insensitive`). Outside resolution two spellings are two strings: an upper-case `from` under a
   lower-case `kid` is `signer-mismatch`, and a delegation or bundle naming its subject in another case does not
   match (`envelope/did-case-folded-in-resolution-only`). Choices were to fold case everywhere or in resolution
   only; resolution only, so a mixed-case pair fails closed. §7.2 now says a sender writes the DID in lower case.
   Found by `impl-ts`, which first read the README's sentence as general.
8. **`hint-schedule` `credentials`** is checked before any hint, and a bad one refuses the message even when the
   hints would verify with a bundle already held.
9. **Reproducible signatures.** The generator signs with FIPS 204's deterministic ML-DSA (dilithium-py) and
   derandomized ML-KEM encapsulation (kyber-py), because `cryptography` only makes hedged signatures; it verifies and
   opens with `cryptography`. The X-Wing known answer in `messaging/hpke-open-xwing-known-answer` was sealed by the
   Rust `x-wing` and `hpke-rs` crates in the spike and opened by three implementations.
10. **Gone with 2.0:** the `pkarr` kind (95 vectors), `messaging` checks `hpke-derive-key-pair` and
    `x25519-key-agreement`, `key-agreement/recipient-derived`, `presence/audience-tag-from-clamped-secret`.
11. **Not yet moved:** `did-webvh/` documents still carry Ed25519 `Multikey` methods. The log proofs are the
    method's own (§7.2), but the documents those vectors return hold no key a 2.0 verifier reads; they test the log.
    The introduction caps in the suite are measured with `dsip_keys` in the protected header, which the 32,768-byte
    cap was sized for.

12. **Found by the `impl-ts` port (2026-12-06), each now a vector and a README sentence.** A presented delegation
    that names another subject or device links nothing: `signer-mismatch`, not `delegation-invalid`
    (`envelope/delegation-in-header-for-another-device`; `impl-ts` had read it the other way since 1.0, and no vector
    reached it). `dsip_keys: null` is `header-invalid`; the harness had read it as absent
    (`envelope/key-records-null`). A JWK `pub` that is not the one unpadded base64url spelling of its key is not a
    method DSIP reads; the harness had accepted stray trailing bits (`envelope/document-key-stray-bits`,
    `key-agreement/recipient-document-stray-bits-ignored`).

13. **What the README left unsaid after the `impl-ts` port (2026-12-06), now pinned.** The two implementations agreed
    on most of these by observation only; two they did not agree on in principle, and those were decided.
    - *Several delegations for one pair, none binding.* The harness reported the first failure with held delegations
      first; `impl-ts` with presented ones first. Choices: fix an order of sources; or make the verdict independent
      of order. Chosen: each candidate's result is its first failure in the order `delegation-invalid` →
      `delegation-capability` → `delegation-expired` → `delegation-revoked`, and the latest such result is the
      verdict. A store has no order to rely on, and with presented-first a forged delegation in a header would hide
      `delegation-revoked` behind `delegation-invalid` (`envelope/delegations-*`).
    - *A bundle's delegation that breaks the `mls_key` rule.* Both judged it when the hint bound, so a self-signed
      hint with such a bundle was accepted. Chosen: it is part of the bundle check (`delegation-invalid`), as the
      profile's "verifies as core §7.4 requires" already reads (`dht/bundle-delegation-breaks-mls-key-rule`).
    - *Pinned as they were:* a malformed `capabilities` is `delegation-capability` and a malformed or absent time
      `delegation-expired`; capability is checked before time, time before revocation; an empty-string envelope
      member is `envelope-shape`; a revocation is read in compact or object form wherever it is; a credential's own
      `dsip_keys` serve it alone, and a revocation that cannot be verified is ignored; a document `pub` of the wrong
      length is `kid-unresolvable`. In `mls-credential`, a leaf delegation naming another device stays
      `delegation-invalid` (M§6.2, `messaging/delegation-for-other-device`): a leaf carries one delegation, so there
      is no set of candidates to match; revocation applies to a leaf's delegation as to any
      (`messaging/mls-credential-delegation-revoked`). A wake `schedule`'s bundle is checked as a hint's is, the
      `mls_key` rule included.
    - *A delegation whose payload §10.3 refuses* (a float beside `subject` and `device`). The harness read the
      names with a lenient parse and said `delegation-invalid`; `impl-ts` has one parse and said `signer-mismatch`.
      Chosen: one parse; such a payload names nothing (`envelope/delegation-with-float-names-nothing`).

`impl-ts` passes the suite; until dsip-rs is ported, `parity.py` fails on this branch by design.

## 208. M§14.2, M§5.1, §13.2 — a forwarded welcome that carries its adder's whole deposit does not fit, and nor does much else

**Found** 2026-12-07, by dsip-rs's mailbox tests after the 2.0 port: creating a direct conversation between two
`did:dsip` identities failed. **Decided (2026-12-07, user).**

Measured with the M§6.1 suite, each identity with one device: the commit is 43,851 bytes and the Welcome 41,757
(58,588 and 55,842 characters), a grant is 28,648 characters, and the adder's `handshake` deposit is 219,466 bytes
of the 262,144 `ws/2.0` then allowed. The hub-forwarded `welcome` carried that whole deposit as `origin` beside the
Welcome and the grant: 416,527 bytes. A KeyPackage is 21,845 bytes, so a commit grows by about 22,000 for each
device it adds and a Welcome by about 19,000 for each leaf of the tree: adding three devices to a one-device
group is a commit of 88,766 and a Welcome of 82,010.

Two separate problems:

1. **`origin` nests the whole deposit.** The mailbox reads three things from it (who signed, for which group,
   when) and the forwarded welcome pays for the commit, the Welcome and the grants a second time, base64url'd
   again: about three bytes for each byte of Welcome. Choices: (a) drop the duplicate `mls` and `grants` from the
   forwarded welcome and read them from `origin`: still about 310,000 bytes, since the commit rides along;
   (b) raise the cap until it fits: it then fails again at the next device; (c) the adder signs a small message
   of its own for the Welcome, and the hub forwards that. **Chosen: (c)**, the message `welcome-origin`
   `{from, on_behalf_of, to, group, welcome_sha256}`, about 29,000 bytes with its credentials. It also binds the
   proof to the Welcome by hash, which 1.0's `origin` did not: a hub could attach any deposit of that adder for
   that group. The binding of its signer is a `hello`'s (kid → `from` → `on_behalf_of`), so the adder identity is
   stated and no rule is needed for which header delegation names it. Found by the `impl-ts` port and decided
   with it: the delegation that binds is one for `dsip.messaging`, not `dsip.signaling` (the adder is an MLS
   member, and a device may be delegated for messaging alone); revocations apply as at stage 7; an origin that is
   not a string, and an `mls` that is not base64url, are refused (`origin-invalid`, `origin-welcome`); the check
   judges neither `to` nor the origin's own lifetime.
2. **The envelope cap leaves a commit no room for its Welcome.** 262,144 was sized for one MLS value at
   `MAX_MLS_BYTES`; a `handshake` deposit carries two, with grants. At 219,466 bytes for the smallest group, one
   more device on either side passed the cap. **Raised to 524,288** (§13.2), which holds a three-device add (about
   405,000 bytes with its `origin`) and a commit and Welcome of about 230,000 decoded bytes together. Past that a
   sender adds fewer devices in a commit or sends the Welcome's ratchet tree by blob (M§6.4); `MAX_MLS_BYTES` is
   unchanged, and a Welcome passes it at about seven leaves, where the tree must go by blob in any case.

Vectors: `messaging/welcome-origin-*` (the check `welcome-origin`, kind `messaging`),
`messaging/deposit-handshake-with-origin-valid`, `messaging/deposit-application-with-origin-refused`; the
`transport/frame-*` and `payload/hello-relay-*` vectors at the new constant. The `mailbox-trace` vectors are
unchanged: they take the proven `origin {identity, group, issued_at}` and judge its group and age.

Not decided here: dsip-rs sends a Welcome's ratchet tree inline whatever its size.

## 209. M§6.4, M§5.4 — a ratchet tree by blob: what the blob is, and how it reaches the device

**Found** 2026-12-07, implementing `ratchet_tree_blob` in dsip-rs, which until then inlined every tree: under 1.0
no group was large enough to need the blob. **Decided (2026-12-07).**

1. **"The serialized tree" names no serialization.** Choices: (a) the data of RFC 9420's `ratchet_tree` extension,
   `optional<Node> ratchet_tree<V>`; (b) a whole Extension, type and length included; (c) a format of DSIP's own.
   **Chosen: (a)**: it is what an MLS library exports and takes beside a Welcome.
2. **`items` could not carry it.** A stored item's schema had `mls`, `hub` and `blobs` but no `ratchet_tree_blob`,
   so a device was handed a Welcome whose tree it could not find. **Added** to the stored item of `items`.
3. **A GroupInfo meets the same limit** as a Welcome, at about the same size of group. M§6.4 said only "Welcomes".
   The class table already allowed `ratchet_tree_blob` on a `group-info` deposit; the rule now says so.

**Left open by the profile, and what dsip-rs does (2026-12-07).** None of these is on the wire differently for the
choice, so none has a vector; each carries an `Impl:` line in dsip-rs.

4. **Order of upload and deposit, and a failed upload.** M§6.4 gives no order. dsip-rs uploads first and deposits
   only after the mailbox has the blob; when the upload fails the staged commit is dropped (it never left the
   device) and a GroupInfo is not deposited. The other order leaves a Welcome whose tree nobody can fetch.
5. **What "would exceed" measures.** dsip-rs: the MLSMessage bytes of the Welcome or GroupInfo with the tree
   inline, more than `MAX_MLS_BYTES`. The tree is inline whenever it fits.
6. **The hub's fetch.** "Tried again as for a content blob" suits a device, not a hub answering a deposit. dsip-rs's
   hub takes the tree from a blob it holds, else one fetch of the `uri`, else its own view's tree when that is the
   one named; without the tree it answers as for a GroupInfo it cannot read (`mailbox.unknown-group` for a group it
   does not host, and no refresh of the view for one it does). There is no reason token for a tree that cannot be
   had or does not match. The fetch is made for a signed deposit, before the hub knows the depositor is of the
   group: an HTTPS GET of a `uri` the depositor chose, bounded by the reference's `size` and the blob limit.
7. **The member's mailbox does not replicate the tree.** M§5.4 has the item carry the reference unchanged, so the
   device fetches from the committer's mailbox, which then sees the device's address: at odds with M§5.2
   ("forwarding keeps device IP addresses away from foreign hubs"). The alternative is to replicate it like a
   `blobs` manifest entry (M§8.4 rule 6) and rewrite the `uri`. **Decided: replicated, spec-gap 210.**
8. **Items behind a welcome that waits for its tree.** dsip-rs acknowledges them, keeps them in device state and
   processes them in order once joined. When the tree is given up (the last retry, or a mismatch) the welcome and
   what waited behind it are dropped as unprocessable (as spec-gap 138); the device is then a leaf that never
   joined, recovered by an external join or by being added again.
9. **A sibling's welcome** needs no tree: a device fetches only for a welcome holding one of its KeyPackages.
10. **How long a tree blob lives.** A large group uploads one tree per commit that adds, and one per GroupInfo
    epoch, to the committer's mailbox; they count against its quota and go only with the owner (spec-gap 130).
    **Decided: spec-gap 211.**
11. **The tree is not the only limit on a group's growth.** A commit carries each added KeyPackage (21,845 bytes):
    five identities added in one commit made `mls` 133,703 bytes, over `MAX_MLS_BYTES`; four with their grants made
    a 602,167-byte envelope, over the 524,288 of `ws/2.0`. So a group is made with at most about three others and
    grows a commit at a time. **Decided: spec-gap 212.**

Vector: `messaging/items-welcome-with-ratchet-tree-blob-valid`.

## 210. M§8.4, M§5.4 — a ratchet tree by blob is fetched from the committer's mailbox, which then sees the joiner

**Found** 2026-12-07 (spec-gap 209 point 7). **Decided (2026-12-07).**

M§5.4 had a `welcome` or `group-info` item carry `ratchet_tree_blob` unchanged, so the device fetched the tree from
the mailbox of whoever committed, and that mailbox saw the device's address. M§15.1 promises the opposite for
content ("blob replication keeps recipient devices' IP addresses away from the sender's mailbox"), and M§5.2 for
deposits.

Choices: (a) leave it, and say in M§15.1 that a join discloses the joiner's address to the adder's mailbox; (b) the
member's mailbox replicates the tree as it does a manifest blob (M§8.4 rule 6) and names its own copy in `items`;
(c) the hub holds the tree and every mailbox fetches it from the hub. **Chosen: (b)**: it is the rule content blobs
already follow, with the same conditions (a `sync`-mode owner, the blob limit, https), the same check of the body
and the same retries, and it puts the tree beside the welcome that needs it, so a join no longer depends on the
committer's mailbox being up later. (c) would make the hub a blob store, which it is not.

As with a content blob, an item delivered before the replication is done still names the committer's `uri`, and a
`queue`-mode owner's mailbox does not replicate at all: the device then fetches from the committer's mailbox. The
reference is not inside MLS, so unlike a content blob there is no second source once the `uri` is rewritten; the
mailbox rewrites it only for a tree it holds.

No new check: the reference is the `entry` of `blob-replicate` and the one-entry `manifest` of `items-blobs`.
Vectors: `messaging/blob-replicate-ratchet-tree-fetch`, `messaging/items-blobs-ratchet-tree-held-rewritten`,
`messaging/items-blobs-ratchet-tree-not-held-unchanged`.

## 211. M§8.4 — nothing ends a ratchet tree blob

**Found** 2026-12-07 (spec-gap 209 point 10). **Decided (2026-12-07).**

A group past the inline limit uploads a tree with every commit that adds and every GroupInfo, about 20 KB a leaf.
Each is superseded at the next epoch, yet a mailbox kept them all, against the committer's quota, until the owner
left (spec-gap 130).

Choices: (a) an expiry the uploader states on `blob-put`; (b) a delete request by the uploader once the epoch has
passed; (c) no new wire: rule 8 already lets a mailbox drop a blob after `blob_retention_s`, and the mailbox sees
which blobs are trees, since `ratchet_tree_blob` is in the clear on every deposit and item it handles.
**Chosen: (c).** (a) and (b) trust the uploader to know who still needs the tree, and it does not: a welcome may
wait in a member's mailbox for `mls_retention_s`, and a quiet group's latest GroupInfo may be far older than that.
The mailbox that stores those items does know.

The rule: a mailbox keeps a tree while an item it stores names it, and otherwise for `blob_retention_s` from the
last deposit or item it handled that named it; then it may delete it and stop counting it against the quota.
Content blobs are not touched: rule 8 for them is as it was.

Check `tree-retain`. Vectors: `messaging/tree-retain-*` (5).

## 212. M§7.2, M§7.3 — "in one commit" does not fit in one commit

**Found** 2026-12-07 (spec-gap 209 point 11). **Decided (2026-12-07).**

M§7.2 has a conversation created by adding the creator's other devices and the peer's devices "in one commit", and
M§7.3 creates a group "like a direct one, with any number of identities". In 2.0 a KeyPackage is 21,845 bytes and a
grant about 28,600 characters. Measured: a commit adding five devices has `mls` of 133,703 bytes, over
`MAX_MLS_BYTES` (131,072); a deposit adding four identities with their grants is a 602,167-byte envelope, over the
524,288 of `ws/2.0`. So a group could be created with about three others, and an identity with five devices could
not be added at all.

Choices: (a) raise `MAX_MLS_BYTES` for commits and the frame again; (b) the committer splits the adds over as many
commits as it takes; (c) both. **Chosen: (b).** Any limit is met at some size, so the splitting is needed whatever
the numbers are, and the frame was raised once already (spec-gap 208).

Whole identities go into a commit while they fit. The hard case is one identity whose devices alone do not fit:
`roster-adds-other-devices` (spec-gap 126) forbids the adder from adding the rest once that identity is a member.
Choices: relax that rule for an adder finishing its own add; or leave the rest to the added identity. **Chosen:
the latter.** The identity's devices already add their siblings and join by external commit (M§6.8); a device that
did not fit is in the position of one enrolled the next day. Relaxing the rule would let any member add devices to
another identity on the claim of an unfinished add, which nothing on the wire can check.

No vector: the limits are vectored where they are enforced (`mailbox.object-too-large`, the `ws/2.0` frame), and
how a committer divides its adds is not on the wire.

## 213. §19.4, P§7, P§12.5 — nothing renews a grant without ending what it admitted

**Found** 2026-12-11, on devices: a call between two installs that had never introduced themselves rang (the app
left the engine's first-contact rule off). Turning it on (dsip-app 0.10.2) made a grant's `valid_until` matter for
calls: the app issues grants for 30 days and never renews them, so an accepted contact would be refused
`policy.first-contact-required` a month later, as its presence share already ended then. **Decided (2026-12-11,
user): (a), a following grant that lasts longer and does not revoke.**

§19.4 lets a grantor replace a live grant by a grant that follows it (spec-gap 150), with a `valid_until` of its
own; issuing it revokes the followed grant at the grantor's authority, and P§7 has the authority end every presence
subscription that grant admitted with `policy.terminated`, which before the grant's `valid_until` is the grantee's
sign that the grant was revoked (spec-gap 190): it stops showing the grantor's card. So each renewal would end and
restart every watch and drop the card, as a changed card did before spec-gap 192. That gap's exception, a following
grant that does not revoke, requires the same `valid_until`.

Choices:

- **(a) A following grant that only lasts longer does not revoke.** Same `scope` and `presence_audience`, a later
  `valid_until`; the followed grant heads the new one's chain, as for a changed card (spec-gap 192) and a key
  rotation (spec-gap 159). Nothing on the wire is new. The followed grant still admits at the authority until its
  own `valid_until`, so the grantee subscribes again with the renewal, and a chain no longer has one `valid_until`
  for all its grants.
- **(b) Revoke and re-grant as the text has it** (spec-gap 150). No spec change; presence ends and begins at each
  renewal and the grantee drops the card until the new grant arrives.
- **(c) No renewal: longer grants.** Nothing to build; a contact still ends silently when the grant does, and a
  grant cannot be made shorter later without revoking it.

**Chosen: (a).** §19.4 "Renewing a grant"; P§7 "Renewing a share"; P§12.5 "Rotation chains": the chain's
`valid_until` is its newest grant's, the share ends and its scopes rotate then, and each revocation of the chain
names it. Decided with it:

- A following grant whose `valid_until` is not later is not a renewal. One that ends sooner must revoke, as a
  changed share does: the followed grant would otherwise admit at the authority after the new one ended.
- Only a live grant is renewed. After its `valid_until` the contact introduces itself again.
- When to renew is the grantor's policy, not the protocol's.

Vectors (hand-authored): `state/first-contact-renew`, `state/first-contact-renew-admits-past-the-first-end`,
`state/presence-keys-renewal-rotates-nothing`. The trace format gains the local event `renew_grant` and the
refusal `not-a-renewal` (vectors README). The grantee's side needs none: to it a renewal is a grant that follows a
grant (`state/first-contact-initiator-regranted`).

Not vectored: the grantee subscribing again with the renewal (a host's doing, like every renewal of a watch), and
the `valid_until` a chain's revocations name (the trace emits the grants to revoke, not the revocations).

## 214. B§7, §20.9 — nothing makes a call's media keys safe against recorded traffic

**Found** 2026-12-11, checking what of 2.0 is post-quantum. §20.9 says what 2.0 leaves out: DTLS-SRTP's key exchange
is the DTLS stack's, and an endpoint "MUST negotiate a hybrid post-quantum key exchange there when its stack offers
one, or use SDES inside a sealed body". Neither exists for a call between two endpoints: no DTLS stack in use
offers a hybrid group (OpenSSL's are TLS 1.3 groups and its DTLS is 1.2; webrtc-rs has P-256, P-384 and X25519),
and SDES is the RTP binding's keying (R§3), which has no ICE (R§1) and so does not connect two endpoints behind
NATs. A recorded call opens once its elliptic-curve exchange falls. **Decided (2026-12-11, user): (a), sealed
contributions mixed into the DTLS-SRTP keys.**

Choices:

- **(a) Keep DTLS-SRTP and mix in sealed secrets.** Offer and answer each carry 32 random octets (`pq`) in a
  sealed `transports` (§10.4, X-Wing); the SRTP keying material is HKDF over what DTLS exports, salted with both.
  Breaking a recorded call takes the DTLS exchange *and* X-Wing (or both parties' key agreement keys), and DTLS's
  forward secrecy stays. Needs a media stack whose SRTP keys the endpoint can replace: not a browser.
- **(b) SDES in the sealed SDP of the WebRTC binding, no DTLS.** Simpler to state; the keys are then only as
  secret as the static key agreement keys they were sealed to, for ever: forward secrecy is lost.
- **(c) A second encryption of each frame (SFrame, §6.2's reserved `sframe-e2ee/1.0`)** keyed through sealed
  bodies. Works in browsers and is the way to group calls; a profile of its own and the most to build.

**Chosen: (a)**, as B§7.1: the member, when it may be sent (only sealed; an answer only when offered), the
derivation with its worked example, three refusals (`binding-pq-invalid`, `binding-pq-in-clear`,
`binding-pq-unsolicited`). Not negotiated by an extension token: a descriptor member an endpoint does not know is
ignored, and the answer's own `pq` is the signed statement that the answerer applies it. Left open: (c), for
browsers and groups; a way for an endpoint to show its user that a call's keys are post-quantum when the peer is
a browser (it is the absence of `pq` in the signed answer).

## 215. P§12.1, P§12.3, P§12.5 — a new key agreement key "is a rotation", and nothing says how

**Found** 2026-12-14, on devices: one install showed a contact as "1 device sealed to others" in every state. The
contact's identity had no delegated key agreement key when it issued the grant (its `s` was its key record's `#ka`,
P§12.1's third case); a later app gave it one (§7.3, spec-gap 179), so `s` became that key's (the second case).
P§12.1 says what follows: "A new key agreement key changes `s`, and so every key below: it is a rotation (P§12.5)."
P§12.5 does not take it up. Its rotation is what a grant's end causes, and its re-granting what a risen epoch
causes; neither happens when `s` changes, so dsip-rs went on sealing at the same epochs with other keys under the
same `kid`, and the grantee, holding `main.0` of the old `s`, opened nothing until its grant was next renewed
(spec-gap 213: up to 20 days). **Not decided: (a) implemented in dsip-rs v2026.12.14, for the user to confirm.**

**1(a) decided (2026-12-22, user)**, and taken into P§12.5 with spec-gap 236, which also says what becomes of an
audience's tag; items 2 and 3 stand as implemented.

Three things are open:

1. **What the rotation is.** Choices:
   - **(a) Every scope's epoch rises by one, as soon as the device sees its `s` is another, and each live grant
     that carried keys is followed by one with the keys in use** (P§12.5's re-granting, unchanged). A `kid` then
     never names two keys, a sibling adopts the epoch from the record as for any rotation, and a watcher that sees
     a `kid` it has no key for is in the state P§12.4 already describes. T-Presence-Rotate does not delay it: until
     it happens no grantee reads anything.
   - **(b) The epochs stay; the grants are followed with the new keys under the same `kid`.** No epoch is spent,
     but a grantee holds two keys for one `kid` for a while and must try both, and a sibling cannot tell from a
     record which `s` sealed it.
   - **(c) Nothing: the next renewal carries the new keys.** What happened; the share is dark until then.
2. **How a device knows `s` changed.** It holds no earlier `s` to compare. dsip-rs keeps, with the epochs, a mark
   of the secret they were reached with (`HKDF(s, "dsip presence key v1" ‖ 0x00 ‖ subject ‖ 0x00 ‖ "secret-mark")`,
   a `kid` no key has), and rotates when the mark of the `s` it holds is another, or when a state with live keyed
   grants has no mark (one saved before the mark was kept: it rotates once). Local state, so perhaps not the
   profile's to say; but a second device of the identity that is given the new key later sees the epoch already
   risen in its own identity's records, and whether it then rotates again is the profile's. dsip-rs: it does, once
   per device (its mark differs); harmless, and avoidable only by saying which `s` an epoch belongs to.
3. **Which key the grantee opens `presence_keys` with** (P§12.3: "to the key agreement key of the grant's `to`").
   A grantor that holds no key agreement delegation of the grantee seals to its key record's `#ka`; a grantee that
   has a delegated key and tries only that one cannot open it, and P§12.3 has it hold the grant "as if it carried
   none". dsip-rs now tries each key agreement secret the identity has (the delegated key's, then `#ka`), and keeps
   the delegations it has seen with its contacts, so a re-grant after a restart is sealed to the delegated key.
   Choices: say the grantee tries every key agreement key it holds for the identity (as dsip-rs), or name the key
   in `presence_keys` (a key id beside `alg`), which also serves §19.4's sealed purpose.

**Chosen (implementation, to confirm): 1(a), 2 as described, 3 "tries every key".** dsip-rs#115, with an `Impl:`
note at the mark. Not vectored: the trigger is the difference between a saved state and the keys a device starts
with, which no trace expresses (a trace starts from one set of keys); `dsip-endpoint`'s
`another_identity_secret_rotates_and_re_grants` and
`keys_sealed_to_the_key_record_s_own_key_open_for_an_identity_with_a_delegated_one` hold the behaviour, and
dsip-app's `a_contact_still_reads_presence_once_the_identity_has_a_key_agreement_key` the case found. If 1(a) is
confirmed, P§12.5's rotation list gains "the device's `s` is no longer the one its epochs were reached with", and a
trace format that can start from saved state would let it be vectored.

## 216. §19.4, P§7 — a grantor that revoked a grant cannot give it back

**Found** 2026-12-15, in the app: "Stop sharing with them" had no opposite. A user who stopped sharing with a
contact, or whose grant to it was lost another way, could let the contact back in only by having the contact
introduce itself again, which nothing tells the contact to do; on devices the way out was for both sides to
introduce themselves anew. **Decided (2026-12-19, user): (a), a grant may follow a grant its grantor revoked.**

§19.4 lets a grantor issue a grant without an introduction only as one that follows a *live* grant it issued
(spec-gap 150), and a revoked grant is not live at the granting side. The grantee, though, was sent no revocation
(a `grant-revocation` goes to the grantor's authority, spec-gap 147) and holds the revoked grant until its
`valid_until`: what it infers from a subscription that ended decides only whether it shows the card (spec-gap 190).
So the grantee would take a grant whose `session` names the revoked grant, and the text only forbids the grantor to
send one.

Choices:

- **(a) A grant may follow a grant its grantor revoked, until the revoked grant's `valid_until`.** `session` names
  the revoked grant; `scope`, `valid_until` and `presence_audience` are the new grant's own. Nothing on the wire and
  nothing at the grantee or the authority is new: the revocation stands there, and the new grant, another `id`,
  admits. The grantor keeps the `id`, grantee and `valid_until` of what it revokes until that `valid_until`. It
  reaches nobody a grant following the live grant could not have reached the moment before the revocation.
- **(b) An unsolicited grant to anyone who once held one.** Needs the grantee to accept a grant whose `session`
  names nothing it holds, which is the rule that keeps a grant from being a way to reach strangers.
- **(c) Nothing: the grantor introduces itself to the grantee, whose client answers by introducing itself back.**
  No spec change, but two first-contact deposits under the rate limits (spec-gap 193's finding), a second user's
  attention, and a client behaviour the spec does not ask for.

**Chosen: (a).** §19.4 "Granting again after a revocation"; P§7 "Sharing again". Decided with it:

- A revoked grant is followed once, and only the grant the revocation named: the grants of its chain (spec-gap 159)
  were replaced at the grantee as their followers arrived. A grant withdrawn because another followed it
  (spec-gap 150) is not a revoked grant in this sense.
- Only until the revoked grant's `valid_until`: after it the grantee holds nothing to follow, and the contact
  introduces itself again, as after any grant's end (spec-gap 213).
- The new grant carries the keys its scopes have now (P§12.3). The revocation rotated them (P§12.5), or left the
  rotation waiting for T-Presence-Rotate, in which case it still happens and re-grants the new grant like any live
  one. Following a revoked grant ends nothing and makes nothing due.
- The device that revoked is the one that grants again: the record is its own. A sibling device of the grantor
  does not learn of it (nothing tells siblings of grants at all).
- A grantee that no longer holds the revoked grant (a reinstalled client) drops the new grant, and the grantor is
  not told. An acknowledged grant would be a new message; not proposed.

Vectors (hand-authored): `state/first-contact-grant-again`, `state/first-contact-grant-again-only-what-was-revoked`,
`state/presence-keys-grant-again`. The trace format gains no event: `regrant` now also follows a grant a `revoke`
named (vectors README), without emitting `{"revoke": …}`. The grantee's side needs none: to it this is a grant that
follows a grant it holds (`state/first-contact-initiator-regranted`). `fuzz.py`'s endpoint traces already mix
`revoke` and `regrant` over a small set of ids; the share of `regrant` rises from 3% to 5% of first-contact events.

Not vectored: that the grantee still holds a grant after a subscription presenting it ended `policy.terminated`
(the endpoint trace has no subscription of its own; `state/first-contact-initiator-regranted` holds the grant
throughout), and the record's survival of a restart (a trace starts from nothing).

## 217. §12.2, §12.7, §12.11, §14.3 — nothing says who may send a session's messages

**Found** 2026-12-20, reviewing the session rules against the vectors. **Decided (2026-12-21, user): (a).** §12.2 gives one test for a message that
names a session: its `session` matches a known one. §12.11 says who may `cancel`; §12.7 rule 2 and §14.3 say an
accepted `answer` is signed by "a delegated device key" and comes from "a delegated endpoint of the invited
identity"; §12.7 rule 6 says which relay's `transport.no-response` counts. For `progress`, `reject`, `update`,
`info`, `bye` and a session-scoped `error` nothing is said, and no vector has a session message from anyone but the
two parties, so the three implementations agree with each other and not with §14.3: the endpoint traces accept an
`answer` whose `from` acts for an identity the invite did not name
(`state/fork-answer-before-progress` invites `did:web:example.com:users:bob` and is answered by a device of another
identity).

Choices:

- **(a) Parties by identity before the answer, by device after it.** One rule in §12.2:
  - The *initiator* of a session is the identity its `invite` was sent for, and the *initiating device* the device
    that signed it. The *invited identity* is the invite's `to` (or the identity the device in `to` acts for).
  - Until an answer is applied, the responder side is any device acting for the invited identity (§7.4): its
    `progress`, `answer` and `reject` are the legs' (§12.7). Once an answer is applied, the *answering device* is
    the responder; a later `answer` from another device of the invited identity is rule 4's late answer.
  - `cancel`: any device of the initiator (§12.11, unchanged). `update`, `info`, `bye`: the initiating device or
    the answering device, each to the other.
  - A session-scoped `error` is the other party's, or the relay's the invite went through, and from the relay only
    with a `transport.*` reason (§12.7 rule 6 is then one case of the rule).
  - A message that names a known session and is from none of these is handled exactly as one that names an
    unknown session: `error` `session.unknown-session`, no state change, nothing applied, no timer touched. The
    sender learns nothing about whether the session exists.
- **(b) Parties by identity throughout.** As (a), but after the answer any device of either identity may send
  `update`, `info` and `bye`. Lets a second device of a user hang up a call the first is on, which nothing in the
  core asks for (the Device Events profile is the way siblings learn of calls), and lets a device that is not in
  the media session replace its description.
- **(c) A new reason token** (`session.not-a-party`) in place of `session.unknown-session` in (a) or (b). Says
  more to a legitimate peer with a bug, and tells anyone who can guess or see a session id that it is live.

**Chosen: (a).** §12.2 "Who may send a session's messages". Decided with it:

- `bye` `policy.terminated` ("by policy authority", §15.4): under (a) it is the party's own endpoint that sends
  it. A third party that ends sessions is not defined anywhere in the core; if one is wanted it is its own gap.
- A gateway is a party like any other (G§n: it answers as the device it is delegated as).
- The check runs where the session is looked up, after the envelope pipeline, so an unauthenticated message never
  reaches it, and before the session's state is read, ENDED included: a late `answer` from another identity is not
  ended with `bye`.
- An `error` that fails the test is dropped, not answered: an `error` is never answered with one.
- An invite addressed to a device has that device as its invited side, and not its siblings.
- The `reject` of an introduction (§19.4) counts only from the identity the introduction was sent to.
- The description and candidates of a message the engine did not apply are not applied by its host (B§4.4 already
  says whose candidates count).

Vectors (hand-authored): `state/party-answer-from-another-identity-while-inviting`, `…-while-proceeding`,
`state/party-progress-and-reject-from-another-identity`, `state/party-device-addressed-invite-answered-by-a-sibling`,
`state/party-initiator-active-messages-from-another-identity`,
`state/party-initiator-active-sibling-of-the-answering-device`,
`state/party-responder-active-messages-not-from-the-initiating-device`,
`state/party-cancel-from-another-identity-while-alerting` (§12.11's rule, which had no vector),
`state/party-late-answer-from-another-identity-after-the-end`, `state/party-session-errors-by-sender`,
`state/party-relay-error-with-no-relay-named`, `state/first-contact-initiator-rejected-by-another-identity`. The
endpoint traces invited `did:web:example.com:users:bob` and were answered by devices of `did:dsip:…bob`: they now
invite the identity whose devices answer. The trace context gains `relay` (vectors README), which the two
`transport.no-response` traces name. `fuzz.py`'s endpoint traces draw the sender of every `recv` from both parties'
devices, their siblings and a stranger.

Relay traces are not changed by this gap: a relay routes by `to` and tracks legs by the devices it delivered to
(§12.7 rule 3), which already screens a leg it did not deliver to.

## 218. §10.4, B§7.1 — a refusal of the sealed body lets the sender send in clear, and nothing bounds it

**Found** 2026-12-20, reviewing §10.4 with B§7.1. **Decided (2026-12-21, user): (a).** §10.4 "Receiving" ends: an addressee that does not implement the
extension rejects with `session.unsupported-critical-extension`, and "the sender MAY send a new message in clear if
its policy allows". Nothing says whose refusal counts, for how long, or who decides; B§7.1 lets `pq` be sent only
in a sealed `transports`, so the clear message also has classical media keys. §20.4's "nothing to downgrade" does
not hold on this path. dsip-rs made a policy up (one more attempt, in clear, and sealing off from then on); the other two have no host.

Choices:

- **(a) Core 2.0 endpoints implement `sealed-body/1.0`, and a refusal is never followed by a clear message.**
  2.0 does not interoperate with 1.0 (§11.4), and every 2.0 implementation seals, so the fallback serves no
  peer that exists. An endpoint (not a relay or other service that only routes) MUST implement the extension. A
  sender MUST seal every sealable field of a message whose addressee has a key agreement key it can resolve
  (§10.4 item 3), and MUST NOT send in clear what it would have sealed because a message was refused: a
  `session.unsupported-critical-extension` ends the attempt like any other reject. Clear remains only where there
  is no key to seal to (a `did:web` document with no `keyAgreement` and no delegation), which the sender knows
  before it sends and can show its user.
- **(b) Keep the fallback, bound it.** The refusal counts only from a device acting for the addressee and for the
  message it answers (spec-gap 217 gives that); the clear message is a new attempt the user is asked about, never
  sent by the client itself; it changes nothing for any other session or peer; and a sender that has received a
  sealed message from that identity never falls back for it.
- **(c) As (b), without the prompt:** the client decides by a remembered per-contact fact. Quiet, and a contact's
  one old device still turns the next call's protection off.

**Chosen: (a).** §10.4 "Who seals", and the end of "Receiving". Decided with it:

- `sealed-body/1.0` stays an extension by name and on the wire (`dsip.extensions`, `dsip.critical`): nothing
  changes for a relay, and no message changes shape. Only the conformance statement (A.13 core item) and the last
  sentence of "Receiving" change.
- "SHOULD seal all of a message's sealable fields" becomes MUST for a 2.0 endpoint, with the exception above.
- A client shows that a session's bodies were not sealed (the no-key case), as it shows `pq` media (B§7).
- In dsip-rs sealing was an endpoint setting, off in the gateway, the command-line tools and the test network, and
  a switch in the browser client. The setting goes: every endpoint seals what it can.

Vectors (hand-authored), endpoint traces: `state/sealed-body-refusal-ends-the-attempt` (a `reject`
`session.unsupported-critical-extension` ends the attempt and no second invite follows; the next `place_call`
sends an invite as any other) and `state/sealed-body-refusal-by-error-is-only-surfaced` (an `error` with that reason
from the invited side is surfaced and the attempt goes on to its timer). A trace does not say what a message seals
(the engine addresses messages; its host seals them), so "seals whenever a key resolves" is held by the
implementations' own tests, and by `envelope/` and `semantic/sealed-*`, which are unchanged.

## 219. §13.2, §20.5, vectors README — a client `hello` names no relay, and no pipeline stage checks `to`

**Found** 2026-12-20, reviewing §13.2 with §20.5. Two things of one kind. **Decided (2026-12-21, user): (a) for the
`hello`, (e) with the new token for the rest.**

**A client `hello` is not bound to the server it is sent to.** It has `from`, `on_behalf_of` and `bindings`, and
the schema admits no other field. §20.5 binds the relay's `hello` to the exchange (`in_reply_to`); nothing binds
the client's, so within its 30 seconds it is as good at any other relay or mailbox the device could bind to as at
the one it was sent to. A device says `hello` to servers that are not its own whenever it dials a peer's relay or
a contact's mailbox.

Choices:

- **(a) The `hello` names the URI it was sent to.** A required `uri` in the client `hello`: the `wss` URI the
  client dialled, as it had it (from a DID document, a hint or its settings). A server accepts a `hello` only if
  `uri` is one it serves (its advertised `serviceEndpoint.uri`, compared as scheme, host, port and path), else
  `transport.hello-rejected`. TLS has already shown the client that it reached that host (§13.2), so a `hello`
  sent to one server is refused at every other. The client always knows the value, in a browser too, and needs
  nothing from the server first.
- **(b) The `hello` names the server's DID** (`to`). The natural field, but a client often dials a URI without
  knowing the DID behind it: its own relay and mailbox are settings given as URIs, and it learns the relay's
  identity from the relay's `hello`. It would need the DID configured or resolved first.
- **(c) The server speaks first:** a nonce the client `hello` echoes. Binds to the connection, not only the
  server, and costs a message before every `hello`, a new unsigned or signed server message, and the rule "the
  first envelope on any connection is a `hello`".
- **(d) TLS channel binding** (an exporter value in the `hello`). The strongest binding and not available to a
  browser client.

**Chosen: (a)**, and `to` MAY also be present when the client knows the DID (a server refuses a `to` that is
not its own). §13.2, §20.5. Decided with it:

- A server knows the URIs it serves by configuration (it advertises them already); behind a proxy it compares
  with what it advertises, not with what the proxy forwarded.
- Peer-to-peer `hello` (no relay): each side names the URI it dialled; the accepting side has none to name and
  names the dialler's device in `to`.
- The same `hello` and the same rule at a mailbox (M§5) and a push gateway (W§n), which use the binding.
- Deployment is not a spec matter but decides the order of work: today's relays refuse a `hello` with a field
  they do not know, and today's clients send none. So servers first accept both, then clients send it, then
  servers require it. The spec says "required"; the transition is an `Impl:` switch on the services with an end
  date.

**No stage of the verification pipeline asks whether the envelope is addressed to its receiver.** The vectors
README's stages run from parse to semantic checks; only `blob-put` (M§5.6) states the test. A signed envelope for
one service or endpoint is therefore valid at another for the replay window.

Choices:

- **(e) A pipeline stage, for what a receiver acts on itself.** After signature and delegation, before the replay
  cache: a receiver that would *act on* an envelope (an endpoint, always; a relay, mailbox, authority or gateway
  for the types addressed to it, as opposed to those it routes) refuses one whose `to` is neither its own DID
  nor, at an endpoint, its identity or its device. Types with no `to` (`hello`) are covered by the rule above.
  - A service answers `error` with a new token `transport.misdirected` ("the envelope is addressed to another
    receiver"); **(e′)** or reuses `transport.unknown-recipient`, which today means "no route".
  - An endpoint answers nothing: a message that reached a device and is not for it is dropped.
- **(f) Per type, in each profile,** as M§5.6 does. Leaves every new type to remember it.

**Chosen: (e) with the new token.** §10.2 "Addressed to the receiver"; §15.4 `transport.misdirected`. Decided
with it: the stage is 7b, after the signer is bound and before the expiry and replay stages; a `hello` with a
foreign `to` is refused with `transport.hello-rejected`, the `hello`'s own token; URIs compare by host (case
ignored), port (absent: 443) and path (exact; absent: `/`).

Vectors (hand-authored): `envelope/addressed-to-the-receiver-identity`, `…-device`,
`envelope/misdirected-to-another-receiver`, `…-a-router-passes-it-on`, `…-before-expired`,
`…-after-the-signature`, `…-before-duplicate-id`; `transport/client-hello-uri-served`, `…-of-another-server`,
`…-other-path`, `…-other-port`, `…-host-case-and-default-port`, `…-path-case-differs`, `…-no-path-is-root`,
`…-one-of-several`, `transport/client-hello-to-this-server`, `…-to-another-server`,
`transport/relay-hello-names-no-uri`; `payload/hello-client-no-uri`, `…-uri-not-wss`, `…-uri-with-query`,
`…-uri-with-fragment`, `payload/hello-client-with-to`; `semantic/reason-transport-misdirected-registered`. Every
client `hello` in the suite now carries `uri`. The context gains `addressed_as` and `hello_uris` (vectors README).

Not vectored: which message types each service acts on and which it routes (the verdict vectors take the receiver's
word, `context.router`); the per-component traces (mailbox, authority, wake) are not given an `addressed_as`, so
"each handler applies the stage" is held by the implementations' own tests.

## 220. M§6.8, M§8.5, M§12.3 — nothing says what a device checks of the GroupInfo it joins from

**Found** 2026-12-20, reviewing M§6.8 with M§6.2. **Decided (2026-12-21, user): (a) with (a2), and (d).**

M§6.8 lets a device join by external commit "using the latest `group-info` item from its own mailbox", and defines
"latest" as "the one the device's own mailbox last delivered". M§8.5 calls an unsequenced `group-info` "state …
simply applied". Nothing said what the device checks of that GroupInfo, that the members a joiner finds are
authenticated as those who enter later are (M§6.2), or that the state it holds outlives a join that is not ordered.

Choices considered, for a device that holds or held the group:

- **(a)** continuity with what the device knew: same group, conversation, kind and hub; epoch not lower; signer a
  leaf of an identity it knew in the group; every leaf's delegation signed by its subject; state kept until the
  hub it knew answers `accepted`. With identities it did not know either **(a1)** a refusal or **(a2)** a roster
  change rendered at the join.
- **(b)** the GroupInfo comes only from the hub, in an envelope the hub signs: narrows who supplies it, and does
  not say what is checked.
- **(c)** no external rejoin for a device that holds state: loses the case the section exists for.

and for a device that never held it: **(d)** it joins only groups a sibling recorded in the personal group, and
checks against the record; **(e)** it never joins externally.

**Chosen: (a) with (a2), and (d).** M§6.8 "The GroupInfo a device joins from" and the new personal-group object
`group-record` (M§8.1; schema `group-record`). Decided with it: the reference is the held state or the record,
whichever is at the higher epoch, so a record tells a returning device of a hub move (M§7.4) it missed; a lapsed
leaf does not stop a join (spec-gap 139) and any other failing leaf stops it; the personal group needs no
reference, its test being that every leaf is the identity's own. Consequence, stated in M§12.3: a device with no
sibling and no record it can read joins only the personal group, and comes back to a conversation by being removed
and added.

Vectors (hand-authored): `messaging/history-group-record-state`; `messaging/external-join-from-*` (29: each refusal, the reference chosen, the personal
group, the order of refusals) and `messaging/group-record-*` (4). The pinned check and its order are in the
vectors README.

Not vectored: "state kept until `accepted` from the reference's hub" and "every leaf is shown" are device
behaviour with no pinned check; held by the implementations' own tests. When a device sends a `group-record` is
not traced.

## 221. M§6.5 — a hub's `group-info` is tested only for who deposits it; a refused commit's effect is not stated

**Found** 2026-12-20, reviewing M§6.5 with M§6.8. **Decided (2026-12-21, user): (a).**

Rule 1 said a hub "also accepts a `group-info` deposit from a member: that one is stored as the group's latest
GroupInfo and forwarded". The depositor's membership was the only test, so what the hub kept, and what every
member's mailbox was handed as the group's latest, was whatever a member sent under that group's name. Rule 2
refuses a commit that fails validation or M§7.3 and did not say the hub's view is then as it was.

Choices considered:

- **(a)** the GroupInfo must describe the hub's own view: group id, epoch, tree hash, confirmed transcript hash,
  and a signer that is a current leaf of the depositor's.
- **(b)** members stop depositing `group-info`; it travels only on a commit. Smaller, but a hub that lost its
  GroupInfo has none until the next commit.

**Chosen: (a)**, with (b)'s substance as a SHOULD. M§6.5 rule 1 and rule 2. Decided with it: the tokens
(`mailbox.unknown-group` for another group, `mailbox.stale-epoch` for another epoch or an unreadable GroupInfo,
`policy.blocked` for another tree or signer) and their order; the first GroupInfo and a handover keep their own
rules and gain the group id test. "A hub's view changes only by a commit it orders" is a statement, not a choice.

Vectors (hand-authored): `messaging/hub-group-info-*` (nine refusals and their order, each followed by a true
GroupInfo still being taken; `…-follows-the-epoch`) and `messaging/hub-refused-commit-changes-nothing`. In the hub
trace `view` is what the hub read of the GroupInfo; its `roster` stands for the two hashes.

**Added 2026-12-21 (user: "make it refuse").** A GroupInfo carried on a commit (`group_info`, M§5.2) was mentioned
and given no handling. Choices: the hub ignores it; the hub orders the commit and drops a failing GroupInfo; the hub
refuses the commit. **Chosen: it refuses the commit** (`policy.blocked`), and keeps and hands on the GroupInfo of a
commit it orders. Vectors: `messaging/hub-commit-group-info-*` (six).

Not vectored: the hash comparison itself (the trace has no MLS), and the group id test on a first GroupInfo and a
handover; held by the implementations' own tests.

## 222. M§6.2, M§7.3 — which leaves of a commit are validated, what a failure does, and commits from a lapsed leaf

**Found** 2026-12-20, reviewing M§6.2 with M§7.3. **Decided (2026-12-21, user): (a), with removal of lapsed leaves
(revoked: yes; expired: SHOULD). Refined while writing the vectors — see "The clock" — and confirmed by the user the same day.**

M§6.2 "Validation" says a credential is validated "when it enters the group (Add, external commit, Update with a
new LeafNode)". Not said: that a commit's own update-path leaf is such an entry; what a failure does (refuse the
commit, or merge and mark); that a leaf is replaced only by a leaf of the same device and identity; and whether a
commit *sent from* a leaf whose delegation has lapsed is merged (M§6.2 speaks of that leaf's content only).

Choices considered:

- **(a)** refuse the commit, at the hub and at every member; a replaced leaf stays the same device and identity; a
  commit from a lapsed leaf is refused unless it only renews that leaf.
- **(b)** merge and mark the leaf unauthenticated, to be removed by any member.

**Chosen: (a).** M§6.2 "Leaves a commit brings, and the leaf it comes from".

**The clock.** As first drafted, (a) had every member refuse a leaf that is not live, with a grace of the replay
window at the edge of an expiry. That does not hold: members process a commit at different times (a device a day
behind sees yesterday's commit with today's clock), so a liveness test at members makes them disagree about a commit
the hub has ordered, and a member that refuses one can never follow the group again. So: **the hub** refuses what is
not live (its clock orders, once); **a member** refuses only what no clock changes — a delegation its subject did
not sign, a leaf replaced by another's — and treats a lapsed leaf as M§6.2 already says. The grace is not needed
and is not adopted. A hub that orders what it should have refused gets a lapsed leaf merged, which the removal rule
then takes out; it does not get an unsigned one merged.

Vectors (hand-authored): `messaging/commit-leaves-*` (40: each refusal at the hub and at a member, their order,
where the two differ, the renewal) and `messaging/lapsed-leaf-*` (6).

Not vectored: the hub trace's `commit.valid` still stands for the hub's whole validation, this rule included.

## 223. M§6.4, M§6.5 — a class is not held to what it carries; the tree a previous-epoch sender is read in

**Found** 2026-12-20, reviewing M§6.4 with M§6.5 rule 3. **Decided (2026-12-21, user): (a), with (b) where the
tree of the epoch before is not held.**

(1) M§6.4 says how proposals, commits and application messages MUST be sent, and not that a receiver refuses the
other forms, nor that a deposit's class and its content agree. A hub cannot open a PrivateMessage, so only a member
can tell what one holds. No real alternative: receivers hold an item to its class (`item-form`).

(2) Rule 3 lets application messages of epoch *e − 1* through. Nothing said in which epoch's tree their sender is
read, and a leaf index can name another device after a commit. Choices considered:

- **(a)** the leaf at that index in the message's own epoch; a device keeps the *e − 1* leaves meanwhile; the hub
  tests the depositor against that epoch too.
- **(b)** drop a previous-epoch message whose index names another leaf now.
- **(c)** no previous-epoch application messages at all: a retry on every commit.

**Chosen: (a)**, and (b)'s substance in two places decided with it: a device that does not hold the *e − 1* leaves
drops the message (`epoch-sender-tree-not-held`) instead of reading the current tree; and a message of *e − 1*
from a device that no longer has a leaf is dropped (`epoch-sender-removed`) — at the hub such a device deposits
nothing at all, in either epoch. So what a commit removes stops sending with that commit, and what is lost is the
in-flight traffic of a device that was being removed.

Decided with it, from the second implementation's reading: a hub's membership test (rule 1) is of the depositing
*device*, for every class and for a GroupInfo that returns a group, not of its identity.

Vectors (hand-authored): `messaging/item-form-*` (17), `messaging/epoch-sender-*` (10),
`messaging/hub-application-*` (3 traces), `messaging/hub-group-info-order-membership-before-group`,
`messaging/hub-move-back-from-a-device-without-a-leaf-refused`. The hub trace keeps the roster a commit replaced
(`context.previous_roster`); it is not in the snapshot.

Not vectored: reading the wire format and content type from MLS bytes, and how long a device keeps the leaves of
the epoch before; held by the implementations' own tests.

## 225. M§7.1 — nothing says how a device recognises its personal group

**Found** 2026-12-20, reviewing M§7.1 with M§8.1 and M§12. **Decided (2026-12-21, user): (a).**

M§7.1 says the first device "creates its personal group (`kind: personal`)" and later devices join it. `kind` is a
member of `dsip_conversation` that any group's creator sets, and nothing said what else makes a group *the*
personal group, though archive keys, call history and private read marks are sent to it (M§12, M§13.3, M§10.5).

Choices considered:

- **(a)** by its leaves: every leaf is the identity's own; a device takes no second one; nothing in it is accepted
  from another identity; its hub adds no one else.
- **(b)** (a) and a group id derived from the identity, so there is exactly one: breaks the successor of a personal
  group (M§7.5), which has a new id.

**Chosen: (a).** M§7.1 "What makes a group the personal group". Decided with it: the successor of the held
personal group is the one exception to "no second one"; the sender test covers every object in a personal group,
not only those that travel only there.

Vectors (hand-authored): `messaging/personal-group-*` (12), `messaging/personal-object-*` and
`personal-call-event-*`, `personal-foreign-sender-*` (4, `object` checks with `context.self`),
`messaging/hub-personal-group-adds-only-the-owner`.

Not vectored: the successor's own M§7.5 test combined with this one; held by the implementations' tests.

## 224. M§6.5, M§7.3 — nothing limits what a standalone proposal may be, or which a committer includes

**Found** 2026-12-20, reviewing M§6.5 rule 2 with M§7.3. **Decided (2026-12-21, user): (a).**

Rule 2 says "a standalone proposal for the current epoch is sequenced and fanned out". M§7.3's leave is the only
use the profile gives one. Nothing limited what a member may propose, and nothing said a committer chooses among
pending proposals: a commit carries by reference whatever is pending, and the change is shown as the committer's.

Choices considered:

- **(a)** only a leave is ever standalone: a Remove of a leaf of the proposer's own identity. Everything else is a
  commit with its own proposals.
- **(b)** proposals stay general; a committer includes only what it could have committed itself, and a change is
  shown with its proposer.

**Chosen: (a).** M§6.5 rule 2. It is what every flow of the profile already does.

Vectors (hand-authored): `messaging/standalone-proposal-*` (10), `messaging/hub-standalone-proposal-only-a-leave`.
In the hub trace a `handshake` deposit with no `commit` and no `proposal` member remains a leave.

Not vectored: reading a proposal's type and target from MLS bytes; held by the implementations' own tests.

## 227. M§5.1, M§5.4, M§6.5 — a deposit that fits at one hop is not said to fit at the next

**Found** 2026-12-20, reviewing M§5.1 with M§5.4 and M§6.5 rule 5. **Decided (2026-12-21, user): (a).**

`MAX_MLS_BYTES` bounds each of `mls`, `welcome`, `group_info`, `sealed`, `archive`. A deposit may carry several
of them, and `origin`, `grants` and `blobs` beside, bounded only by the frame (§13.2). A hub and a mailbox each wrap
an item again with fields of their own, so "any single item fits" (M§5.4) did not follow, and rule 5 retries an
unacknowledged deposit before later ones with no rule for one that can never be taken.

Choices considered:

- **(a)** a budget for the whole deposit, tested at the first hop, with counts on `blobs` and `grants`.
- **(b)** no budget; each hop refuses what it could not forward — a refusal from a hop the sender does not talk to.

**Chosen: (a)**, 393,216 characters of the carrying envelope, which is `MAX_DEPOSIT_BYTES` = 294,912 measured where
every hop can measure it alike: the bulk values as text in the payload. 16 `blobs`, 16 `grants`.

Decided with it: the item that still cannot be delivered (a hub or mailbox older than this rule) is dropped by the
hub for that one member, and the member's devices recover by the gap rule they already have (M§6.6). A separate
marker item was considered and not added: the gap is the marker.

Vectors (hand-authored): `messaging/deposit-budget-*` (10), `messaging/deposit-blobs-*` (2), `deposit-grants-seventeen-refused`,
`messaging/hub-fanout-refused-too-large-is-skipped` (hub-trace step `refused`).

Not vectored: the envelope arithmetic itself (header and wrap sizes); held by the implementations' tests.

## 226. M§7.5, M§14.2 — a mailbox is asked to judge a successor group by a group id alone

**Found** 2026-12-20, reviewing M§7.5 with M§14.2 and M§15.1. **Decided (2026-12-21, user): the device vouches.**

M§7.5 had a member's mailbox take a successor's `welcome`, and serve a `key-package-fetch` (spec-gap 61), without
a grant when `successor_of` named a group registered for its owner. A mailbox knows which groups its owner is in
and not who else is (M§15.1), so the test could only be of the group id. The receiving device does check the
creator, after the mailbox has stored the welcome and handed out a KeyPackage.

Choices considered:

- **(a)** the mailbox learns each group's roster from its owner's devices: a new disclosure to the mailbox.
- **(b)** per-member successor tokens distributed in the group: more machinery, rotation on every removal.
- **(c)** no exemption: every member the creator holds no grant from gets a message request.
- **(d)** no exemption at the mailbox, and the member's device, which knows the roster, grants the creator of its
  own accord when the creator was a member.

**Chosen: (d).** M§7.5 "The member's device vouches". Nothing new is disclosed to a mailbox (the predecessor's id
travels sealed), the first-contact limits of M§14.1 apply to the introduction, and the cost is one round trip
and a member device that must come online. Supersedes spec-gap 61's exemption.

Vectors (hand-authored): `messaging/successor-introduction-*` (10); re-authored for the new rule:
`messaging/mailbox-welcome-successor-group-no-grant`, `messaging/mailbox-key-packages-for-successor`.

`messaging/sealed-introduction-successor-of*` (2) pin the sealed plaintext's new member.

Not vectored: the grant the device sends; held by the implementations' tests.

## 228. M§6.2 — a leaf whose delegation is under a key its subject has since retired

**Found** 2026-12-21, implementing 222 in dsip-rs. **Decided (2026-12-21, user): (b).**

222 has the hub judge liveness, once, and a member refuse only what no clock changes. An expiry was covered; a
rotation of the subject's key (§7.5) was not. Core §7.5 has a delegation signed by a retired key fail once the
document no longer lists that key, so a member that processes a commit after the rotation finds "not signed by its
subject" where a member that processed it before found a live leaf, and the later one cannot merge a commit the hub
ordered. The vectors README already called such a delegation `lapsed` ("or its subject's key rotated") and nothing
said how a device comes to that answer.

Choices considered:

- **(a)** the member judges as of the hub's time (trusts the hub's timestamp for liveness).
- **(b)** authentication never depends on a clock: a delegation under a key the device itself verified as the
  subject's and kept is lapsed, not invalid; one under a key the device never held is invalid, and the device
  re-joins (M§6.8).
- **(c)** leave it: every late member re-joins.

**Chosen: (b).** M§6.2 "How a delegation stands", the pinned `leaf-delegation`; `lapsed-leaf` gains the state
`rotated`: removed at once after a `compromised` or `lost` rotation, otherwise as an expired leaf, counted from the
rotation. No authority is added: a retired key is one the device verified through the subject's document when it
was current (§8.1), never one a third party presents. `did:dsip` identities do not rotate (§7.5), so this is about
methods with a mutable document.

Vectors (hand-authored): `messaging/leaf-delegation-*` (16), `messaging/lapsed-leaf-rotated-*` (9).

Not vectored: that a device keeps the keys it verified (a SHOULD about storage).

Impl (dsip-rs), each an `Impl:` line there: "binds" also asks what §7.4 asks of any delegation (its type, a `kid` of
the subject); a delegation with no readable lifetime counts as expired; a retired key matches by `kid` and
signature; a leaf is `rotated` only on the evidence of a kept key, so one that verifies under no key held is never
proposed for removal on that ground; with no `key-rotation` record held the rotation counts from the device's first
step after it saw the document change; a `key-rotation` record is read as a credential, outside the §12.9 window,
and one with `recovery: true` is not taken (its reason is then unknown: seven days). Open: nothing delivers
`key-rotation` records to a messaging device yet, so in practice every rotation counts seven days from first sight;
and whoever holds a retired key can sign a record with any `reason`, which only ever hastens a removal.

## 229. M§7.5 — when a successor group is created, and members that had not yet granted

**Found** 2026-12-21, implementing 226 in dsip-rs. **Decided (2026-12-21, user): create without waiting for all; add
the rest as they grant.**

Since 226 the creator needs a grant from each member it re-adds. M§7.5 said "a successor may omit members" and "a
member whose devices are all away is re-added when one returns", and did not say whether the creator waits for every
grant, or how a member is re-added later. The first implementation waited for all, so one member that never
answered held the successor back.

**Chosen:** the time is the creator's; it MAY create with the grants it holds and add the others by an ordinary Add
whose `welcome` carries `successor_of`. Text only: the late member's check is the successor check as it stands.

Impl (dsip-rs): created once every member has granted, or 30 s after the first ask with at least one grant held.

Not vectored: the wait is local policy.

## 230. M§6.5 rule 5 — a reused resolution of a member's mailbox, and items nothing recovers

**Found** 2026-12-21, in dsip-rs's browser suite after 226. **Decided (2026-12-21, user): fix now.**

Rule 5 has the member's mailbox "resolved per M§4.2 at each delivery attempt". The reference hub reuses a resolution
for 60 s (116). A member that moved to another mailbox inside that time, and is still enrolled at the old one, has
its items delivered to the old one, which stores them; its devices no longer sync there. For an item with a `seq`
the gap rule recovers. A `welcome` or a `group-info` has none: the member never learns of the group. Before 226 a
successor's welcome to such a member was refused by the old mailbox and sent again; with the member's grant on it
the old mailbox takes it.

**Chosen:** reuse is allowed, briefly, for sequenced items only; a `welcome` and a `group-info` are delivered on a
resolution made for that attempt. Text only. What a hub delivered to a mailbox the member left *before* it moved is
still lost with that mailbox (M§4.1), as before.

Not vectored: resolution is not in the trace model (it is pinned in dsip-rs's `dsip-mailbox` discovery test and its
browser suite, as 116 is).

Impl (dsip-rs): a `did:web` member's document is the one held within the operator's document TTL; an `ephemeral`
fan-out keeps the connection's resolution (both now said in rule 5).


## 231. §7.4 — a device delegation may last any time

**Found** 2026-12-20, reviewing §7.4. **Decided (2026-12-22, user): (a), 30 days.**

§7.4 verifies a delegation by its signature, its times against the clock and its capability; nothing bounded
`expires_at − issued_at`, where a key agreement delegation (§7.3) is held to a year and a wake registration (W§7) to
30 days. M§6.2 reasoned from the 7 days of §7.4's example. For a `did:dsip` subject, which has no document, the
delegation's own expiry is the only end every verifier is certain to see.

Choices considered:

- **(a)** a cap, checked wherever a delegation is verified: 2,592,000 s (30 days, the mailbox's retention and
  W-Registration), else `delegation-invalid`;
- **(b)** 7 days, which cuts off after a week every device that cannot sign as its identity;
- **(c)** a year, as §7.3; **(d)** no cap, a SHOULD.

**Chosen: (a).** §7.4 "Lifetime", D-Delegation. The rule reads no clock and is judged with the `mls_key` rule, before
the capability. A delegation whose times are not integers, or that ends before it starts, stays `delegation-expired`.

Deployment (not the spec's): implementations issue within the bound and renew at half life first; verifiers enforce
after. In dsip-rs the services take the bound from a setting during that time, with an end date.
The clients take it too: an updated client that enforces the bound refuses what a device on an older release signs, and
the commit that renews that device's delegation in a group, after which it no longer follows the conversation.

Vectors (hand-authored): `envelope/delegation-lifetime-*` (10), `dht/bundle-delegation-lasts-too-long`,
`messaging/mls-credential-delegation-lasts-too-long`. The suite's fixture delegations, which lasted 31 days, now last
30; every vector signed under one was regenerated.

Not vectored: renewal (who renews and when is the issuer's).

## 238. §9.3, P§6, vectors README — a `subscribe` whose `events` names a class the authority does not serve

**Found** 2026-12-20, reviewing §9.3 with P§6. **Decided (2026-12-22, user): (a).**

§9.3 says `events` "names registered event classes"; the schema asks only the token's shape. Nothing said what an
authority does with a class that is not registered, or one it does not serve. The admission rules are per class
(P§6 for presence, §22 for publication), and the README gave the first `notify` a presence body for whatever was not
a publication: a `subscribe` naming neither class was admitted by neither rule and still answered. The README's
case of both classes also took the admission of one and the target test of the other.

Choices considered:

- **(a)** a class the authority does not serve contributes nothing; a `subscribe` is admitted only when it names a
  served class and every served class named admits it by its own rule; otherwise the uniform `policy.blocked`. An
  unregistered class is accepted at the envelope (registries grow) with the warning `event-unknown`.
- **(b)** refuse by name with a new reason token, before the target is looked at.
- **(c)** a closed list in the schema: against the rule for registry-governed values.

**Chosen: (a).** §9.3; vectors README "Classes". `events` stays as sent (it is what a renewal matches).

Vectors (hand-authored): `state/subscribe-unserved-class-admits-nothing`, `-beside-presence`,
`state/subscribe-each-served-class-by-its-own-rule`, `state/broadcast-authority-unserved-class`, `state/broadcast-authority-both-classes-one-body`,
`semantic/subscribe-unregistered-class*` (4).

## 239. §19.4, M§5.7, vectors README — whose answer to an introduction counts

**Found** 2026-12-20, reviewing §19.4 (seen again with 217). **Decided (2026-12-22, user): (a) and (b).**

§19.4 "Outcomes" had "the recipient (or their authority, per policy) issues a signed contact grant" whose `session` is
the introduction's `id`. For a grant that follows a grant the text was exact ("from the same grantor identity"); for
the first grant it gave no test of the signer, and the README held a grant "when its `session` names an introduction
we sent". 217 settled it for a `reject`. M§5.7's `introductions_sent` had the same shape at a mailbox: a list of ids,
consumed by whichever grant names one.

Choices considered:

- **(a)** the answer is the introduced identity's: a `grant` whose `session` names an introduction we sent answers it
  only when its signer acts for the identity it was sent to; otherwise it names nothing and the request stays pending;
- **(b)** the same at the mailbox: `mailbox-config` lists `{id, to}`, and a grant deposit is solicited only from `to`;
- **(c)** an authority may answer in its own name: the introducer has no authoritative way to know which authority
  speaks for a `did:dsip` recipient (§8.1).

**Chosen: (a) and (b).** §19.4 "Outcomes"; M§5.7 `introductions`, M§14.1. `introductions_sent` stays for devices
that do not yet send the new member.

Vectors (hand-authored): `state/first-contact-initiator-answer-from-another-identity`, `-from-another-device`;
`messaging/mailbox-config-introductions-*` (3), `messaging/mailbox-solicited-grant-from-the-identity-introduced-to`,
`messaging/mailbox-grant-from-another-identity-is-unsolicited`,
`messaging/mailbox-introductions-survive-restart-and-win-over-the-bare-list`,
`messaging/mailbox-introduction-listed-both-ways-one-answer`.

## 246. §7.2, schemas, vectors README — the spelling of a `did:dsip`

**Found** 2026-12-20, reviewing §7.2. **Decided (2026-12-22, user): (a).**

§7.2 called the DID "case-insensitive": "A resolver compares it after lowercasing; a sender MUST write it in lower
case, because everywhere but resolution a DID is compared as the string it is (spec-gap 207)." The sender's MUST had
no receiver's rule beside it, and `envelope/did-case-insensitive` accepted a `kid` and `from` in upper case,
reporting the identity as written. Spec-gap 207 item 7 chose "fold in resolution only" so that a mixed pair fails
closed; it did not consider a consistent other spelling, under which one key record answers to many identity
strings while everything else is keyed by the string.

Choices considered:

- **(a)** one spelling, enforced by receivers: `did:dsip:` and 52 characters of `[a-z2-7]` (then any `:`-separated
  extensions). Another spelling in a `kid` is `kid-invalid`; in any DID-valued member the schemas' `did` refuses it.
  Resolution compares strings and stops lowercasing. Case-insensitivity is a property of input (§8.1 rule 1);
- **(b)** fold everywhere: a rule every store and comparison must remember (rejected in 207);
- **(c)** as pinned, with a SHOULD on stores.

**Chosen: (a).** This reverses the accepting half of spec-gap 207 item 7; the refusing half stands. §7.2; the `did`
definition of the core, messaging and wake schema sets (and the wake key's); vectors README. The match is a
comparison of strings, never a decode. `did:web` and `did:webvh` are untouched. Senders already had to write lower
case.

Vectors (hand-authored): `envelope/did-case-insensitive` (now `kid-invalid`), `envelope/did-spelling-*` (8),
`payload/invite-to-did-dsip-*` (6), `payload/invite-to-did-web-upper-case`,
`messaging/mailbox-config-subject-upper-case-refused`, `wake/enrol-from-upper-case`.

## 234. §7.4, §13.2, M§4.3, vectors README — how long a device's link to its identity lasts

**Found** 2026-12-20, reviewing §7.4 with §13.2 and M§4.3. **Decided (2026-12-22, user): (a).**

§7.4: presented delegations "are verified … before they bind a `kid` to a `from`". §13.2: the relay verifies "a valid
device delegation (§7.4) before routing any traffic for that identity to this connection". M§4.3: "A revoked or expired
delegation ends a device's access at its next binding." Nothing said what becomes of a binding already made when the
delegation behind it ends, nor of what an endpoint remembered (device → identity) from a delegation it once verified;
§7.4 had one SHOULD, for a revocation handed to a service. An envelope whose `from` is the device carries no
delegation, so everything after the first verification rested on what the verifier kept.

Choices considered:

- **(a)** what a delegation made lasts as long as the delegation: a verifier keeps the `expires_at` with the link, and
  the link ends then, or when a revocation covering it is held (MUST for a service's binding). A device renews with a
  new `hello`. No wire change;
- **(b)** every envelope carries its delegation: about 7 KB a frame, against §7.2's leave to omit records on a
  connection;
- **(c)** a re-check at an interval the verifier chooses.

**Chosen: (a).** §7.4 (new paragraph; the SHOULD is a MUST), §13.2, M§4.3. A session already ACTIVE is not ended; a
subscription needs no rule (judged at each renewal). In traces: `{"relay":"bind",…,"until"}` and `{"relay":"revoked"}`
with the emission `unbound`; `context.delegation_until` with `{"local":"delegation"}` / `{"local":"revocation"}` at an
endpoint; `context.delegation_until`, `close … delegation-expired` and the step `delegation` at a mailbox.

Vectors (hand-authored): `state/relay-binding-ends-with-its-delegation`, `-renewed-before-it-ends`,
`-ends-at-a-revocation`; `state/first-contact-link-ends-with-the-delegation`, `-ends-at-a-revocation`;
`messaging/mailbox-binding-ends-with-its-delegation`, `messaging/mailbox-delegation-ends-while-not-bound`.

## 232. §7.4, Hints §2.1, §4 — how a `did:dsip` identity's revocation is presented

**Found** 2026-12-20, reviewing §7.4 with the hints profile. **Decided (2026-12-22, user): (a).**

§7.4: "`did:dsip` subjects have no document. Their revocations reach verifiers only by distribution — to the
identity's own services, or presented alongside." Two carriages were defined, a frame to a bound relay (§13.2,
spec-gap 113) and `mailbox-config` (M§5.7). "Presented alongside" had none: no header member, no bundle member.
M§12.4's "other identities' mailboxes and group members then see the delegation fail too" held only for a subject
with a document. Spec-gap 113 left its choice (c), a header member, open.

Choices considered:

- **(a)** the existing record, presented where credentials already are: a protected-header member `revocations`
  (at most 4 envelope objects) and a bundle member `revocations` (at most 2); a node and a reader count the verified
  revocations of every bundle they hold for the subject;
- **(b)** a new subject-signed set credential with a `seq`: one signature whatever the count, and a second form of
  revocation with its own rules;
- **(c)** nothing on the wire: the delegation's lifetime (231) is the bound.

**Chosen: (a).** §7.4 "Presented alongside"; hints profile §2.1, §4 steps 1–2; `credential-bundle` schema. A
revocation is about 5,300 bytes encoded and a device bundle about 20,900, so two fit under the 32,768-byte cap, which
does not change; an introduction carries none. An entry that does not verify is ignored in both places: the record
can only remove authority, and nothing is gained by refusing its carrier. §8.1 is untouched: a node acts on a
credential the subject signed, as it does on the delegation beside it.

Vectors (hand-authored): `envelope/revocations-header-*` (13), `dht/bundle-revocation-*` (7),
`dht/bundle-revocations-three`, `dht/header-carries-revocations`.

Left to implementations (dsip-rs, noted with `Impl:`): which subjects a receiver "has dealings with" (an endpoint:
the sender's identity, its own, and those it holds links for; a relay: the sender's identity and those with a bound
device; a mailbox: those it serves, the sender's identity, and those with a bound device), and how many presented
revocations it keeps per subject (dsip-rs: 8, the earliest `revoked_at` giving way). A reader sees a revocation in a
bundle only while a hint naming that bundle is live, since a node returns only the bundles its returned hints name.

## 233. Hints §2, §4, W§4.5 — the range of a hint's `seq`

**Found** 2026-12-20, reviewing the hints profile. **Decided (2026-12-22, user): (a).**

Hints §2: "`seq` MUST be strictly increasing per subject across publications. Using `issued_at` as `seq` satisfies
this". §4 step 4: "higher `seq` replaces". The schema asks an integer ≥ 0, and W§4.5 said of a scheduled hint that
"its `seq` need not be its `issued_at`". Nothing tied `seq` to a clock, while `issued_at` is held to now + 300 s:
among a subject's devices the profile's only order was "the latest clock wins", and `seq` was not held to it.

Choices considered:

- **(a)** `seq` is `issued_at`: another integer is refused (`hint-seq`, after `hint-validity`) by nodes, readers and
  wakers. The member stays on the wire and §8.3 reads unchanged;
- **(b)** a window, `issued_at ≤ seq ≤ issued_at + 300`: room to order two hints of one second, a case §8.3 already
  answers;
- **(c)** `seq ≤ now + 300` at the verifier: a stored hint's validity would depend on when it is read.

**Chosen: (a).** Hints §2; W§4.5; vectors README (`hint-seq`, stage 9). Every `dht/` and `wake/` hint in the suite
now has `seq` = `issued_at` (their expectations are unchanged; the three ordering vectors order by time).
`wake/schedule-accepted-seq-not-issued-at` is gone: its input is now `wake/schedule-seq-not-issued-at`, refused.
Publishers move first: a node that enforces refuses a hint numbered any other way.

Vectors (hand-authored): `dht/seq-above-issued-at`, `-below-issued-at`, `-small-counter`, `-far-above`,
`-of-a-future-hint`, `dht/seq-is-issued-at-ahead`, `dht/seq-wrong-and-validity-over-cap`,
`dht/seq-wrong-and-too-far-ahead`, `wake/schedule-seq-not-issued-at`.

## 235. §12.9, §7.4, §19.4, P§7 — what a component keeps across a restart

**Found** 2026-12-20, reviewing what each component is told to hold. **Decided (2026-12-22, user): (a), with (c) as a
SHOULD and (b) as a MAY.**

§12.9: "Message `id` values MUST be tracked for deduplication within the window." §7.4: a relay "holds it for every
later verification". §19.4: "The authority keeps it until that `valid_until`." Only the Messaging Profile said any of
this survives a restart (M§6.6). For a relay, an authority, a push gateway and an endpoint the text was silent.

Choices considered:

- **(a)** M§6.6's rule for every component: what it holds in order to refuse something later is durable for as long
  as it would have been held;
- **(b)** for the 300 s replay ids only, a floor in place of durability: refuse for 300 s after a start whatever was
  issued before it;
- **(c)** devices present their revocations again when they bind.

**Chosen: (a); (c) as a SHOULD beside it; (b) as a MAY for the replay ids.** §12.9 "What survives a restart".
Sessions, attempts, bindings and subscriptions are not in the list. In traces: `{"restart": true}` at an endpoint
and at an authority (vectors README "Restart"); for presence records a restart is an unbind (P§3).

**The relay's store-and-forward queue** (asked separately: (a) is about what is held to refuse, and the queue is held to
deliver). Choices: it MUST outlast a restart; it SHOULD; or it is left unsaid. **Decided (2026-12-22, user): MUST**, with
an exception for a relay that has nowhere durable: it advertises `offline_retention_s: 0`, holds nothing and refuses
with `transport.routing-refused`. A sender is told nothing when an envelope is held, so a queue lost at a restart is
lost with neither side knowing. The exception leaves one silent loss, an introduction (never refused, §19.4), and §13.3
says so. §13.3 "What a relay holds outlasts a restart"; the relay trace gains `{"restart": true}`.

Vectors (hand-authored): `state/first-contact-restart-keeps-the-contact-store`,
`state/first-contact-restart-initiator`, `state/presence-authority-restart`, `state/relay-restart-*` (4),
`state/relay-that-holds-nothing-says-so`.

## 242. W§4.2, W§5.1, §19.4 — whom a waker wakes a device for

**Found** 2026-12-20, reviewing W§5.1 with §19.4. **Decided (2026-12-22, user): (a).**

W§5.1: a relay sends a `call` wake "when it holds an `invite` for the device", "One per held invite per device", and a
mailbox a `message` wake "when it stores an item for the device's identity". Whether the caller may call is decided
later, by the woken device (§19.4). §19.4's premise is that a request for first contact never rings; a wake comes
before anything is judged. Spec-gap 172 chose "once per held invite" and did not ask whose.

Choices considered:

- **(a)** the caller presents its grant and the device says whom it is woken for: `invite` MAY carry the signed grant
  in `claims`; `wake-register` gains `callers` (`any`, `granted`; absent is `any`). With `granted` a relay wakes only
  for an invite whose presented grant admits, and a mailbox not for an introduction or an unsolicited grant;
- **(b)** the relay records grants as it routes them and wakes by its record: lost on a restart or a move;
- **(c)** the device hands the relay the identities to wake for: the relay holds the contact list;
- **(d)** nothing at the relay; the device does not ring until the invite is admitted: not possible where a push
  must show a call.

**Chosen: (a).** W§4.2 `callers`, W§5.1 "Whose call"; §19.4; `invite` and `wake-register` schemas. The relay verifies
the grant with what it holds and asks nobody; a grant it cannot verify does not admit. An unknown `callers` token is
read as `granted`. The mailbox half applies to a `granted` registration only, so nothing changes for a device that
does not ask. Callers a device admits without a grant are not woken for under `granted`.

Vectors (hand-authored): `wake/trace-callers-*` (5), `wake/caller-*` (11), `wake/schema-register-callers-*` (3),
`payload/invite-claims-presented-grant`, `payload/invite-claims-five`.

## 243. W§5.3, W§4.3, W§9 — ending a waker's permission at the gateway

**Found** 2026-12-20, reviewing W§5.3 with W§9. **Decided (2026-12-22, user): (a).**

W§9: "A waker that misuses its registration is bounded by the gateway's rate limits and ended by the device's
`remove`." `remove` is a `wake-register` sent to the waker (W§4.2); the gateway is never told and honours the
registration it is shown until its `expires_at`. Separately, W§5.3 step 1 asked that the registration verify and
that "its `expires_at` is after now", while W§4.2 step 3's bound (at most W-Registration, not issued ahead) was asked
of the waker only, and `wake/gateway-lifetime-cap-not-checked` pinned that reading.

Choices considered:

- **(a)** a revocation to the gateway: `wake-revoke {handle, waker?}`, signed by the handle's wake key; the gateway
  answers later wakes under it `wake.registration-ended` until W-Registration + 300 s after it came;
- **(b)** a shorter W-Registration: bounds, does not end;
- **(c)** re-enrolment ends older handles: the same state at the gateway, and every waker at once.

**Chosen: (a)**, and the gateway holds a registration to W§4.2 step 3's bound. W§5.3 (steps 1–3, `wake-revoke`), W§9;
`wake-revoke` schema; checks `gateway` (with `context.revoked`) and `gateway-revoke`. This changes one vector by
hand: `wake/gateway-lifetime-cap-not-checked` (accept) is now `wake/gateway-lifetime-cap-checked`
(`wake.not-authorized`). A device that returns to a revoked waker enrols again for a new handle. The 300 s are because
a registration may be issued that far ahead (user, 2026-12-23): with W-Registration alone, one signed just before the
revocation could outlive it.

Vectors (hand-authored): `wake/gateway-registration-31-days`, `-30-days`, `-issued-ahead`, `-zero-life`,
`wake/gateway-lifetime-cap-checked`, `wake/gateway-revoked-*` (5), `wake/gateway-revocation-over`,
`wake/gateway-revoke-*` (6).

## 244. Hints §2.1, §3, §4 — which bundles a node keeps for a subject

**Found** 2026-12-20, reviewing the hints profile. **Decided (2026-12-22, user): (a).**

Hints §4: "A node keeps a bundle for as long as it holds an unexpired hint that names it, and MAY drop it after; it
holds at most 4 bundles for one subject, dropping the one named by the oldest hint." The two halves disagree when a
fifth bundle arrives while a held hint names one of the four, and "the one named by the oldest hint" says nothing of
a bundle no hint names, which is the usual state of a new one (§3: the bundle is put before the first hint that
names it). A node holds one record a subject (§8.3), so "the oldest hint" names nothing either. Spec-gap 205 left
"the bound of 4 bundles a subject" open.

Choices considered:

- **(a)** a named bundle is never displaced; one no held hint names is provisional: kept T-Bundle (300 s), at most 4
  a subject, a new one replacing the one provisional longest;
- **(b)** no bundle without its hint: the bundle rides with the hint and the bundle-first order goes; changes the
  publishing flow of every client and waker;
- **(c)** canonical bundles: gives up "ignores members it does not know".

**Chosen: (a).** Hints §4 "Which bundles a node keeps"; vectors README, kind `dht`, `check: "bundle-store"` (a trace;
the kind had none). Ties go to the one put first, never to the one just put. Nodes only: publishers already put
the bundle just before the hint.

Vectors (hand-authored): `dht/bundle-store-*` (10).

## 241. M§14.1, M§5.7 — a grant that follows a grant, at the mailbox

**Found** 2026-12-20, reviewing M§14.1 with §19.4. **Decided (2026-12-22, user): (a).**

M§14.1: a `grant` whose `session` names an introduction the owner listed is solicited; "Any other `grant` is an
unsolicited write into the mailbox and takes the introduction budget, per sender identity and per recipient inbox,
exactly like an introduction." A renewal (§19.4 "Renewing a grant", spec-gap 213), a re-grant for a rotated key
(P§12.5), a changed share or card (spec-gaps 150, 192) and a grant given back (spec-gap 216) all name a grant, not
an introduction. They are the traffic of existing contacts and were counted with first contact.

Choices considered:

- **(a)** the owner lists the grants it holds: `mailbox-config` `grants_held: [{id, from}]`; a grant deposit that
  follows a listed one, from that identity, is solicited, and its own id takes the entry's place;
- **(b)** a budget of their own for grants that name no listed introduction, per sender identity;
- **(c)** as written.

**Chosen: (a).** M§5.7 (`grants_held`), M§14.1; `mailbox-config` schema; vectors README (kind `messaging`, mailbox
trace). An id is looked for among the introductions first. The mailbox learns nothing it does not see already.
The mailbox enters the grant that answers an introduction listed with its `to` (user, 2026-12-23): as first written neither
it nor the device did, and the first grant after an introduction's answer was still counted. An answer to an entry of
`introductions_sent` alone is not entered, since anyone's grant consumes that one; the device lists it.
Two more (user, 2026-12-23). `mailbox-config` `dropped_contacts: [identity]` takes an identity's entries out, for a contact
the owner has since blocked, whose followers were otherwise solicited for good; by identity, since the owner may not have
seen the id of the latest entry. And a solicited grant deposited again after a lost `accepted` is solicited while its own id
is entered from that identity: its first deposit had consumed or replaced the entry it names, so the retry was counted.
And (user, 2026-12-23) M§4.4: such followers and repeats count toward the owner's quota and are refused at it. Spec-gap 99
exempted grants because the §19.4 inbox bounds them, which these are outside of. The one answer to an introduction and
anything unsolicited stay exempt, so a full mailbox still tells a stranger nothing.
Order of deployment: mailboxes before clients (the schema must admit the member).

Vectors (hand-authored): `messaging/mailbox-config-grants-held-valid`, `-without-from-refused`,
`messaging/mailbox-grant-following-a-held-grant`, `-from-another-identity`, `mailbox-grant-following-an-unlisted-grant`,
`mailbox-grants-held-survive-restart`, `mailbox-grants-held-introduction-entry-first`,
`mailbox-grant-following-an-introductions-answer`, `mailbox-grant-following-an-answer-from-nobody-named`,
`mailbox-config-dropped-contacts-valid`, `-not-did-refused`, `mailbox-dropped-contact-is-first-contact-again`,
`-introduction-entry-goes`, `-listed-in-the-same-message`, `mailbox-solicited-grant-deposited-again`,
`mailbox-introductions-answer-deposited-again`, `mailbox-dropped-contact-introduction-listed-both-ways`,
`mailbox-held-grant-deposited-again-naming-anothers-introduction`, `mailbox-quota-counts-a-contacts-grants`,
`mailbox-quota-does-not-apply-to-an-introductions-answer`.

## 240. §19.4, §13.3, M§14.1 — the per-inbox limit on introductions

**Found** 2026-12-20, reviewing §19.4 with §19 and §13.3. **Decided (2026-12-22, user): (a).**

§19.4: "relays MUST rate-limit introductions per sender identity and per recipient inbox … Exceeded limits return
`policy.rate-limited` with `retry_after`", and a holder "MAY hold it bounded per recipient inbox (RECOMMENDED: 16)
until `expires_at`"; §13.3: an introduction "is dropped silently at either bound". Identities cost nothing (§19), so
the per-inbox limit is the one that binds, and as written what it limited was the recipient: once reached, every
other sender was refused for the window, or not held for up to 7 days. Also unsaid: what "inbox" is keyed by, and
that answering for the inbox's limit tells a sender how much the recipient is being sent, where the hold bound is
silent.

Choices considered:

- **(a)** the inbox bounds what is held and never answers: only the sender's own limit is answered; at the inbox's
  limit and at the hold bound the oldest held gives way; a valid `contact_token` is outside both; the inbox is the
  recipient identity;
- **(b)** no per-inbox rate limit, only the hold bound with (a)'s replacement;
- **(c)** a cost for senders of the lowest tier: a Sybil measure, not added to the core (§3.2);
- **(d)** as written, stated as a known limit.

**Chosen: (a).** §19.4 (rate limits, `contact_token`, relays), §13.3 "Bounded store", M§14.1; vectors README (mailbox
`first_contact`, now in four ordered steps, with `token?`). Within (a): which held one gives way is the oldest; ranking
by tier is a MAY and is not modelled; an unsolicited grant is held in the same bound and gives way like an
introduction; when nothing is held, the inbox's rate limit holds the new one (there is nothing it would bound). No
wire change. The relay trace models no introduction limits, before or after: the rule is pinned at the mailbox.

Added (user, 2026-12-23), §13.3: at a relay's per-recipient bound an envelope of any other type takes the place of the
oldest introduction held for that recipient. As first written introductions gave way only to each other, so enough of
them still had a contact's `invite` refused, and told its sender that the store was full. The relay trace models no
bound, so this is prose and each relay's own tests.
And M§14.1: first contact `to` a device registered for a served identity is held in the identity's inbox, as at a relay,
and a device takes a delivered one addressed to its identity or to any device of it (it named identities only, so such a
deposit was held and then read by nobody); and the `accepted` for first contact carries no `cursor`, which only a held
deposit had. A mailbox trace keeps the cursor in its emission, as the trace's way to say what was held.
And M§5.7: a device does not list in `grants_held` an unsolicited grant from an identity its user has not dealt with, or
strangers' grants could displace the contacts' entries in that bounded list. A SHOULD about the device; no vector.

This changes four vectors by hand: `messaging/mailbox-introduction-rate-limited-per-inbox` →
`mailbox-introduction-inbox-limit-oldest-gives-way`, `mailbox-introduction-inbox-bound-silent` →
`mailbox-introduction-inbox-bound-oldest-gives-way`, and the last step of
`mailbox-grant-from-another-identity-is-unsolicited` and of
`mailbox-grant-following-a-held-grant-from-another-identity`. Spec-gap 241's later vectors are written for this rule here:
`mailbox-grant-following-an-introductions-answer`, `mailbox-introductions-answer-deposited-again` and
`mailbox-dropped-contact-introduction-listed-both-ways` end with another identity's grant held in the oldest one's place.

Vectors (hand-authored): those four, `messaging/mailbox-introduction-with-a-token-is-outside-the-bounds`,
`mailbox-introduction-inbox-limit-passes-with-its-window`, `mailbox-unsolicited-grant-is-held-in-the-same-bound`,
`mailbox-solicited-grant-never-gives-way`, `mailbox-introduction-inbox-bound-of-none`,
`mailbox-introduction-inboxes-apart`.

## 245. Hints §4, §7 — what a node does when its store is full

**Found** 2026-12-20, reviewing the hints profile. **Decided (2026-12-22, user): (a).**

The profile bounds a hint (8,192 bytes) and a bundle (32,768) and says a node "SHOULD count rejections per remote
peer for rate limiting". It did not say that a node's store is bounded or what happens at the bound, and records
that verify are not rejections, so nothing asked a node to pace them. §8.5 and Hints §7 already state the limit this
sits under ("Sybil and eclipse are not addressed"); what was open is the behaviour at the bound.

Choices considered:

- **(a)** state the bound and shed, not refuse: drop the record whose key is farthest from the node's id; limit
  accepted records per peer and per HTTP client;
- **(b)** shed by expiry: favours whoever republishes fastest;
- **(c)** leave it to implementations, with a sentence that a full node refuses.

**Chosen: (a), as SHOULDs.** Hints §4 "A full store", a sentence in §7. A node with no overlay id sheds by expiry
(the one case of (b)). Nodes only. No vectors: nothing here is a verdict, and the vectors README says so.
Writing the Rust left two things to say (2026-12-23, user): a bundle no held hint names never takes the place of a hint
and its bundle (§4), and what the HTTP interface answers when there is no place (§10: 503, and `held`).

## 252. Hints §3, §4 — a bundle's own nodes hold no hint that names it

**Found** 2026-12-23, implementing 244 in dsip-rs. **Decided (2026-12-23, user): to be fixed; (a) is the draft's choice.**

A hint is stored at the nodes closest to its subject's key, the bundle it names at the nodes closest to the bundle's
(§3). In an overlay with no more nodes than hold a record (20 in Kademlia's usual setting) those are the same nodes. In a
larger one a node can hold the bundle and not the hint: the bundle is provisional there and goes after T-Bundle (300 s),
putting it again renews nothing (spec-gap 244), and nodes put again what they hold less often than that. A reader that
obtains the bundle by its key (§4 step 1, §5) can then find none while the hint is live. Before 244 a bundle was kept
about as long as a hint, whether or not one named it.

Choices considered:

- **(a)** a hint is also put at the nodes closest to the key of the bundle it names: they then hold both, and 244's rule
  keeps the bundle for as long as the hint lives;
- **(b)** a reader takes the bundle from the nodes that returned the hint, which hold it (§4 step 1): a Kademlia GET
  goes to the nodes closest to the key asked for and cannot be sent to a given node, so this needs a request of its own;
- **(c)** putting a provisional bundle again renews it: it would have to be put again more often than every 300 s;
- **(d)** a longer T-Bundle: any number of distinct bundles can be made for a subject, and 244 bounds how long they stay;
- **(e)** as written, stated as a limit of large overlays.

**Chosen: (a).** Hints §3 "Where a record is put", §4; vectors README, kind `dht`, `check: "puts"`. No new message and no
order of deployment: a node that does not do it yet stores such a hint as any other. A hint costs twice the puts. A
renewed delegation makes a new bundle at other nodes; the old one's nodes keep it until the hint they hold expires. The
derivation of the two keys, which no vector pinned, is pinned with it.

With (a) go three things the text did not say, found by impl-ts's reading. 245's full store sheds what is farthest by the
hint's own key, which is the copy beside a bundle: distance is now to the nearer of the two keys. Putting a hint is a MUST
in all its parts for whoever does it, and a failed put does not stop the others. A node SHOULD put again what it holds at
least every 1,200 s (dsip-rs's default; the profile gave no interval). None of these has a vector: the overlay is not
modelled.

Vectors (hand-authored): `dht/puts-hint-beside-its-bundle`, `dht/puts-hint-without-a-bundle`,
`dht/puts-subject-id-untouched`.

## 254. §19.4, §12.9, M§14.1 — how long a grant may wait for its grantee

**Found** 2026-12-23, writing the Rust for spec-gap 241. **Decided (2026-12-23, user): (a).**

An introduction may be valid for 604,800 s because its recipient may be offline (§19.4), and §12.9 exempts it from the
300 s age bound. A `grant` that answers one is held for the requester by the same services (§19.4 "Other holders"), but
no longer than its `expires_at` (M§14.1), and nothing said that it may live longer than any other message: §19.4's own
example gives it 30 s, and so did the implementation. A requester who was offline for longer than that never got it.

Choices considered:

- **(a)** a grant's delivery is bounded as an introduction's is: up to 604,800 s, its age bounded by `expires_at`, its
  id tracked until then;
- **(b)** a mailbox keeps a grant until its `valid_until`, whatever `expires_at` says: the one envelope a holder may
  keep past its expiry, and up to a year of them;
- **(c)** the grantor keeps the grant and deposits it again until it is fetched: it cannot tell when that is.

**Chosen: (a).** §12.9 (replay window, "What survives a restart"), §19.4 "Validity of a grant's delivery", M§14.1; vectors
README (`grant-validity`, pipeline stage 9). `valid_until` bounds the permission as before. Order of deployment: none is
needed. An earlier mailbox holds such a grant for as long as it says, and refuses to be given one that is already older
than 300 s. An earlier endpoint takes one of any age from its mailbox (M§14.1) and refuses one older than 300 s that a
relay delivers, which it would have lost before.

Vectors (hand-authored): `envelope/grant-valid-7-day`, `-held-accepted`, `-held-replayed`, `-held-at-expiry`,
`-short-lived-expired`, `-future-rejected`, `-validity-over-cap`.

## 253. M§5.4 — an `ack_through` the mailbox never issued

**Found** 2026-12-23, by random traces over a mailbox: impl-ts disagreed with the other two. **Decided (2026-12-23,
user): (a).**

M§5.4 refuses "an unknown or expired cursor" with `mailbox.cursor-invalid` under `since`, and says nothing of
`ack_through`. Accepted, one beyond every cursor issued acknowledges what has not come yet: in `queue` mode (M§4.4) the
held items are deleted unread, and so are later ones as they arrive. A device can hold such a cursor without fault, when a
mailbox was restored from an older copy.

Choices considered:

- **(a)** refused like `since`, with nothing of the `sync` applied; the device re-syncs from `null` without it;
- **(b)** taken as the highest cursor issued: deletes items the device may not have;
- **(c)** ignored, and the rest of the `sync` answered: the device does not learn that the mailbox is behind it.

**Chosen: (a).** M§5.4, M§16, §15. A cursor that was issued is accepted whether or not its item is still held. dsip-rs and
the Python harness did this already. Two readings of M§5.4 the text left open go with it: a cursor is the string that was
issued (Python and dsip-rs took another spelling of its number, and the number 0), and a lower `ack_through` takes no
acknowledgement back (impl-ts did). No wire change.

Vectors (hand-authored): `messaging/mailbox-ack-through-never-issued-refused`,
`mailbox-cursor-in-another-form-was-never-issued`, `mailbox-lower-ack-through-takes-nothing-back`.

## 247. §10.3, schemas — the range of an integer in a payload

**Found** 2026-12-20, reviewing §10.3 with the schemas. **Decided (2026-12-22, user): (a).**

§10.3: "Avoid floating point values", "Use integer timestamps". The schemas' `timestamp` is `{"type": "integer",
"minimum": 0}`. Nothing bounded an integer. Three other kinds in the suite already state I-JSON's range (`did-webvh`,
the transparency and number kinds), after spec-gap 101; the envelope pipeline stated none, and no envelope vector
carried an integer above 2^53. Also unsaid: whether `1.0`, `1e3` or `-0` is "non-integer" for `payload-float`.

Observed before the change (actual against actual, with the vectors below): the Python harness and impl-ts both
refused `1e3` and accepted 2^53, −2^53, 2^64 and `-0` in a payload, and accepted any number in a protected header.
dsip-rs was not observed; it is measured when its change lands.

Choices considered:

- **(a)** the I-JSON range, at the parse: every number in a payload, a protected header, a sealed plaintext and a
  bundle is an integer from −(2^53−1) to 2^53−1 written with digits only; anything else is `payload-float`;
- **(b)** bound timestamps only, in the schema;
- **(c)** as written.

**Chosen: (a), keeping the code `payload-float`** (`header-invalid` for a header, `credentials-invalid` for a bundle;
a delegation or revocation holding such a number names nothing, by the one parse of spec-gap 207). `-0` is refused:
it is not how the format writes zero, and parsers disagree on what it is. §10.3; vectors README (`payload-float`,
`header-invalid`). Receivers in any order; no honest sender is affected.

Vectors (hand-authored): `envelope/payload-integer-above-range`, `-below-range`, `-two-to-the-64`, `-exponent`,
`-negative-zero`, `-largest` (2^53−1 parses; `expiry-order`), `envelope/header-number-above-range`, `-float`,
`envelope/delegation-with-integer-out-of-range-names-nothing`, `dht/bundle-integer-out-of-range`,
`messaging/mls-conversation-bytes-integer-out-of-range`, `-negative-zero`.

Found when the three implementations were compared on 105 spellings in 11 positions (2026-12-23): "as written" is of the
text, so a number in the first of two members with one name counts, though a parser keeps the last. The Python harness
judged the parsed value and accepted it; dsip-rs and impl-ts refused it. Also `NaN`, which is not JSON, in
`mls-conversation-bytes`. Vectors (hand-authored): `envelope/payload-integer-repeated-member`,
`envelope/payload-lone-surrogate-repeated-member`, `envelope/header-number-repeated-member`,
`messaging/mls-conversation-bytes-nan`.

## 237. M§4.1, M§5.7 — a release takes effect at once, and is one device's to ask

**Found** 2026-12-20, reviewing M§4.1. **Decided (2026-12-22, user): (a).**

M§4.1: on `release: true` the mailbox "deletes everything it holds for the identity (retained items, KeyPackages,
blobs, group registrations, held introductions and grants, M§5.7 state)". Any one delegated device asks it, it takes
effect at once and nothing brings the data back, so a single device's mistake, or a device no longer in its
owner's hands and not yet revoked, decides what the identity keeps.

Choices considered:

- **(a)** a release takes effect after a wait: `accepted`, then deletion at T-Release (604,800 s) unless any device
  of the identity sends `release: false` first; served as before meanwhile;
- **(b)** the identity key authorises it: of no use where every device holds that key;
- **(c)** stated only (M§15).

**Chosen: (a).** M§4.1 "Release", M§5.7 `release` (`false` now cancels; otherwise still the same as absent), M§4.3
`release_at` in the mailbox's `hello` while a release waits (a MUST; `hello` composition is not in the suite, so no
vector pins it). Removing a sibling device from a group (M§7.3) stays as it is: M§12.4 needs any remaining device to
be able to remove a lost one, and a removed device is re-added by a Welcome. Mailbox only; a client changes only to
show `release_at` and cancel.

This changes three vectors by hand (a release no longer emits `released` in its own step):
`messaging/enrolment-release-frees-the-place`, `enrolment-admission-bound-first`,
`enrolment-admission-not-applied-with-release`.

Two sentences added when dsip-rs did it (2026-12-24): `release_at` travels in a `hello`, which a device that stays bound
does not get again, so the mailbox sees to it that bound devices learn of a release and of its cancellation (M§4.1); and
a device cancels at its user's word, not by itself (M§5.7). No vector: neither is modelled.

Vectors (hand-authored): those three, `messaging/enrolment-release-cancelled`, `enrolment-release-asked-twice`,
`enrolment-release-false-with-nothing-to-cancel`, `enrolment-release-waiting-ends-otherwise`.

## 248. M§12.2, M§15.2 — what a restored archive record is worth

**Found** 2026-12-20, reviewing the Messaging Profile. **Decided (2026-12-22, user): (d).**

M§15.2 said what the archive costs in confidentiality and nothing about its integrity. A record is sealed under a key
every device of the identity holds, `sender` is a member of it, and a mailbox keeps the first record per
(`ref_group`, `ref_seq`), whether or not the group has reached that `seq`. What M§6.10 says about who sent a message
is about MLS items, and nothing said it stops there.

Choices considered:

- **(a)** a mailbox refuses a record whose `ref_seq` is above the highest it has stored for the group. Does not work
  as the profile stands: the hub fans out to the **primary** mailbox only (M§6.5 rule 5) and a record goes to every
  mailbox (M§12.2), so a secondary mailbox, or one the identity just moved to, would refuse valid history;
- **(a″)** the deposit carries the hub's `accepted` for that `seq`: a wire change at every client, and it shows only
  that the `seq` was reached, not what was sent or by whom;
- **(b)** the archiving device signs the record: names the sibling that wrote it, still that sibling's word for
  `sender`, at about 4.5 KB a record;
- **(c)** keep the MLS bytes: not verifiable later, since the epoch's keys are gone by design;
- **(d)** say it.

**Chosen: (d).** M§15.2 "What restored history is worth". No behaviour changes, so there are no vectors. History that
can be proved to others would need the original sender's signature kept, which is a design of its own.

## 236. §7.3, §10.4, P§12.5, M§12.4 — a revoked device and the identity's key agreement key

**Found** 2026-12-20, reviewing §7.3 with the Presence Profile. **Decided (2026-12-22, user): (a) and (d), with spec-gap
215's 1(a).**

§10.4: "Every device acting for an identity holds that identity's key agreement private key", and P§12.1 derives every
sealed-presence key from it. M§12.4 requires a new archive key when a device is removed; nothing required a new key
agreement key. And in §7.3's order a sender whose delegation had expired sealed to an older one or to `#ka`, which no
statement can withdraw.

Choices considered, for what a revocation obliges:

- **(a)** a new key agreement key: MUST for `lost` and `compromised`, SHOULD otherwise;
- **(b)** presence only: a per-epoch secret in P§12.1's derivation. Sealed bodies and introductions keep the old key;
- **(c)** nothing, stated.

For the fallback:

- **(d)** a sender never goes back to `#ka` or to an older delegation;
- **(e)** as written.

**Chosen: (a) and (d).** §7.3 "A sender never goes back", "After a device is revoked"; §10.4; M§6.9; M§12.4; P§12.5 "A new
key agreement key". (d) is put as a rule of the order, not of the sender's history: expiry does not take a delegation out
of it, whenever the sender first met it. A subject's delegation is its own statement that the older key is replaced,
and its expiry does not unsay that. How the private half reaches the remaining devices stays the identity's own matter,
within the limit that the revoked device cannot read it. A sender that never held a delegation still seals to `#ka`,
which is stated.

**Found while writing it.** 215's 1(a) said every scope's epoch rises and each keyed grant is followed "unchanged". An
audience's tag is derived from the same secret (P§12.1), so it changes too: a grant that followed with the old tag would
admit its grantee to an audience no record names any more. The scope goes on under its new tag and the re-grant names it.
dsip-rs (since v2026.12.14) re-grants with the old tag; `main` alone is right there.

Vectors (hand-authored): `key-agreement/recipient-expired-*` (5), `recipient-document-before-expired`,
`after-revocation-*` (5), `state/presence-keys-new-secret-*` (8). Three of those come from impl-ts's probes: a tag the
device cannot derive again, an audience named in plain, and a grant that names a sealed audience and carried no keys. Reversed by hand: `recipient-expired-newer-falls-back`
(replaced by `recipient-expired-newest-stays-current`); `recipient-ignores-unverified` no longer uses an expired one.

## 249. §9.3, §13.3, vectors README — a presence target seen only through a past binding

**Found** 2026-12-22, while doing 235. **Decided:** the rule is spec-gap 149's (a) (2026-10-23, user); that it gets an
entry and vectors of its own, 2026-12-22, user.

§9.3 says since 149 that a target is seen "while bound, and for `offline_retention_s` after the last binding ended".
149 left the window out of the authority trace ("it models no retention clock"), and nothing pinned it: the Python
harness counted only a device bound now, impl-ts every identity that had ever bound, and the suite passed both. 235 then
asked whether what was seen survives a restart.

**Chosen:** what §9.3 says. The trace gains `context.offline_retention_s` at an authority; a target is known to exactly
the window's length after its last binding ended, and not a second longer. What was seen outlasts a restart, as the
recipients a relay knows do (§13.3): a relay and its authority would otherwise answer differently about one identity.

Vectors (hand-authored): `state/presence-target-seen-within-retention`, `state/presence-target-seen-across-a-restart`.

## 250. §13.2, vectors README — a device that binds again for another identity

**Found** 2026-12-22, by impl-ts's probes for 235. **Decided (2026-12-22, user): (a).**

§13.2 called two connections of one device to one relay undefined and let a relay replace the first; 158 made the relay
say so on it. Nothing said what becomes of the first binding when the second `hello` names another identity. The
Python harness left the device bound for both, and delivered both identities' invites to it; impl-ts moved it and
never started the first identity's retention window; dsip-rs replaces the connection by device.

Choices considered:

- **(a)** the newer replaces the older, whatever the identities: the earlier binding ends then, as when its
  connection closes;
- **(b)** a binding per connection, both standing: cuts across 158, and an envelope addressed to the device has two ways
  to go;
- **(c)** leave it undefined.

**Chosen: (a), as a MUST.** §13.2 "Connection model". It is what a phone that changes networks needs, the old connection
being dead and not yet noticed. Two accounts on one phone have a device key each. A mailbox keeps a second connection as
a standby and is not a relay in this rule (158).

Vectors (hand-authored): `state/relay-newer-binding-replaces-another-identitys`,
`state/presence-newer-binding-replaces-another-identitys`, `state/presence-newer-binding-notifies-the-identity-it-left`,
`state/presence-unbind-of-a-replaced-binding-does-nothing`, `state/relay-leg-that-rebinds-stays-a-leg` (the last two from
impl-ts's probes).

## 251. M§8.1, M§12.4 — the object that carries a replaced key agreement key

**Found** 2026-12-22, implementing 236 in dsip-rs. **Decided (2026-12-22, user): (a).**

M§12.4 says the identity's new key agreement key can reach the remaining messaging devices as the archive key does, and
registered no object for it. An unknown object is ignored (M§8.1), so devices of two implementations would each wait
for a key the other had sent.

Choices considered:

- **(a)** an object of its own, `key-agreement-key`, in the personal group;
- **(b)** more members in `archive-key`: a device replaces its archive key at every removal and its key agreement key at
  some, and a receiver that knows only the first would drop the second without a word;
- **(c)** leave it to implementations.

**Chosen: (a).** M§12.4. The object carries the identity's delegation, so the receiver chooses the current key by the
rule every sender uses, and `withheld`, so that two devices that revoke at the same time find out that neither key
excludes both devices. Without it the later key would stand, and one revoked device might hold it.

**Settled from impl-ts's report**, which found them unsaid: a held delegation is not verified again (a `did:web` identity
that changes its signing key would otherwise fall back to an older key); a `key` with stray bits is not a seed; two
copies of one key join their `withheld`; an unaccounted device is remembered across a third key; the D-Delegation limit is
for what is unaccounted, not for sending, since a lapsed leaf still reads the group; a key delegated again is current from
the later `issued_at`; only a copy of the key held is joined, which can leave one entry more unaccounted and never one fewer.

Vectors (hand-authored): `key-agreement/own-key-*` (20), `own-key-send-*` (5), `messaging/key-agreement-key-*` (8).

## 255. §10.3, M§12.2 — a member named twice, a header's strings, and old archive records

**Found** 2026-12-23, by comparing the three implementations on spec-gap 247's rule. **Decided (2026-12-24, user): all
three as below.**

**A member named twice.** §10.3 said nothing of an object that holds two members with one name. RFC 8259 leaves the
result open and I-JSON (RFC 7493) forbids it. Parsers keep the first, the last or both, so one signed payload could mean
one thing to a relay and another to an endpoint. Two older kinds of the suite (`did-webvh`, alias transparency) refuse it
already. Choices considered:

- **(a)** refused as text that is not a payload, at any depth, escapes decoded, equal values included;
- **(b)** the last one counts, stated: a parser that keeps the first would need replacing just as much, and a reader of a
  log would still be misled;
- **(c)** as written.

**Chosen: (a).** `payload-not-json`, and what that is elsewhere: `header-invalid`, `sealed-plaintext-invalid`,
`presence-plaintext-invalid`, `credentials-invalid`; a delegation or revocation names nothing.

**The envelope's own members** (added the same day, from impl-ts's report): the same is so one layer out. A text that
names all three members twice holds two signed messages, and which one is read depends on the parser; dsip-rs and impl-ts
kept the last. §10.2 now says it: `envelope-shape`, before a signature is computed.

**The size of an introduction** (likewise). §19.4's cap is of "the encoded envelope"; dsip-rs and Python measured the text
received and impl-ts the envelope written compactly, so spaces between members passed there. The text received counts.

**A header's strings.** The lone-surrogate rule of spec-gap 188 was of a payload, and a header that broke it was accepted
by two implementations and refused by dsip-rs, whose parser cannot hold one. **Chosen:** a header is held to all of §10.3.

**Old archive records.** Spec-gap 247 bounds the numbers of an MLS plaintext, and an archive record (M§12.2) carries such
an object from before it did. **Chosen:** a device does not refuse a record it has opened for its numbers. No vector: what
is done with an opened record is not modelled.

One earlier expectation follows the new rule: `envelope/payload-integer-repeated-member` (spec-gap 247) is
`payload-not-json`, since a text that is not a payload has no numbers to judge. Receivers in any order: no JSON writer in
use here names a member twice.

Vectors (hand-authored): `envelope/payload-repeated-member`, `-same-value`, `-nested`, `-escaped-name`,
`envelope/payload-member-names-that-differ-in-case`, `-in-normalization`, `payload-member-name-in-two-objects`,
`envelope/header-repeated-member`, `header-lone-surrogate`, `header-surrogate-pair`,
`envelope/delegation-with-repeated-member-names-nothing`, `dht/bundle-repeated-member`,
`semantic/sealed-plaintext-repeated-member`, `messaging/sealed-introduction-plaintext-repeated-member`,
`messaging/mls-conversation-bytes-repeated-member`, `presence/open-record-plaintext-repeated-key`,
`presence/grant-keys-repeated-member`, `wake/hint-repeated-member`, `transport/frame-names-each-member-twice`, `frame-names-payload-twice-escaped`,
`transport/introduction-spaced-to-cap`, `-over-cap`, `transport/frame-is-an-array` (dsip-rs took it).

## 256. §7.4, M§6.2, M§8.1, M§12.3 — how a renewed delegation reaches a device without the identity's key

**Found** 2026-12-24, planning an application's move to 231. **Decided (2026-12-24, user): (a); renewals are sent without
asking the user, one at a time for a device.**

§7.4 "Lifetime" (231) ends every delegation after 30 days at most and says that a device which does not hold its
identity's controller key "needs a renewal from one that does, within the lifetime". M§6.2 has each device commit an
Update with the renewed delegation before its current one expires. Neither said how the renewal gets from one device to
the other. A device enrolled by pairing holds no controller key, so without a common way each of them stops after
30 days, or two implementations under one identity each use a way of their own.

Choices considered:

- **(a)** an object in the personal group, `delegation-renewal`, that carries the new delegation. A device that holds the
  controller key already sees every sibling's delegation in its leaf (M§6.2), so nobody has to ask for one;
- **(b)** the identity's mailbox hands it over. It could reach a device whose delegation has run out, but only if a
  mailbox answers a device it must refuse to bind (M§4.3), and it shows the operator who renews whom;
- **(c)** the credential bundle of the identity's hint. It also reaches a device that has run out, but it is public:
  anyone could list the identity's devices. The bundle's 32 KiB would hold only a few;
- **(d)** the user enrols each device again within every 30 days: nothing to specify, and devices are lost whenever
  somebody forgets;
- **(e)** every device holds the controller key: a lost device then loses the identity;
- **(f)** a longer D-Delegation: 231 decided the bound, and a longer one only moves the day.

**Chosen: (a)**, with (d) for a device whose delegation ran out first. M§12.3, M§8.1; a sentence each in §7.4 and M§6.2.

**Without asking.** A monthly question is one people learn to approve without reading. A renewal keeps a lost device in
the identity while it still comes online, as a device that renews its own does already; revocation and removal end that,
and a client SHOULD show the devices it renews.

**One at a time.** No second renewal is sent while a live one waits for the leaf to carry it. A device nobody uses so ends
at most 30 days after the last renewal was made.

**Settled while writing the text.** A renewal whose `issued_at` is ahead of the receiver's clock is kept, not dropped: with
one at a time, a device behind by a minute would otherwise lose the only one it is sent. The later `issued_at` decides,
not the later end, as revocation (§7.4) counts by `issued_at`. A renewal that lacks a capability the device has is not
taken: a device is given less by enrolling it again.

**Settled from impl-ts's report**, which found them unsaid: an early renewal had the code of one that ran out, so a client
could not tell which to keep (`renewal-not-yet`, and only when nothing else is wrong with it); and a renewal the device
refuses counted as one that waits, so one sibling's mistake kept every other from sending for up to 30 days. So did one a faulty sender dates far ahead: it counts only
when it can be taken before the leaf's delegation ends.

**Decided (2026-12-25, user): one sent before the device joined again does not count.** A device that loses its place in the
personal group joins it again by external commit (M§6.8) and cannot read what was sent before that. The renewal it
missed held every other back for up to 30 days, and the advice to bring a device with the key online did not help. The
epoch decides, not the time: a renewal sent in an epoch before the one the device's last join began is not on its way.
The device that asks may have been away itself while another joined again, so its own join counts the same; at worst the
device gets a second renewal, which does no harm. impl-ts's report added the successor: epochs are counted within one
group, so what was sent in a personal group that this one succeeded does not count.

Limits: the device with the key has to come online while the others' delegations last; a device without `dsip.messaging`
is in no personal group and gets nothing by this. An older client ignores the object (M§8.1) and stops at its delegation's
end as before, so there is no order of deployment, but every device needs this before services enforce the 30 days.

Vectors (hand-authored): `messaging/delegation-renewal-*` (31, five of them of the object itself),
`messaging/delegation-renewal-send-*` (28).

## 257. §10.4 — a key that could not be looked up is taken for no key, and the call goes out in clear

**Found** 2026-12-24, from a headless browser test in which a hints node answered 429. **Decided (2026-12-24, user): (a).**

§10.4 "Who seals" (218) has an endpoint seal whenever it "can resolve" a key agreement key for `to`, and send in clear
"only when it can resolve none", with a `did:web` document that names none as the example. It does not say which of the two
a failed lookup is. dsip-rs reads it as none: its hints client gives the same empty answer for no record, a 429, a 503 and a
timeout, and the call is placed with its SDP, candidates, display names and policy readable by every relay on the way.
Nothing tells the caller. So whoever can make a lookup fail decides whether a first call is sealed, which 218 ruled out
for a refusal. A contact whose key record is held already is not affected.

Choices:

- **(a) Not found is not none; the user decides, for one call.** A `did:dsip` always has a key (`#ka`, §7.2), so not holding
  its record always means not found; for a `did:web` only a document that was obtained can say there is none. The sender
  looks again briefly, then does not send in clear unless its user chooses so for this call, knowing what is shown.
- **(b) Never in clear when the key was not found.** Simplest and strictest. A `did:dsip` that publishes no hint, given to
  somebody by its DID alone, then cannot be called at all until an introduction or a hint has brought its record.
- **(c) In clear, with a notice.** No call fails, and the notice comes when the fields are already sent.
- **(d) An empty `invite` first, the bodies once the answer brought the key.** Nothing is exposed and nobody is asked, but it
  changes the offer and answer model (§16) and every implementation's state machine.

**Chosen: (a).** §10.4 "Who seals" and "A key that was not found". Decided with it:

- An answer of "no record" is treated as a failure is: a node can give either, and for a `did:dsip` both leave the same
  thing unknown.
- The choice is for one attempt and is not remembered: a remembered one would turn sealing off for that contact quietly.
- A gateway or an automated caller has nobody to ask, so it does not send unless its operator set it to.
- The notice that a session's bodies are not sealed lasts as long as the session; that was a SHOULD already (218), and no
  client did it.

Nothing changes on the wire, and there is no order of deployment. In dsip-rs a caller that is given only a `did:dsip` and no
hints node has to say that it sends in clear, the command-line tools included.

An engine trace does not say what a message seals (218), so the decision has a check of its own: what is held, what the lookup
gave and what the user chose, against sealed, clear or not sent. How long a sender looks again is a SHOULD and has no vector.

Vectors (hand-authored): `key-agreement/bodies-*` (20).

## 258. M§5.1 — the deposit budget leaves out members that no schema bounds

**Found** 2026-12-25, reading M§5.1 again after 227.

227 set a budget over a deposit's bulk values and left room in the envelope for "the deposit's other members (bounded by
their schemas)". Some are not: `blobs[].uri`, `ratchet_tree_blob.uri` and `hub.uri` had a pattern and no length, and so had
a group id and a DID. A deposit can so keep the budget, fit the first hop's envelope and not the next one's, which is what
227 set out to rule out: an `items` page whose only item does not fit is no page a device can read, and a fan-out that
cannot be sent gets no refusal, so 227's rule for a refused item never applies to it.

Choices considered:

- **(a)** a length for each: 2,048 characters for a URI, as §13.2 has for a `hello`'s `uri`, and for a DID; 128 for a group
  id, which is 35 when made as M§6.3 says;
- **(b)** count the URIs in the budget. The budget's measure is of text a hop copies unchanged, so that every hop computes the
  same number, and a mailbox rewrites a blob's URI to its own copy (M§8.4);
- **(c)** a larger margin, that is a smaller budget: no margin holds what has no length.

**Chosen: (a).** M§5.1 "The other members have lengths too"; the profile's schemas. Decided with it:

- a URI has only the characters of RFC 3986. A letter outside ASCII is up to four bytes, and a quote or a backslash two in
  JSON, so a count of characters would not bound the bytes;
- a hop that holds an item it can put in no envelope leaves it out and goes on: a hub for that member (M§6.5), as for a
  refusal `mailbox.object-too-large`; a mailbox in `items` (M§5.4), which may hold one stored before the limits. The
  member's devices find the gap in `seq`.

The largest deposit the schema and the budget allow is 343,866 characters of payload by the schema's own numbers, under
460,000 of an envelope; some 64,000 are left for the header and the signature.

Nothing changes for what is sent today, whose URIs are about 100 characters long, and there is no order of deployment.

Vectors (hand-authored): `messaging/deposit-blob-uri*` (9), `deposit-tree-uri-*` (2), `deposit-group-*` (2),
`deposit-recipient-*` (2), `mailbox-config-hub-uri-*` (2). Not vectored: an item that fits no envelope, since the traces do
not measure envelopes.

## 259. §12.4 — an invite for a session already held, and which check comes first

**Found** 2026-12-25, reading the invite path again. All three implementations read it the same way.

§12.4 answers a message invalid for the state with `session.invalid-state` and leaves the session unchanged, and a vector
pins that for an `invite` whose session is held. It does not say when that is judged. An `invite` is refused in several
other ways first (first contact, §19.4; glare, §12.6), and each implementation records a refused `invite` as an ended session
under its id. When the id is that of a session held, the record replaces it: a call this endpoint placed ends without its
user or its callee being told, on the message of somebody who is no party to it.

Choices considered:

- **(a)** the session held is looked for first, and the `invite` is invalid for its state;
- **(b)** the `invite` is refused as any other, and no record is kept when one exists. The sender is then told a `reject` for a
  session that goes on, which §12.4 has no meaning for.

**Chosen: (a).** §12.4 "An `invite` for a session already held". An id equal to an outstanding `invite` of ours to the same
identity stays §12.6's equal-ids case. Decided with it, since the independent implementation had to guess at both:

- when an earlier attempt of ours wins that glare, the later one with the equal id is left alone, as
  `state/glare-lowest-id-of-all-decides` has it for any other;
- first contact is judged before glare, for an equal id as for any `invite`, and its refusal leaves our attempt as it was.

Nothing changes on the wire between endpoints that make their ids as §10.3 says, and there is no order of deployment.

Vectors (hand-authored): `state/first-contact-invite-for-a-session-already-held`,
`state/invite-for-a-session-already-held-while-another-call-rings`, `state/glare-equal-to-a-later-attempt-of-ours`,
`state/first-contact-refuses-before-equal-ids-are-glare`.

## 260. M§5.5 — how long a mailbox keeps a KeyPackage

**Found** 2026-12-26, on a mailbox that held 211 one-time KeyPackages of one device.

M§6.7 ends a KeyPackage no later than its device's delegation, and whoever adds the device refuses one whose delegation has
run out (M§6.2). M§5.5 has a mailbox keep a bounded number and serve each once. It does not say what becomes of one that has
ended, which ones stay when an upload takes a device past the bound, or what answers an upload that does not verify. All
implementations served the oldest first, ended or not, and kept the first hundred, so that nothing uploaded after them
was stored. With delegations of 30 days (§7.4, spec-gap 231) a device that connects a few times a day fills the bound within
one delegation. After that every fetch hands out a KeyPackage nobody can use: the device cannot be added to a
conversation, by anyone, until up to a hundred fetches have used them up.

Choices considered:

- **(a)** the mailbox drops a KeyPackage when it ends, and the newest displace the oldest;
- **(b)** the device replaces its whole set when its delegation is renewed. This needs a new member of `key-packages` to say
  so, and leaves the last-resort KeyPackage of a device that is away served after its end;
- **(c)** the fetching device asks again until one is usable. It is held to a number of fetches an hour, and drains the
  directory.

**Chosen: (a).** M§5.5 "How long a KeyPackage is kept". The mailbox reads every leaf already, to verify it. Within it:

- one that has ended is not served even when the device has nothing else: `mailbox.no-key-packages` tells the asker what is
  the case, a KeyPackage it must refuse does not;
- an upload with one KeyPackage that has ended or does not verify is refused whole, `policy.blocked`, as a deposit whose leaf
  does not authenticate is (M§6.5). A device makes them all at once, under one delegation.

Nothing changes on the wire, and there is no order of deployment. A mailbox that is not updated goes on as before.

Impl (dsip-rs): the mailbox did not verify what it was uploaded, and clients gave a KeyPackage the MLS library's lifetime of 84
days whatever their delegation's; both are corrected with this. Implementation-only.

Vectors (hand-authored): `messaging/mailbox-key-packages-end`, `messaging/mailbox-key-packages-ended-ones-are-passed-over`,
`messaging/mailbox-key-packages-the-oldest-give-way`, `messaging/mailbox-key-packages-ended-ones-count-for-nothing`,
`messaging/mailbox-key-packages-ended-upload-refused`. `messaging/mailbox-key-package-upload-bounded` stands.

**Found beside it**, by probing `impl-ts` against the Python harness: `impl-ts` took an upload from a device that is not
registered, and closed a revoked device that had no live binding. M§5.5 and M§5.7 decide both the other way; the vectors
README now says so of `close`, and `messaging/mailbox-revoked-device-uploads-no-key-packages` pins them. Implementation-only.

## 261. M§6.5 — what a commit may carry, and a commit a device cannot process

**Found** 2026-12-26.

M§6.5 rule 2 has the hub validate a commit's framing, its roster changes and its leaves. Of the proposals in it, it names those
that may not travel alone (spec-gap 224), not those a commit may hold. MLS has more than this profile uses. A pre-shared key held by
some members only makes a commit the hub orders and the others cannot process; a GroupContextExtensions proposal can add an
extension of any size, which every GroupInfo and Welcome then carries for good. And of a device that could not process an
ordered commit the text says nothing: there is no `seq` gap, so the gap rule does not start, and the device stays at an epoch
the group has left.

Choices considered:

- **(a)** the hub refuses what the profile has no use for; a device left behind re-joins by the gap rule's own recovery;
- **(b)** members refuse such a commit too. A member that refuses what the hub ordered cannot follow the group, so the rule
  would do to the group what it is there to prevent;
- **(c)** recovery only. Path secrets that do not decrypt are beyond any hub's sight, so recovery is needed in any case, but
  every member would re-join after each such commit.

**Chosen: (a).** M§6.5 rule 2 "What a commit carries is a closed list", and "A commit a device cannot process". A commit a member
refuses under a rule of the profile is not one it cannot process: re-joining would bring it to what it refused.

Nothing changes on the wire. The hub half works once the hubs are updated, the recovery once the devices are.

Vectors (hand-authored): `messaging/commit-form-*`, `messaging/hub-commit-carries-only-what-the-profile-uses`,
`messaging/gap-unprocessable-commit-*`.

## 262. G§5 — whose a gateway's `tel` claim is

**Found** 2026-12-26.

G§5 says `verifier` is the gateway's DID and that the client renders the basis as the gateway's claim. It does not say that the
client looks whether the gateway made it. A `tel` claim in the `identity.claims[]` of any identity was rendered as attested by
the gateway it names.

Choices considered: **(a)** the claim counts only when `verifier` is the identity that signed the message; **(b)** the message is
refused. Claims are open-ended (§18.1) and a client passes over those it has no use for.

**Chosen: (a).** G§5. A gateway names itself in every claim it makes, so nothing changes for one.

Vectors (hand-authored): `trust/basis-tel-verifier-*`, `trust/tel-caller-verifier-*`. The input of `tel-caller` has the identity
now; the vectors without one stand as they were.

## 263. M§7.2 — how many identities a direct conversation has

**Found** 2026-12-26.

M§7.2 creates a direct conversation between two identities, and M§7.3 describes groups of any number. No rule holds a group whose
`kind` is `direct` to two, while clients title it by "the other" identity.

Choices considered: **(a)** hub and members hold it to two, as M§7.1 holds a personal group to one; **(b)** clients title a
direct conversation of more by all its members. That leaves the text open to a client that does not.

**Chosen: (a).** M§7.2 "Two identities, and no third". The count is of identities with a leaf, as the commit leaves the group. A
group that has more already is not ended by this; no commit may keep it above two.

Vectors (hand-authored): `messaging/direct-group-*`, `messaging/hub-direct-group-adds-no-third-identity`.

## 264. M§6.8 — a `group-record` of a device that is gone

**Found** 2026-12-26.

The newest `group-record` is the one at the highest epoch, whichever of the identity's devices sent it. A device that was
removed from the personal group sends no more, but what it sent stayed, and a record at a very high epoch stood for ever: the
identity's other devices were held to a hub and a roster of that device's choosing, or could not join at all.

Choices considered: **(a)** a record counts while its sender has a leaf in the personal group, and the devices that remain send
theirs again when one is removed; **(b)** a bound on how far a record's epoch may jump. It has no value that is right: a
device may be away for any number of epochs.

**Chosen: (a).** M§6.8 "The `group-record`". A group that only the removed device was in is then unknown to its siblings, and
they wait to be added (M§12.3).

Vectors (hand-authored): `messaging/group-records-*`.

## 265. M§6.2 — a Welcome to a group with a lapsed leaf

**Found** 2026-12-26.

M§6.2 has members keep a leaf whose delegation ran out, unauthenticated, for up to seven days, and M§6.8 lets such a leaf stand
in a GroupInfo a device joins from (spec-gap 139). Of a Welcome nothing is said, and all of a Welcome's leaves were asked to be
live: one member's lapsed device kept everyone who was added from joining, and the one who added them saw nothing of it.

Choices considered: **(a)** the rule of M§6.8; **(b)** the adder removes lapsed leaves first. It may not have the right to
before the seven days are over, and its clock is not the joiner's.

**Chosen: (a).** M§6.2 "The leaves of a Welcome".

Vectors (hand-authored): `messaging/welcome-leaves-*`.

## 266. W§5.1, §12.9 — how long a caller waits for a device that has to be woken

**Found** 2026-12-27, calling a sleeping phone. **Decided (2026-12-27, user).**

W§5.1 says that a wake changes nothing about call signaling, and that the initiator's T-Establish ends an attempt whose
device does not bind in time. T-Establish is 15 s by default (§12.9). Two calls of four to a phone whose app was closed found
it bound after 14 and 15 s, and were cancelled within two seconds of that. An invite's validity is 30 s by default: a relay
drops one it holds, and the push expires, then, so that an initiator that only waits longer waits for nothing after it.
Nothing in the profile said either, and W§5.1 and W§5.4 cited §12.10 for the timer.

Choices considered: **(a)** guidance in the Wake Profile: a longer T-Establish within its bounds, and an invite valid as long;
**(b)** a new default for everybody. A caller of a device that is simply gone would wait three times as long, and an
attempt between services gains nothing; **(c)** the relay tells the initiator that it woke the device (a `progress`). That
says who is asleep, and which identities exist, to anyone who calls (§19.4).

**Chosen: (a).** 45 s is RECOMMENDED. No message, no bound and no default changes, so there are no vectors: T-Establish's
bounds have theirs. In dsip-rs the two are separate settings, as a caller that waits longer than its invite lives is told
`transport.no-response` by the relay (§12.7 rule 6), and `dsip-phone` sets both.

## 267. M§6.5 rule 5 — a commit that removes a device and adds it again

**Found** 2026-12-27, comparing the implementations by reading. **Decided (2026-12-27, user).**

Spec-gap 50 sends a `welcome` to every identity "that gains a device the group did not have". A commit may remove a device's
leaf and add the same device with a new one, and the group had that device: read literally, no welcome is sent. The old leaf
is gone and the secrets of the new one are only in the Welcome, so the device is in the roster and cannot follow the group.
Rust and Python compared the Adds with the roster before the commit and sent none; the second implementation went by the
Adds and sent one. No vector and no fuzz target had such a commit.

Choices considered: **(a)** a welcome for every Add; **(b)** refuse such a commit. MLS allows it, and it is how a device
whose state is lost gets a fresh leaf in one step; **(c)** leave it to the device to re-join by external commit (M§6.8). It
does not know that it has to.

**Chosen: (a).** M§6.5 rule 5. The identity was a member before the commit, so its queue is not held for the welcome
(spec-gap 87), and it gets both the commit and the welcome.

What it does not settle: the welcome has a queue of its own (spec-gap 66), so it can overtake the commit when the member's
mailbox is behind. A device that still has its old leaf then takes it for a redelivery (M§8.5), and is out of the group when
the commit arrives. M§6.8 lets it back in, as any device of a member.

Vector (hand-authored): `messaging/hub-commit-removes-and-adds-the-same-device-sends-welcome`.
(`messaging/hub-commit-readds-existing-device-no-welcome` is, whatever its name says, a commit with no Adds.) The fuzz
target `hub` now makes such commits.

**2026-12-29:** the fuzz target found that the second implementation still sent none for an Add, without a Remove, of a device its roster
had. The text covers it ("A hub goes by the Adds of the commit"). Vectors (hand-authored):
`messaging/hub-commit-adds-a-device-the-group-has-sends-welcome`, `messaging/hub-commit-adds-its-own-sender-sends-welcome`.

## 268. M§8.4 — which attachments a device fetches without its user

**Found** 2026-12-28, reading what the clients fetch as messages arrive. **Decided (2026-12-28, user).**

M§8.4 "Fetching" orders the sources of a blob: the mailbox's copy, then the content's `uri`. It does not say whether a device
goes to the second by itself. M§15.1 says that a mailbox hides its devices' addresses from foreign hosts, for deposits and for
replicated blobs. A sender names the `uri`, and may name one its mailbox cannot replicate; the copy is then not there, and a
device that goes on by itself tells a host of the sender's choosing its address and when the message came. The hub is no
exception: a direct conversation's is its creator's mailbox, and a member can move it. The Rust messenger and the browser
client asked the hub by themselves and left other hosts to the user. Nothing bounded how much either fetched unasked, except
the size of each.

Choices considered: **(a)** a SHOULD: unasked only from the device's own mailbox, within a bound the device sets; **(b)** the same
as a MUST. A service with nobody to ask, such as an archive, fetches everything on purpose; **(c)** leave it to clients. Two
clients of one author had it wrong the same way.

**Chosen: (a).** No vector: the order of sources and the retries are unchanged (`blob-fetch`), and what is fetched unasked shows
in no message. An attachment sent across two servers may come some seconds later than it did, at the first retry, when the
mailbox had not copied it yet.

## 269. M§6.2 — a member whose document the device does not hold

**Found** 2026-12-28, messaging a `did:web` identity from the app. **Decided (2026-12-28, user).**

A leaf's delegation is judged "against the keys the device holds for the subject" (spec-gap 228), and is invalid when it
verifies under none. An identity whose method has a document has its keys there. M§6.2 did not say what a leaf is whose
document the device was never given, or could not fetch, and both read as invalid: the Welcome is refused (spec-gap 265)
and is not sent again, or the commit is not merged, and the device is out of the group. All three implementations did so.
A device that adds somebody has looked them up; one that is handed a Welcome with a third member has not, and neither has
one that started again and holds no documents yet.

Choices considered: **(a)** a third answer, *unresolved*: what needs the document is kept, for a bounded time, and the
group's later items behind it; **(b)** let the leaf in, shown as unauthenticated, as a lapsed one. Members would hold a
group with somebody in it whom nobody checked, and a delegation nobody signed would look like a domain that is down;
**(c)** leave it: the hub looked the member up, so the device can. It does not follow, and the hub is not to be believed.

**Chosen: (a).** M§6.2 "A leaf whose document is not held". A day at most: a domain is seldom down for longer, and a member
whose document is given to the hub and to nobody else holds a group up no longer than that. After it the device judges by
the keys it kept, so that a member it knew is lapsed and not a stranger. The hub cannot hold a deposit back without
holding up its group, so it refuses, with a token that says that trying again may do: `mailbox.member-unresolved`.

Vectors (hand-authored): `messaging/leaf-delegation-unresolved-*`, `messaging/welcome-leaves-*unresolved*`,
`messaging/commit-leaves-*unresolved*`, `messaging/external-join-from-*unresolved*`, `messaging/document-wait-*`.

## 270. §12.8, §14.2, B§5, G§6 — holding a call

**Found** 2026-12-28, writing down how a client lets its user take a second call. **Decided (2026-12-28, user); written into §12.8,
B§5.3 and G§6 on 2026-12-29, with vectors.**

A party can change a call's media with `update`, and a descriptor's `direction` can be `sendonly` or `inactive`. Nothing says
that this is a hold. The other side cannot tell one from a microphone that failed, and has nothing to show its user. The
Gateway Profile meets holds from the SIP side (G§6) and can carry their direction only.

Choices considered, for how a hold is said: **(a)** a mark in the media descriptors, `"hold": true`, beside the direction;
**(b)** the direction alone, as in SIP: `inactive` can mean other things, and one side's hold cannot be told from both sides';
**(c)** a new member of `update`: the schemas close a payload's top level, and the plaintext of a sealed body is limited to the
listed fields (§10.4), so an endpoint without the rule would refuse the message, and the call would not be held at all;
**(d)** an `info`: it changes nothing negotiated (§12.12), and could contradict what is.

**Chosen: (a).** A descriptor may carry further members, and `media` is sealed as it is, so a relay does not learn of the hold.
An endpoint without the rule sees a change of direction.

**Proposed text.** §12.8, after rule 7: "**Hold.** A party that holds a call says so with `"hold": true` in every media
descriptor it sends, in an `update` and in an `answer` to one. The last such message of a party says whether it holds; one
without the mark says that it does not.

1. To hold, a party sends an `update` that offers every medium of the call, marked: the audio `sendonly` if it plays something
   (4), else `inactive`; every other medium `inactive`. To resume, it sends an `update` without the mark, with the directions it
   wants.
2. From the moment it holds, a party MUST send nothing from its microphone, camera or screen in that call, whether the
   `update` is answered, rejected or lapses, until it resumes. A hold does not depend on the other side.
3. A receiver MUST NOT reject an `update` because it is a hold. It stops sending, and SHOULD show its user that the call is on
   hold. When the hold ends it resumes its audio as it was; a camera or screen the hold stopped starts again only by its user's
   choice.
4. The holding party MAY play audio of its choice, such as music, once its `update` is answered, over the call's own media. It
   MUST NOT ask the held party to fetch any. The held party MAY silence it.
5. Each party's hold is its own. A party that holds answers an `update` with the mark, and with `inactive`, or `sendonly` if it
   plays something and was offered a direction that admits it. While both hold, neither plays anything.
6. A held call is ACTIVE. Its transport is kept up, `bye` ends it, and a hold has no time limit."

B§5: "A hold (Core §12.8) changes the direction of the existing `m=` sections; none is removed, and ICE and DTLS go on. A party
whose hold was rejected rolls back its description (§5.2) and still sends nothing from its devices." G§6: "A hold on either
side is carried to the other: a marked `update` becomes a re-INVITE with the same directions, and a re-INVITE that is `sendonly`
or `inactive` becomes a marked `update`. Music either side plays is audio of the call, and crosses."

What music, and who chooses it, is the client's affair and no part of the protocol.

Vectors to author first: hold and resume; hold with audio; both holding, and one resuming first; an `update` from the held
party; glare with a hold; a hold rejected, and one that lapses; a mark that is not a boolean, or is on some descriptors only; a
trunk's hold in both directions. To settle with them: what a receiver makes of a mark on some descriptors only.

**Settled with the vectors (2026-12-29).** The text in §12.8 is the one that counts; it differs from the proposal here:

- **A mark on some descriptors only says nothing:** a party holds when every descriptor has it. Refusing such a message instead would
  give an `update` a new way to fail, for a mistake that harms nobody: the sender's devices are off either way.
- **A resume takes effect with its answer,** a hold with its sending. A resume that is rejected or lapses leaves the call held,
  as rule 5 of §12.8 has it for every other update; a hold cannot wait, because a person may speak.
- **An `update` that is rejected or lapses says nothing of its sender's hold,** so "the last such message" is the last one of an
  answered exchange. A hold that lost a glare is told in the `answer` to the update that won.
- **At a gateway,** an `inactive` from the trunk while the DSIP side holds with `inactive` carries no mark: SIP has no way to say whose it is.

- **Two readings differed in the second implementation,** and are settled by vectors: a further hold without audio stops what is played when it
  is sent (`hold-again-with-other-audio`), and an `answer` without the mark ends the hold the receiver knew of
  (`hold-by-the-peer-ends-with-an-answer`).

Vectors: `state/hold-*` (14), `media-binding/hold-*` (6), `payload/update-hold*` (4), `gateway/trace-hold-*` (3) and
`gateway/trace-inbound-refer-and-hold`, whose update now carries the mark.

## 271. §15, §19.2 — settings an organization makes for its identities

**Found** 2026-12-28, asking who chooses the music of a held call (spec-gap 270). **Decided in outline (2026-12-28, user); a
companion profile, not yet written.**

`policy.blocked` and `policy.terminated` speak of an organization's policy, and §19.2 names "organization policy engines". Nothing
says how an organization's settings reach the clients of its identities, whose they may be, or what they may not do. Each
client would invent it, and a user could not tell what is managed.

Choices considered, for how they travel: **(a)** a document signed by the manager's identity, which the client fetches from the
manager's address; **(b)** a message to each device: at once, but a new device has missed it, and it needs a queue; **(c)** held
by the relay: it would give a relay a say over an identity, which §8.1 rules out.

**Chosen: (a),** as a companion profile and not in Core, once a deployment needs it. Until then a client can read the same
settings from a file that the device's own management puts where only an administrator can write; that needs nothing here.

What the profile is to say:

1. **Who may manage an identity:** the manager its DID document names, or one its holder accepted and can dismiss. A `did:dsip`
   has no document to name one, so it is managed only by its holder's consent.
2. **How far:** the settings apply to that identity's account in a client, never to another account or its data.
3. **The document** is signed by the manager's identity, names the identity it is for, and carries a number that only goes up and an
   end of validity. A client refuses a number lower than the one it holds.
4. **A setting** has a value, and is a starting value or locked. Names are a registry that grows; one a client does not know
   is ignored.
5. **When it cannot be fetched** the last one stands. Past its end, locked settings stay as they are and the client says that
   the policy is out of date: being offline loosens nothing, and locks nobody out.
6. **The user sees** that the account is managed, by whom, and each setting made, and can remove the account.
7. **Never:** turning off signatures or encryption, recording without the declaration of the Recording Profile (C§3), reading or
   copying messages, acting for the user, or hiding that the policy is there.

First settings: music on hold, invites from strangers, servers, read receipts and presence, attachments, how long messages stay
on the device. A file a setting names is fetched by the managed clients when the policy comes, with its SHA-256; the held party
of a call still fetches nothing (spec-gap 270).

A client applies all this itself, so a changed client can ignore it. What must hold against its user is for the
organization's relay, mailbox or gateway to refuse, and ending someone's access is a revocation (§7.4) or a change of the DID
document.

To settle with the profile: how a DID document names the manager, how a holder's consent is recorded, and how often a client
looks.

## 272. M§5.1, M§6.4, M§6.5, M§7.3 — how large a group can be

**Found** 2026-12-28, planning channels for whole organizations; the point spec-gap 200 left open. **Decided (2026-12-28, user); not yet in the
spec's text or an implementation.**

M§7.3 says "There is no protocol limit on group size". There is one in effect: a commit is one `mls` value, at most
`MAX_MLS_BYTES` (131,072). M§5.1 says that commits fit for "about 80 members in the worst case", and nothing says what a client does
beyond that, or how to stay away from the worst case. The members counted are devices, not people.

Measured in dsip-rs (v2026.12.28, `dsip-mls`, openmls 0.9), in bytes. The group was made by one device, the *adder*, which
added everybody, 16 devices to a commit, each commit with an update path:

| Devices | Add one, by the adder | Update, by the adder | Update, by the last added | Ratchet tree |
|---|---|---|---|---|
| 40 | 96,285 | 74,434 | 35,162 | 735,722 |
| 80 | **145,029** | 123,178 | 45,888 | 1,465,111 |
| 85 | **150,969** | 129,118 | 49,390 | 1,556,126 |
| 100 | **168,789** | **146,938** | 68,430 | 1,829,171 |
| 300 | **408,833** | **386,982** | 79,154 | 5,472,309 |
| 1,000 | **1,241,655** | **1,219,804** | **610,292** | 18,215,678 |
| 80, after every device updated once | 59,487 | 37,636 | 32,818 | 1,559,086 |

Bold does not fit. A removal is some 1,200 bytes less than an update where the tree is new. What follows:

1. The adder can add nobody from about 68 devices on (between the measured rows), and cannot update or remove from about 86. It
   is the worst placed: every device it added is a leaf with no path above it, and the path secret is encrypted to each.
2. A group in which every device has updated once has small commits: 37,636 bytes in place of 123,178 at 80 devices. MLS has them grow with
   the logarithm of the group's size from there.
3. An Add needs no update path (RFC 9420 §12.4). Without one, adding a device took 24,394 bytes at every size measured. M§6 neither
   says so nor forbids it.
4. The tree is another matter. It holds about 18,200 bytes for each device, whatever the commits do, and every device that joins fetches
   all of it (M§6.4): 18 MB at 1,000 devices, and by the same rate 180 MB at 10,000, more than the 104,857,600 of M§4.2's example
   `max_blob_bytes`. More than half of a leaf is its delegation and key records: a KeyPackage is 21,845 bytes, and was 8.7 KB
   without them (spec-gap 200).

Choices, for commits: **(a)** keep the tree filled: a commit that only adds SHOULD carry no update path once the group is past some
size, and a device SHOULD commit an Update soon after it joins, after a random wait so that not all do at once; **(b)** carry a
commit too large for `mls` by blob, as a tree is. Spec-gap 200 had this and dropped it. The hub and every member then fetch a megabyte for
one removal at 1,000 devices; **(c)** raise `MAX_MLS_BYTES` and the frame again, which moves the limit in proportion and no further.

Choices, for the tree: **(d)** a leaf that names its delegation by hash, the envelope fetched once and kept: a smaller tree, but a
member who cannot be checked until something else is fetched (compare spec-gap 269); **(e)** a device that joins without the whole
tree, which RFC 9420 does not provide for; **(f)** leave it, and let a hub's cap on leaves (M§7.3) say what it serves.

**Chosen: (a) and (f).** Neither changes the wire. M§7.3 says in place of its sentence that a group is bounded by what a commit and the tree
take, with the figures; a hub SHOULD advertise its cap. A client that cannot make a commit fit asks another member's device to make
it, or says that the group is full, and does not leave a removal undone in silence. **(d)** is decided once groups of thousands are
wanted, with a measurement of a large group in use. Channels of thousands are spec-gap 273.

What (a) does not settle: a device that joins and never comes online again stays a leaf without a path. Each costs every commit
about 1,200 bytes until somebody removes it.

**(a) measured** in the same way, adds without a path, and the devices named updating once as they join:

| Devices | Updated once | Update, by the adder | Remove, by the adder | Largest update on joining | Ratchet tree |
|---|---|---|---|---|---|
| 300 | 4 of 5 | 42,452 | 46,023 | 55,520 | 5,844,399 |
| 300 | 1 in 8 | 47,204 | 59,091 | 55,520 | 5,581,395 |
| 1,000 | 1 in 2 | 44,860 | 51,995 | 57,928 | 19,407,239 |
| 1,000 | 1 in 8 | 49,612 | 61,499 | 57,928 | 18,604,277 |
| 4,000 | 1 in 32 | 80,566 | 120,967 | 117,396 | 73,373,171 |
| 8,000 | 1 in 64 | 119,804 | **198,221** | **194,650** | 146,265,118 |

So the commits of 1,000 devices fit with room, even when seven in eight never update. The last two rows have few devices updating
because the measurement takes long; more of them make commits smaller, as the rows of 1,000 show. They were added 64 and 128 to a
commit, and a device updating before its batch has done so pays for the rest of the batch.

What (a) leaves is not the size of a commit but how much there is of it. On a desktop processor a member took a commit of 1,000 devices in
0.3 s and of 8,000 in 1.7 s, and joining took 0.8 s and 5.3 s after a download of 18.6 MB and 146 MB. A delegation lasts 30 days at most
(§7.4) and is renewed by an Update in every group (M§6.2), so 8,000 devices make at least 267 commits a day, each to every
device. One group serves some hundreds of devices, perhaps a thousand. A channel of thousands of people wants another construction,
which is a gap of its own.

To measure before the text is written, for the size past which an Add carries no path and for the wait: what a commit costs a phone in time and in traffic, and how the hub's order of commits (M§6.5)
holds when many devices update after a large add.

## 273. M§2.2, M§6, M§12, M§19 — a channel of thousands of people

**Found** 2026-12-28, measuring groups for spec-gap 272. **Direction decided (2026-12-28, user): one key for the channel. The rest
is a proposal.**

"Groups are the unit of encryption" (M§2.2), and a group serves some hundreds of devices. An organization has channels of thousands of
people, most of whom only read. As one group, 4,000 people with two devices each are 8,000 leaves: 146 MB to join, and at least
267 commits a day for renewed delegations alone, each to every device (spec-gap 272). Every message also goes to every
device, whether or not anybody opens the channel. The Verified Broadcast profile (§22) is no way out: it describes live
media streams and carries no messages.

Choices considered:

- **(a)** One group, with the remedies of spec-gap 272. The size of a commit is mended, their number and the tree are not.
- **(b)** One symmetric key for the channel, which a service of the channel's owner gives to each member's device. Messages are stored once and
  fetched.
- **(c)** The writers in a group, whose exporter makes the readers' key. The service of (b) is still needed for the readers, who can
  open everything the writers send, so the group protects nothing more.
- **(d)** A key for each writer, sealed to every device. A writer's first message costs one sealing for each device: some 10 MB for 8,000.
- **(e)** A server that reads the messages. It gives up what the profile is for.

**Chosen: (b).** M§12 already does this for one identity: a key its devices share, and records kept at a mailbox and fetched.

**What it gives up, to be stated to users.** Whoever gets a channel key opens every message under it, and there is no recovery
until the key changes: neither the forward secrecy nor the healing of MLS. The key service can read the channel. A client MUST show that a
channel is of this kind, and MUST NOT turn a group into one without its members being told.

**Proposed construction**

1. **The channel** is described by an object its owner signs: its id, name, owner, key service, store, and its rules (8). It carries a version that only goes up. A channel for announcements is one with few writers.
2. **The key** is 32 random bytes with an id. The key service is an identity with a device of its own, named to every member as a
   recorder is (C§5). A device asks it for a key by id; the service checks the device's delegation (§7.4) and its identity's
   membership, and answers with the key sealed (HPKE, §10.4) to the device's own key agreement key, the `#ka` of its key record
   (§7.2). Devices ask when they meet a key id they do not hold, so a new key costs nothing to those who are not reading.
3. **A message** is a content object (M§8.1) with the channel id, the key id and the channel's version in it, signed by the
   writer's device, then encrypted under a key derived from the channel key and the message id. The signature is inside, so
   that a holder of the channel key cannot write as another member, and names the channel, so that nobody can move a
   message to another. A reader checks the signature, the delegation and that the writer may write.
4. **The store** gives each message its `seq`, keeps one copy, and serves devices of members by cursor, as `sync` does (M§5.4). It
   refuses a deposit from an identity that may not write. It holds no key. To devices that ask, it says that a channel has something new,
   not what, and says it once for many messages.
5. **A new key** is made when a member leaves or is removed, when a device is revoked, and at some interval in any case. Writers
   use the newest one they know of, and the store refuses a message under one that was replaced. Until a removal reaches both
   services the leaver still reads; after it, the store no longer serves them, whichever keys they kept.
6. **History.** The key service gives a new member the older keys as far back as the channel allows.
7. **Not sent:** `delivered` receipts and activity. How far a user has read goes to their personal group (M§10.5). Files are
   blobs as in M§8.4.
8. **Who may write** is a rule of the channel, which its owner changes by signing a new version: all members, the identities it
   names, or those with a role it names, such as the members of a department. Rules of the same form say who may reply and who may
   react; without them, whoever may write. A role is shown by a credential that the owner, or a service it names for this, signs for an
   identity: the role and an end of validity, some days away. The writer's device sends it with the message. So nobody edits a
   channel when a person changes department, and readers check a writer without being given the list of who has the role.
   The store judges a message when it takes it, by the newest version it holds. A reader judges it by the version the message
   names, so what somebody wrote while they might stays valid afterwards.

To settle before any text:

- **A store that lies.** In a group every member follows the same commits. Here a store can leave out a message, or show two readers
  different ones, unseen. A message that names the `seq` and digest of the last one its writer saw would show it.
- **A writer who no longer may** can name an old version of the channel. The store refuses that; a store that is in league with
  them does not, and a reader cannot tell from the message alone. The same is so of a role credential until it ends.
- **Mentions.** The store cannot know whom to wake. The writer can name the mentioned identities to it in clear, which tells it who is
  mentioned and nothing of what is said.
- **Reactions** by thousands of people: each a message, or counted, and by whom.
- **Who may run the key service** when the owner is a person and not an organization; and one for each side when two
  organizations share a channel.
- **Moving** a group that has outgrown its construction, and the size at which a client proposes it.
- **Signatures** are large: a composite signature (§10.2) is about 3.4 KB, on every message, and its writer's delegation and key records have
  to be had once.
- **Where it is written:** a profile of its own beside Messaging 2.0. A client without it is not affected.

## 274. M§14.1, M§6.2 — first contact from an identity whose document is not held

**Found** 2026-12-28, messaging between two `did:web` identities on different servers. **Proposed; not yet in the spec's text or the
vectors.**

M§14.1 has a device verify the signature of a delivered introduction or grant, and the binding of its signer to `from`. When
`from` is a `did:web`, the binding is under a key of its document, which the device has usually never needed before: a
stranger's introduction is the first it hears of them. The text does not say what the device does then. One that judges with
what it holds drops the item, and it is lost, since the mailbox has handed it over. Spec-gap 269 settled this for the leaves of
a group only.

Choices considered: **(a)** fetch before judging, and hold up the mailbox's delivery until the fetch ends; **(b)** keep the item, go
on, and judge it when the document is there; **(c)** leave the item unacknowledged at the mailbox, where it holds up what comes
after it.

**Proposed: (b), as for a leaf.** The device MUST ask for the document by the identity's method before it judges the item. It
keeps the item with its state, across restarts, and acknowledges it once it is stored. It asks again with the backoff of a
blob's retries (M§8.4), for at most 86,400 s (`check: "document-wait"`), and then judges with what it holds, which refuses an
item whose signer it still cannot verify. What can be judged without the document (the item's size, and the envelope's signature
when its signer's key is known) is judged first, and no document is asked for when that fails. Nothing else waits behind the
item. How many are kept is bounded (RECOMMENDED: 64, the oldest gives way). A user is told of a request only once it is verified.

No wire change. `dsip-messaging-device` (dsip-rs) does this, with tests; `impl-ts` has no device that receives first contact from a
mailbox. The wait itself is pinned by `messaging/document-wait-*`.

## 275. P§3, P§4, P§5, P§8, W§4.3 — a phone that sleeps is shown as offline

**Found** 2026-12-30, using the app between a desktop and a phone. **Decided (2026-12-30, user): (c) with (3), as constructed below. In
the spec's text (P§13, `presence/0.3`), the schema and the vectors.**

A phone's system stops an app soon after the screen locks. Its connection goes, or its relay closes it after W-Silent (W§5.1), and the
binding ends. T-Presence-Grace later (60 s by default) the authority drops the phone's record (P§3 "Unbinding"), and whoever watches
sees `offline`. The next look at the phone makes it `available` again. So a person who has only a phone goes on and off all day,
and is `offline` most of it, while a call to them would ring: their relay holds a wake registration for the phone (W§4.2).

The text gives a device no way to say anything else. The state is of its own choosing, `away` for example, but the grace
ends that record as it ends any other, and its bound is 300 s. P§5 says of new states that one "must never make a reachable person
look unreachable"; the unbind rule does that to every phone.

How others do it: Cisco documents that Jabber, once its app is in the background or the phone is locked, shows the user as Away, with
push to wake it. Its administrators have complained that nearly everybody is then Away, a word that says the person has left.

### What is shown

- **(a)** Nothing changes in the protocol; a client shows "last seen 5 minutes ago" for `offline`. Softer, but it cannot tell a phone that
  sleeps from one that is switched off or signed out.
- **(b)** `away`, as Jabber does. A registered state that every client knows. It says "has stepped out" of somebody whose phone is
  in their pocket, and it no longer tells a person who left their desk from a phone that sleeps.
- **(c)** A new registered state, `reachable`: no app of theirs is open, and a call will ring.
- **(d)** The phone stays connected. It costs battery, needs a standing notification on Android, and iOS does not allow it.

**Chosen: (c).** A client shows it apart from `available`, with a hollow mark or a phone beside it. In P§4's order it comes after `away` and
before `offline`: `dnd` > `busy` > `available` > `away` > `reachable` > `offline`. So a desktop in use decides, and a phone in a
pocket counts only when nothing else speaks.

### Who says it

- **(1)** The authority asserts it for a device that is not bound and has a wake registration. Nothing to publish; but the authority would be
  the author of a state that P§2.3 leaves to the device, in clear also for a subject that seals its records (P§12), and a person
  who is invisible would have to be known to it as such.
- **(2)** The device publishes it when it goes to sleep. The system may stop the app before the record is out, and the publish interval
  (P§8) may refuse it.
- **(3)** The device leaves it with the authority beforehand, while it is awake, and the authority uses it when the device is gone. The
  hint schedule (W§4.5) does the same for hints.

**Chosen: (3).**

### Construction

1. **A resting record** is a `presence` record with `"resting": true`, signed by the device like any other, and sealed like any other for a
   subject that seals. The member is in clear: the authority acts on it. A device sends one only to an authority whose `hello` capabilities
   say that it keeps them. It names a new version of the profile.
2. **Kept beside the device's record,** one per `(subject, device, audience)`, with its own `seq` order. The authority accepts it only
   while it holds a wake registration of the device whose `kinds` allow `call`; otherwise it refuses it, with a new `presence` token.
3. **Used when the device has no record of the ordinary kind:** once the grace has run out, or the record has expired. The authority then puts
   the resting record in its place in the body. A device that has a resting record is never counted in the assertion. So one that a push
   woke, and that is bound for some seconds without anybody looking at it, does not become `available`. A device publishes an ordinary record
   when its app is opened, not because it was woken.
4. **Lifetime:** up to 86,400 s (new timer T-Presence-Rest) in place of 3,600 s. The device leaves a new one whenever it is bound and the
   one it left is more than an hour old, also when a push woke it.
5. **Dropped** at its `expires_at`; when the wake registration ends for any reason of W§4.3, so at once when Apple or Google says that the app is
   gone, or when the device signs out; when the delegation is revoked or expires; and when the device withdraws it.
6. **Invisible stays invisible.** A device that goes invisible MUST withdraw its resting record, or replace it by one that says `offline`,
   before it shows itself as invisible to its user. The same holds when notifications are turned off on the device: a call would
   ring nowhere.
7. **Restart:** resting records are kept with the wake registrations, which outlive one.

What a viewer sees when the phone is locked: the state it had until W-Silent and the grace have passed, about two and a half minutes, then
`reachable`. A longer grace (the bound is 300 s) makes that calmer still. A client needs no waiting of its own.

### What it does not solve

- **A flat battery** looks like sleep: neither Apple nor Google says whether a push arrived. T-Presence-Rest bounds how long a phone that is gone is
  called `reachable`. A client SHOULD NOT word it as a promise.
- **A phone left alone for longer than T-Presence-Rest** becomes `offline` though a call would ring, unless something woke it in between.
- **Whom it rings for.** With `callers: granted` (W§5.1) the phone is woken for a caller whose grant has `dsip.invite`. A viewer admitted to presence
  alone sees `reachable`, and a call of theirs wakes nothing.
- **What it reveals.** A viewer can tell when the app is open on the phone and when it is not. They can today, from `available` and `offline`.

### Older software

A subscriber of today's version refuses a record that lives longer than 3,600 s (`presence-validity`, P§3), so it goes on showing `offline`.
Keeping the lifetime at an hour would let it show `available` instead (P§5's fallback), but the device would have to leave a day's
records in advance, one for each hour and audience, and an older client would then call a sleeping phone `available`. Not recommended. An older
authority does not advertise resting records and gets none.

### Decided (2026-12-30, user)

- The state is `reachable`, not `away`.
- T-Presence-Rest is 86,400 s. Longer would keep a phone left alone over a weekend from being `offline`, at the price of calling one that is
  gone `reachable` for as long.
- T-Presence-Grace stays at 60 s by default, to be judged with the app.

Vectors: `state/presence-resting-*`, `envelope/presence-resting-*`, `payload/presence-resting-*`, `semantic/presence-re*`,
`presence/aggregate-*-reachable`.

**Settled while writing it** (`impl-ts`'s reading of the text raised each): an ordinary record a subscription may not see still stands before the resting
one; the publish interval of resting records runs on after a drop and over a restart; an authority that keeps none refuses each
`presence.not-wakeable`; an identity whose resting record is held has been seen (§9.3), as a phone may sleep for longer than the relay's retention;
a device seals its resting records where it seals its ordinary ones; a push that binds a phone within the grace keeps the ordinary record, at most until
that record's `expires_at`.

## 276. M§13, M§4.2, M§8.4, M§8.6, core §19.4 — a greeting before a voicemail

**Found** 2026-12-31, using the app. **Decided (2026-12-31, user), as constructed below. In the spec's text and
the vectors: the line of text, and leaving a message while a call rings (core §19.4, M§8.6, M§13.2, M§13.4). The recordings are not yet.**

A voicemail is recorded by the caller's client after the call has ended (M§13.1). Callers expect something else first: the voice of the person they
called, and then their turn. M§13.2 has one line for it: "A greeting, if the callee publishes one, is an optional unencrypted
`voicemail.greeting` `{uri, sha256, size}` in the service entry. It is public by the owner's choice." It leaves open:

- the format, and how long and how large a greeting may be;
- where the file may be, although every caller's device is sent there;
- how long it is kept: a mailbox may drop a blob after `blob_retention_s`, 30 days as recommended (M§8.4 rule 8);
- when a client fetches it, and what it does when it cannot;
- a greeting for contacts only. A recording of somebody's voice or face, readable by everyone who looks them up, is the only kind there is.

### What is kept of the old voicemail, and what is not

Core §5.7: "The user-facing convention survives; the mechanism beneath it must re-earn its place."

- **Kept:** a call that nobody answers ends with a word from the person called, and the caller can leave one. It tells the caller that they reached the right
  person, and may tell them something of use ("away until Monday").
- **Not kept:** a service that answers, plays and records. Below, "Who plays it".
- **Not kept: the greeting as a gate.** The caller's choices are there at once, and the greeting goes on beside them.
- **Not kept: the greeting as a recording only.** A line of text says the same at once, costs nothing to carry, and reaches those who cannot hear it.
- **Not kept: the beep as the rule.** What matters is that the caller cannot miss that they are being recorded.
- **Not kept: waiting for the ringing to run out** before a message can be left.

### Who plays it

- **(a)** The caller's client, on the caller's device, after the attempt has ended.
- **(b)** The mailbox answers the call, plays the greeting and records.

**Chosen: (a).** (b) is the voicemail *service* that M§13.1 already allows (`answered_by: service`). It hears every message, so it stays outside the end-to-end
guarantee. With (a) no call is answered, the callee's devices may all be off, and M§13.1 stands as it is. The mailbox stores a file and does nothing else.

### Who may hear it

- **(1)** Everyone: the service entry, as today (a recording only, see below).
- **(2)** Contacts: whoever holds a live grant of the callee, encrypted for them.

**Chosen: both, with (2) as what a client offers first.** A caller may leave a voicemail only where they can send to the callee (M§13.2 rule 2), so for a
callee whose `admit` is `grant` the contacts are nearly everyone who gets that far. (1) is for a callee whom anyone may write to, a business for example.
A caller who has both plays (2).

### How a contact gets it

- **(i)** The recording is sent to every contact and kept there. With 1,000 contacts, 30 seconds each at 24 kbit/s, that is about 90 MB on a device,
  and about 2 GB for video at 500 kbit/s, nearly all of it never played.
- **(ii)** A reference is sent to every contact, a few hundred bytes, and the recording is fetched when it is needed.

**Chosen: (ii).** The reference, and the text of a greeting, need a carrier:

- **(x)** A new object in the direct conversation, and a new sealed member on the grant for a contact without a conversation.
- **(y)** A member of the profile card (core §19.4).

**Chosen: (y).** The card is what an identity asks to be shown as. It already goes with a grant, follows as M§8.6's object when it changes, is replaced
whole, is kept with the grant and ends with it, and reaches a device added later through the archive. "A receiver ignores card members it does
not know", so a client of today takes such a card and drops the greeting. No carrier, schema of a carrier or mailbox rule changes.

### Construction: contacts

1. **The card's optional member `greeting`:**

   ```json
   "greeting": {
     "text": "In meetings today, best to text me.",
     "audio": {
       "blob": { "uri": "https://mbx.example.net/blobs/9f86d0…", "sha256": "9f86d0…", "size": 91240,
                 "key": "<base64url 32 bytes>", "alg": "A256GCM", "content_type": "audio/ogg; codecs=opus" },
       "duration_ms": 28400
     },
     "video": { "blob": { … }, "duration_ms": 27900 }
   }
   ```

   Each member is optional; there is at least one, and `video` only beside `text` or `audio`, for a caller who placed a voice call. `text` is 1 to 280 characters (Unicode code
   points), plain, shown as the callee's own words and never as a link or as formatting. It travels in the card itself: nothing is uploaded, fetched or kept
   alive for it. A client that has a recording SHOULD ask its user for the text too, for callers who cannot hear. `blob` is M§8.4's. One recording is encrypted once, under one key, and the same reference goes to every contact.
2. **Bounds:** 30,000 ms. The stored `size` is at most 524,288 bytes for audio and 8,388,608 for video. Audio is `audio/ogg; codecs=opus`; video is
   `video/mp4` as M§8.2 has it. A player stops at 30 seconds whatever the reference says.
3. **A `greeting` that breaks a rule is ignored by itself,** and the rest of the card is taken. Otherwise a new client would drop a card that an old
   one shows. A member of it that breaks a rule is ignored without the others; a `greeting` with none left
   is no greeting.
4. **On a grant and in M§8.6's object only.** A sender MUST NOT put a greeting on an introduction: the other party has accepted nothing yet. A receiver
   ignores one there.
5. **Consent is its own choice.** Setting a greeting for contacts is the user's choice to share it, apart from sharing a name and a picture. A card may hold the
   greeting alone.
6. **Not in the manifest.** The deposit that carries the card MUST NOT list a blob of the greeting in `blobs`. A mailbox replicates what is listed there (M§8.4 rule 6),
   and one greeting would become a copy for each contact, paid from their quotas.
7. **Changing it** is a changed card, with a new blob and a new key for a new recording. A sender with many contacts SHOULD spread those cards over time. **Removing it** is a card without
   the member. **Ending the share** ends the greeting with the card (§19.4 "Keeping it"). A client then deletes what it cached. What has been sent cannot be
   taken back; a user who wants a former contact not to hear the next one records it after they are gone.

### Construction: everyone

1. `voicemail.greeting` stays exactly `{uri, sha256, size}`. The schema of the entry is closed, so another member would make the entry unusable to a client of
   today (M§4.2), which could then not write to the callee at all. The format is therefore fixed: `audio/ogg; codecs=opus`, unencrypted, within the audio bounds
   above. There is no public video greeting, and no public text one, for the same reason. A later version of the
   entry may take both.
2. It is uploaded with `blob-put` like any blob. M§13.1's "The mailbox never receives plaintext audio" is about voicemails and is to say so.

### Construction: the caller

1. **The choices come first.** When an attempt ends in a way that offers a voicemail (M§13.2), the client offers at once, together: a voice message, a video message where M§13.2
   allows one, a written message, and leaving it. The greeting is shown or played beside them. It MUST NOT delay any of them, and it stops when the caller chooses.
2. **Leave a message instead.** While a call rings, a client MAY offer to end it and leave a message. It sends `cancel` `user.cancelled`, as for any abandoned call (§12.4), and
   goes on as in rule 1. M§13.2 rule 3 is to take a third case: the caller's own `cancel` `user.cancelled`, after a `progress` `ringing` of that attempt. Before `ringing` it
   offers nothing: the callee may be about to refuse, for a reason that forbids the offer. The callee's devices stop alerting and show a missed call, as they do
   today, and a voicemail carries the attempt's `session` (M§13.2), so the two can be shown together.
3. **What is shown and played.** `text` whenever there is one. Of the recordings one: the `video` when the attempt's `invite` offered video, else the `audio`. Only where
   M§13.2 offers a voicemail, so never after a block that says so or after a `policy.*` reason. A client MAY leave the playing to a tap; it SHOULD NOT play aloud while the
   sound of the call was off.
4. **When a recording is fetched.** Not before the call has rung or has ended with an outcome that offers a voicemail. A client SHOULD fetch on the first `progress`
   `ringing`, so that the greeting is there when it is wanted. The callee's side has then seen the call already, and a caller who is refused fetches nothing.
5. **From where.** Only from the callee's own mailbox: `uri` MUST lie under the `blob_endpoint` that the `hello` of a mailbox the callee lists states. Any
   other `uri` is not fetched. It is the exception to "What is fetched without the user" (M§8.4, spec-gap 268), which leaves foreign hosts until the user asks:
   here the user has just called.
6. **Checked** as M§8.4 rule 7 says, before it is decrypted or played, and never larger than the reference says.
7. **Recording is never a surprise.** It starts only when the caller has chosen it, with a sign that cannot be missed: visible, and announced to assistive technology. A tone is one
   way more and is the client's choice. Nothing is recorded while the greeting plays.
8. **Without a greeting** (none given, not there yet, a mismatch) the client says in its own words that the call was not answered, never as if the callee had
   spoken them. A recording that arrives while the choices are still open may be played then.
9. **Cached,** not collected: a client SHOULD keep the recordings of recent calls up to a bound (RECOMMENDED 20 MB), the least recently played leaving first.

### Keeping the file of a recording

A greeting may stand for years, and rule 8 lets the mailbox drop it after 30 days.

- **(A)** The owner's device uploads it again in time. `blob-put` is idempotent (M§5.6). The text would add that a `blob-put` answered `duplicate: true` starts
  `blob_retention_s` anew.
- **(B)** `mailbox-config` lists the blobs to keep, as it lists `grants_held`. Exact, and it needs a member, a bound and state at every mailbox.

**Chosen: (A),** when half of `blob_retention_s` has passed. An owner who is away for longer loses the greeting until a device of theirs is back; callers are
left with the text, or the client's own words. The blob counts against the owner's quota once.

### What it reveals

- The callee's mailbox learns the address of the caller's device and when it asked, so it can tell that this address called or was about to leave a message. Today M§15.1
  keeps a recipient's device away from a sender's mailbox. It is the server the callee chose, and the relay of the call knows as much.
- Not the greeting, for contacts: it holds ciphertext, and the key is in the card.
- A callee could give each contact a file of its own and learn who fetched it. They were called by that contact already (rule 4 of the caller).
- A contact can pass a greeting on, like any recording. A client SHOULD say so where it is recorded.

### What it does not solve

- **How long it rings first.** T-Ring-Local is 120 s by default, 30 to 300 (§12.9). A greeting after two minutes is no use to anybody, though
  "leave a message instead" need not wait for it. No text needs changing: a client can offer its user a ring time from 30 s and advertise it as `ring_timeout`.
- **A callee's several devices.** Whichever accepts a contact issues the grant, so each needs the greeting. The user's own card has the same need today.
- **Greetings for busy, for a holiday or for particular people.** A per-contact card allows the last; the others would be further members of `greeting`. Left out.

### Order of building

1. The choices at once, `text`, and "leave a message instead". No file is involved.
2. `audio`, with the upload, the fetch, the cache and the retention; the public greeting with it.
3. `video`. It is defined now so that it needs no second change.

### Older software

A caller's client of today plays no greeting and offers a voicemail as before. A callee's client of today sends none. Mailboxes and relays need no change for the contacts'
greeting, apart from what (A) says of the retention.

### Decided (2026-12-31, user)

- The carrier is a member of the profile card (y).
- The bounds: 280 characters of text, 30 s, 512 KiB of audio, 8 MiB of video.
- A recording is kept by uploading it again (A).
- "Leave a message instead" is offered from `ringing` on.

Vectors: the card's `greeting` taken, ignored by itself, and ignored on an introduction (`messaging/profile-card-object-greeting-*`,
`messaging/grant-profile-greeting*`, `messaging/sealed-introduction-profile-card-greeting-*`); `user.cancelled` before and after `ringing`
(`messaging/voicemail-offer-cancelled-*`); the greeting shown with an offer only (`messaging/voicemail-offer-greeting-*`). To come, with the
recordings: what is played for which outcome, kind of call and greeting held, and
which `uri` is fetched (`messaging/voicemail-greeting-*`); the retention after a repeated `blob-put` (`messaging/blob-put-*`).

## 277. M§5.5, M§6.7 — what a device does with its `last_resort` KeyPackage

**Found** 2027-01-01, testing the app: a device that had stayed bound to its mailbox while it was added to several conversations did not
show the last of them, nor the messages in it. **Decided (2027-01-01, user), as below.**

M§5.5 says what the mailbox does: a device with no one-time KeyPackage left contributes its `last_resort`, "which is not removed". It does not say
what follows for the device. In MLS a KeyPackage is used once, and a client deletes its private keys when it has joined by it (RFC 9420 §16.8). A device
that does so with its `last_resort` joins one group by it. The mailbox goes on serving it, and every further `welcome` is to a KeyPackage the
device no longer knows. It takes such a one for a sibling's (M§12.3) and says nothing, and neither does anything tell the sender.

Choices considered:

- **(a)** Say nothing: a one-time KeyPackage's rule holds, and a device has to upload in time. It cannot know when it is time: the mailbox does not say
  how many are left, and several people may add it at the same moment.
- **(b)** The device keeps the private keys.
- **(c)** As (b), and the KeyPackage is marked with the MLS `last_resort` extension (0x000A).

**Chosen: (c), with the keys a MUST and the mark a SHOULD.** What loses messages is the keys being gone. The mark is how an MLS library is told to keep
them, and tells others that the KeyPackage is not fresh; a device that keeps them by other means loses nothing. It follows that nobody
may refuse one for the mark or for its absence, or those of today's devices would stop working.

**How long.** Keys that are kept open every `welcome` made with them, for whoever takes the device. So they are not kept for good: until `mls_retention_s` after
the KeyPackage ended or was replaced. A `welcome` waits in a mailbox no longer than that (M§4.4). Deleting is a SHOULD.

**Fresh ones sooner.** A device SHOULD upload again once it has joined by one of its KeyPackages, so that the `last_resort` is seldom needed.

No wire change, and no change at a mailbox. No vector: what is asked for is which private keys a device holds, which no verdict of the suite shows; what
the mailbox serves, and when, is pinned already (`messaging/mailbox-key-packages-single-use-then-last-resort`). dsip-rs marks the KeyPackage and keeps its keys (dsip-rs #205), with a
test in which three identities add one device by the same one. It does not delete the keys of one that was replaced yet.

## 278. M§4.1, M§5.4, M§6.6 — what a device does when its mailbox has forgotten its identity

**Found** 2027-01-01, trying what an expired enrolment does to two apps. **Decided (2027-01-01, user), as below.**

An enrolment may end (M§4.1: idle expiry, or the operator), and then "a later owner operation enrols afresh, with nothing kept". The groups the
identity is in are not kept either. M§6.6 has the mailbox refuse every delivery for a group that is not registered, and M§5.2 the deposits
its own device sends to a hub elsewhere. M§4.1 tells a device to register its groups when it moves to *another* mailbox, and says nothing of
coming back to the same one. A device that only follows M§5.4 (on `mailbox.cursor-invalid`, sync from `null`) is served again at once, and its
existing conversations are silent in both directions: nobody is told. A mailbox that lost its state does the same.

Choices considered:

- **(a)** The device registers every group it is in, as after a move, when a `sync` is refused `mailbox.cursor-invalid`: a mailbox that does not know a
  cursor it issued holds nothing of the identity.
- **(b)** The device registers them at every binding. It needs no sign, but each binding carries the whole list, and a device that has not yet
  processed a commit moving a group names the hub before it (M§7.4) where the mailbox knows the new one.
- **(c)** The mailbox keeps the registrations when an enrolment ends. That is what M§4.1 promises not to do.

**Chosen: (a)**, as a MUST in M§4.1 "When an enrolment ends" and M§5.4, before the sync from `null`, so that what the hubs still hold is admitted. What the
device lists at its mailbox (M§5.7 `grants_held`, `revoked_grants`) it lists again too.

**Left open** (the first two found by the author of impl-ts):

1. A device that had no cursor, because it never received an item there, is not refused anything. It is in a group then only if it made it and nothing of
   it came back, its own items included.
2. Cursors only have to increase, so an enrolment that began afresh may issue one that the ended one had issued. An identity's first device back is refused
   and registers the groups. A second device that comes much later may hold a cursor that is known again: the groups are registered by then, but it skips the items before it. A mailbox that never
   issues a cursor twice for an identity would close this.
3. A device that has not processed a commit moving a group (M§7.4) names the hub before it. Where a sibling has registered the new one already, that is taken as a
   move back, until the device has processed the commit and names the new hub.

No wire change, and no change at a mailbox. Vectors: `resume-trace` `cursor_invalid` emits `register` with the joined groups before its `sync`; the traces
that had such a step with a group joined say so now, and `messaging/resume-cursor-invalid-registers-the-groups` and
`messaging/resume-other-syncs-register-nothing` are new. In dsip-rs (#206), with tests for a member and for the creator of a conversation over two mailboxes.
