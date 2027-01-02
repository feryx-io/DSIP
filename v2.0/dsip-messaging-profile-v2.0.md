# DSIP Messaging Profile 2.0 — Unified Messaging, Mailboxes, and Voicemail

**Status:** Companion profile to DSIP 2.0 — draft 2.0, the post-quantum revision of Messaging Profile 1.0 (spec-gaps 199, 200, 203; Appendix M-B). What follows was normative 1.0. This document was written *before* the
reference implementation and then corrected by it: the `messaging/` vector category (558 vectors)
pins it, and the Python harness, the Rust reference implementation and an independent TypeScript
implementation agree on every one; the reference implementation runs it over the wire on real MLS and HPKE
(`impl/crates/dsip-messaging`, `dsip-mls`, `dsip-mailbox`), and every disagreement found on the way
was resolved explicitly as a spec-gap (31–57, `impl/docs/spec-gaps.md`) whose disposition this text
now states. Later findings revised it in place (Appendix M-B). Where the profile relies on the core, it relies on core v0.11 (delegation capabilities
and revocation, §7.4; sealed introductions, §19.4; the `mailbox` reason category, §15).
**Profile identifier:** `messaging/2.0`. **Conformance pieces:** `DSIP Messaging Profile 2.0`
(clients) and `DSIP Mailbox 2.0` (mailbox and hub services) — M§18.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY are RFC 2119 / RFC 8174.
Core sections are cited `§n`; this profile's own sections are cited `M§n`; the WebRTC Media
Binding is `B§n`. MLS is RFC 9420; HPKE is RFC 9180.

---

## M§1 Scope and principles

DSIP Core v1.0 establishes trusted *real-time* sessions and defers messaging to a profile (§3.2,
§6.1). This is that profile. It lets the same DSIP identity that places calls also send and
receive **asynchronous** communication — text, voice and video messages, voicemail, images,
files, contacts, locations, reactions, receipts, and conversation activity — with end-to-end
encryption, multiple devices, groups, and durable history.

Principles:

1. **One identity, one mailbox, one conversation model, any media.** Text, voicemail and files
   are not separate systems; they are *content objects* of different kinds carried by one
   mechanism (M§8). Media type (`kind`) and user intent (`purpose`) are separate axes.
2. **The mailbox is untrusted storage.** A mailbox stores ciphertext it cannot read, cannot
   impersonate its owner, and is never an identity authority (§8.1). Identity stays with the
   DID and its delegated devices (§7.3, §7.4).
3. **Always deposit; push is the fast path.** Every durable object is deposited into mailboxes;
   a recipient device that is online receives it within the same round trip as a live push from
   its own mailbox. There is no "try realtime, then fall back" race (M§9).
4. **Durable versus ephemeral.** Content, receipts, and history are durable. Activity
   ("typing…") is ephemeral and is never stored (M§11).
5. **Reuse before invent** (§6.1, §6.2). Group and multi-device encryption is MLS; first-contact
   sealing is HPKE; authentication of devices is the core delegation model; first contact is the
   core `introduction`/`grant` exchange; transport is `ws/2.0`.
6. **Honest about limits** (§5.6). Metadata exposure, non-repudiation, the history/forward-secrecy
   trade, and what a hub can withhold are stated in M§15, not implied away.

**Out of scope for 1.0** (M§19): SMS/MMS/RCS gateways, sealed-sender metadata protection, group
administration roles, message edits and retractions, disappearing messages, multi-hub groups,
and chunked/streamed blobs.

## M§2 Architecture

### M§2.1 Roles

| role | what it is | trust |
|---|---|---|
| **client device** | a device delegated by an identity with capability `dsip.messaging` (M§6.2) | holds MLS state and plaintext |
| **mailbox** | a `service`-class DSIP identity (§7.1, a `did:web`) that stores deposits for the identities it serves, pushes them to their bound devices, serves their KeyPackages and blobs | ciphertext and routing metadata only |
| **hub** | the mailbox that orders one MLS group's handshake messages and fans every group message out to the members' mailboxes (M§6.5) | ciphertext, group roster (device DIDs), timing |

A hub is a role a mailbox plays for a group, not a separate kind of server. A mailbox MAY be
co-located with a DSIP relay (§13) and MAY share its service identity; if it does, one `ws/2.0`
connection carries both call signaling and mailbox traffic.

### M§2.2 Groups are the unit of encryption

Every conversation is an MLS group whose members are **devices** (leaves), grouped by the
**identity** that delegated them:

- A **direct conversation** is a group of exactly two identities with all their messaging devices.
  Alice (phone, laptop) and Bob (phone, desktop, tablet) is a five-leaf group.
- A **group conversation** is a group of any number of identities.
- Each identity also has one **personal group** containing only its own devices, hubbed at its
  own primary mailbox. It carries the archive key (M§12), read state when read receipts are off
  (M§10), call history, and other own-device synchronization.

"Bob has four devices" is therefore not a special case anywhere in this profile: it is four
leaves.

### M§2.3 Flow at a glance

```
 Alice phone                Alice mailbox          hub (= Alice mailbox       Bob mailbox          Bob devices
     │                           │                  for this conversation)         │                    │
     │── deposit (MLS app) ─────►│── (local hub) ──►│                              │                    │
     │                           │                  │── deposit (seq 42) ─────────►│── items (push) ───►│ phone (bound)
     │◄── accepted (seq 42) ─────│◄─────────────────│                              │   stored for ─────►│ desktop (later sync)
     │                           │◄── deposit (seq 42, own copy for Alice laptop)  │                    │
```

## M§3 Core hooks this profile requires

The profile is additive except for the following core items, each filed as a spec-gap and adopted in the v0.8 core
(Appendix A.5) unless marked otherwise:

| # | core section | hook |
|---|---|---|
| 31 | §12.9, §13.3, §19.4 | The 300 s replay window rejects any held envelope delivered more than 300 s after signing — including v0.7 introductions (7-day validity). Independent of messaging; this profile avoids it by construction (M§5.1). |
| 32 | §3.2, §6.1, §12.1, §24.4 | Name `messaging/2.0` and its message types; add the two conformance pieces. |
| 33 | §6.2, §20.7 | End-to-end encryption for asynchronous traffic: MLS for conversations, HPKE for sealed introductions; state non-repudiation. |
| 34 | (new) | MLS requires an ordering authority for commits; this profile's choice is the per-group hub. |
| 35 | (new) | New-device history versus forward secrecy: the archive key (SYNC mode, default). |
| 36 | §19.4 | Grant scope `dsip.message`; `sealed` introductions; authorization of group adds; voicemail from `dsip.invite` grantees. |
| 37 | §8.1, §13.2, DHT Hints Profile | DID service type `DSIPMailbox`; hint `service` discriminator; multiple mailboxes. |
| 38 | §15.1 | New reason category `mailbox`. |
| 39 | §7.4, §24.2 | Delegation capability `dsip.messaging`; no delegation-capability registry exists today. |
| 40 | §13.2 | Object size constant `MAX_MLS_BYTES` and HTTPS blob carriage for anything larger. |
| 41 | §12, §14 | Voicemail is caller-recorded; trigger conditions; no new core field. |
| 42 | §12.6, §20.6 | Duplicate direct conversations and successor groups: lower ULID wins; hub-hosting asymmetry tripwire. |
| 43 | (new) | Ephemeral activity is keyed by the MLS exporter, not the secret tree. |
| 44 | (new) | "Durably processed" (M§5.4): MLS state and delivery state commit together; redelivered MLS items collapse by `seq` (M§8.5). |
| 45 | (new) | Mailbox-to-hub forwarding: only an owner device's deposit, only to the group's registered hub; the hub takes identity from the header delegation. |
| 46 | §19.4 | A hub-forwarded welcome's adder is proven only by `origin`; refusal tokens for a bad `origin`. |
| 47 | (new) | A device's own items fanned back to it are recognised by the `accepted` seq (or their bytes), never decrypted. |
| 48 | §15.1 | Blob endpoint statuses and refusal order; new token `mailbox.blob-mismatch`. |
| 49 | (new) | Ephemeral items reach devices without a cursor, carrying the originating `expires_at` end to end. |
| 50 | (new) | A member adding its own new device gets a `welcome` for it. |
| 51 | (new) | A new device's history: held archive, pre-join skip, sibling welcomes, own content archived, current key. |
| 52 | (new) | A private read watermark in the personal group names the conversation it describes. |
| 53 | (new) | Mailbox group registration is per identity: a removed device sends `left` only for its identity's last leaf. |
| 54 | §19.4 | Introductions and grants for messaging identities travel through mailboxes, under §19.4's relay rules. |
| 55 | §7 | How a `did:web` identity's devices hold the X25519 key agreement key sealed introductions use. |
| 56 | §7.4 | Core binds every envelope under `dsip.signaling`; messaging devices therefore carry `dsip.signaling` and `dsip.messaging` (disposition (b), core v0.8). |
| 57 | §7.4 | Delegation revocation: the core v0.8 `delegation-revocation` record, published in the DID document and held by verifiers. |

## M§4 The mailbox service

### M§4.1 Identity

A mailbox is a DSIP identity of class `service` (§7.1), a `did:web` of its operator (§7.2), with a
per-instance device key delegated by that identity (§7.4) — the same pattern as a gateway (G§2).
Every envelope a mailbox sends (`accepted`, `items`, `key-packages`, fan-out `deposit`, `error`)
is signed by that key.

**Whom a mailbox serves** (v0.12, spec-gap 115). A mailbox serves the identities its operator configures, and MAY
serve identities that enrol: a device bound with a verified `hello` under a delegation carrying `dsip.messaging`
(M§4.3) enrols its identity with its first owner operation (`sync`, `key-packages`, `mailbox-config`), within a
bound the operator sets. A binding alone enrols nothing: other identities' devices bind to fetch KeyPackages or to
deposit welcomes. An enrolled identity is served exactly as a configured one (its own retention and quota, M§4.4).
Which mailbox an identity uses is what it advertises (M§4.2), never where it enrolled.

**When an enrolment ends** (v0.16, spec-gap 130). Configured identities do not count against the operator's bound;
enrolled ones do, each from its enrolment until it ends. It ends in one of three ways, and each way the mailbox deletes
everything it holds for the identity (retained items, KeyPackages, blobs, group registrations, held introductions and
grants, M§5.7 state), closes the identity's bindings, and frees its place. A later owner operation enrols afresh, with
nothing kept. *(2.0, spec-gap 278)* The groups the identity is in are among what is gone, so a device that comes back MUST
register them again (M§5.4); until it does, every delivery to them is refused (M§6.6).

- **Release.** A device of the identity sends `mailbox-config` with `release: true` (M§5.7). The mailbox answers
  `accepted` and ends the enrolment **T-Release (604,800 s) later** *(2.0, spec-gap 237; it ended at once)*: what a
  release deletes cannot be brought back, and it is asked by one device, so the wait is the time the identity's
  other devices have to notice. Until then the mailbox serves the identity exactly as before, and any device of the
  identity cancels the release with `mailbox-config` `release: false`. A second `release: true` does not move the
  time. While a release waits, the mailbox says so to every device of the identity that binds (`release_at`, M§4.3).
  A device that is already bound MUST learn of it too, and of its cancellation: a mailbox that has no other way ends the
  binding of the identity's other devices once when a release begins to wait and once when it is cancelled, and they are
  told as they bind again.
  A device whose delegation has ended asks nothing of the mailbox, a release included (M§4.3, spec-gap 234). A configured identity cannot be released this way: the mailbox refuses
  `mailbox.not-enrolled` and changes nothing; its operator ends it. A device SHOULD release only once its identity no
  longer advertises this mailbox (M§4.2), because the hubs of its groups find the new mailbox, or none, at their next
  delivery (M§6.5 rule 5). Released while still advertised, every later delivery is refused
  `transport.unknown-recipient`.
- **Idle expiry.** A mailbox MAY end the enrolment of an identity that no longer has a registered device (M§4.4): no
  device of it has completed a verified `hello` within `mls_retention_s` (a `hello` exactly `mls_retention_s` ago still
  counts; the enrolment itself counts as one, other owner operations do not). Past that bound every device of the identity
  rejoins its groups by external commit (M§6.8) anyway, so nothing a device could still use is dropped. A configured
  identity never expires.
- **By its operator** (1.0, spec-gap 164). The operator MAY end an enrolment at any time, with the same effects as a
  release. No message is sent for it: the identity's devices see their bindings close, and a later owner operation
  enrols afresh only while enrolment is open and the bound has room. A configured identity is not ended this way; the
  operator removes it from the configuration.

An owner operation (`sync`, `key-packages`, `mailbox-config`) from an identity the mailbox does not serve and cannot
enrol, because enrolment is closed or the bound is reached, is refused `mailbox.not-served`, as is a `release` from an
identity it does not serve. Only a device delegated by the identity with `dsip.messaging` sends one (M§4.3), so the
answer tells nothing to anyone else (M§15.5).

**Admission codes** (1.0, spec-gap 185). A mailbox MAY admit enrolment only by its operator's say-so: an *admission
code*, an opaque string its operator gives out of band (a sign-up page, a purchase, an invitation), which a device of
the identity presents in `mailbox-config` `admission` (M§5.7). Such a mailbox says so in its `hello` (`enrolment`,
M§4.3), and decides an owner operation from an identity it does not serve in this order:

1. the bound is reached: refused `mailbox.not-served`; a code it carries is neither checked nor spent;
2. it carries no `admission` (a `sync` or `key-packages` never does): refused `mailbox.admission-required`;
3. its code is not one the operator issued, has no use left, or is past its expiry: refused
   `mailbox.admission-refused`;
4. otherwise the identity enrols, against the bound as any enrolment, and the code has one use fewer.

A code is single-use unless its operator issues it for more, and expires when its operator says; what it stands for (a
plan, a quota) is the operator's. An `admission` from an identity the mailbox already serves is ignored and nothing is
spent; in a `release` it is not applied. An admitted enrolment ends as any other (release, idle expiry, by the
operator). A code is a bearer secret: whoever holds it can spend it. Its operator SHOULD make it unguessable (at least
128 bits of randomness) and give it only to the one signing up, and the mailbox MUST rate-limit
`mailbox.admission-refused` per binding (M§14.3). A device includes `admission` only for a mailbox whose `hello` says
`enrolment: "admission"` (§11.4: a 1.0 mailbox refuses the field as a schema failure).

**Moving to another mailbox** (v0.13, spec-gap 122). An identity moves by advertising another mailbox (M§4.2): its
operator closes, or the old mailbox is gone for good, the case M§7.5 exists for. Nothing passes between the two
mailboxes; the old one may no longer answer. On its first binding at the new mailbox, a device of the identity:

1. registers every group it is in with one `mailbox-config`, each entry `state: joined` with the group's `hub` and
   `hub_uri` (M§5.7), so the new mailbox admits the hubs' fan-out (M§6.6);
2. syncs from `null` (M§5.4): its cursors were the old mailbox's;
3. deposits again, through the new mailbox, whatever it had sent without an answer (M§9.3): the same MLS bytes, so a
   hub that ordered them already answers `duplicate`. A `mailbox-config` pending at the old mailbox is not re-sent; the
   registration of step 1 supersedes it.

Hubs find the new mailbox at their next delivery (M§6.5 rule 5). Items a hub had delivered to the old mailbox and the
device had not yet read are lost with it; a gap the device then sees is handled by M§6.5's gap rule.

### M§4.2 Discovery (§8.1)

An identity advertises its mailbox in its **DID document** as a service entry. This is the
authoritative source:

```json
{
  "id": "did:web:example.com:users:bob#dsip-mailbox",
  "type": "DSIPMailbox",
  "serviceEndpoint": {
    "uri": "wss://mbx.example.net/dsip",
    "bindings": ["ws/2.0"],
    "mailbox": "did:web:mbx.example.net",
    "priority": 0,
    "profiles": ["messaging/2.0"],
    "accepts": ["text", "audio", "video", "image", "file", "contact", "location"],
    "voicemail": { "max_duration_s": 180 }
  }
}
```

- `uri` MUST be `wss` (§13.2). `mailbox` is the mailbox service DID; a client MUST verify that the
  mailbox's `hello` (§13.2) is signed under that DID before depositing.
- `accepts` lists content kinds (M§8.2) the owner's clients render; it is a hint to senders, not a
  mailbox-enforced rule (the mailbox cannot see kinds).
- `voicemail` present means the owner accepts voicemail (M§13); absent means it does not.
- **Usable entries.** An entry is usable when it satisfies the service shape (`mailbox-service`
  schema: `wss` URI, `bindings`, and the `mailbox` DID) **and** advertises `messaging/2.0` in
  `profiles`. Anything else is skipped: a mailbox that does not say it speaks the profile, or whose
  DID is missing, cannot be used.
- **Multiple mailboxes.** An identity MAY list several `DSIPMailbox` entries with integer `priority`
  (lower first; absent is 0, and entries of equal priority keep document order). Senders and hubs
  deposit to the lowest-priority usable entry that accepts the connection; that entry is the
  identity's **primary** mailbox for the deposit. The owner's devices
  MUST sync **every** listed mailbox and deduplicate (M§8.5), and
  MUST deposit archive items (M§12) to every listed mailbox, so each is a complete replica of
  history. Migrating providers is: add the new entry, let devices replicate archive into it,
  remove the old entry.
- **`did:dsip` identities** have no document. They MAY advertise a mailbox in a DHT reachability
  hint (DHT Hints Profile) whose `endpoints[]` item carries `"service": "DSIPMailbox"` plus the
  fields above. Hint-sourced mailboxes are hints (§8.1 rule 6): a client MUST present them as
  such and MUST NOT replace the mailbox of an established conversation on a hint alone.
- **Hints never override a document.** Hints are consulted only for an identity whose document lists
  no `DSIPMailbox` entry. When a document lists entries and none is usable, the identity has no
  mailbox: a client MUST NOT fall back to a hint, because a hint signed by one device would then
  override the authoritative source (§8.1, M§15.4).
- *(1.x, spec-gap 196)* **A mailbox that serves the identity.** A hint lives an hour and only a device signs
  one, so an identity whose devices sleep has none. A mailbox that serves an identity (M§4.1) and finds neither a
  document entry nor a verified hint for it delivers to itself: the identity enrolled there. A document entry or a
  verified hint that names another mailbox is followed first. So that other mailboxes still find it, a device leaves
  its coming hints with a waker (Wake Profile W§4.5).

### M§4.3 Binding and capabilities

A device, a hub, or another mailbox reaches a mailbox over `ws/2.0` with a verified `hello`
(§13.2); the mailbox MUST verify the device delegation, including capability `dsip.messaging`
(M§6.2), before serving any mailbox operation for that identity. (spec-gap 56) Binding itself requires
`dsip.signaling` for every envelope (§7.4), so a messaging device's delegation carries **both**
`dsip.signaling` and `dsip.messaging`; a device delegated for `dsip.messaging` alone can neither bind
nor introduce nor grant. *(2.0, spec-gap 234)* A device's access lasts as long as the delegation it bound with (§7.4): at
that delegation's `expires_at` the mailbox closes the device's live binding and refuses its owner operations
(`policy.blocked`) until it binds again with one that verifies; its registration and its KeyPackages stay.
(spec-gap 57) Revocation is the core's `delegation-revocation` record (§7.4): signed directly by a key
of the subject identity, it revokes every delegation of one device issued at or before its `revoked_at`. Verifiers
find it in the subject's DID document (`dsipDelegationRevocations`, authoritative) or in any store
they hold — a validly signed revocation only removes authority, so any source counts — and refuse the
covered delegation (`delegation-revoked`). A mailbox given one by its owner (M§5.7) also closes the
device's live binding at once.

The mailbox's `hello` `capabilities` object carries a `mailbox` member:

```json
"mailbox": {
  "profiles": ["messaging/2.0"],
  "modes": ["sync", "queue"],
  "hub": true,
  "ciphersuites": [32],
  "max_mls_bytes": 131072,
  "blob_endpoint": "https://mbx.example.net/blobs",
  "max_blob_bytes": 104857600,
  "mls_retention_s": 2592000,
  "max_retention_s": 31536000,
  "quota_bytes": 10737418240,
  "enrolment": "admission"
}
```

Values are informative (§13.2 capability rule); enforcement is server-side. `enrolment` (1.0, spec-gap 185) says how an
identity the mailbox does not serve comes to be served (M§4.1): `open` (it enrols by its first owner operation while
the bound has room), `admission` (only with an admission code), or `closed` (only identities its operator configures).
Absent says nothing; a device then learns it from the refusal. `release_at` *(2.0, spec-gap 237)* is present, in a `hello` to a device of an identity whose release is waiting (M§4.1), and is the time (integer seconds) that release takes effect: a mailbox MUST send it, since it is how the identity's other devices learn of a release in time to cancel it.

### M§4.4 Modes and retention

The owner selects a mode with `mailbox-config` (M§5.7):

- **`sync` (default).** Content is retained as archive items (M§12) for the owner's retention
  period, bounded by the operator's `max_retention_s`. A device added later reconstructs history.
- **`queue`.** No archive items are accepted. An item is deleted once every **registered device**
  has acknowledged it (M§5.4) or `mls_retention_s` passes, whichever is first. A device added later
  receives no history.

A *registered device* is one that has completed a verified `hello` for the owner within
`mls_retention_s`. In both modes, MLS items (handshake, application, welcome) are retained until
every registered device has acknowledged them or `mls_retention_s` passes (RECOMMENDED 2,592,000 s,
30 days); a device offline longer than that re-joins its groups by external commit (M§6.8).

Retention and quota never affect DID ownership (principle 2); `mailbox.quota-exceeded` refuses new
deposits, it never deletes an identity.

**What the quota counts** (spec-gap 99). `quota_bytes` bounds the bytes a mailbox holds for its owner: the
retained items it stores (welcomes, hub fan-out, archive records) and the blobs on its blob endpoint
(M§5.6). A deposit that would take the owner past it is refused `mailbox.quota-exceeded`, checked after
every other refusal of that deposit and before anything is stored or registered, so a refused welcome
leaves no pending group. A redelivery of an item already held (M§9.3) stores nothing and is never refused
for quota. A `group-info` deposit is checked with the GroupInfo it would replace still counted: nothing is
removed unless the deposit is accepted. Introductions and grants held for first contact (M§14.1) are
neither counted nor refused for quota; they stay bounded by the §19.4 inbox, so a full mailbox reveals
nothing about its owner to a stranger. *(2.0, spec-gap 241)* The §19.4 inbox does not bound what an existing contact
sends, so the quota does: a `grant` that is solicited because it follows a grant the owner holds, or because it is
deposited again (M§5.7), is counted, and is refused `mailbox.quota-exceeded` like a message when it would take the owner
past the quota. A deposit so refused changes no entry of `grants_held`, so the same grant is solicited when it is tried
again. The first deposit of the grant that answers an introduction is neither counted nor refused.

## M§5 Messages

### M§5.1 Common rules and the two-layer model

All messages below are DSIP-JOSE envelopes (§10.2) obeying §10.3 and the full envelope pipeline,
including the 300 s replay window and ULID/`issued_at` consistency (§12.9, §20.6). Their `dsip`
block lists `messaging/2.0` in `profiles`. `expires_at − issued_at` MUST NOT exceed 60 s for every
type in this section (they are delivery envelopes, not records).

The profile separates **carriage** from **content**:

- **Carriage** is the envelope. It is authenticated per hop and is fresh on every hop: a mailbox
  never re-delivers an old envelope; it delivers stored *bytes* inside a new `items` envelope it
  signs now. The replay window therefore never sees a stored envelope (this is how the profile
  avoids spec-gap 31).
- **Content** is the MLS message inside (`mls`), authenticated end to end by the sender's MLS leaf
  signature (M§6) and deduplicated by content id for as long as it is retained (M§8.5), not for
  300 s.

`from` on client-originated messages is the **device DID**, like `hello`; the device's delegation
rides in the protected header `delegations` array (§7.4) whenever the receiver may not hold it.

**Size constant.** `MAX_MLS_BYTES` = **131,072** (2.0, spec-gap 200; 24,576 in 1.0). A receiver MUST refuse an `mls`, `welcome`,
`group_info`, `sealed`, or `archive` value whose decoded length exceeds it
(`mailbox.object-too-large`; `check` code `object-too-large`). The decoded length is computed from the base64url text as
⌊length × 3 / 4⌋, so decoders that differ on non-canonical trailing bits cannot disagree about the
limit (the alphabet itself is a schema check).

*(2.0, spec-gap 227)* **The deposit budget.** `MAX_DEPOSIT_BYTES` = **294,912**. A receiver MUST refuse a
`deposit` (`mailbox.object-too-large`) when the lengths of its bulk values, in bytes of UTF-8 **as they stand in its payload** — the
text of `mls`, `welcome`, `group_info`, `sealed`, `archive`, `origin`, `envelope`, and of each entry of `grants` —
total more than that. A deposit carries at most 16 `blobs` and 16 `grants` (schema). The measure is of text a hop
copies unchanged, so every hop computes the same number: a deposit its first mailbox takes is one the hub can fan
out and a member's mailbox can return in `items`. The arithmetic: 294,912 characters of payload are 393,216 of the
envelope that carries them, which leaves 131,072 of the §13.2 cap for the header (its delegations and key records),
the signature, the deposit's other members (bounded by their schemas) and what a hub or a mailbox adds when it
wraps the item again (`recipient`, `seq`; `cursor`, `stored_at`, `source`). A device sizes a commit and its
Welcome to the budget together (M§6.7: as many commits as it takes).

*(2.0, spec-gap 258)* **The other members have lengths too.** In every message of this profile a URI (`uri`, `hub_uri`) is at
most **2,048** characters, all of them characters RFC 3986 allows in a URI, a group id (`group`, `ref_group`,
`successor_of`) at most **128** characters of base64url, and a DID at most **2,048** (schema). Without these limits the
rest of a deposit could be as long as the first hop's envelope allows, and would not fit the next one's. With them the bulk
values, 16 `blobs` and everything else are under 345,000 characters of payload, which are 460,000 of an envelope: some
64,000 are left for the header and the signature. A mailbox's own copies (M§8.4) are held to the same limit, so its
`blob_endpoint` is at most 1,983 characters.
Double base64url expansion (value inside payload) makes one such value 233,017 characters of an
envelope, beside about 18,000 of keys and signatures for a header delegation and the key records of
a `did:dsip` subject and device (§7.2). The 524,288-byte `ws/2.0` cap (§13.2) holds that and more: a
`handshake` deposit carries a commit and the Welcome it produced, its `origin` and its `grants`
(M§5.2), and fits while the commit and the Welcome together are at most about 230,000 decoded bytes
(spec-gap 208). A sender whose deposit would not fit commits fewer adds at a time, or sends the
Welcome's ratchet tree by blob (M§6.4). Anything larger is a blob (M§8.4).

**Why the constant grew (2.0, spec-gap 200).** Post-quantum keys make MLS values large. With the
M§6.1 suite and the M§6.2 credential, a LeafNode is about 18 KB and a KeyPackage about 22 KB, and a
commit with an UpdatePath carries a LeafNode and about 1.5 KB for each member it encrypts a path
secret to. Under 1.0's 24,576 bytes nearly every commit would have been too large to send. 2.0
raises the envelope cap (§13.2) and this constant with it, and adds no second way to carry an MLS
value: `mls`, `welcome` and `group_info` are carried inline as in 1.0, and only a Welcome's ratchet
tree goes by blob (M§6.4). At these sizes the commits of a group of about 80 members fit in the
worst case, a tree in which no member has yet updated its path.

**Refusals** of profile messages that break these rules, in the order a receiver checks them:
schema, then lifetime (over 60 s; over 10 s for `ephemeral`), then for a deposit the class
(unregistered → `mailbox.unsupported-class`), the class field table below, and the size constant.
Schemas: `v1.0/dsip-messaging-schemas-draft/` (generated; normative for shape).

### M§5.2 `deposit`

Places one item into a mailbox or submits it to a hub.

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "deposit",
  "id": "01M3250V00JYBWAX8APKJPP0PK",
  "from": "did:dsip:alicephone",
  "to": "did:web:mbx.alice.example",
  "group": "MDFNMzI1MFRSM1dROFpLNU4yRDlYSEc2QkE",
  "class": "application",
  "mls": "<base64url MLSMessage (PrivateMessage)>",
  "blobs": [{ "uri": "https://mbx.alice.example/blobs/9f86d0…", "sha256": "9f86d0…", "size": 482220 }],
  "issued_at": 1790000000,
  "expires_at": 1790000030
}
```

Fields:

- `to` — the hub (for group traffic) or the target mailbox (for hub fan-out and welcomes). A device
  normally sends every deposit to its **own primary mailbox**, which forwards it unchanged to `to`
  when `to` names another service (mailbox-to-hub forwarding over `ws/2.0`, hello as service
  identity). Forwarding keeps device IP addresses away from foreign hubs and bounds a device's
  connections to one. A device MAY connect to a hub directly.
  **Forwarding rules** (spec-gap 45). A mailbox forwards only a deposit from a device of its owner,
  and only to the hub registered for the deposit's `group` (M§6.6), reached at the `hub.uri` of the
  `welcome` that registered it. It refuses a deposit from another identity's device with
  `policy.blocked`, and one for an unregistered group or addressed to any service other than that
  group's hub with `mailbox.unknown-group`. It stores nothing and relays the hub's `accepted` or
  `error` back to the device. Because a forwarded deposit arrives on the mailbox's connection, the
  device MUST carry its delegation in the header (M§5.1), and the hub MUST take the depositor's
  identity from that delegation (capability `dsip.messaging`), never from the connection.
- `recipient` — present only on deposits addressed to a mailbox: the served identity the item is
  for.
- `group` — base64url MLS `group_id`; MUST equal the group id inside `mls`.
- `class` — one of (registry `dsip-deposit-class`; a receiver MUST refuse an unknown class with
  `mailbox.unsupported-class` — class is structural, not presentational):

  | class | carries | stored? |
  |---|---|---|
  | `handshake` | an MLS PublicMessage proposal or commit; a commit MAY carry `welcome`, `group_info`, `ratchet_tree_blob`, `grants` | yes |
  | `application` | an MLS PrivateMessage | yes |
  | `welcome` | an MLS Welcome, hub → new member's mailbox | yes |
  | `group-info` | the latest signed GroupInfo for external joins | latest per group only |
  | `ephemeral` | sealed activity (M§11) in `sealed`, no `mls` | **never** |
  | `archive` | an archive record (M§12) in `archive`, with `akid`, `ref_group`, `ref_seq` | yes (`sync` mode) |
  | `introduction` | a signed core `introduction` (§19.4, M§14.1) in `envelope`, with `recipient` and no `group` (spec-gap 54) | until its `expires_at` |
  | `grant` | a signed core `grant` answering one, in `envelope`, with `recipient` and no `group` (spec-gap 54) | until its `expires_at` |

- `seq` — present on hub fan-out deposits: the hub's order for this group (M§6.5). On a hub-forwarded `welcome`
  (spec-gap 83) it is the `seq` of the commit that added the device: not a place in the sequence — the commit holds it —
  but where the new member starts counting the group.
- `blobs` — the ciphertext manifest of blobs the content references (M§8.4): URI, SHA-256 of the
  ciphertext (lowercase hex), ciphertext size. Keys are **never** here.
- `hub` — on `welcome`: `{ "did": …, "uri": … }` of the group's hub, so the new member's mailbox
  can register the group (M§6.6).
- `grants` — on a commit that adds identities, and on the resulting `welcome`: the compact
  serialized `grant` envelopes (§19.4) authorizing the adder to add each new identity (M§14.2).
- `origin` — on a `handshake` deposit that carries `welcome`, and on the hub-forwarded `welcome`: the adder
  device's signed `welcome-origin` (compact; M§14.2), which the hub copies unchanged, so the new member's
  mailbox can verify who added it and that this is the Welcome it made (2.0, spec-gap 208).
- `successor_of` — on `welcome` for a successor group (M§7.5): the predecessor group id.

**The class field table** (spec-gap 80). Which of these fields a class carries is a refusal every mailbox and hub
must agree on (M§5.1 checks it after the class and before the size constant), so it is a table, not a reading. Beyond the envelope fields, `class`, and `recipient` — which any
class MAY carry: it is addressing, not class, and a hub's fan-out is an `application` deposit with `recipient` and `seq`:

| class | MUST carry | MAY carry |
|---|---|---|
| `handshake` | `group`, `mls` | `welcome`, `group_info`, `ratchet_tree_blob`, `grants`, `origin`, `seq` |
| `application` | `group`, `mls` | `seq`, `blobs` |
| `welcome` | `group`, `mls`, `hub` | `ratchet_tree_blob`, `grants`, `origin`, `successor_of`, `seq` |
| `group-info` | `group`, `mls` | `ratchet_tree_blob`, `handover_seq` |
| `ephemeral` | `group`, `sealed` | — |
| `archive` | `group`, `archive`, `akid`, `ref_group`, `ref_seq` | — |
| `introduction`, `grant` | `recipient`, `envelope`, and no `group` | — |

A deposit missing a MUST field, or carrying any other of these fields, is refused — `blobs` on a `handshake`, for one:
the manifest names what *content* references.

### M§5.3 `accepted`

The signed acknowledgement that a hub or mailbox has taken responsibility for a deposit (or blob).
It is the **accepted receipt** of M§10.1 and is the service's claim, not the recipient's.

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "accepted",
  "id": "01M3250VZ83Q0ERDRMH2PK6QCT",
  "from": "did:web:mbx.alice.example",
  "to": "did:dsip:alicephone",
  "in_reply_to": "01M3250V00JYBWAX8APKJPP0PK",
  "group": "MDFNMzI1MFRSM1dROFpLNU4yRDlYSEc2QkE",
  "seq": 42,
  "issued_at": 1790000001,
  "expires_at": 1790000031
}
```

- `in_reply_to` MUST equal the deposit's `id` (the anti-splicing pattern of §13.2).
- `seq` is present when a hub accepted a `handshake` or `application` deposit.
- `duplicate: true` marks an idempotent re-acceptance (M§9.3, M§12.2).
- `ephemeral` deposits get no `accepted`; they get an `error` only on refusal.
- Refusal is a signed `error` with a reason (M§16); a mailbox MUST NOT silently drop a
  non-ephemeral deposit (§13.2).

### M§5.4 `sync` and `items`

An owner's device reads its mailbox with `sync`:

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "sync",
  "id": "01M34TVDM0MKWKEVZPQZ2VVQDX",
  "from": "did:dsip:bobdesktop",
  "to": "did:web:mbx.bob.example",
  "since": "c:000000000000a41f",
  "ack_through": "c:000000000000a41f",
  "limit": 200,
  "live": true,
  "issued_at": 1790090000,
  "expires_at": 1790090030
}
```

- `since` — an opaque cursor (≤ 64 characters) from a prior `items`; `null` reads from the oldest
  retained item. An unknown or expired cursor is refused with `mailbox.cursor-invalid`; the device
  re-syncs from `null`. *(2.0, spec-gap 278)* A mailbox that does not know a cursor it issued may hold nothing of the
  identity any more: its enrolment ended and began afresh (M§4.1), or the mailbox lost its state. So before that `sync` the
  device MUST register every group it is in, as at a mailbox it moved to: one `mailbox-config`, each entry `state: joined`
  with the group's `hub` and `hub_uri` (M§4.1 "Moving to another mailbox" step 1, M§5.7). A device in no group sends none.
  It need not wait for the answer before it syncs, and sends one that was not answered again at its next binding. What the
  hubs still hold for the identity is then admitted when they try again. The same holds for a cursor refused under
  `ack_through`. Everything else the identity had told the mailbox may be gone too: the device SHOULD upload KeyPackages
  (M§5.5) and say again what it had set or listed there (M§5.7), `revoked_grants` and `revoked_delegations` first.
- `ack_through` — this device has durably processed every item up to and including this cursor
  (M§4.4 deletion input). *(2.0, spec-gap 253)* A cursor this mailbox has not issued is refused with
  `mailbox.cursor-invalid`, as for `since`: nothing is acknowledged, deleted or bound, or items that no device has
  received would count as acknowledged. One it has issued is accepted whether or not the item is still held,
  and one lower than the device acknowledged before takes nothing back. Cursors are compared as strings. Acknowledgement is per device. *Durably processed* (spec-gap 44) means
  the MLS state change an item caused, the device's ack position and its per-group `seq` positions
  (M§8.5) are committed together: a device MUST NOT acknowledge an item whose MLS state change could
  still be lost, and SHOULD commit each item's MLS state and delivery state atomically, so that a
  crash rolls both back and the item is simply redelivered. A duplicate item advances the ack
  position like any other. An item whose processing fails leaves no change to the device's MLS state.
  Since that failure recurs on redelivery, the device SHOULD then treat the item as processed: it
  advances its cursor and seq positions past it, and later copies are duplicates (M§8.5; spec-gap 138).
- `live: true` — while this connection stays bound, push new items as unsolicited `items`.

The mailbox answers with one or more `items`:

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "items",
  "id": "01M34TVEK8MP8DMJ3E4BTQDGCN",
  "from": "did:web:mbx.bob.example",
  "to": "did:dsip:bobdesktop",
  "in_reply_to": "01M34TVDM0MKWKEVZPQZ2VVQDX",
  "items": [
    {
      "cursor": "c:000000000000a420",
      "stored_at": 1790000002,
      "class": "application",
      "source": "did:web:mbx.alice.example",
      "group": "MDFNMzI1MFRSM1dROFpLNU4yRDlYSEc2QkE",
      "seq": 42,
      "mls": "<base64url>",
      "blobs": [{ "uri": "https://mbx.bob.example/blobs/9f86d0…", "sha256": "9f86d0…", "size": 482220 }]
    }
  ],
  "next": null,
  "issued_at": 1790090001,
  "expires_at": 1790090031
}
```

- Items are in cursor order; cursors increase monotonically per mailbox.
- `next` is the cursor to pass as `since` for more, `null` when caught up.
- A mailbox MUST paginate so every `items` envelope fits the transport cap; the deposit budget (M§5.1,
  spec-gap 227; `MAX_MLS_BYTES` before it) guarantees any single item fits. The cap is on the encoded envelope, signature included, so a page
  may hold fewer than `limit` items: paging by count alone does not satisfy this (spec-gap 180).
  *(2.0, spec-gap 258)* An item that does not fit an `items` envelope of its own, or whose members break the limits of
  M§5.1 (one stored before they applied), MUST NOT be sent: the mailbox leaves it out and goes on with the next. The
  device finds the gap in `seq` where the item had one (M§6.5).
- A device whose mailbox answers a `sync` with an envelope over the cap (§13.2: the device closes
  with 1009 or answers `transport.envelope-too-large`) SHOULD send its next `sync` from the same
  `since` with half the `limit` it last sent, at least 1 (a device that sent none sends a `limit`
  of its choosing), and MUST NOT send the same `sync` again unchanged at once. At a `limit` of 1
  the mailbox is at fault (`MAX_MLS_BYTES`): the device repeats the `sync` only after the §13.2
  reconnection backoff. The reduced `limit` holds until the device restarts (spec-gap 180).
- A `welcome` or `group-info` item whose deposit carried `ratchet_tree_blob` (M§6.4) carries it: without
  it the device has a Welcome or a GroupInfo it cannot use (2.0, spec-gap 209). Its `sha256` and `size` never
  change; its `uri` names the mailbox's own copy once the mailbox has replicated the tree (M§8.4, spec-gap 210).
- A pushed `items` (live) has no `in_reply_to`.
- A pushed `ephemeral` item (M§11.2, spec-gap 49) is not stored, so it has no `cursor` or `stored_at`:
  it is `{ "class": "ephemeral", "group", "source", "sealed", "expires_at" }`, where `expires_at` is
  the originating deposit's. It is never acknowledged and never affects `since` or `ack_through`.
- When the mailbox has replicated a blob (M§8.4), it rewrites `blobs[].uri` to its own copy; the
  `sha256` never changes.

### M§5.5 `key-packages` and `key-package-fetch`

The mailbox is its owners' MLS KeyPackage directory.

**Upload** — an owner device sends `key-packages` to its own mailbox:

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "key-packages",
  "id": "01M3250WYGNJK7F3T0CHH49HY0",
  "from": "did:dsip:bobphone",
  "to": "did:web:mbx.bob.example",
  "subject": "did:web:example.com:users:bob",
  "key_packages": ["<base64url KeyPackage>", "<base64url KeyPackage>"],
  "last_resort": "<base64url KeyPackage>",
  "issued_at": 1790000002,
  "expires_at": 1790000032
}
```

The mailbox MUST verify that each KeyPackage's leaf credential names the uploading device and
satisfies M§6.2, and answers `accepted`. (2.0, spec-gap 200) A KeyPackage is about 22 KB, so about six
fit one message; a device uploads more by sending several messages. It keeps at most a bounded number per device
(RECOMMENDED 100) and exactly one `last_resort` per device (the newest replaces the older). A
`key-packages` message MUST carry at least one KeyPackage, and an upload from a device that is not a
registered device of the owner is refused `policy.blocked`.

*(2.0, spec-gap 260)* **How long a KeyPackage is kept.** A KeyPackage **ends** when its MLS lifetime or the delegation in
its leaf does, whichever is first; whoever adds a device refuses one that has ended (M§6.2). A mailbox MUST NOT serve a
KeyPackage that has ended, one-time or `last_resort`: it is deleted, and counts for nothing against the bound. The
one-time KeyPackages of a device are served in the order they came. When an upload takes them past the bound, the oldest
give way to the new ones: these carry the delegation the device holds now. An upload in which a KeyPackage has ended, or
fails the verification above, is refused `policy.blocked`, and nothing of it is kept.

**Fetch** — any identity's device asks for a target's KeyPackages:

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "key-package-fetch",
  "id": "01M3250XXRDZ2NRTN8X0861MHF",
  "from": "did:dsip:carolphone",
  "to": "did:web:mbx.bob.example",
  "target": "did:web:example.com:users:bob",
  "grant": "<compact grant envelope from Bob to Carol>",
  "issued_at": 1790000003,
  "expires_at": 1790000033
}
```

- Authorization is M§14.2. Unauthorized requests are refused `policy.first-contact-required`; a
  target the mailbox does not serve is refused `transport.unknown-recipient` (the §13.2 relay
  rule, deliberately the same as session traffic — M§15.5).
- The response is `key-packages` with `in_reply_to` set, `subject` = target, and **one** KeyPackage
  per currently delegated messaging device of the target, each removed from the directory as it is
  served (single use). A device with none left contributes its `last_resort`, which is not removed.
  (2.0, spec-gap 200) When the KeyPackages of the served devices do not fit one envelope (about six
  do), the mailbox answers with several `key-packages`, each with `in_reply_to` set and `remaining`,
  the number of responses still to come for this fetch, `0` on the last. A response that is the only
  one MAY leave `remaining` out.
  A device with neither is omitted; if no device can be served, the mailbox refuses
  `mailbox.no-key-packages`.
- A mailbox MUST rate-limit fetches per requesting identity per target (directory draining is a
  denial-of-service against first contact); a grant-bearing fetch MAY get a higher limit.

### M§5.6 `blob-put`

The only message type carried over HTTPS instead of `ws/2.0`. It authorizes one blob upload
(M§8.4) and is sent as `Authorization: DSIP <compact envelope>` on
`PUT {blob_endpoint}/{sha256}`, whose body is the ciphertext.

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "blob-put",
  "id": "01M3250ZW8M3FKBFNTBB326WY9",
  "from": "did:dsip:alicephone",
  "to": "did:web:mbx.alice.example",
  "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "size": 482220,
  "issued_at": 1790000005,
  "expires_at": 1790000065
}
```

The mailbox MUST verify the envelope (the device must be delegated by an identity it serves),
MUST verify that the body's SHA-256 and length match, and answers `201` with a signed `accepted`
envelope (`in_reply_to` = the `blob-put` id) as the JSON body. HTTPS uses TLS 1.3 with Web PKI
validation as in §13.2.

**Refusals** (spec-gap 48) carry a signed `error` envelope as the JSON body and are checked in this
order, so a server can refuse before reading a body it will not keep:

| status | reason | when |
|---|---|---|
| `401` | `policy.blocked` | no `Authorization: DSIP` envelope, or it fails the envelope pipeline, the device's `dsip.messaging` delegation (carried in its header, M§5.1), or the M§5.1 rules |
| `403` | `policy.blocked` | the envelope's `to` is not this mailbox |
| `403` | `transport.unknown-recipient` | the delegating identity is not one this mailbox serves |
| `400` | `policy.blocked` | the `{sha256}` in the URL differs from the envelope's |
| `413` | `mailbox.object-too-large` | the authorized `size` exceeds `max_blob_bytes` |
| `507` | `mailbox.quota-exceeded` | the authorized `size` would take the owner past `quota_bytes` (M§4.4), and the blob is not already stored (spec-gap 99) |
| `400` | `mailbox.blob-mismatch` | the body's length or SHA-256 differs from the envelope's |

A blob already stored under the same hash is answered `200` with `accepted` carrying
`duplicate: true` (uploads are idempotent, M§9.3). `GET {blob_endpoint}/{sha256}` answers `200` with
the stored ciphertext or `404`.

### M§5.7 `mailbox-config`

An owner device configures its own mailbox:

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "mailbox-config",
  "id": "01M32514RGC6EF1RE73ZBM8ZWB",
  "from": "did:dsip:bobphone",
  "to": "did:web:mbx.bob.example",
  "subject": "did:web:example.com:users:bob",
  "mode": "sync",
  "retention_s": 31536000,
  "admit": "grant",
  "groups": [
    { "group": "MDFNMzI1MFRSM1dROFpLNU4yRDlYSEc2QkE", "hub": "did:web:mbx.alice.example", "state": "joined" }
  ],
  "revoked_grants": ["01M3252NK00MMY0046JK6MBG79"],
  "issued_at": 1790000010,
  "expires_at": 1790000040
}
```

- Every field except the envelope fields and `subject` is optional; present fields replace the
  stored value (for `groups`, per group entry).
- `admit` ∈ {`grant`, `open`} (default `grant`): whether first contact requires a grant (M§14.2).
  `open` suits businesses and public services.
- `groups[].state` ∈ {`joined`, `left`}: confirms a pending registration (M§6.6) or ends one. (v0.13,
  spec-gap 122) `joined` with a `hub` for a group the mailbox holds no registration for registers it as joined:
  that is how a group's creator registers its own group, and how an identity that moved registers its groups at the
  new mailbox (M§4.1). A registration belongs to the identity, not to a device (spec-gap 53): a device removed from a group
  sends `left` only when no leaf of its identity remains in the group, so its siblings keep receiving.
- `introductions_sent` (spec-gap 81) lists the ids of introductions the owner has sent (at most 256 per message; the
  mailbox adds them to what it holds). A `grant` deposit whose `session` names one is the answer the owner asked for
  and is not rate-limited (M§14.1); the entry is consumed by it. A device sends this **before** depositing the
  introduction, so a quick answer finds it. The list is durable (M§6.6).
- `introductions` *(2.0, spec-gap 239)* lists introductions the owner has sent as `{id, to}`, `to` being the identity
  the introduction was sent to (at most 256 per message; durable, and added to what the mailbox holds, as above). A
  `grant` deposit whose `session` names one is the answer the owner asked for only when its signer acts for that
  identity (§19.4: the answer to an introduction is the introduced identity's); it then consumes the entry. From
  anyone else it is an unsolicited grant and the entry stays for the real answer. A device lists an introduction
  here; `introductions_sent`, which cannot say whose answer is expected, is kept for devices that do not yet, and
  an id listed in both is held to its `to`, and its answer consumes both entries.
- `grants_held` *(2.0, spec-gap 241)* lists grants the owner holds as `{id, from}`, `from` being the identity that
  issued the grant (at most 256 per message; durable, and added to what the mailbox holds, as above). A `grant`
  deposit that follows a listed grant (core §19.4: its `session` names that `id`) and whose signer acts for that
  `from` is what an existing contact sends (a renewal, a changed share or card, a re-grant for a rotated key), not
  a request: it is solicited (M§14.1), and its own `id` takes the listed entry's place, so the grant that follows
  it is solicited in turn without the device listing anything. From anyone else it is an unsolicited grant and
  the entry stays. The mailbox enters one grant itself: when a grant answers an entry of `introductions`, the grant's
  own `id` is entered with the answering identity as its `from`, so what a contact made by introduction sends next is
  solicited too. A grant that answers an entry of `introductions_sent` alone is not entered: that entry does not say whose
  answer was expected. A device lists every other grant it comes to hold (one that came over a relay or at another
  mailbox, and one that came through this mailbox unsolicited and that the device kept). *(2.0, spec-gap 240)* It SHOULD NOT list one that came unsolicited from an
  identity its user has not dealt with, by an introduction or a grant sent to it or a conversation accepted with it: the
  list is bounded, and grants from many strangers would put the owner's contacts out of it. It lists such a grant when
  the user does deal with that identity. It need not list one the
  mailbox has entered: an id listed again has one entry, with the `from` listed last, and an id whose entry a
  follower has replaced is entered anew. A device need not unlist one that has ended. A `grant` deposit that is solicited by
  neither rule (whatever its `session` names) and whose own `id` is entered with its signer's identity as `from` is one deposited again (its first
  `accepted` was lost): it is solicited too, changes no entry, and is stored as any other; a device that holds the
  grant already ignores the copy. The answer to an entry of `introductions_sent` alone, not being entered, is counted when
  deposited again. An id that has an introduction
  entry is an introduction's and is not looked for among the grants held. The mailbox does not judge whether a listed grant is still live: the device does, when the follower reaches it (core §19.4). A mailbox MAY bound the entries it holds for an identity at no fewer than 256, dropping the oldest.
- `dropped_contacts` *(2.0, spec-gap 241)* lists identities the owner no longer keeps as contacts (at most 256 per
  message). The mailbox removes every entry of `grants_held` whose `from`, and every entry of `introductions` whose
  `to`, is one of them (compared as strings), with the entry of `introductions_sent` for the same id if there is one, and only then
  adds what the same message lists. What such an identity deposits next is unsolicited, unless it names an id listed in
  `introductions_sent` alone, which says nothing of whom it is for and is not reached. It is by identity and not by grant because the entry moves on
  with each follower, and the owner may not have seen the latest. A device sends it when its user blocks an identity,
  and lists nothing of an identity its user has blocked. It is not a block list: the mailbox keeps no record of it, items
  already stored stay, and an identity listed again later is a contact again.
- `revoked_grants` lists grant ids the owner has revoked; the mailbox MUST refuse authorization by
  them from then on (§19.4 "revocation is local policy at the granting side" — this is its
  propagation to the mailbox).
- `release` (v0.16, spec-gap 130): `true` ends the identity's enrolment at this mailbox (M§4.1). The mailbox answers
  `accepted`, and T-Release later deletes everything it holds for the identity (M§4.1; 2.0, spec-gap 237); the other
  fields of the same message are not applied. A configured identity is refused `mailbox.not-enrolled`. `false` cancels
  a release that has not taken effect (answered `accepted`, its other fields applied as usual) and is otherwise the
  same as absent. A device that sees a release it did not ask for (M§4.3: the mailbox's `hello` to a device of an
  identity whose release is waiting carries `release_at`, the time it takes effect) SHOULD tell its user, and cancel when the user says so. It does not cancel by itself: an identity with two devices could then never be released.
- `admission` (1.0, spec-gap 185): an admission code (string, 1–256 characters, opaque), which enrols an identity the
  mailbox does not serve at a mailbox that admits by code (M§4.1). Sent only to a mailbox whose `hello` says
  `enrolment: "admission"` (M§4.3). Ignored, and nothing spent, for an identity already served; not applied with
  `release`.
- `revoked_delegations` (spec-gap 57) lists compact `delegation-revocation` records signed by the
  owner identity. The mailbox MUST verify each, keep it, refuse the revoked device from then on, drop
  it from the registered devices and discard its KeyPackages, and close its live binding.
- The mailbox answers `accepted`.

## M§6 Encryption: the MLS profile

### M§6.1 Ciphersuites

(2.0, spec-gap 203)

- `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44` MUST be implemented, and is the only
  suite: X-Wing (ML-KEM-768 with X25519) as the HPKE KEM, ChaCha20-Poly1305, SHA-384 and ML-DSA-44
  signatures, as draft-ietf-mls-pq-ciphersuites defines it. Its value is `0x0020`, the one that draft
  (-08) gives it. The draft is with the IESG and the value is not yet in the IANA registry: should
  IANA assign another before 2.0 is final, 2.0 takes that one. DSIP uses no private-use value for
  the suite, because a group's suite is fixed at creation and such a group could never move.
- RFC 9420's `0x0001` and `0x0003` are not 2.0 suites: their X25519 KEM leaves recorded group
  traffic open to a quantum adversary, which is what a messaging archive is most exposed to.
- Why this suite. Its KEM is the same hybrid the core seals with (§10.4), so confidentiality holds
  unless X25519 and ML-KEM-768 both fall. Its signatures are ML-DSA-44 alone: the MLS drafts define
  no composite signature, so inside a group the Ed25519 half of the core's composite (§10.2) is not
  there. The leaf key is named by the device's delegation, which the identity's composite key signs
  (§7.4, M§6.2), so what that costs is this: an attacker who breaks ML-DSA-44 itself could forge a
  member's messages within a group it is in. It could not join a group, impersonate a device to DSIP,
  or read anything.
- What it costs in bytes. Every MLS message carries a 2,420-byte ML-DSA-44 signature, so the smallest
  application message is about 2.5 KB where 1.0's was 150 bytes, receipts and typing notices
  included. The draft's `0x0011` has the same KEM with Ed25519 signatures: its messages stay small and
  its recorded traffic is as safe, but its groups would have to be created again once forging
  Ed25519 is practical. 2.0 pays the bytes now, so that messaging needs no second migration
  (spec-gap 203).

A group's suite is fixed at creation.

### M§6.2 Credentials: the DSIP authentication service

MLS delegates "who is this leaf?" to an application-defined authentication service. In DSIP that
service is the core delegation model (§7.4) plus DID resolution (§8.1):

- The leaf credential is a `basic` credential whose `identity` is the UTF-8 **device DID**.
- The LeafNode carries exactly one extension `dsip_delegation` (type `0xF0D1`, private use until
  registered; M§17) whose data is the compact DeviceDelegation envelope (§7.4) for that device: the
  ASCII bytes `protected.payload.signature`. Its protected header carries the key record of a
  `did:dsip` subject in `dsip_keys` (§7.2). Its `capabilities` MUST include `dsip.messaging`
  (spec-gap 39), so it carries `mls_key`, the device's MLS signature key (§7.4; 2.0, spec-gap 203).
  Leaf capabilities list both DSIP extension types and the basic credential, and every
  group's `RequiredCapabilities` requires them, so a client that cannot carry them cannot join.
- Authentication checks, in order: credential type `basic`; identity is a UTF-8 DID; exactly one
  `dsip_delegation`; the delegation is a valid compact envelope naming this device and signed by its
  subject; it carries `dsip.messaging`; it is live; its `mls_key` is the leaf's `signature_key`.
- The leaf `signature_key` is the device's **MLS signature key**: an ML-DSA-44 key the device makes
  for messaging and uses for nothing else (2.0, spec-gap 203). It is not the device's DSIP key: that
  key is the `ML-DSA-65-Ed25519` composite (§10.2), which no MLS suite signs with, and a component of
  a composite key MUST NOT be used on its own. The delegation's `mls_key` is what makes the leaf key
  the device's: the identity names it when it delegates the device (§7.4), so a leaf carries no
  binding of its own and no second signature. A device that takes a new MLS key needs a new
  delegation naming it, and sends both in one Update.
- **Validation.** Every member, and the hub, MUST validate a credential when it enters the group
  (Add, external commit, Update with a new LeafNode) and MUST treat content from a leaf whose
  delegation no longer verifies (expired, subject key rotated with reason `compromised` or `lost`,
  §7.5) as unauthenticated: not rendered, not archived.
- **Leaves a commit brings, and the leaf it comes from (2.0, spec-gap 222).** "Enters the group" covers every leaf a
  commit installs: the leaf of each Add, the new leaf of each Update, and the committer's own new leaf when the
  commit has an update path. The pinned rule (`check: "commit-leaves"`):
  - A new leaf that replaces a leaf MUST be of the same device and the same identity (`commit-leaf-replaced`): a
    leaf changes its keys and its delegation, never whose it is.
  - **The hub**, whose clock is the one that orders, MUST refuse (`policy.blocked`) a commit that brings a leaf whose
    credential does not validate, live delegation included (`commit-add-unauthenticated`,
    `commit-leaf-unauthenticated`), a commit sent from a leaf whose delegation its subject did not sign
    (`commit-sender-unauthenticated`), and a commit sent from a leaf whose delegation is no longer live
    (`commit-sender-lapsed`) — except one that does nothing but replace that leaf with a live one, which is the
    renewal below arriving late. No delegation of a revoked device (§7.4) is live, so a revoked device renews
    nothing.
  - **A member** MUST NOT merge a commit that brings a leaf whose delegation was not signed by its subject for that
    device and key, or that replaces a leaf with another's, or that is sent from such a leaf
    (`commit-sender-unauthenticated`; the hub refuses that one too, renewal or not). It does **not** refuse for a delegation that has run
    out: members process a commit at different times and share no clock, and a test that depends on one would
    have them disagree about a commit the hub ordered, which cannot be undone. Such a leaf is in the group and
    unauthenticated, as "Validation" says.
  - *(2.0, spec-gap 228)* **How a delegation stands** (`check: "leaf-delegation"`). "Signed by its subject" is
    judged against the keys the device holds for the subject: the key its document names now (§8.1), and any key
    the device itself verified as the subject's earlier and has kept — from a document it resolved then, or because
    the same leaf authenticated to it before. A delegation that binds the leaf (a valid compact envelope naming the
    device, carrying `dsip.messaging`, its `mls_key` the leaf's `signature_key`) is **valid** when it verifies
    under the current key and is neither expired nor revoked; **lapsed** when it verifies under the current key and
    is expired or revoked, or verifies under a key the subject has since retired (§7.5), whatever the rotation's
    reason: a rotation, like an expiry, happens at a time, and a member that processes a commit after it must not
    come to another answer than one that processed it before. It is **invalid** when it does not bind the leaf or
    verifies under no key the device holds for the subject. A device that never held the retired key cannot tell
    such a delegation from one the subject never signed: it does not merge the commit, and follows the group again
    by re-joining (M§6.8). A device therefore SHOULD keep the keys it verified for the identities of its groups
    for as long as it holds a group they are in.
  - A member's device proposes and commits the removal (M§7.3) of a leaf whose device has been revoked (§7.4), at
    once, and SHOULD of a leaf whose delegation expired 7 days ago or more (`check: "lapsed-leaf"`): a leaf that
    cannot authenticate still holds the group's keys. *(2.0, spec-gap 228)* Of a leaf whose delegation is under a key
    its subject retired, a device MUST propose the removal at once when the rotation's reason is `compromised` or
    `lost` (whoever holds that key can have made the delegation), and otherwise SHOULD as of an expired one, counted
    from the rotation: the `issued_at` of the `key-rotation` record (§7.5) when the device holds it, else the time
    the device first found the subject's document without that key. A leaf to which several of these apply is
    proposed for removal as soon as one of them says so.
- **The leaves of a Welcome (2.0, spec-gap 265).** A device that is handed a Welcome holds every leaf of its group to what
  M§6.8 asks of a GroupInfo's (`check: "welcome-leaves"`): one whose delegation is **invalid** refuses the Welcome
  (`welcome-unauthenticated-leaf`), and one that is **lapsed** does not. It is in the group and unauthenticated, as
  "Validation" says, and shown as such: a member whose delegation ran out does not keep others from being added.
- **A leaf whose document is not held (2.0, spec-gap 269).** The keys of an identity whose method has a document (a
  `did:web`) are in that document, and a device or a hub that does not hold it cannot say how the leaf stands: the
  delegation is **unresolved**, which is not invalid (`check: "leaf-delegation"`), also when it verifies under a key
  kept from before: that says whose it was, not whose it is. It MUST ask for the document by the identity's method
  (§8.1) before it judges the leaf. The rules, for a document that cannot be had now:
  - Whatever is wrong without it is refused at once: an unresolved leaf hides no invalid one beside it, and no other
    refusal (`check: "welcome-leaves"`, `"commit-leaves"`, `"external-join-from"`).
  - **A device** keeps the item that needs the document (a Welcome or a commit that brings such a leaf, a message or a
    commit sent from one, an external joiner's own leaf included) and every later `handshake` and `application` item
    of its group behind it, in order, with its state and across restarts. It processes nothing of them, and
    acknowledges them once they are stored. It asks again, with the backoff of a blob's retries (M§8.4), and processes
    them in order when it holds the document. It makes no external join from a GroupInfo with such a leaf until then
    (`external-join-from-unresolved-leaf`). What is kept so is no gap (M§6.5): its timer does not run for it.
  - **For how long.** It waits 86,400 s at most from the time the first of them was kept (RECOMMENDED;
    `check: "document-wait"`), and then judges without the document: a leaf that authenticated to it before, or whose
    delegation verifies under a key it kept (above), is **lapsed**, and any other **invalid**. It goes on asking, and
    does not wait for that identity again before it has held its document.
  - **The hub** orders nothing it has not judged and holds nothing back: it refuses the deposit with
    `mailbox.member-unresolved` and SHOULD say `retry_after`. It answers an external commit whose joiner's leaf is
    unresolved in the same way. The sender's device discards the commit and tells its user, who can try again.
- **Renewal.** A device MUST commit an Update carrying a renewed delegation before its current one
  expires. Delegation lifetimes (§7.4: 30 days at most) therefore also bound leaf-key age, which
  helps post-compromise security. A device that cannot sign its own is sent one by a sibling that can (M§12.3).
- The **identity** a leaf belongs to is the delegation's `subject`. All identity-level rules in this
  profile (membership, receipts, deduplication) use that value.

### M§6.3 GroupContext extension

Every group carries the required GroupContext extension `dsip_conversation` (private-use until
registered), UTF-8 JSON:

```json
{ "conversation": "01M3250V00JYBWAX8APKJPP0PK", "kind": "direct",
  "hub": { "did": "did:web:mbx.alice.example", "uri": "wss://mbx.alice.example/dsip" },
  "successor_of": null }
```

- `conversation` is a ULID that is stable for the life of the conversation, across successor groups
  (M§7.5). The MLS `group_id` is a separate, per-group value: the UTF-8 bytes of a fresh ULID
  generated at group creation. The `group` field of every message is its base64url encoding.
- `kind` ∈ {`personal`, `direct`, `group`} (registry `dsip-conversation-kind`; an unknown kind is
  handled as `group`).
- `hub` names the ordering authority. Because it is inside the GroupContext, every member agrees on
  it cryptographically; changing it takes a GroupContextExtensions commit (M§7.4).

### M§6.4 Wire forms

- Proposals and commits MUST be sent as **PublicMessage** so the hub can validate them (M§6.5). This
  exposes the roster (device DIDs) to the hub, which already needs it for fan-out (M§15).
- Application messages MUST be sent as **PrivateMessage**.
- *(2.0, spec-gap 223)* **A receiver holds an item to its class** (`check: "item-form"`). A hub MUST refuse
  (`policy.blocked`) a `handshake` deposit that is not a PublicMessage holding a proposal or a commit, and an
  `application` deposit that is not a PrivateMessage. A member's device MUST drop, without processing it, a
  `handshake` item that is anything else, and an `application` item that is not a PrivateMessage holding
  application content: a proposal or a commit inside a PrivateMessage passed the hub unseen, and the hub's epoch
  did not move with it. The MLS wire-format policy of a group is plaintext handshake messages only.
- Welcomes MUST NOT inline the `ratchet_tree` extension when that would exceed `MAX_MLS_BYTES`; the
  committer then uploads the serialized tree as a blob and names it in `ratchet_tree_blob`
  (`{uri, sha256, size}`, unencrypted: the tree is public group state). In 2.0 a leaf is about 18 KB,
  so the tree of a group of more than about six leaves is a blob. The same holds for a GroupInfo (a `group-info`
  deposit, or `group_info` on a commit). *(2.0, spec-gap 209)* The blob is the data of RFC 9420's `ratchet_tree`
  extension, `optional<Node> ratchet_tree<V>` (RFC 9420 §12.4.3.3), as it would have been inlined, uploaded to the
  committer's mailbox as any blob is (M§5.6) and not encrypted. A hub copies `ratchet_tree_blob` from a commit's
  deposit onto the `welcome` it forwards, and a mailbox hands it to the device with the item (M§5.4). Whoever uses
  the Welcome or the GroupInfo fetches the blob and MUST verify its `sha256` and `size` before giving the tree to
  MLS, which then checks it against the tree hash the GroupInfo signs; a fetch that finds nothing is tried again as
  for a content blob (M§8.4).

### M§6.5 Ordering: the hub (spec-gap 34)

MLS requires every member to apply the same commit for each epoch; two members committing in the
same epoch fork the group, and forks cannot be merged. DSIP resolves this with one ordering
authority per group, the **hub** named in `dsip_conversation`.

The hub MUST:

1. **Authenticate depositors.** Accept a `handshake` or `application` deposit only from a device
   whose identity currently has at least one leaf in the group, or (for a `handshake` external
   commit) from a joiner authorized by M§6.8; refuse others with `policy.blocked`. A hub orders
   `handshake` and `application` deposits and forwards `ephemeral` ones. It also accepts a
   `group-info` deposit from a member: that one is stored as the group's latest GroupInfo and
   forwarded to the members' mailboxes **without a `seq`**, since it is state, not conversation.
   Any other class is refused `mailbox.unsupported-class`.
   *(2.0, spec-gap 221)* The GroupInfo a hub keeps and hands on is one **of the group as the hub has it**. A hub
   MUST accept a `group-info` deposit only when the GroupInfo's `group_id` is the deposit's `group`
   (`mailbox.unknown-group` otherwise), its epoch is the hub's (`mailbox.stale-epoch`), its tree hash and its
   confirmed transcript hash are those of the hub's view, and its signer is a leaf of the group that authenticates
   (M§6.2) and belongs to the depositor (`policy.blocked`). A GroupInfo it cannot read is refused as one of another
   epoch. The first GroupInfo of a group (rule 6) and one that brings a group to a hub (`handover_seq`, M§7.4) have
   no view to be compared with: their `group_id` MUST still be the deposit's `group`. A committer SHOULD send the
   GroupInfo on its commit (`group_info`, M§5.2). A hub checks a carried GroupInfo with the commit, by the same
   tests against its view **as the commit leaves it**, and refuses the commit (`policy.blocked`) when one fails or
   cannot be read: it does not order the commit and drop the GroupInfo. A carried GroupInfo of a commit it orders
   is kept and handed on as a deposited one is, after the commit.
2. **Order commits.** Track the group's epoch and public tree from the commits it accepts. For the
   current epoch *e*, accept the **first** commit that validates (framing signature by a current
   member leaf, M§7.3 authorization, credentials per M§6.2); assign it the next `seq`; advance to
   *e + 1*. Refuse any later commit for *e* (which now arrives at epoch *e + 1*) with
   `mailbox.commit-conflict`, a commit that fails validation or M§7.3 with `policy.blocked`, and any
   handshake message for another epoch with `mailbox.stale-epoch`. A standalone proposal for the
   current epoch is sequenced and fanned out without advancing the epoch. *(2.0, spec-gap 224)* **The one
   standalone proposal is a leave**: a Remove of a leaf of the proposer's own identity (M§7.3). A hub MUST refuse
   any other standalone proposal (`policy.blocked`), and a member's device MUST drop one it is handed and keep
   nothing from it (`check: "standalone-proposal"`). Every other change — an Add, a removal of someone else, an
   Update, a change of the group's extensions — is made by a commit that carries its own proposals, so the member
   who makes a change is the one who commits it and is shown as its author (M§7.3), and a commit never gathers up
   what others left pending. A committer includes by reference only the leave proposals M§7.3 has it commit.
   *(2.0, spec-gap 261)* **What a commit carries is a closed list** (`check: "commit-form"`): Add, Remove, Update,
   GroupContextExtensions, and in an external commit ExternalInit. A hub MUST refuse (`policy.blocked`) a commit with
   a proposal of any other type, by value or by reference (`commit-proposal-type`): a pre-shared key that only some
   members hold, say, makes a commit the hub can order and the others cannot process. A GroupContextExtensions
   proposal changes the data of `dsip_conversation`, as M§7.4 allows, and no other extension: a hub MUST refuse one that
   adds, removes or alters another (`commit-context-extension`). A member does not refuse an ordered commit for
   this; what it does with one it cannot process is below.
   *(2.0, spec-gap 221)* **A hub's view
   changes only by a commit it orders**: a commit it refuses, for any reason, leaves its epoch, its tree and its
   pending proposals as they were, and the next commit for that epoch is judged against them.
3. **Bound staleness.** Accept application messages for epoch *e* or *e − 1*; refuse older ones with
   `mailbox.stale-epoch`. Discard pending standalone proposals when the epoch advances.
   *(2.0, spec-gap 223)* **Whose a message of the epoch before is.** A leaf index can name one device in epoch
   *e − 1* and another in *e*. The sender of an application message is the leaf at its sender index **in the tree
   of the message's own epoch**, so a device keeps the leaves of *e − 1* for as long as it takes its messages, and
   one that does not hold them drops such a message instead of reading the index in the tree it has. A message of
   *e − 1* counts only while its sender's device still has a leaf: one from a device the commit removed is dropped
   (`check: "epoch-sender"`). Rule 1's test is of the **device**: a hub takes a deposit of any class only from a device
   that has a leaf now (an external joiner apart, M§6.8), and an application message of *e − 1* only from one
   that also had a leaf then (`policy.blocked` otherwise). So a removed device deposits nothing more, though its
   identity is still a member, and a device deposits nothing of an epoch before it joined.
4. **Sequence.** Assign every accepted `handshake` and `application` item a `seq`: a per-group
   integer starting at 1, incremented by one per item. Answer the depositor with `accepted` carrying
   `seq`.
5. **Fan out in order.** Deposit each item, with its `seq`, to the primary mailbox of every member
   identity (including the sender's own identity, which is how a user's other devices see sent
   messages), and for a commit that removes identities, to those identities too. Deliver to each
   mailbox in `seq` order, retrying an unacknowledged deposit before sending later ones.
   *(2.0, spec-gap 227)* One refusal is not retried: a member's mailbox that answers `mailbox.object-too-large`
   would answer every retry so, and the hub MUST drop that item for that member and go on to the next. *(2.0, spec-gap 258)*
   So it MUST an item whose deposit to that mailbox does not fit the binding's envelope (§13.2), or whose members break the
   limits of M§5.1 (one taken before they applied): it cannot be sent, or not be taken, at any retry. The
   member's devices find the missing `seq` as a gap (M§6.6) and recover as from any other. A commit
   that adds identities also sends a `welcome` to each added identity; a commit that is an external
   join sends none, since the joiner joined by its own commit. (spec-gap 50) "Added identity" means
   every identity that gains a device the group did not have, including a member identity adding its
   own new device (M§6.7, M§12.3): that device is not in the group yet and learns of it only by the
   `welcome`. *(2.0, spec-gap 267)* So does every identity the commit adds a device of that the group had before: a
   commit that removes a device's leaf and adds the device again gives it a new leaf, whose secrets only the `welcome`
   carries. A hub goes by the Adds of the commit, never by which devices are new to its roster. (v0.12, spec-gap 116) The member's mailbox is resolved per M§4.2 at each delivery
   attempt — its document, else its newest verified hint (§8.1, §8.3) — never taken from where the
   member once bound; a hub whose own mailbox the resolution names delivers in-process. *(2.0, spec-gap 230)* A hub
   MAY reuse a resolution for a short time (60 s at most is RECOMMENDED) for items with a `seq`, which the gap rule
   recovers when one goes to a mailbox the member has left. A `welcome` and a `group-info` have no `seq` and nothing
   recovers them: each is delivered on a resolution made for that attempt (hints are looked up again; a document is
   as fresh as §8.1's caching allows). An `ephemeral` item, lost by design when it does not arrive, may go on a
   reused one.
6. **Keep only what ordering needs.** The hub retains the epoch, the public tree, the latest
   GroupInfo, and its retry queue. It is not a history store. A group's creator publishes the first
   GroupInfo before its first commit: that is what bootstraps the hub's public view, and every
   committer republishes it afterwards so the hub and the members' mailboxes hold a current one for
   external joins (M§6.8).

**The order of a hub's refusals** (spec-gap 81). Rules 1–3 are what a hub checks, not the order it checks in; when
several apply to one deposit every hub MUST give the same answer, so the order is fixed:

1. a group this hub has handed over (M§7.4) — `mailbox.unknown-group`, whatever the deposit;
2. a class a hub does not take — `mailbox.unsupported-class`;
3. an `ephemeral` past its `expires_at` — dropped, with no answer;
4. a `handshake` or `application` whose bytes this hub has already sequenced — `accepted` with that `seq` and
   `duplicate` (M§9.3), **before** membership and epoch: a member removed since, or a retry arriving an epoch late,
   still learns that its item was ordered. The answer tells a non-member holding those bytes nothing but a `seq`;
5. the depositor: membership, or for an external commit the M§6.8 authorization — `policy.blocked`;
6. the epoch — `mailbox.commit-conflict` for a commit one epoch late, otherwise `mailbox.stale-epoch`;
7. the commit's validity and M§7.3 — `policy.blocked`.

**Welcomes are queued too** (spec-gap 66). A `welcome` is fanned out to the added identity's mailbox with the same
retry as a sequenced item, in that identity's own queue (a member adding its own device needs both the commit, for
its other devices, and the welcome, for the new one — same `seq`, two deposits). Until the mailbox of an identity the
commit *brought in* acknowledges the welcome, the hub sends it nothing else for the group: it has no registration yet and
would refuse the items (M§6.6); a member adding its own device is registered already, and its queue is not held
(spec-gap 87).
A welcome's `seq` is its commit's (M§5.2; spec-gap 83), not a place of its own: a mailbox never sequences a welcome
by it or echoes it in the acknowledgement, so a hub matches a welcome's acknowledgement by the deposit it answers. A member
mailbox answers a welcome whose MLS bytes it already holds — among the welcomes it still holds for that group; one
dropped with an expired pending registration is held no more (spec-gap 94) — `accepted` with `duplicate` and that welcome's cursor
(M§9.3's rule, applied to welcomes): a redelivery is the same Welcome, while a second welcome for a group the owner
is already in is a new invitation for another of its devices (M§6.7) and is stored.

**Restarts** (spec-gap 59). What rules 2–6 depend on is state, not memory: a hub MUST keep its epoch,
public tree, next `seq`, the digests it answers idempotent re-deposits from (M§9.3) and its fan-out queues
across a restart, and on restart re-sends the head of every unacknowledged queue — welcomes included — before anything
later.
A hub that lost this state would re-number items or accept a second commit for an epoch, forking the
group. Retrying an unacknowledged deposit (rule 5) means a member mailbox can receive an item it already
stored whenever the acknowledgement was lost; M§6.6 makes that harmless.

**How long a queue is kept** (v0.13, spec-gap 119). A hub keeps what it has queued for a member identity, sequenced
items and welcome alike, for at most `mls_retention_s` (M§4.4, RECOMMENDED 2,592,000 s; the hub's operator sets it)
without an acknowledgement from that identity's mailbox. The clock is per member identity: it starts when something
is queued for an identity that had nothing queued, restarts at every acknowledgement of the head of one of its queues,
and stops when nothing is left queued, so a slow mailbox that keeps acknowledging is never dropped. When the clock
reaches the bound, the hub drops everything queued for the identity, welcome included, and lifts the hold on its
queue (spec-gap 66). The identity stays in the roster, since only a member's commit changes membership (M§15.3), and
items sequenced later are queued for it afresh under the same bound. The clocks are hub state, kept across a restart
(spec-gap 59).
A member whose items were dropped re-joins by external commit (M§6.8), as a device offline past the same bound at its
own mailbox does (M§4.4). An identity whose welcome was dropped never joined: it holds no GroupInfo to re-join from,
and a member adds it again (M§6.7).

A committing member MUST NOT apply its own commit until it holds the hub's `accepted`. On
`mailbox.commit-conflict` it syncs, processes the winning commit, and re-proposes if still needed.
(spec-gap 58) Precisely: on `mailbox.commit-conflict` or `mailbox.stale-epoch` the member discards its
pending commit, syncs until the group has moved past the epoch it committed from, and re-proposes the
operation against the new epoch only if it is still needed (an identity another commit already added is
not added again); it makes at most **three** proposals for one operation, then surfaces the failure. An
unregistered `mailbox.*` condition takes the core category fallback (§15.3): re-sync, retry once, then
surface. Any other refusal — `policy.blocked`, a registered condition not about ordering such as
`mailbox.quota-exceeded`, an unknown category — is discarded and surfaced without retry.

**A device's own items** (spec-gap 47). Rule 5 fans every item back to its sender's identity, and MLS
does not let a device decrypt its own messages. The sending device MUST treat the `seq` in the hub's
`accepted` as processed (M§8.5), so the copy is a duplicate when it arrives. A copy can arrive before
the `accepted` (they travel different connections when the deposit was forwarded); a device
recognises it by its MLS bytes and MUST NOT process it.

A device that sees a `seq` gap for a group MUST NOT process a **handshake** item beyond the gap, or
any item after a held one, until the gap fills. Application items beyond a gap with no held
handshake before them are processed (within an epoch they remain decryptable). If the gap does not
fill within `gap_timeout` (RECOMMENDED 300 s) of the first item being held, the device re-joins by
external commit (M§6.8) and treats every seq up to the highest it has seen as passed; a missing item
arriving later is a duplicate.

(spec-gap 69) Precisely:

- **The device acts on this itself**, on a timer; nothing tells it to. `gap_timeout` is the device's own
  (300 s is a RECOMMENDED value, not a protocol constant): a device that holds for less re-joins sooner.
- **A held item is kept durably** and MAY be acknowledged (`ack_through`, M§5.4): the device has taken
  responsibility for it, though it has not processed it. It is processed when the gap fills, or dropped
  when the device re-joins — by then it is for an epoch the device can no longer reach.
- **A device's own items count as processed** for this (their `seq` comes from the hub's `accepted`,
  spec-gap 47), or a device would see its own deposits as a gap and re-join for nothing.
- **After re-joining**, every `seq` up to the highest the device has seen is passed, so what the mailbox
  lost, and what the device held, never come back as gaps.
- **A device counts gaps from where it starts**, not from `seq` 1. (spec-gap 83) Where it starts is the `seq` its
  `welcome` carries — the commit that added it: everything at or below it is history the device cannot read (M§12.3
  step 5), a duplicate if it ever arrives, never a gap; everything above it is the device's to process, in whatever order
  a mailbox delivers it (after a handover wait, M§7.4, that order is not `seq` order). A welcome with no `seq` leaves the
  older rule: the first sequenced item the device processes is its position. A device that had processed items takes the
  position it committed; one that joined by external commit takes the `seq` of its own `accepted`. The dedupe state
  (M§8.5) and the gap rule share this one position.

**A commit a device cannot process** (2.0, spec-gap 261). A commit that is next in `seq`, for the epoch the device is at,
and that MLS fails to process (the path secrets do not decrypt, say, which no hub can see) has moved the group on
without the device: nothing that follows is for an epoch it has, and there is no gap to wait for. The device MUST treat
it as a gap that did not fill: it re-joins by external commit (M§6.8), at once, from a GroupInfo of a later epoch than its
own, or when it is handed one, and every `seq` up to the highest it has seen is passed. This is not for a commit the
device refuses under a rule of this profile (M§6.2, M§7.1, M§7.2, M§7.3): it does not follow the group past that one.

**What the hub cannot do** (MLS guarantees, not policy): read content, forge content, add or remove
members, or change the hub without a member's signed commit. **What it can do:** withhold or delay
fan-out, see the roster and traffic timing, and refuse service (M§15.3).

### M§6.6 Group registration at member mailboxes

A mailbox accepts hub fan-out only for groups registered for its owner:

- Accepting a valid `welcome` deposit (authorized per M§14.2) registers `(group, hub)` as
  **pending**. A pending group admits hub deposits up to a bounded size (RECOMMENDED 1 MiB, 500
  items); beyond it the mailbox refuses `mailbox.quota-exceeded`. A hub deposit is admitted only
  from the hub registered for the group.
- An owner device confirms with `mailbox-config` `groups[].state: joined`, or ends it with `left`.
  An unconfirmed pending group is dropped, with its items, after `pending_group_ttl`
  (RECOMMENDED 604,800 s) — the hub deposits it admitted; an archive record (M§12.2) that references the
  group is the owner's history, stored whatever the group's registration, and stays (spec-gap 91).
- A hub deposit for an unregistered group is refused `mailbox.unknown-group`. The hub MAY retry that
  member later; it MUST NOT stall other members' fan-out because of it.
- (spec-gap 59) **Redelivery.** A hub deposit whose `seq` is at or below the highest the mailbox has stored
  for that group is a redelivery (the hub delivers in `seq` order and retries unacknowledged items): the
  mailbox answers `accepted` with `duplicate: true` — and the item's original `cursor` while it still holds
  the item, found by group and `seq` whatever registration stored it, and never an archive record's (M§12.2;
  spec-gap 92) — and neither stores nor pushes it again.
- (spec-gap 59) **Restarts.** Everything a mailbox answers from is durable: items, the cursor counter,
  each device's `ack_through`, group registrations with their pending age and item count, KeyPackages,
  revoked grants, the archive index (M§12.2), the first-contact rate window (§19.4) and the ids tracked for
  replay (§12.9). Live bindings are not: after a restart a device receives nothing pushed until it syncs
  with `live` again, and that sync returns what arrived meanwhile.

### M§6.7 KeyPackages and adding devices

- Each messaging device keeps KeyPackages uploaded (M§5.5), each with the MLS lifetime extension set
  no later than its delegation's `expires_at`.
- *(2.0, spec-gap 277)* **The `last_resort` is used more than once.** A mailbox serves it to everyone while the device has no
  other, and does not remove it (M§5.5), so several groups may add the device by the same one. The device MUST keep its
  private keys when it joins a group by it, and MUST be able to join each further group it is added to by it. It keeps
  them until `mls_retention_s` (M§4.4) after the KeyPackage has ended or the mailbox has accepted the one that replaces
  it, whichever is first: a `welcome` made with it may wait that long. It SHOULD delete them then. The KeyPackage SHOULD
  carry the MLS `last_resort` extension (0x000A, empty), which its leaf then lists among its capabilities; whoever adds the
  device, and its mailbox, MUST NOT refuse it for having the extension or for lacking it. A device SHOULD upload fresh
  KeyPackages when it has joined a group by one, and not only when it binds.
- **A new device of an existing member identity** is added by any existing device of the **same**
  identity (Add + Welcome), first to the personal group, then to that identity's conversation
  groups. A device MAY defer adding itself to rarely used conversations until they are next active.

### M§6.8 External joins

A device MAY join by external commit, using the latest `group-info` item from its own mailbox, when:

- its identity already has a leaf in the group (a device returning after `mls_retention_s`, or a new
  device with no surviving sibling online), and the external commit Removes that identity's stale
  leaves it replaces; or
- the group is the identity's own personal group.

The hub MUST refuse any other external commit (`policy.blocked`). Every member MUST verify the same
condition and MUST render the join ("Bob's new tablet joined") like any roster change (M§7.3).

(v0.13, spec-gap 120) Whether a new device waits for a sibling to add it (M§12.3) or joins by external commit is the
device's decision: it cannot see whether a sibling is online, and this profile sets no timer, as for an unreachable
hub (M§7.5). Nothing on the wire depends on it. A device that joins while a sibling also adds it produces two valid
commits; the later one loses its conflict and is not re-proposed, since it is no longer needed (M§6.5, spec-gap 58).

**The GroupInfo a device joins from (2.0, spec-gap 220).** A `group-info` item is something a mailbox handed the
device, and nothing about it is believed for that. Before it builds an external commit the device checks the
GroupInfo against what it already knows of the group, its **reference**: the state it holds or held for the
group, or the `group-record` (below) one of its identity's devices wrote to the personal group, whichever is at the
higher epoch (its own state on a tie). The pinned rule (`check: "external-join-from"`):

- With no reference, a device joins only its identity's personal group. For any other group it waits to be added
  (M§12.3) (`external-join-from-unknown-group`).
- The GroupInfo's `group_id` is the reference's (`-other-group`); its `dsip_conversation` names the same
  `conversation` and `kind` (`-other-conversation`) and the same hub DID (`-other-hub`); its epoch is not lower
  (`-older-epoch`).
- Every leaf's delegation was signed by its subject and names its device and its MLS key (M§6.2). A leaf whose
  delegation is no longer live is still that subject's (spec-gap 139) and does not stop the join; any other
  failure refuses the whole join (`-unauthenticated-leaf`): a leaf the device cannot name is never passed over.
- In a personal group every leaf is the device's own identity (`-not-personal`).
- The GroupInfo's signer is a leaf of an identity in the reference's roster; with no reference, of the device's
  own identity (`-unknown-signer`).
- The identities the GroupInfo's leaves add to the reference's roster, and those it lacks, are roster changes the
  device renders when it joins, as it would have had it seen their commits (M§7.3).

A refusal is surfaced to the user and nothing is joined. A device that holds state for the group **keeps it until
the join is complete**: the join is complete when the hub the *reference* names answers `accepted` for the external
commit, and an `accepted` from anywhere else completes nothing. A device keeps the latest `group-info` item per
group; it does not act on one until it joins. A device shows every leaf of a group it is in, and a leaf that does
not authenticate is shown as such, never left out.

**The `group-record`** (2.0, spec-gap 220) is a content object of the personal group (M§8.1):
`{"object": "group-record", "group", "conversation", "kind", "hub", "epoch", "roster", "at"}`, with `hub` the hub's
DID and `roster` the group's identities. A device sends one for each group other than the personal group when it
creates or joins it, when a commit changes its roster or its hub, and, for every group it is in, in the first
epoch after it adds a device to the personal group or sees one join it (as it re-sends the archive keys, M§12.3).
*(2.0, spec-gap 264)* It does the same in the first epoch after a commit removed a device from the personal group.
A record is archived (M§12.2), as state and not as a timeline entry. Its `conversation` names the conversation it
describes, not the personal group's own. The newest record of a group is the one at the highest epoch.
*(2.0, spec-gap 264)* **A record counts for as long as the device that sent it has a leaf in the personal group**
(`check: "group-records"`): the newest is chosen among those (the first received, of two at one epoch), and a device that is gone, lost or stolen perhaps, no longer
says what a group is. A device therefore keeps with each record the device that sent it, by its MLS sender leaf, and
keeps the newest of each sending device.

(spec-gap 62) Precisely, the condition the hub and every member check:

- The **joiner** is the identity and device of the external commit's own leaf, the one its update path
  installs; an external commit brings no Add proposals, so the joiner is not found among them.
- The joiner's identity has a leaf in the group before the commit, or the group is that identity's
  personal group.
- The commit adds exactly the joiner's device, and removes only leaves of the joiner's identity. MLS
  allows an external commit one Remove: the resync of a leaf with the joiner's own signature key (a device
  that lost its group state rejoining with the same device key). A removed leaf that no longer
  authenticates but whose credential names the joiner's device counts as the joiner's.
- A member applies a refused external commit only by dropping it: it is not merged, and the device
  surfaces the refusal (the hub, bound by the same check, should never have ordered it).
- "The latest `group-info` item" is the one the device's own mailbox last delivered for the group. A
  device keeps it even for groups it is not in, since that is what it joins from. A hub hosting a personal
  group — at its owner's mailbox (M§7.1) — takes that mailbox's owner as the group's owner.
- If the hub answers `mailbox.commit-conflict` or `mailbox.stale-epoch`, the GroupInfo was not the latest:
  the device discards the joined state, syncs, and builds a new external commit from the newer GroupInfo
  (M§6.5, spec-gap 58). An external joiner receives no archive key; history comes later, when a sibling
  re-sends it (M§12.3).

### M§6.9 HPKE: sealed introductions

This profile uses HPKE outside MLS for sealing the free-text part of a first-contact
`introduction` to the recipient (M§14.1). Suite: the core's one sealing suite,
`hpke-base-xwing-sha256-aes256gcm` (§10.4; 2.0, spec-gap 199): X-Wing / HKDF-SHA256 / AES-256-GCM,
mode `base`. Its KEM is the X-Wing of the MLS suite (M§6.1). The recipient key is the recipient
identity's X-Wing key agreement key (§7.3): its DID document's `keyAgreement` method; else its
current key agreement delegation (spec-gap 179), one that has expired included (spec-gap 236); else, for a `did:dsip`, the `#ka` key of its key
record. (spec-gap 55) The identity's messaging devices must hold the private half to open sealed
introductions; how they receive it is deployment-defined, like the controller key itself. In 2.0 no
key agreement key is derived from a signing key, so holding it never amounts to holding the identity
key.

### M§6.10 Non-repudiation (stated)

DSIP envelopes are signed, and MLS leaf signatures authenticate every message. A recipient can
prove to a third party that a given device of a given identity sent a given message. This profile
does **not** offer Signal-style deniability, and clients MUST NOT describe messages as deniable.
This is consistent with DSIP's identity-first design (§5.2); a deniable-messaging extension would
need a different authentication construction and is not reserved.

## M§7 Conversations and groups

### M§7.1 The personal group

Each identity's first messaging device creates its personal group (`kind: personal`), hubbed at
the identity's primary mailbox, and generates the first archive key (M§12). Every later device of
the identity joins it before any other group.

*(2.0, spec-gap 225)* **What makes a group the personal group** is its leaves, not what it says of itself: `kind` is
a member of `dsip_conversation` that any group's creator sets. An identity's personal group is a group of
`kind: personal` **every leaf of which is that identity's** (the `subject` of its delegation, M§6.2). The pinned rule
(`check: "personal-group"`):

- A device MUST refuse a Welcome, and MUST NOT join from a GroupInfo, of a group of `kind: personal` that has a leaf
  of any other identity (`personal-foreign-leaf`), and MUST NOT merge a commit that would add one to its personal
  group. The hub of a personal group MUST refuse such a commit (`policy.blocked`).
- A device that holds its personal group takes no other: a Welcome or GroupInfo of another group of
  `kind: personal` is refused (`personal-second-group`), unless it is the held group's successor (M§7.5), which
  passes the same test.
- Everything in a personal group is the identity's own to send: a device MUST refuse an object in it whose MLS
  sender leaf is not its own identity's (`personal-foreign-sender`). The objects that travel only there (M§8.1)
  are therefore accepted only from the identity itself.

### M§7.2 Direct conversations

A direct conversation is created by the first identity to send: it fetches the peer's KeyPackages
(M§5.5), creates a group with `kind: direct` whose hub is its **own** primary mailbox, adds its own
other devices and the peer's devices in one commit, and deposits the commit with `welcome`,
`origin` (M§14.2), `group_info`, and `grants`.

**What one commit can add** (2.0, spec-gap 212). A commit carries the KeyPackage of every device it adds, about
22 KB each, and its deposit carries their grants and the Welcome besides: a commit's `mls` is bounded by
`MAX_MLS_BYTES` and its deposit by the deposit budget (M§5.1, spec-gap 227). "One commit" above therefore means as many
as it takes. A committer adds what fits and commits again for the rest:

- It adds identities whole, in the order it was given them, each commit taking as many as fit; the first commit
  creates the conversation and the later ones are ordinary adds (M§7.3), each with its own `welcome`, `origin` and
  `grants`.
- When one identity's devices do not fit a commit together, it adds the first that do, in the order of
  `check: "add-devices"`. The others are devices the group lacks, as any device enrolled later is: a device of
  their own identity adds them, or they join by external commit (M§6.8). A member of another identity cannot add
  them afterwards (M§7.3, `roster-adds-other-devices`).
- The committer's own other devices that did not fit it adds itself, in further commits.

Nothing on the wire says a group is still being filled: a member sees the adds as they come.

**Two identities, and no third** (2.0, spec-gap 263). A client names a direct conversation by the other identity in it, so
what a third one reads there is read unseen. The leaves of a group of `kind: direct` belong to at most two identities.
The pinned rule (`check: "direct-group"`), `direct-third-identity`:

- The hub MUST refuse (`policy.blocked`), and a member MUST NOT merge, a commit that leaves the group with leaves of more
  than two identities, whoever is added and whoever is removed in it. One that had more to begin with gets no commit but
  one that brings it to two or fewer.
- A device MUST refuse a Welcome to such a group, and MUST NOT join from its GroupInfo.
- A conversation of more is a group conversation (M§7.3), created as one.

**Duplicate direct conversations** (spec-gap 42). If both identities create a direct conversation
concurrently, two exist for one identity pair. Each client MUST converge on the one with the
**lower `conversation` ULID**: it renders both histories as one thread, sends new content only to
the winner, and leaves the loser once its own pending content is re-sent. As in §20.6, the ULID
timestamp is sender-chosen, so a party can backdate to win. The only asymmetry is which identity's
mailbox hosts the hub (metadata visibility, M§15.1). Receivers MUST apply the §20.6 ULID/`issued_at`
consistency check to the creating deposit; a conversation that fails it cannot win. Any future feature
that attaches privilege to hosting MUST re-evaluate this rule (the §20.6 tripwire).

### M§7.3 Group conversations and membership

A group conversation (`kind: group`) is created like a direct one, with any number of identities.
In 1.0:

- Any member identity MAY add another identity, subject to M§14.2 authorization (the adder holds
  a `dsip.message` grant from the added identity, or that identity's mailbox admits `open`).
- Any member identity MAY remove another identity, and any identity MAY leave (below: MLS forbids a
  commit that removes its own committer, so a leaver proposes and another member commits).
- Adding or removing **devices** of an identity is reserved to that identity's own devices, except
  that any member MAY remove a leaf whose delegation no longer verifies (M§6.2).
- Every roster change MUST be rendered to members, attributed to the committing identity.
- Administrative roles (who may add or remove whom) are reserved (`group-admin/1.0`, M§19).

**Leaving** (v0.14, spec-gap 125). A device leaves on behalf of its identity:

1. It deposits, as `handshake` items, one MLS Remove proposal (a PublicMessage, M§6.4) for each leaf of its
   identity, its own included. MLS lets a member propose its own removal but not commit it (RFC 9420 §12.4).
2. It stops sending to the group and shows the conversation as left, but keeps processing the group until a
   commit removes its identity: at each new epoch that still holds its leaves, it proposes again, since a proposal
   lapses with its epoch. When the commit removing it arrives, it ends its registration with `left` (M§5.7), as any
   removed member does; ending it earlier would cut it off from the epochs it must propose in.
3. Every other member's device that holds the proposals decides by the pinned rule (`check: "leave-proposals"`):
   - a batch with any other kind of proposal is not a leave (`not-a-leave`), and one whose removals are not leaves of
     the proposer's own identity is ignored (`not-own-leaves`);
   - while proposals for only some of that identity's leaves have arrived, it waits for the rest (`wait`);
   - a device of the leaving identity itself treats the conversation as left (`left`), sending nothing more;
   - any other device commits the proposals. Several may commit at once; the hub orders the first, refuses the rest
     as a conflict (M§6.5 rule 2), and a refused committer drops its commit once the leaver is gone.

The hub sequences a standalone proposal without changing the epoch, and orders the commit as a removal of a whole
identity (both already above). A leaver whose conversation has no other member present stays in the group until one
commits; the hub's `mls_retention_s` bound applies to it as to any member (M§6.5).

The hub enforces the device-ownership rule and the credential rule on the public commit. Members
MUST enforce all of M§7.3 themselves: the hub check is defense in depth, not the authority.
(v0.15, spec-gap 126) A member checks each commit before merging it, by the same rule the hub applies
(`check: "roster-change"`): no add of a device of a member identity other than the committer's, and for each other
identity, the commit removes all of its leaves or only leaves whose delegation no longer verifies (M§6.2). The
committer's own identity is unconstrained. A commit that fails is not merged and is surfaced, as an external join
failing M§6.8; a member that refuses an ordered commit cannot follow the group past that epoch, and its recovery is a
successor group (M§7.5).

There is no protocol limit on group size. A hub MAY cap leaves and advertise it; it refuses excess
adds with `policy.blocked` and a `detail`.

### M§7.4 Changing the hub

While the hub is alive, any member MAY move the group to another hub by a GroupContextExtensions
commit that changes `dsip_conversation.hub`. The old hub orders and fans out that commit, then
refuses further deposits for the group with `mailbox.unknown-group`. Members then deposit to the new
hub, which initializes its state from the latest `group-info`.

(spec-gap 60) Precisely:

- **What may change.** The commit changes `dsip_conversation.hub` and nothing else: `conversation`,
  `kind` and `successor_of` are fixed for a group's life. A hub validating a commit that changes any of
  them treats it as invalid. The same `did` at a new `uri` is not a move; members use the new `uri`.
- **The old hub** orders the commit like any other, keeps delivering what it ordered through it (its
  queues drain as mailboxes acknowledge), and refuses every later deposit for the group with
  `mailbox.unknown-group`.
- **A group may come back to a hub it left** (v0.15, spec-gap 128). The committer's `group-info` with
  `handover_seq`, whose GroupInfo names that hub and whose depositor is in the GroupInfo's roster, returns it: the hub
  takes the GroupInfo's epoch and roster, keeps the queues it still holds for the group (they drain as before), and
  numbers on from `handover_seq + 1`. A `handover_seq` below a `seq` the hub has already given is refused
  `policy.blocked` (`(group, seq)` is unique, M§12.2), as is a depositor outside the roster. Every other deposit for
  the group, a `group-info` without `handover_seq` included, is still `mailbox.unknown-group`.
- **The new hub continues the numbering.** The committer's `group-info` deposit to the new hub carries
  `handover_seq`, the `seq` the old hub gave the moving commit; the new hub's first item is
  `handover_seq + 1`. `(group, seq)` therefore stays unique for the group, as archive records require
  (M§12.2). A hub hosts a group only if its `dsip_conversation.hub.did` names that hub.
- **Member mailboxes follow their owner's devices.** A device that processes the moving commit (or the
  committer, on `accepted`) sends its mailbox `mailbox-config` with the group, the new `hub`, its
  `hub_uri` and `handover_seq`. From then on the mailbox admits fan-out from, and forwards to, the new
  hub; it still admits the old hub's deposits with `seq` up to `handover_seq` (a redelivery is a
  duplicate, M§6.6). Until the old hub's items through `handover_seq` are stored it refuses **every deposit**
  from the new hub (spec-gap 81) — a `group-info` and a `welcome` as much as a sequenced item: a GroupInfo from a
  hub the mailbox cannot yet place would replace the stored one — with `mailbox.unknown-group` (the hub retries,
  M§6.6), so items stay in `seq` order. That "retry" is answered before the numbering is judged: only once the wait
  is over is a deposit from the new hub with `seq` ≤ `handover_seq` refused `policy.blocked`.
- **An old hub that never finishes** (spec-gap 71). The old hub may die after ordering the move and before
  every mailbox has its last items — the committer's own mailbox is the usual victim, since the committer
  names the new hub on `accepted` without waiting for the fan-out. A mailbox therefore holds the new hub
  off for at most `handover_wait` from the `mailbox-config` that named it (the mailbox's own choice; 300 s
  is RECOMMENDED; the wait is durable across a restart). When it expires with items still missing (judged by the highest `seq` stored: the hub delivers in order,
  M§6.5 rule 5, so a stored `seq` says every lower one came before it — spec-gap 95), the
  mailbox admits the new hub (announcing the expiry once, at the new hub's first deposit after it, whether that
  deposit is admitted or refused — spec-gap 88) and leaves the missing `seq`s to its owner's devices, which treat them as a
  gap (M§6.5: hold, then re-join; the committer has the moving commit already, so it has a gap only if other
  items were lost with it). What the
  old hub still delivers after that, at or below `handover_seq`, is stored rather than taken for a
  redelivery, so a slow old hub fills the gap; above `handover_seq` it stays refused. The numbering rule
  is unchanged: the new hub's items are still refused `policy.blocked` at or below `handover_seq`.
- **A member that reaches the new hub first** (v0.15, spec-gap 129). Nothing orders the committer's `group-info`
  before the other members' deposits, so a member that processed the move can reach the new hub before it hosts the
  group. Until the new hub accepts one of its deposits, a member treats that hub's `mailbox.unknown-group` as "not set
  up yet": it re-sends the same deposit (the same bytes, M§9.3) with the §13.2 backoff (1 s, doubling, 60 s ceiling),
  for at most `arrival_wait` from processing the move (or, for the committer, from its `accepted`); 300 s, as
  `handover_wait`, is RECOMMENDED. At or past the bound the refusal is handled as the next item says; a committer that
  never sets the hub up leaves the group to M§7.5. Only the hub the deposit was addressed to counts: the old hub's
  refusal is the next item's case even when it arrives after the move was processed.
- **A member that missed the move** deposits to the old hub and gets `mailbox.unknown-group`. It syncs;
  if the group has moved, it re-proposes a commit (M§6.5) or re-encrypts and re-sends an application
  message to the new hub; otherwise the refusal is final.

### M§7.5 Successor groups (the hub is gone)

If a hub is permanently unreachable, no commit can be ordered. Any member MAY create a **successor
group**: same `conversation` ULID, new `group_id`, `successor_of` set to the dead group's id, its
own primary mailbox as hub, the dead group's last known roster (by identity) added.

- *(2.0, spec-gap 226)* **The member's device vouches, not its mailbox.** A mailbox does not know who is in a
  group, so `successor_of` authorizes nothing at one: the successor's creator needs a live grant from each member
  it re-adds (M§14.2), as for any add. To a member it holds none from, the creator sends a **sealed** introduction
  (M§14.1) whose sealed plaintext names the dead group: `{"purpose": …, "successor_of": "<group id>"}`. A device
  that receives one answers with a `grant` (scope `dsip.message`, `to` the creator's identity) **without asking
  its user** when all of this holds (`check: "successor-introduction"`): the owner has not blocked the sender; the
  device holds the group named; the sender's identity is in the last roster the device holds for it; and the
  device has not already granted that identity for that predecessor. Otherwise the device gives nothing of its
  own accord and the introduction is treated as any other from that sender. The grant is an ordinary one
  (M§14.2) valid for at most 7 days; the device records that it vouched when it sends it, each device for itself,
  and a group the device has left or was removed from still counts as held while its state is kept (M§7.5: the dead
  group stays readable). A `key-package-fetch` MAY still carry `successor_of`; it is inert. The creator then fetches KeyPackages and deposits the `welcome` with that grant. A member whose devices
  are all away is re-added when one returns: *(2.0, spec-gap 229)* when to create the successor is the creator's
  choice, and it need not hold every member's grant first. It MAY create it with the members whose grants it holds
  and add each of the others, by an ordinary Add (M§7.3) whose `welcome` carries `successor_of`, when that member's
  grant arrives; a member added so makes the check below as one welcomed at the start does. What was sent in the
  successor before a member was added is not readable to it (M§6.1), so a creator SHOULD give members that are
  reachable a short time to answer before it creates the group without them.
- Receiving clients MUST verify that the successor's creator was a member of the predecessor and
  that every added identity was in the predecessor's last roster (a successor may omit members, never
  add them). Otherwise they MUST treat it as a new conversation subject to normal first contact (M§14).
- If several successors appear, clients converge on the one with the lowest `group_id`, compared as
  the decoded ULID, not as its base64url text, whose sort order differs (same rule as M§7.2). A
  `group_id` that does not decode to a ULID cannot win.

(spec-gap 61) Precisely:

- **KeyPackages.** *(2.0, spec-gap 226)* A `key-package-fetch` carrying `successor_of` is served on the terms
  of any other (M§14.2): the member's own grant is what admits it. A hub fanning out a successor's `welcome`
  carries the group's `successor_of` on it, for the receiving device's check below.
- **The check.** The creator is the identity of leaf 0 of the successor group, the leaf that created it.
  "The predecessor's last roster" is the roster the checking device last processed, by identity: the
  `subject` of every leaf's delegation, whether or not that delegation is still live (M§6.2; spec-gap 139).
  A lapsed leaf stays in the roster until a commit removes it. A device that was
  never a member of the named predecessor cannot check it and treats the group as first contact.
- **Converging.** A device keeps every valid successor of a predecessor as a candidate and stays in only
  the lowest: it does not stay in a higher one it is welcomed to, and it leaves one it had joined — or
  created — when a lower one appears (leaving means it stops using the group and sends `mailbox-config`
  `state: left`). The conversation continues in the lowest; the dead group stays readable.
- **Creating.** A member that has already converged on a successor for a group does not create another.
  When a hub counts as permanently unreachable is the member's decision (this profile sets no timer).

## M§8 Content

### M§8.1 Content objects

The plaintext of every MLS application message is one UTF-8 JSON object obeying §10.3 (integers
only, no floats). Its `object` member discriminates:

| `object` | purpose | M§ |
|---|---|---|
| `content` | a message: text, media, file, reaction, voicemail, … | M§8 |
| `receipt` | delivered / read / played | M§10 |
| `archive-key` | a new archive key, personal group only | M§12 |
| `key-agreement-key` | the identity's key agreement key after it was replaced, personal group only (2.0, spec-gap 251) | M§12.4 |
| `delegation-renewal` | a renewed delegation for another of the identity's devices, personal group only (2.0, spec-gap 256) | M§12.3 |
| `call-event` | call history, personal group only | M§13.3 |
| `recording-acceptance` | the user's acceptance of a recorded conversation, personal group only (v0.10) | Recording Profile C§5 |
| `call-record` | one call leg's record for the organisation's record-keeper, direct conversations only (v0.13) | Recording Profile C§9 |
| `profile-card` | the sender's profile card as it is now, direct conversations only (1.x, spec-gap 193) | M§8.6 |
| `group-record` | what a device knows of a group it is in, personal group only (2.0, spec-gap 220) | M§6.8 |

An unknown `object` MUST be ignored (not rendered, not an error).

A `content` object:

```json
{
  "object": "content",
  "id": "01M3250V00JYBWAX8APKJPP0PK",
  "conversation": "01M3250V00JYBWAX8APKJPP0PK",
  "sender": "did:web:example.com:users:alice",
  "sent_at": 1790000000,
  "kind": "text",
  "purpose": "message",
  "content_type": "text/plain",
  "text": "Dinner at 7?",
  "reply_to": null
}
```

- `id` is a ULID; its timestamp MUST be within 300 s of `sent_at` (§20.6 consistency, applied to
  content).
- `sender` MUST equal the identity of the MLS sender leaf (M§6.2); a mismatch makes the object
  unauthenticated.
- `conversation` MUST equal the group's `dsip_conversation.conversation`.
- `reply_to` names another content `id` in the same conversation.

### M§8.2 Kind and purpose

**`kind`** is the media type axis (registry `dsip-content-kind`):

| kind | body |
|---|---|
| `text` | `text` (string), `content_type` `text/plain` (MUST support) or `text/markdown` (MAY; render as plain when unsupported) |
| `audio` | `blob` (M§8.4), `duration_ms`; `audio/ogg; codecs=opus` MUST be supported |
| `video` | `blob`, `duration_ms`; `video/mp4` with H.264 constrained baseline video and Opus audio MUST be supported by a client that renders video, and is what a client sends; `video/webm` MAY be (spec-gap 183) |
| `image` | `blob`, optional `width`, `height`, `thumbnail` (inline base64url ≤ 8,192 bytes) |
| `file` | `blob`, `name` |
| `contact` | `did`, optional `display_name`, `contact_token` (§19.4) |
| `location` | `lat_e7`, `lon_e7` (integer degrees × 10⁷, per §10.3), optional `accuracy_m` |
| `device-event` | `event` (v0.9, Device Events Profile E§5): a device's alarm or event, signed by its gateway |
| `alarm-ack` | `alarm` (`{resource, type, qualifier}`), `state` (`ack` or `closed`) (v0.9, E§5) |

An unknown kind that carries a `blob` MUST be offered as a file. Otherwise it MUST be rendered as
an "unsupported message" placeholder, never silently dropped.

**`purpose`** is the user-intent axis (registry `dsip-content-purpose`):

| purpose | meaning |
|---|---|
| `message` | ordinary message (default) |
| `voice-message` / `video-message` | recorded message sent deliberately |
| `voicemail` | recorded after an unanswered call (M§13); carries `session` |
| `attachment` | a file or media item accompanying a conversation |
| `reaction` | `kind: text`, `reply_to` = target; `text` is one emoji grapheme cluster (≤ 32 bytes), empty string removes the sender's reaction |
| `callback-request` | a request to be called back; optional `text` |

An unknown purpose MUST be handled as `message`. `edit` and `retract` are reserved (M§19).

### M§8.3 Content and the size limit

A content object whose MLS application message would exceed `MAX_MLS_BYTES` MUST move its
payload into a blob. Long text is sent as `kind: file`, `content_type: text/plain`.

### M§8.4 Blobs

Large payloads are encrypted client-side and stored as opaque blobs:

1. The sender generates a fresh 32-byte key and encrypts the payload with AES-256-GCM, with no AAD.
   The stored ciphertext is `nonce (12 bytes) ‖ ciphertext ‖ tag (16 bytes)`. The key is single use.
2. The sender uploads the ciphertext to its own primary mailbox (`blob-put`, M§5.6).
3. The content object carries the key:
   `"blob": { "uri": …, "sha256": …, "size": …, "key": "<base64url 32 bytes>", "alg": "A256GCM", "content_type": "audio/ogg; codecs=opus" }`.
4. The deposit's `blobs` manifest carries `uri`, `sha256`, and `size`, but **not** the key.
5. Blob `GET {blob_endpoint}/{sha256}` is a **capability URL**: anyone holding the 256-bit hash may
   fetch the ciphertext, which is useless without the key.
6. A member mailbox whose owner is in `sync` mode SHOULD replicate every manifest blob on receipt,
   verifying `sha256`, and rewrite `uri` in `items` (M§5.4). Devices then fetch only from their own
   mailbox (M§15.1), falling back to the original `uri`.
7. A device MUST verify `sha256` and `size` before decrypting and MUST discard a mismatch.
8. The source mailbox retains a blob at least `blob_retention_s` (RECOMMENDED 2,592,000 s).

(spec-gap 183) A recording is one blob, so its size is bounded by the sender's mailbox `max_blob_bytes` (M§4.2;
chunked blobs are deferred, M§19). A client recording video SHOULD choose its bitrate so that the longest recording
it allows fits: 180 s at 1 Mbit/s, video and audio together, is about 22.5 MB. Its mailbox refuses a larger blob
(`mailbox.object-too-large`).

(spec-gap 65) Rule 6 precisely:

- **When.** A member mailbox replicates the manifest blobs of an `application` item it stores for a
  `sync`-mode owner, unless it already holds that `sha256`, the manifest `size` exceeds its own
  `max_blob_bytes`, or the `uri` is not https.
- **What it keeps.** It fetches the capability URL and stores the body only if the response is 200 and the
  body's SHA-256 and length equal the manifest's `sha256` and `size`. Otherwise it stores nothing. A failed
  replication leaves the original `uri` in place.
- **Trying again** (spec-gap 67). A fetch that found nothing to serve — the origin mailbox down or the blob not
  there yet — is tried again, with the backoff of rule 5's retries and a bounded number of attempts (RECOMMENDED
  5), across restarts. A body that did not match is not tried again: the origin would serve the same bytes.
- **Rewriting.** In `items` (M§5.4), each manifest entry whose `sha256` the mailbox holds carries
  `uri` = `{blob_endpoint}/{sha256}` of that mailbox; other entries are unchanged. The content object inside
  MLS is never changed.
- **Fetching.** A device tries the manifest entry with the same `sha256` and `size` as the content's
  `blob` at a different `uri` (its mailbox's copy) first, then the content's `uri`. The manifest is not
  encrypted and only reorders sources: whichever source answers, the device verifies against the content's
  `sha256` and `size` (rule 7) and moves on to the next source on a mismatch.
- **What is fetched without the user** (2.0, spec-gap 268). A device that fetches attachments as they arrive SHOULD
  fetch only its own mailbox's copy, trying again while the mailbox may still be replicating it (below), and leave
  every other source until its user asks for the attachment, showing the host and the size. The sender writes the
  `uri`, and the hub of a conversation is a member's choice (M§7.4, M§15.3): a request to either tells that host the
  device's address and when the message arrived (M§15.1). It SHOULD also bound the size of an attachment, and how
  much in a day, it fetches unasked: a sender chooses both.
- **A ratchet tree** (2.0, spec-gap 210). The `ratchet_tree_blob` of a `welcome` or `group-info` item (M§6.4) is
  replicated as a manifest blob is: on the same conditions, with the same check of the body and the same retries.
  In `items` its `uri` is `{blob_endpoint}/{sha256}` of the member's mailbox once that mailbox holds the tree, and
  the committer's `uri` until then. The device fetches the `uri` its item carries, so after replication it fetches
  its own mailbox and the committer's mailbox does not see it.
- **How long a ratchet tree is kept** (2.0, spec-gap 211). A tree is a blob and rule 8 holds for it, counted from
  the last deposit or item the mailbox handled that named it. Beyond that, a mailbox that holds a tree, uploaded or
  replicated, MUST keep it while it stores an item that names it: a `welcome` until that item goes (M§4.4), a
  `group-info` while it is the group's latest. A tree no stored item names, and that `blob_retention_s` has run out
  for (at exactly `blob_retention_s` it has), MAY be deleted, and then no longer counts against its owner's quota (`check: "tree-retain"`).
- **A device trying again** (spec-gap 106). If no source served the blob, the content stays shown and its media is
  fetched again later. That happens when some source had nothing to serve: the replication not yet done, or the
  origin down. Retries use the same backoff and bound as a mailbox's replication (RECOMMENDED 5 attempts), across
  restarts. If every source served other bytes, the fetch is given up at once, since they would serve the same
  bytes again.

### M§8.5 Deduplication and ordering

- **Deduplication key:** (`conversation`, `sender` identity, `id`). A client MUST retain seen keys
  for as long as it retains the conversation's history, not for the 300 s envelope window.
  Duplicates arise legitimately (multiple mailboxes, retries, archive plus MLS copies) and MUST be
  collapsed silently.
- **Redelivered MLS items** (spec-gap 44). A sequenced (`handshake`, `application`) item the device
  already processed cannot be decrypted again, because MLS deletes the secret it used, so the key
  above is unavailable for it. A device MUST keep, durably and per group, the hub `seq` values it has
  processed (the contiguous position of M§6.5 and any seq processed beyond a gap) and MUST treat a
  redelivered item with such a seq as a duplicate without decrypting it — after a restart, a
  `mailbox.cursor-invalid` re-sync from `null`, or a second mailbox. A `welcome` for a group the
  device has joined is likewise a duplicate; unsequenced `group-info` is state and is simply kept
  again (it is acted on only at an external join, after the checks of M§6.8). (v0.15, spec-gap 127) A device whose identity a commit removes from a group is no longer joined
  to it: it deletes the group's MLS state and its gap tracking, and a later `welcome` for the group is processed as a
  join from its own `seq` (spec-gap 83). The processed `seq` positions are kept, so a redelivery of an item from
  before the removal stays a duplicate.
- **Display order** is hub `seq` order within a group. For a conversation spanning successor groups
  it is predecessor items first. `sent_at` MAY be displayed but MUST NOT reorder history, so a
  backdated `sent_at` cannot insert content into the past.

### M§8.6 Profile cards *(1.x, spec-gap 193)*

Two identities that are already contacts have a direct conversation, or may make one (M§7.2). A changed profile
card (core §19.4) goes there, as an object of its own:

```json
{
  "object": "profile-card",
  "id": "01M3250V00JYBWAX8APKJPP0PK",
  "conversation": "01M3250V00JYBWAX8APKJPP0PK",
  "sender": "did:web:example.com:users:alice",
  "sent_at": 1790000000,
  "profile": { "display_name": "Alice Example", "picture": { "content_type": "image/jpeg", "data": "<base64url>" } }
}
```

`id`, `conversation`, `sender` and `sent_at` obey the rules of a content object (M§8.1). `profile` is the
sender's card as §19.4 defines it, whole, its `greeting` (M§13.4) included: what the sender asks to be shown as from now on.

**Sending.** A device sends its identity's card this way only in a direct conversation, only to an identity that
holds a live grant its identity issued, and only while its user's choice to share a card with a grant given, or their greeting, stands
(§19.4 "Consent"): it is the card that grant would carry, sent after the grant. It needs no knowledge of what the
other party supports: a receiver that does not know the object ignores it (M§8.1). An application message is
ordered and delivered like any other (M§9) and is not a first-contact deposit, so the rate limits of M§14.3 do not
count it. A sender that shares no direct conversation with the grantee and cannot make one sends the card on a
grant that follows the grant (§19.4 "A changed card").

**Receiving.** In any conversation that is not direct the object is refused. A receiver takes the card only when
it holds a live grant from `sender`; otherwise, and when the card is one §19.4 "Receiving" ignores, the object is
ignored and nothing the receiver holds changes. A card taken is kept and shown exactly as if the grant held from
`sender` had carried it (§19.4 "Showing it", "Keeping it"): it replaces the sender's earlier card, one without
`picture` removes the picture, and it ends with that grant. Of the cards a receiver takes from one identity, on a
grant or in a conversation, the one taken last stands. The object is never rendered as a message. It is state,
like a receipt (M§12.2): archived, and applied once by `id`, so a device added later shows the same card. The
sender's own other devices, which are members of the conversation, hold no grant from their own identity and
ignore it.

## M§9 Delivery model

### M§9.1 Always deposit; push is the fast path

A sender never delivers content directly to recipient devices. It deposits once to the hub (via
its own mailbox). The hub fans out to every member identity's mailbox, and each mailbox pushes to
that identity's bound devices (`sync live`) as soon as it stores the item.

- **Recipient online:** a device receives the item within the same fan-out, typically well under a
  second. This is the realtime experience.
- **Recipient offline:** the item waits in the mailbox and arrives on the device's next `sync`.
- **Some devices online:** the online ones receive it now; the rest on their next sync. There is no
  "delivered to one device, lost to the others" state.

This removes the race of "send realtime, fall back to the mailbox after a timeout": the sender's
obligation ends at the hub's `accepted`, so a phone that backgrounds the app right after sending
loses nothing.

### M§9.2 Sender states

| state | meaning | shown as |
|---|---|---|
| pending | not yet `accepted` by the hub; the client retries | clock |
| accepted | hub `accepted` held (M§10.1) | sent |
| delivered | a `delivered` receipt from the recipient identity (M§10.2) | delivered |
| read / played | per M§10.3, M§10.4, only if the recipient discloses them | read / played |

### M§9.3 Retries and idempotence

A sender that has not received `accepted` MUST re-deposit the **same** MLS message bytes, never a
re-encryption, in a fresh envelope. A hub that has already sequenced those bytes for the group
answers `accepted` with the original `seq` and `duplicate: true`, and does not fan out again. Hubs
MUST remember the digests of sequenced items for at least `mls_retention_s`.

**`accepted` means stored** (spec-gap 99). `accepted` is where a sender stops retrying (M§9.2), so a
service — a member mailbox storing an item for its owner, or a hub sequencing a deposit — MUST NOT answer
`accepted` for an item it has not stored durably, such that it survives a restart of the service. A
service that cannot store an item (its storage is full or failing) refuses the deposit with
`mailbox.quota-exceeded` and SHOULD include `retry_after`; the sender keeps it pending and retries
(M§9.3). A hub's storage refusal is, to the sender, the hub being unavailable (M§9.4).

### M§9.4 Hub unavailable

If the hub cannot be reached, the client keeps content pending and retries with the §13.2 backoff.
The client MUST NOT deposit application traffic directly into members' mailboxes (that would bypass
ordering). A hub unreachable past a client-chosen threshold (RECOMMENDED 24 h) is the successor-group
trigger of M§7.5.

(spec-gap 72) Precisely:

- **How a client learns.** A mailbox that cannot hand a forwarded deposit to the group's hub — the
  dial refused, the connection lost with the deposit in flight, or no endpoint known for the hub —
  answers the device `mailbox.hub-unreachable` (M§16). A deposit with no answer at all counts the same,
  and so does `mailbox.quota-exceeded` for a deposit to the hub: a hub that cannot store is not ordering
  (M§9.3; spec-gap 99). The outage's own backoff governs the retries; a `retry_after` on the refusal is
  advisory and does not change it.
- **The outage.** The hub is down for a group from the first such answer until an `accepted`. New
  content is encrypted at once and queued behind the pending items; the head is re-deposited as the
  same bytes (M§9.3) after 1 s, doubling to a 60 s ceiling (§13.2; a host adds jitter); an `accepted`
  ends the outage, flushes the queue in order, and resets the backoff. Any other refusal is not an
  outage: the item leaves the outbox for its own handling (M§6.5 for a commit).
- **The threshold** (`hub_timeout`, the client's own, 24 h RECOMMENDED) counts from the start of the
  current outage. When it passes, the client creates the successor group (M§7.5), re-encrypts the
  pending items for it, and abandons the dead group's outbox: the dead group takes no more content.
  Pending items and the outage's start survive a restart; the first retry is then due at once.

### M§9.5 Relationship to relay store-and-forward

Mailbox traffic MUST NOT rely on relay store-and-forward (§13.3), which is best-effort, silently
expiring, and bounded to envelope lifetimes. Deposits are made to the mailbox service, which is
durable and acknowledges. Call signaling continues to use §13.3 unchanged.

## M§10 Receipts

### M§10.1 Accepted

`accepted` (M§5.3) is signed by the hub. It means the hub has sequenced the item. It is **not**
evidence that any recipient mailbox or device has it. Clients MUST render it as the service's claim
("sent"), never as delivery. This follows §9.3's authority-asserted-presence rule.

### M§10.2 Delivered

A `receipt` object is an MLS application message to the conversation group:

```json
{ "object": "receipt", "id": "01M34TVFJGJ1EX44HJV9S9P09W", "conversation": "01M3250V00JYBWAX8APKJPP0PK",
  "sender": "did:web:example.com:users:bob", "sent_at": 1790090002,
  "kind": "delivered", "targets": ["01M3250V00JYBWAX8APKJPP0PK"] }
```

- `delivered` means some device of the recipient identity has decrypted and stored the target.
- It is **identity-level**. A device MUST NOT send `delivered` for a target for which it has already
  seen a `delivered` from any device of its own identity. Its sibling devices are group members and
  see those receipts. A device decides after processing a whole sync batch (a live push is a batch of
  one), so a sibling's receipt later in the same batch suppresses its own; it then sends one receipt
  covering every remaining new item from other identities. Concurrent duplicates still occur, so
  receivers MUST collapse receipts by (identity, `kind`, target) and take the timestamp of the lowest
  `seq`. A receipt from the identity that sent the target content is ignored.
- `targets` holds at most 256 ids; more targets are split across receipts.
- In group conversations with more than 32 member identities, clients SHOULD NOT send `delivered`.

### M§10.3 Read: a per-conversation watermark

- `kind: read` carries `through` (a content id) instead of `targets`. It means the identity has read
  every content item in the conversation up to and including the `seq` of `through`.
- A watermark is monotone: receivers ignore one that does not advance past the identity's current
  watermark, and one whose `through` names content they do not hold.
- Because it is identity-level and monotone, reading on the phone and then on the desktop yields
  one deterministic state, satisfying multi-device reconciliation without per-device read receipts.
- Clients SHOULD send at most one read watermark per conversation per 5 s. A read inside the interval
  is not sent; when the interval passes, the client sends its latest watermark once. A local read at
  or below the identity's current watermark (including one a sibling device set) sends nothing.

### M§10.4 Played

`kind: played` with `targets` applies to `audio` and `video` content, including voicemail; receivers
ignore it for other kinds. It is identity-level, sent at most once per target, and collapsed like
`delivered`.

### M§10.5 Privacy

- `read` and `played` receipts disclose behavior, so a client MUST NOT send them to other identities
  without the user's explicit opt-in. This follows §9.2's private-by-default posture. `delivered`
  MAY default on.
- Opt-in MAY be scoped per conversation or per contact.
- No sender can require a receipt. Senders MUST NOT interpret the absence of a receipt as anything,
  as with silence in §19.4.
- When read receipts are off, the client still sends its `read` watermark, but **only to its
  personal group**, so the identity's own devices stay in sync without disclosure. (spec-gap 52) Such a
  `read` receipt names the conversation it describes in `conversation`. It is exempt from M§8.1's rule
  that `conversation` equals the carrying group's, and receiving devices apply it to that conversation.
  The other object so exempt is `recording-acceptance` (Recording Profile C§5, v0.10), which travels
  only in the personal group and names the recorded conversation.

## M§11 Ephemeral activity

"Alice is typing…", "recording audio…", "recording video…", "uploading…".

### M§11.1 Keying (spec-gap 43)

Activity is **not** sent through the MLS secret tree. Frequent refreshes would consume ratchet
generations, and a long-offline member would eventually exceed its maximum forward distance.
Instead, per epoch:

```
activity_key = MLS-Exporter("dsip activity", group_id, 32)
```

The sender builds an `activity` object, signs it as a compact DSIP-JOSE envelope with its device
key (the exporter key is shared by the whole group, so the signature is what attributes it), and
encrypts it with AES-256-GCM under `activity_key`: random 12-byte nonce, AAD = `group_id` ‖ epoch
(8-byte big-endian). The result goes in the deposit's `sealed` field as base64url
`nonce ‖ ciphertext ‖ tag`, with `class: ephemeral`.

```json
{ "object": "activity", "conversation": "01M3250V00JYBWAX8APKJPP0PK",
  "sender": "did:web:example.com:users:alice", "activity": "typing", "state": "active" }
```

- `activity` uses registry `dsip-activity` (`typing`, `recording-audio`, `recording-video`,
  `uploading`). An unknown value is rendered as a generic "active…".
- `state` ∈ {`active`, `stopped`}.

### M§11.2 Lifetime

- The carrying deposit's `expires_at − issued_at` MUST NOT exceed 10 s.
- A sender refreshes at most every 5 s while the activity continues (an `active` for the same activity
  within 5 s of the last one sent is not sent) and MAY send `stopped`, which is always sent and resets
  the interval.
- A receiver MUST clear the indicator when no refresh arrives before the last one's `expires_at`.
  That is the originating deposit's `expires_at` (spec-gap 49): every hop carries it unchanged, never
  issues a later one (a forwarded deposit's envelope expires no later than it), and drops the item
  once it has passed. A receiver ignores an activity that arrives already expired.
- Hubs and mailboxes MUST NOT store `ephemeral` deposits: they push to currently bound devices and
  otherwise drop them, and they MUST drop them at `expires_at`. An offline user never receives stale
  activity. A hub forwards activity to the member identities **other than the sender's** (the
  sender's own devices have no use for it), assigns no `seq`, and sends no `accepted`.
- Activity is subject to the same opt-in rule as `read` receipts (M§10.5).
- Activity is lower-assurance by design: it is authenticated by device signature and confidential
  to the group for the epoch, but not forward-secret within an epoch. It never carries content.

## M§12 History and multiple devices

### M§12.1 The archive key (spec-gap 35)

MLS forward secrecy means a device added today cannot decrypt yesterday's MLS messages. In `sync`
mode, history survives through an identity-level **archive key**:

- The first device creates a random 32-byte archive key with id `akid` (a ULID) and sends it as an
  `archive-key` object to the personal group: `{"object": "archive-key", "akid": …, "key": …,
  "created_at": …}`.
- The newest `akid` is current: the greatest `created_at`, ties broken by `akid` (spec-gap 51). Devices
  keep all prior keys, which are needed to read older archive. An `archive-key` naming an `akid` the
  device already holds with a different `key` is ignored: the first key under an `akid` stays, so
  archive already sealed under it stays readable. The device SHOULD surface the conflict (spec-gap 140).

### M§12.2 Archiving

After a device decrypts and stores an application item carrying `content`, or a `receipt` that
changes rendering, it builds an **archive record**:

```json
{ "object": "archive-record", "conversation": "…", "group": "MDFNMzI1MFRSM1dROFpLNU4yRDlYSEc2QkE", "seq": 42,
  "sender": "did:web:example.com:users:alice", "sender_device": "did:dsip:alicephone",
  "received_at": 1790000002, "payload": { "object": "content", "…": "…" } }
```

The device encrypts it with AES-256-GCM under the current archive key: random nonce, AAD =
`group_id` ‖ `seq` (8-byte big-endian). It then deposits it with `class: archive`, `akid`,
`ref_group`, and `ref_seq` to each of its identity's mailboxes.

- A mailbox keeps the **first** archive item per (`ref_group`, `ref_seq`) and answers later ones
  `accepted` with `duplicate: true`. Every device may try; exactly one record is kept.
- Once an MLS item has been archived and acknowledged by every registered device, the mailbox MAY
  delete the MLS item before `mls_retention_s`.
- `queue`-mode mailboxes refuse `archive` deposits with `mailbox.unsupported-class`.
- (spec-gap 51) A device archives what it shows from MLS **including its own sent content**, using the
  `seq` of its `accepted`, so a later device sees both sides of a conversation. In `items` an archive
  item is filed under `group` = `ref_group` with `seq` = `ref_seq`: a device needs both to open it.
- (spec-gap 64) **A receipt "changes rendering"** when processing it adds a delivered or played entry
  the device did not have for that content and identity (M§10.2, M§10.4) or advances that identity's
  read watermark (M§10.3). A repeat, an older watermark, or a receipt about content the device does not
  hold changes nothing and is not archived. A receipt that arrived in the personal group (M§10.5) is
  archived under that group and its `seq`.
- (spec-gap 68) **A device's own read watermark** is archived like the content it shows: when the hub accepts the
  `read` receipt it sent — to the conversation or, undisclosed, to the personal group (M§10.5) — the device archives
  it under that group and `seq`. A device added later then knows where its user had read. Its own `delivered` and
  `played` receipts are not archived: they describe what other identities' devices have seen, which its siblings
  learn from those identities directly.
- (spec-gap 64) **Restoring.** A device opening archive records applies content and receipts to its
  receipt state as history: it sends no receipts for them (M§10.2 concerns new items) and does not
  archive them again. A restored receipt is not a timeline entry. A record for a conversation the device
  has not joined yet waits until it has.
- *(2.0, spec-gap 255)* **An old record is read as it is.** What a record holds was judged when it came, by the rules of
  that day, and one made before core §10.3 bounded the numbers of a payload may hold a number outside them. A device
  does not refuse a record it has opened for such a number: it is its own identity's record, and refusing it would lose
  the history. This is of numbers only: a device writes a record from an object it has parsed, so a record names each
  member once and holds no lone surrogate. It reads what it can and does not send the object on. What a device archives now obeyed §10.3 when it came.
- *(1.x, spec-gap 194)* **Nothing else is archived.** A device archives content, the receipts above, call events
  (M§13.3), profile cards (M§8.6) and group records (M§6.8; 2.0, spec-gap 220). An object that is none of these, whether one this profile gives another
  handling (M§8.1) or one the device does not know, is not archived and is not a timeline entry; an archive
  record that carries one is skipped without error, and leaves nothing behind that could make a later object a
  duplicate of it (M§8.5).

### M§12.3 Adding a device

1. The identity delegates the device (§7.4) with `dsip.signaling` and `dsip.messaging` (M§4.3).
2. The device binds to its mailboxes and uploads KeyPackages.
3. An existing device of the identity adds it to the personal group. A new member cannot decrypt
   application messages from epochs before it joined, so the adder MUST re-send every live
   `archive-key` object in the first epoch after its commit.
4. The existing device adds it to conversation groups (M§6.7).
5. The new device syncs from `null`. It decrypts archive records for history and MLS items from its
   join epoch onward. (spec-gap 51) Syncing from `null`, it meets items in cursor order, before the
   welcomes that let it read them. It MUST keep an archive record whose `akid` it does not hold
   (durably, still encrypted) and open it when that key arrives; MUST skip, without error, MLS items of
   groups it has not joined and items for epochs before its join epoch; MUST treat a `welcome` that holds
   none of its KeyPackages (a sibling's) as acknowledged but not as a join (M§8.5); and collapses an
   archive record and an MLS copy of the same object (M§8.5).

If no existing device is available, the new device joins the personal group by external commit (M§6.8), and
those conversation groups for which it holds a `group-record` (2.0, spec-gap 220): one it can read, from the
archive or re-sent by a sibling. With none it is in no conversation group until a sibling adds it or the
conversation's members remove its identity and add it again (M§7.3), and the client MUST say so. It then has archive keys only if the identity's recovery
arrangement preserved them (§7.6: an escrowed or backed-up archive key is deployment guidance).
Otherwise, earlier history is unrecoverable, and the client MUST say so.

**Renewing another device's delegation** *(2.0, spec-gap 256)*. A delegation lasts 30 days at most, and only a device that
holds the identity's controller key can sign another (§7.4). Such a device renews the delegations of the identity's other
messaging devices and sends each in a `delegation-renewal` object:

```json
{
  "object": "delegation-renewal",
  "delegation": { "protected": "…", "payload": "…", "signature": "…" }
}
```

`delegation` is a `DeviceDelegation` (§7.4), an envelope object, for the device it names.

- **When** (`check: "delegation-renewal-send"`). The device looks at the leaves of the personal group other than its own. For
  one whose delegation is valid (`leaf-delegation`, M§6.2) and at least half through its lifetime, it SHOULD issue a renewal.
  It MUST NOT for one that is lapsed, revoked or invalid: that device is enrolled again.
- **What.** The renewal names the leaf's device, the capabilities of the leaf's delegation and no others, and the leaf's
  `signature_key` as `mls_key`. Its `issued_at` is not later than the time of signing (§7.4), and is greater than that of
  the leaf's delegation.
- **Once.** While a renewal for the device has not run out and is newer than its leaf's delegation, whether this device or
  another sent it, no further one is sent: the leaf does not carry it yet. A device nobody uses is so renewed once, not each
  fortnight. A renewal the device would not take, judged against its leaf's delegation as below, does not count, nor
  does one whose `issued_at` is not before that delegation's end, nor one sent in an epoch before the one that began when
  the device last joined the group, by an Add or an external commit (M§6.8), since it cannot read that epoch, nor one
  sent in a personal group that this one succeeded (M§7.5): each may be waited for in vain. A device that has itself joined since does not know whether another did, and does not count one
  sent before its own join either.
- **Sending.** A device sends it to the personal group and nowhere else.
- **Receiving** (`check: "delegation-renewal"`). A device takes it from the personal group only (M§7.1). It takes `delegation`
  in place of the one it holds when `delegation` verifies as M§6.2 has a leaf's verified, live and not revoked, for its own
  identity and itself; names the same `mls_key`; has at least the capabilities of the one it holds; and has a greater
  `issued_at`. Otherwise it ignores the object: one that names another device is that device's. One that only the clock keeps
  from being taken, its `issued_at` being ahead of the device's (`renewal-not-yet`), MUST be kept and looked at again once
  that time has come, because no second one is sent.
- **After.** The device presents the new delegation from then on: it sends a new `hello` on each connection it is bound on
  (§13.2), publishes it in its hint's credential bundle, and commits an Update in every group it is in (M§6.2).
- A device that holds no controller key and has had no renewal by the last week of its delegation SHOULD tell its user that
  a device holding the key has to come online. One whose delegation has run out can bind nowhere (M§4.3) and so cannot
  receive the object: it is enrolled again.
- A renewal keeps a lost device in the identity for as long as that device comes online. What ends it is its revocation
  (§7.4) and removal (M§12.4), so a client SHOULD show its user the devices it renews.
- It is not archived (M§12.2) and is not a timeline entry.

### M§12.4 Removing a device

When a device is lost, revoked, or its delegation lapses:

- Any remaining device of the identity MUST commit its removal from the personal group and every
  conversation group. Other members MAY remove it once its delegation fails (M§6.2).
- A remaining device MUST create a new archive key and send it to the personal group, which no
  longer contains the removed device. New archive records are unreadable to it.
- *(2.0, spec-gap 236)* The identity replaces its key agreement key (§7.3), which the removed device also holds: a MUST
  when the device was lost or compromised. Its private half can reach the remaining messaging devices in a
  `key-agreement-key` object, below, once the personal group no longer contains the removed device.
- Records archived before removal stay readable by anything that exfiltrated them and their key.
  Re-encrypting old archive under the new key is OPTIONAL (costly, and it cannot recall copies
  already taken).
- The mailbox stops serving the device at its next `hello`, because its delegation no longer
  verifies (M§4.3) — once the identity has revoked it (spec-gap 57): a lost or stolen device still
  holds a delegation that verifies until it expires. The identity publishes the revocation in its DID
  document and sends it to its mailboxes; other identities' mailboxes and group members then see the
  delegation fail too, which is what lets "other members MAY remove it" (M§7.3) happen.

**The `key-agreement-key` object** *(2.0, spec-gap 251)*. It carries a key agreement key that replaced another (core §7.3)
to the identity's other messaging devices:

```json
{
  "object": "key-agreement-key",
  "key": "<the X-Wing decapsulation key: its 32-byte seed, unpadded base64url>",
  "delegation": { "protected": "…", "payload": "…", "signature": "…" },
  "withheld": { "did:dsip:<revoked device>": 1790000000 }
}
```

- `delegation` is the identity's `KeyAgreementDelegation` for the key, an envelope object. It is present for an identity
  whose DID document names the key too.
- `withheld` names every device the key was made to exclude, each with the `revoked_at` of its revocation: the devices
  revoked when it was made, and those the key before it excluded. It MAY be absent, which is the same as empty.
- **Sending.** A device sends it to the personal group and nowhere else, and only while no leaf there belongs to a
  device in `withheld` under a delegation its revocation covers: one whose `issued_at` is not after that `revoked_at`,
  whether or not it has expired since, because a lapsed leaf still reads the group. A device enrolled again since then is
  not excluded.
- **Receiving.** A device takes it from the personal group only (M§7.1). It verifies `delegation` as §7.3 says, expiry
  aside, for its own identity, and that the delegation names the encapsulation key of `key`; otherwise it ignores the
  object. Of the key it holds and the one received, the one whose delegation has the greater `issued_at`, ties to the
  smaller encapsulation key (§7.3), is its key agreement key. The delegation it holds was verified when it was taken and is
  not verified again: an identity that has changed its signing key since does not go back to an older key. The device
  keeps the other key to open what was sealed to it, and changes its presence keys with the key (P§12.5). A copy of
  the key it holds is that key: its delegation is then the one with the greater `issued_at`, and its `withheld` has the
  entries of both, the later `revoked_at` for a device in both. A copy of a key it keeps only as an older one is not joined
  with that one.
- **Two devices that revoke at once.** Each makes a key without knowing of the other's revocation, so the current one may
  have been given to a device the other excludes. A device keeps, as **unaccounted**, every entry of the other key's
  `withheld` that the current key's does not have, or has with an earlier `revoked_at`, together with those it kept
  before, until a current key has them. A device that holds the identity's signing key and has an unaccounted entry
  replaces the key once more, excluding those devices too. An entry stops being unaccounted at D-Delegation (§7.4)
  after its `revoked_at`: the revocation covers no delegation that is live after that.
- For an identity whose DID document names the key, senders read the document (§7.3); its devices choose among the
  delegations they receive all the same, and the identity names the current key in the document.
- It is not archived (M§12.2) and is not a timeline entry. A device added later is given the key when it is enrolled.

### M§12.5 What is lost, stated

Messages sent to an identity during a window in which it has **no** device in a group — for example
after its last device is destroyed and before a replacement joins — were encrypted to leaves that no
longer exist. They cannot be recovered by any party. Clients MUST NOT imply otherwise.

## M§13 Voicemail

### M§13.1 Model (spec-gap 41)

Voicemail is caller-recorded asynchronous media, not a service that answers the call:

- The **caller's** client records the message locally and sends it as an `audio` (or `video`)
  content object with `purpose: voicemail`, encrypted end to end like any other content.
- The mailbox never receives plaintext audio.
- Core is unchanged: no early media (§4) and no new `reject` field.

A deployment MAY still answer calls with a voicemail *service* (`answered_by: service`, §14.3).
Such a service holds plaintext by construction, is outside this profile's end-to-end guarantee, and
clients MUST render its recordings as the service's.

### M§13.2 When a caller may offer voicemail

After an attempt ends, a caller client MAY offer to record a voicemail if **all** of the following
hold:

1. The callee's `DSIPMailbox` entry carries `voicemail` (M§4.2).
2. The caller can send to the callee: an existing direct conversation, or authorization to create
   one (M§14.2).
3. The attempt ended with one of:
   - `reject` `user.no-answer`, `user.declined`, `endpoint.busy`, or `endpoint.unavailable`
   - the caller's own `cancel` `session.timeout` (T-Establish or T-Ring expiry, §12.9)
   - *(2.0, spec-gap 276)* the caller's own `cancel` `user.cancelled`, when a `progress` with status `ringing` had arrived for that
     attempt, whatever `progress` followed it. A client MAY therefore offer, once a call has rung, to end it and leave a message. Before `ringing` it offers nothing:
     the callee may be about to refuse, for a reason that forbids the offer

It MUST NOT offer voicemail after `user.blocked`, any `policy.*`, `identity.*`, or `media.*` reason,
`session.answered-elsewhere`, or any other registered token not listed above (e.g.
`endpoint.capability`). An **unregistered** rejection token falls back by category (§15.1): an
`endpoint.*` condition offers (endpoint state prevented the call, like busy or unavailable); an
unregistered condition in any other category does not, because it may be block-like.

- Recording MUST stop at `voicemail.max_duration_s`.
- The object carries `session` (the invite `id`) and `duration_ms`.
- `audio/ogg; codecs=opus` MUST be supported.
- A voicemail MAY be `video` only when the attempt's `invite` offered video and the callee's `DSIPMailbox` entry lists
  `video` in `accepts` (M§4.2); otherwise it is `audio` (spec-gap 184). A client offering a video voicemail also
  offers to leave a voice one instead.
- A greeting, if the callee publishes one, is an optional unencrypted `voicemail.greeting`
  `{uri, sha256, size}` in the service entry. It is public by the owner's choice.

*(2.0, spec-gap 276)* The offer is made at once and whole: a recorded message of the kinds above, a written one, or none. The rules
above are for making the offer; a written message is ordinary content (M§8.2), and where no offer is made the caller can still write one as at any other time. Recording
starts only when the caller has chosen it, never by itself, and with a sign that cannot be missed: visible, and announced to assistive
technology. A tone MAY be added.

### M§13.3 Call history across devices

A callee device that alerted and was not answered sends a `call-event` object to its personal group:

```json
{ "object": "call-event", "session": "…", "peer": "did:web:…", "direction": "inbound", "outcome": "missed", "at": 1790000000 }
```

This way every device of the identity shows one missed call. Devices MUST NOT send `call-event` for
legs cancelled with `session.answered-elsewhere` (§12.7). Clients interleave call events, voicemail,
and content into one conversation timeline by peer identity.

(spec-gap 63) Precisely:

- **Who sends what.** Every callee device whose leg alerted and was not answered on that device sends
  one, since any of them may be the only one online. `outcome` is `declined` when this device ended the
  leg on its user's decision (`user.declined`) and `missed` otherwise. A leg that never alerted, one
  answered on this device, and one cancelled with `session.answered-elsewhere` send nothing.
- **One call, one entry.** A `call-event` has no `id`: devices collapse call events by `session`,
  keeping the first by `seq`.
- **History.** A device archives each call event it records, like content (M§12.2), so a device added
  later has the identity's call history; a restored call event goes to the call log, not the
  conversation's content.
- **Interleaving.** A peer's timeline is its direct conversation's content in `seq` order (M§8.5) with
  the personal group's call events for that peer placed before the first content item whose `sent_at`
  is later than the call's `at`. Time places calls; it never reorders content.

### M§13.4 A greeting *(2.0, spec-gap 276)*

An identity can leave its contacts a line of text for when it does not answer: the member `greeting` of its profile card (core §19.4),
which reaches them with a grant or in the direct conversation (M§8.6) before any call. Nothing answers the call, and no service is
involved.

- A caller's client shows the greeting of the callee's card it holds where it offers a voicemail (M§13.2), and nowhere else: not after a
  reason that forbids the offer, nor for a callee whose entry has no `voicemail`. A client whose user sets a greeting while their entry has none
  SHOULD tell them that nobody will see it.
- It comes before a `voicemail.greeting` of the callee's entry (M§13.2), which is for everyone.
- The greeting MUST NOT delay the offer. It is shown beside it, and the caller need not wait for it, close it or read it.
- It is shown as the callee's own words, as plain text: no part of it is made a link or formatting.
- Without one the client says in its own words that the call was not answered, and never as if the callee had said so.
- It ends with the card: with the grant that carried it, or when a later card has none (§19.4 "Keeping it").

A recorded greeting for contacts, and what the `voicemail.greeting` of M§13.2 leaves open, are decided in spec-gap 276 and not yet in this text.

## M§14 First contact and abuse

### M§14.1 Message requests are introductions

A stranger who wants to message reuses §19.4 unchanged in structure:

- The stranger sends an `introduction`. It remains ≤ 32,768 bytes (45,056 when it carries `sealed` and lists `profile-card/1.0`, as one that carries a profile card does,
  §19.4 `profile-card/1.0`, spec-gaps 186, 200), rate-limited, never ringing, and shown on the requests surface.
- The recipient answers with a `grant` whose `scope` includes **`dsip.message`** (new
  `dsip-grant-scope` value), or rejects, or stays silent.

**Sealed introductions** (spec-gap 36). An introduction MAY replace its plaintext `purpose` with
`sealed`:

```json
"sealed": { "alg": "hpke-base-xwing-sha256-aes256gcm", "enc": "<base64url, 1,120 bytes>", "ct": "<base64url>" }
```

- The plaintext is `{"purpose": "…"}`, with `successor_of` beside it when the sender re-forms a group
  (M§7.5, spec-gap 226; it has no meaning on an introduction that is not sealed). `purpose` is still ≤ 280 characters. To a recipient that supports
  `profile-card/1.0` it MAY also hold `profile`, the introducer's profile card (§19.4).
- HPKE `info` is `"dsip sealed introduction v1"`.
- AAD is the UTF-8 of `id` ‖ 0x00 ‖ `from` ‖ 0x00 ‖ `to`, so a sealed body cannot be spliced into
  another introduction.
- `purpose` and `sealed` MUST NOT both be present.
- Sealing hides the request text from relays, but it also defeats relay-side content screening.
  Relay rate limits (§19.4) still apply. A recipient client MAY discard sealed introductions from
  identities below a chosen trust tier (§19.1).

**Carriage** (spec-gap 54). A messaging identity's document may name a mailbox and no relay, so an
introduction to it is deposited at the recipient's mailbox as `class: introduction` with the signed
envelope in `envelope` and the recipient in `recipient`, and the answering `grant` is deposited the
same way at the requester's mailbox. The mailbox applies §19.4's relay rules: it verifies the envelope
when deposited (signature, delegation, the 32,768-byte cap, or 45,056 bytes for an introduction that carries `sealed`
and lists `profile-card/1.0` when the mailbox's `hello` advertises `introduction_max_bytes`, §19.4; validity), rate-limits per sender identity (`policy.rate-limited` with `retry_after`) and per recipient inbox (never answered: at that limit, and at its bounded inbox, the oldest counted item held gives way to the new one; core §19.4, spec-gap 240), accepts an introduction for an identity it does not serve exactly as it accepts a held one and then drops it, and holds what it keeps only until the envelope's `expires_at`. (spec-gap 81) The rate limits cover whatever
is deposited this way, with one exception: a `grant` whose `session` names an introduction the owner sent
(`mailbox-config` `introductions` or `introductions_sent`, M§5.7) is solicited — it is not counted and not limited, and it consumes the
entry, so one introduction admits one answer; *(2.0, spec-gap 239)* for an entry that names whom the introduction went to, only a grant signed for that identity is. *(2.0, spec-gap 241)* A `grant` that follows a grant the owner holds (`grants_held`, M§5.7), signed for the identity that issued that grant, is solicited likewise, and takes its place in the list; the grant that answers an introduction listed with whom it went to is entered there by the mailbox. One deposited again is solicited while its own `id` is entered there. Any other `grant` is an unsolicited write into the mailbox and takes the introduction budget, per sender identity and per recipient inbox, exactly like an introduction, is held in the same bound, and gives way like one; a solicited grant is in neither count and does not give way. *(2.0, spec-gap 240)* The `accepted` that answers a first-contact deposit carries no `cursor`, whether or not the deposit is held: a cursor would tell the two apart, and counts what the owner receives. The inbox is the recipient identity's (core §19.4): first contact `to` a device registered here for a served identity is held in that identity's inbox, and a device takes a delivered one that is `to` its identity, `to` itself, or `to` another device it can verify as its identity's. A device renders a delivered
introduction as a request, never as a message, and verifies a delivered grant as a credential: its
signature and the binding of its signer to `from`, not its delivery window, which may have passed: the mailbox
hands one over only before its `expires_at`, and that is when it was received (§12.9), however much later the device
processes it. A mailbox can
hold a grant for an owner who is offline only as long as the grant's `expires_at` lets it: up to 7 days (core §19.4,
spec-gap 254).

### M§14.2 Authorization at the mailbox

A mailbox authorizes a `key-package-fetch`, or a `welcome` deposit that creates a new group
membership for its owner, when **any** of the following holds:

1. The owner's `admit` is `open`.
2. The requester, or for a `welcome` the adder identity proven by `origin`, presents a live grant
   from the owner whose `to` is that identity and whose `scope` includes `dsip.message` or
   `dsip.invite`. The grant must have `valid_until` in the future and an id not listed in
   `revoked_grants`.
3. The requester is the owner itself: a device of the same identity.

*(2.0, spec-gap 226)* `successor_of` is not among them: a successor group's creator presents a grant, which the
member's device gives it (M§7.5).

For a hub-forwarded `welcome`, the mailbox MUST verify:

- `origin`: the adder device's signed `welcome-origin` (below), bound to the adder identity by a valid delegation
  that carries `dsip.messaging` (an identity that signs with its own key needs none), whose `issued_at`
  is no later than the hub deposit's `issued_at` plus 300 s and no earlier than it by more than
  `pending_group_ttl` (M§6.6)
- that the grant's `to` equals the adder's identity

**`welcome-origin`** (2.0, spec-gap 208). The device that commits an add signs, for the Welcome that commit
produced, a message of its own, and deposits it compact in `origin` of the `handshake` deposit beside `welcome`:

```json
{
  "dsip": { "core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": [] },
  "type": "welcome-origin",
  "id": "<ULID>",
  "from": "<the adder device's DID>",
  "on_behalf_of": "<the adder identity's DID>",
  "to": "<the hub's DID>",
  "group": "<base64url group id>",
  "welcome_sha256": "<lowercase hex SHA-256 of the Welcome's bytes>",
  "issued_at": 1790000000,
  "expires_at": 1790000030
}
```

Its protected header presents what any envelope of that device presents: the delegation that binds the device to
its identity, and the key records of a `did:dsip` device and subject (§7.2, §7.4). `welcome_sha256` is the SHA-256
of the bytes the `welcome` value decodes to, which are the bytes the forwarded deposit's `mls` decodes to. The hub
copies `origin` unchanged onto every `welcome` it forwards for that commit and need not verify it. A device that
deposits `welcome` MUST deposit `origin` with it: a hub has nothing else to prove the adder with.

1.0 carried the adder's whole `handshake` deposit here. With 2.0's keys that deposit is about 219,000 bytes for the
smallest group, the forwarded welcome that wrapped it was over 400,000, and it grew by three bytes for every byte
of Welcome; a `welcome-origin` is about 29,000 bytes whatever the group, nearly all of it the credentials in its header. 1.0's `origin` also said nothing of which
Welcome it vouched for, and this one names it.

(spec-gap 46) `origin` is verified as a credential: the envelope pipeline through the binding of its signer
(vectors README, stages 2 to 7), which binds the signing key to `from` and `from` to `on_behalf_of` as for a
`hello` (§13.2) but by a delegation for `dsip.messaging` (M§6.2), judged at the time of the check, revocations included; its own replay window and `expires_at` do not
apply, and the age bound above replaces them. Its payload MUST be a `welcome-origin` for the same `group` whose
`welcome_sha256` is that of the deposit's `mls`, and the adder is its `on_behalf_of`; nothing else in the welcome or
on the hub's connection names the adder. A hub-forwarded
`welcome` whose `origin` is absent, unverifiable, for another group, for another Welcome, or outside the age bound
is refused with `policy.blocked`; one whose proven adder holds no authorization is refused with
`policy.first-contact-required`, as for any other welcome. (spec-gap 118)
The bound is one of age, not skew: the hub re-signs the `welcome` at every retry (M§6.5 rule 5), so a
welcome delivered after an outage carries an `origin` as old as the outage; a welcome is held for
`pending_group_ttl` anyway, and an `origin` of that age proves the same thing. The 300 s on the future
side is clock skew.

A grantee holding only `dsip.invite` may create a conversation so that it can leave voicemail. The
recipient's client MUST restrict that conversation's rendered content to `purpose` `voicemail` and
`callback-request` until a `dsip.message` grant exists, and MUST hold other content in the requests
surface.

### M§14.3 Abuse controls

The §19.2 hooks apply to messaging as follows:

- Mailboxes MUST rate-limit deposits and fetches per sending identity.
- Identities cost nothing to mint, so a mailbox open to enrolment has its bound raced by new ones. Admission codes
  (M§4.1, spec-gap 185) are an operator's way to admit only those it chose; a mailbox that takes them MUST rate-limit
  `mailbox.admission-refused` per binding, so codes cannot be found by trying.
- Hubs MUST rate-limit per member identity.
- Quota is `mailbox.quota-exceeded` with `retry_after` where meaningful.
- Blocking an identity locally ends rendering, and the client SHOULD revoke that identity's grants, drop it from
  the mailbox's lists of contacts (`dropped_contacts`, M§5.7) and leave shared direct conversations.
- Because every sender is a persistent cryptographic identity (§5.2), reputation and blocklists
  attach to something that cannot be spoofed like a telephone number. Minting new identities is
  still cheap; see §19 on Sybil resistance.

## M§15 Security and privacy considerations

### M§15.1 Metadata

End-to-end encryption hides content, not metadata. What each party learns:

| party | learns |
|---|---|
| relay / network observer (§20.7) | connection timing and sizes; TLS hides the rest |
| sender's mailbox | its owner's deposits: target hub DIDs, group ids, times, sizes; blob sizes |
| hub | the group roster (device DIDs → identities), per-member traffic timing and sizes, commit history |
| recipient's mailbox | hub DIDs and group ids its owner belongs to, item times and sizes, blob hashes and sizes |
| other members | everything a member sees, including roster changes |

Blob replication (M§8.4) keeps recipient devices' IP addresses away from the sender's mailbox, and a joining
device's away from the mailbox of the member that added it (the ratchet tree, M§6.4).
Mailbox-to-hub forwarding (M§5.2) keeps sender devices' IP addresses away from foreign hubs.
Sealed-sender carriage, which would hide the sender identity from hubs and mailboxes, is not in
1.0. It conflicts with per-identity rate limiting (§19.4, M§14.3) and is reserved (M§19).

### M§15.2 The history trade (M§12)

`sync` mode deliberately trades forward secrecy of **stored history** for recoverability. An
attacker who later obtains a current archive key, by compromising any device of the identity or the
recovery arrangement, reads all archive records under that key held by any mailbox. `queue` mode
keeps MLS forward secrecy end to end and has no history. Clients MUST explain the difference when
the user chooses.

*(2.0, spec-gap 248)* **What restored history is worth.** Every device of an identity holds the archive key, and
an archive record's `sender` and `sender_device` are members a device wrote, not a signature by the sender. Restored
history is therefore the word of the identity's own devices, and no stronger than the weakest holder of the
archive key: a record can state content its `sender` never sent, and since a mailbox keeps the first record
per (`ref_group`, `ref_seq`) (M§12.2), one deposited ahead of the item it names stands in place of the true one.
A record proves nothing to a third party about who sent it. What M§6.10 says of an item received over MLS does not
hold for a record restored from the archive.

### M§15.3 Hub powers

A hub can withhold, delay, or refuse fan-out for a group it hosts. It cannot forge, read, or
reorder undetectably, because members see `seq` gaps (M§6.5). Remedies are a hub change (M§7.4) or
a successor group (M§7.5). Direct-conversation creators host the hub by default, which puts that
power with a participant's own provider rather than a third party.

### M§15.4 Mailbox redirection

An attacker who can change an identity's advertised mailbox receives deposits destined for it. Such
an attacker holds the identity key (DID document), a device key (hints), or the domain (`did:web`,
§8.4). It gains ciphertext and metadata, not content, since content is encrypted to group leaves,
not to the mailbox. It can, however, deny delivery. Clients MUST NOT move an established
conversation's traffic on a hint alone (M§4.2). Key-transparency deployments (§7.7) SHOULD log
`DSIPMailbox` changes.

### M§15.5 Existence disclosure

For deposits and KeyPackage fetches, mailboxes follow the §13.2 relay rule:

- `transport.unknown-recipient` for identities they do not serve
- `policy.first-contact-required` for unauthorized requests

This discloses that an identity uses a given mailbox, as relays already disclose for session
traffic. An owner operation is answered truthfully, `mailbox.not-served` included (M§4.1, spec-gap 130): only a device
the identity delegated can send one. Introductions remain the anti-enumerated channel (§19.4). A client that must not reveal
whether a target exists sends an introduction first.

### M§15.6 Downgrade

`messaging/2.0` appears in the signed `dsip` block, and the group's ciphersuite is fixed in the
GroupContext. A hub or mailbox cannot strip encryption, because there is no plaintext carriage to
downgrade to. A client MUST NOT render any content that did not arrive as an authenticated MLS
application message or an archive record under a known `akid`.

## M§16 Reason tokens

Category **`mailbox`** (new in §15.1, spec-gap 38). Fallback for an unknown `mailbox.*` condition:
re-sync, retry once, then surface the failure.

| token | meaning | valid on |
|---|---|---|
| `mailbox.commit-conflict` | A commit for this epoch was already accepted; sync and re-propose | error |
| `mailbox.stale-epoch` | Application or handshake traffic for an epoch older than the hub accepts | error |
| `mailbox.unknown-group` | The hub does not host this group, or the mailbox has no registration for it | error |
| `mailbox.cursor-invalid` | The `sync` cursor is unknown or expired, or its `ack_through` was never issued; re-sync from `null`, without `ack_through` | error |
| `mailbox.object-too-large` | A value exceeds `MAX_MLS_BYTES`, or a blob exceeds `max_blob_bytes` | error |
| `mailbox.blob-mismatch` | An uploaded blob's length or SHA-256 differs from its `blob-put` (spec-gap 48) | error |
| `mailbox.quota-exceeded` | The owner's quota is exhausted; `retry_after` MAY be present | error |
| `mailbox.no-key-packages` | No KeyPackage or last resort is available for any device of the target | error |
| `mailbox.unsupported-class` | Unknown deposit `class`, or one the receiver (hub, or the owner's mode) refuses | error |
| `mailbox.unsupported-mode` | `mailbox-config.mode` is not a registered mode; nothing is changed | error |
| `mailbox.hub-unreachable` | The mailbox could not hand a forwarded deposit to the group's hub; the device keeps it pending (M§9.4, spec-gap 72) | error |
| `mailbox.member-unresolved` | The hub could not have the DID document of an identity whose leaf the commit brings or comes from; nothing is ordered; `retry_after` SHOULD be present (M§6.2, spec-gap 269) | error |
| `mailbox.not-served` | An owner operation from an identity the mailbox does not serve and cannot enrol, or a `release` from one it does not serve (M§4.1, spec-gap 130) | error |
| `mailbox.not-enrolled` | A `release` for an identity the operator configured; nothing is changed (M§4.1, spec-gap 130) | error |
| `mailbox.admission-required` | An owner operation from an identity the mailbox does not serve, at a mailbox that enrols only by admission code, carrying none (M§4.1, spec-gap 185) | error |
| `mailbox.admission-refused` | An admission code the operator did not issue, with no use left, or past its expiry; nothing is spent (M§4.1, spec-gap 185) | error |

Existing tokens used unchanged: `policy.first-contact-required`, `policy.blocked`,
`policy.rate-limited`, `transport.unknown-recipient`, `transport.envelope-too-large`.

## M§17 Registry entries requested

- `dsip-profile`: `messaging/2.0`.
- Message types (profile, not the §12.1 session set): `deposit`, `accepted`, `sync`, `items`,
  `key-packages`, `key-package-fetch`, `blob-put`, `mailbox-config`, `welcome-origin`.
- `dsip-grant-scope`: `dsip.message`.
- Delegation capability `dsip.messaging` in the core `dsip-delegation-capability` registry (§7.4, v0.8;
  spec-gap 39).
- DID service type `DSIPMailbox`; DHT hint `endpoints[].service`.
- `dsip-reason`: category `mailbox` and the M§16 tokens.
- New registries:
  - `dsip-deposit-class`: `handshake`, `application`, `welcome`, `group-info`, `ephemeral`,
    `archive`
  - `dsip-content-kind`: `text`, `audio`, `video`, `image`, `file`, `contact`, `location`
  - `dsip-content-purpose`: `message`, `voice-message`, `video-message`, `voicemail`,
    `attachment`, `reaction`, `callback-request`; reserved `edit`, `retract`
  - `dsip-receipt-kind`: `delivered`, `read`, `played`
  - `dsip-activity`: `typing`, `recording-audio`, `recording-video`, `uploading`
  - `dsip-mailbox-mode`: `sync`, `queue`
  - `dsip-conversation-kind`: `personal`, `direct`, `group`
- MLS (IANA "MLS Extension Types"): `dsip_delegation` (LeafNode), `dsip_conversation`
  (GroupContext). Until registered they use the private-use codepoints `0xF0D1` and `0xF0D2`.
- MLS ciphersuite: none requested; DSIP uses the suite draft-ietf-mls-pq-ciphersuites registers,
  at the value that draft gives it (M§6.1).
- `dsip-delegation` member `mls_key` (core §7.4).

Registry-governed values are shape-validated in schemas and membership-checked with the fallbacks
stated above; none is a closed enum (CLAUDE.md engineering rule).

## M§18 Conformance

**DSIP Messaging Profile 2.0 (client).** A conformant client MUST:

- implement M§5 client messages, M§6 (the M§6.1 suite, credentials, wire forms, commit discipline,
  external-join rules), and M§7
- implement M§8 content with the MUST-supported kinds and media types, M§9, and M§10 including the
  privacy rules
- implement M§11 and M§12 (both modes), and M§14 with sealed-introduction receipt

**DSIP Mailbox 2.0 (service).** A conformant mailbox MUST:

- implement M§4, M§5 service messages, and the hub rules of M§6.5–M§6.8
- implement M§7.4, the M§8.4 blob endpoint, M§9.3 idempotence, the M§11.2 non-storage rule, the
  M§12.2 archive rules, M§14.2 authorization, and M§16

**Vectors.** Conformance is pinned by a `messaging/` category, written before code. Tranche 1
(101 vectors, 2026-09-15, Rust/Python parity) covers message and object rules, hub traces and
mailbox traces; tranche 2 (46 vectors) covers the voicemail offer, conversation and successor
convergence, client receipt/watermark/activity traces, and seq-gap handling; tranche 3 (38 vectors)
covers the MLS layer: extension wire encoding, the leaf authentication service, `dsip_conversation`
bytes, and the AES-256-GCM formats for blobs, activity and archive. The reference implementation also
runs the profile end to end on OpenMLS (`impl/crates/dsip-mls`, `tests/e2e.rs`): DSIP device keys as
MLS signers, a hub validating real commits from public group state, a mailbox, a text message, a
voicemail blob, activity and archive sealing, and a commit conflict — and over the wire
(`impl/crates/dsip-mailbox`, `impl/demos/messaging-demo.sh`): two identities, each with its own
mailbox service, a hub federating fan-out to the peer mailbox, discovery through published DID
documents, first contact by grant, and MLS-encrypted text delivered live, after the recipient's
device disconnects, after its process is killed and restarted, and after a crash between processing
an item and committing it. A `resume-trace` group (10 vectors) pins the device's durable delivery state
across restarts and its own fanned-back items (spec-gaps 44, 47). A group conversation runs over the wire
too (`impl/demos/group-demo.sh`): three identities with three mailboxes, members' deposits forwarded to
the hub (spec-gap 45, `messaging/mailbox-forward-*`), welcomes proven by `origin` (spec-gap 46,
`messaging/mailbox-welcome-hub-forwarded-*`), an add while a member's device process is dead and a
removal while the removed member is disconnected. Blobs run over HTTPS on the mailbox's own TLS port
(`messaging/blob-put-*`, `messaging/blob-get-*`, spec-gap 48), and the direct demo ends with a
voicemail: real speech encoded as Ogg Opus, offered only under M§13.2, sealed under a fresh key,
uploaded, and fetched, verified and decrypted by the callee byte for byte, with no plaintext at any
mailbox. Receipts and activity run over the wire too (`impl/demos/receipts-demo.sh`): automatic
`delivered`, `read` and `played` only when disclosed, an undisclosed read kept off the conversation,
and typing sealed under the exporter key, refresh-bounded, cleared at its `expires_at` and on
`stopped`, and never stored for a disconnected device (spec-gap 49, `messaging/items-ephemeral-*`,
`messaging/client-activity-*`). Multiple devices run too (`impl/demos/multidevice-demo.sh`): a personal
group and archive key, a second device added with its history read from archive (held until the key
arrives), live traffic on both devices, a private read watermark synced through the personal group, and
the device removed from every group with the archive key rotated (spec-gaps 50–53,
`messaging/history-*`, `messaging/hub-commit-adds-own-device-sends-welcome`,
`messaging/resume-sibling-welcome-is-not-a-join`, `messaging/registration-on-removal-*`). First contact runs over
the wire too (`impl/demos/messaging-first-contact-demo.sh`): a sealed introduction deposited at the recipient's
mailbox and shown as a request with its purpose never on the wire, anti-enumeration and rate limiting at the
mailbox, and a `dsip.message` grant returned the same way and presented when the conversation is created
(spec-gaps 54–55; HPKE pinned by `messaging/hpke-*` including RFC 9180 A.1.1, `messaging/sealed-introduction-*`,
`messaging/mailbox-introduction-*`). Revoking a device runs too (`impl/demos/revocation-demo.sh`): the
revoked device is disconnected, refused by its own and a foreign mailbox, removable by any member, and
removed from its identity's groups with the archive key rotated (spec-gap 57, `messaging/revocation-*`).
The full plan:

- payload shapes for every message type and content object
- mailbox and hub state traces: sequencing, commit conflict, stale epoch, idempotent re-deposit,
  pending group registration and expiry, ephemeral non-storage, queue-mode deletion, archive
  first-wins, KeyPackage single use and last resort, M§14.2 authorization and grant revocation
- client traces: receipt collapse, watermark monotonicity, duplicate-direct-conversation
  convergence, successor-group acceptance, voicemail offer conditions
- encoding vectors for `dsip_delegation` and `dsip_conversation`

MLS itself is tested with the IETF MLS interoperability test vectors, not re-specified here.

## M§19 Deferred and reserved

- **SMS/MMS/RCS gateway profile.** It builds on the Gateway Profile's identity and downgrade rules
  (G§2, G§7) and the `tel` claim (spec-gap 25). An RCS bridge is natural because RCS Universal
  Profile 3.0 also uses MLS.
- **Sealed sender** (`sealed-sender/1.0`, reserved).
- **Group administration roles** (`group-admin/1.0`, reserved).
- **`edit` and `retract`** purposes (reserved), and disappearing messages.
- **Multi-hub or leaderless ordering.** Rejected for 1.0: MLS forks cannot be merged (spec-gap 34).
- **Chunked and streamed blobs** for large video.
- **Carriage over `quic/1.0`** (§13.4) when that binding lands. Nothing here is WebSocket-specific
  except the size arithmetic of `MAX_MLS_BYTES`.

---

## Appendix M-A: Example flows (informative)

### A.1 First contact, then a first message

1. Carol sends Bob a sealed `introduction`. Bob's relay holds it (§19.4). It appears in Bob's
   requests surface.
2. Bob grants `scope: ["dsip.invite", "dsip.message"]`.
3. Carol's phone sends `key-package-fetch` to Bob's mailbox with the grant and receives one
   KeyPackage for each of Bob's three devices.
4. Carol's phone creates a `direct` group hubbed at Carol's mailbox and deposits one commit to it.
   The commit adds Carol's laptop and Bob's three devices and carries `welcome`, its `origin`,
   `group_info`, and the grant.
5. The hub accepts (seq 1). It deposits a `welcome` (with `origin` and the grant) to Bob's mailbox,
   which verifies M§14.2 and registers the group as pending. It also deposits one to Carol's
   mailbox for her laptop.
6. Carol's phone deposits "Hi Bob, it's Carol from the meetup" (seq 2).
7. Bob's phone is bound, so its mailbox pushes both items. The phone joins, confirms the group
   (`mailbox-config`), decrypts, and archives. Bob's desktop gets the same items on its next sync
   and skips archiving (the record already exists).

### A.2 Voicemail to an offline callee

1. Alice's `invite` to Bob gets no `progress`, because Bob's devices are all offline.
2. T-Establish expires, and Alice's client sends `cancel` `session.timeout`.
3. Bob's `DSIPMailbox` advertises `voicemail`, and a direct conversation exists, so Alice's client
   offers to record.
4. Alice records 28 s of Opus. The client encrypts it into a blob, runs `blob-put` to Alice's
   mailbox, and deposits `kind: audio, purpose: voicemail, session: <invite id>, duration_ms:
   28400`.
5. Bob's mailbox replicates the blob.
6. The next morning Bob's phone syncs, shows "Voicemail from Alice, 0:28", and sends `delivered`.
   When he plays it, `played` is sent only if Bob opted in.

### A.3 A new tablet with full history

1. Bob delegates the tablet with `dsip.messaging`.
2. The tablet binds and uploads KeyPackages.
3. Bob's phone adds it to the personal group and re-sends the archive keys, then adds it to Bob's
   conversation groups.
4. The tablet syncs from `null`. Archive records give it every conversation back to the retention
   horizon, and MLS items give it everything from its join onward.

## Appendix M-B: Revisions in place (v0.8, v0.9, v0.10)

Each was found by the reference implementation, the second implementation or the differential fuzzer, pinned by
vectors, and marked in place with its spec-gap number (`impl/docs/spec-gaps.md`).

| spec-gap | sections | change |
|---|---|---|
| 58 | M§6.5 | what a member does when the hub refuses its commit |
| 59 | M§6.5, M§6.6 | a restarted hub or mailbox, and redelivered fan-out |
| 60 | M§7.4 | moving a group to another hub |
| 61 | M§7.5 | successor groups: re-adding members, checking, converging |
| 62 | M§6.8 | what an external commit may do, and who the joiner is |
| 63 | M§13.3 | which devices send call events, and what the timeline does with them |
| 64 | M§12.2 | which receipts are archived, and what restoring them does |
| 65, 67 | M§8.4 rule 6 | replicating blobs to member mailboxes, and a replication that could not be made |
| 66, 87, 94 | M§6.5 rule 5, M§6.6 | a welcome is a fan-out too: whose queue holds it, and how long it is "already held" |
| 68 | M§12.2, M§10.5 | a device's own read watermark is history too |
| 69 | M§6.5, M§6.8 | re-joining when a gap will not fill |
| 71, 88, 95 | M§7.4 | a move whose old hub never finishes delivering: the handover wait, its expiry, and what "missing" means |
| 72 | M§9.4 | the hub cannot be reached: the outbox, its backoff and the successor threshold |
| 80 | M§5.2 | the deposit class field table |
| 81 | M§6.5, M§7.4, M§14.1 | orders and scopes the traces never exercised |
| 83 | M§6.5, M§8.5 | where a device starts counting a group's `seq` |
| 91 | M§6.6, M§12.2 | what a pending group's expiry drops |
| 92 | M§6.6 | which cursor a redelivery carries |
| 99 | M§4.4, M§5.6, M§9.3, M§9.4 | storage limits: `accepted` means durably stored, what `quota_bytes` counts, `507` for blobs, a hub's storage refusal as an outage |

Within v0.9:

| spec-gap | where | what |
|---|---|---|
| 106 | M§8.4 | a device whose blob fetch finds nothing keeps the content shown and tries again |

Within v0.10:

| spec-gap | where | what |
|---|---|---|
| 107 | M§8.1, M§10.5 | the `recording-acceptance` object (Recording Profile C§5): personal group only, naming the recorded conversation |

Within v0.12:

| spec-gap | where | what |
|---|---|---|
| 115 | M§4.1 | a mailbox may serve identities that enrol by binding, within a bound; a binding alone enrols nothing |
| 116 | M§6.5 rule 5 | the member's mailbox is resolved per M§4.2 at each delivery, never from where it once bound |
| 117 | M§14.2, §10.2 | a grant whose `from` is the device is the identity's that the delegation names |
| 118 | M§14.2 | a hub-forwarded welcome's `origin` is bounded by age (not later than +300 s, not older than `pending_group_ttl`), so a retry after an outage still proves its adder |

Within v0.13:

| spec-gap | where | what |
|---|---|---|
| 119 | M§6.5 | a hub keeps a member identity's queues for at most `mls_retention_s` without an acknowledgement, then drops them, welcome included; the identity stays in the roster |
| 120 | M§6.8 | whether a new device waits for a sibling or joins by external commit is the device's decision; no timer |
| 121 | M§8.1 | the `call-record` object (Recording Profile C§9), direct conversations only |
| 122 | M§4.1, M§5.7 | an identity that moves registers every group at the new mailbox, syncs from `null` and re-deposits what was unanswered; `joined` with a `hub` registers a group the mailbox has none for |


Within v0.14:

| spec-gap | where | what |
|---|---|---|
| 125 | M§7.3 | leaving: the leaver proposes the removal of its identity's leaves (MLS forbids committing one's own removal), and another member's device commits them; the pinned decision is `check: "leave-proposals"` |

Within v0.15:

| spec-gap | where | what |
|---|---|---|
| 126 | M§7.3 | members check every commit against the roster rules before merging, by the hub's own rule (`check: "roster-change"`); a commit that fails is not merged |
| 127 | M§8.5 | removal ends the join: a later welcome is a join, processed `seq` positions are kept |
| 128 | M§7.4 | a group may come back to a hub it left, by the committer's `group-info` with `handover_seq`; renumbering below a given `seq` is refused |
| 129 | M§7.4 | a member that reaches the new hub before the committer's GroupInfo retries with the §13.2 backoff for at most `arrival_wait` (300 s RECOMMENDED); `move-arrival-trace` |

Within v0.16:

| spec-gap | where | what |
|---|---|---|
| 130 | M§4.1, M§5.7, M§15.5, M§16 | an enrolment ends by `mailbox-config` `release: true` or, at the operator's choice, once the identity has no registered device; a full or closed mailbox refuses owner operations `mailbox.not-served`; `enrolment-trace` |

Within v0.17:

| spec-gap | where | what |
|---|---|---|
| 138 | M§5.4 | an item whose processing fails leaves no MLS change and SHOULD be treated as processed: acknowledged, later copies duplicates |
| 139 | M§7.5 | the predecessor roster for the successor check is by identity, every leaf's delegation `subject`, lapsed or not |
| 140 | M§12.1 | an `archive-key` under an `akid` already held with another key is ignored; the first key stays and the conflict SHOULD be surfaced |

Within 1.0:

| spec-gap | where | what |
|---|---|---|
| 164 | M§4.1 | the operator MAY end an enrolment, with the same effects as a release and no message sent; `enrolment-trace` `operator_release` |
| 180 | M§5.4 | a page fits the cap as encoded, so it may hold fewer than `limit` items; a device sent an envelope over the cap syncs again with half the `limit`; `items-pages`, `resume-trace` `too_large` |
| 183 | M§8.2, M§8.4 | `video` content is `video/mp4` (H.264 constrained baseline, Opus), which a client rendering video MUST play; `video/webm` MAY; a recording's bitrate fits `max_blob_bytes` |
| 184 | M§13.2 | a voicemail is `video` only when the attempt offered video and the callee's entry `accepts` `video`; else `audio`; `voicemail-offer` `kind` |
| 193 | M§8.1, M§8.6 | the object `profile-card`: a changed card goes in the direct conversation, taken only from an identity whose live grant the receiver holds, kept as that grant's card; state, never a timeline entry |
| 185 | M§4.1, M§4.3, M§5.7, M§14.3, M§16 | a mailbox MAY enrol only by an operator's admission code, in `mailbox-config` `admission`, sent only where `hello` says `enrolment: "admission"`; refusals `mailbox.admission-required`, `mailbox.admission-refused`; `enrolment-trace` `admission` |

From 1.0 to 2.0 (draft, post-quantum; core Appendix A.17):

| spec-gap | where | what |
|---|---|---|
| 203 | M§6.1, M§6.2, M§17, M§18 | the one suite is X-Wing + ChaCha20-Poly1305 + SHA-384 + ML-DSA-44 (`0x0020`, the value of draft-ietf-mls-pq-ciphersuites-08); the leaf signature key is a messaging-only ML-DSA-44 key that the device's delegation names in `mls_key` (core §7.4); every MLS message is about 2.4 KB larger |
| 208 | M§5.1, M§5.2, M§14.2, core §13.2 | a welcome's `origin` is a `welcome-origin`, a small message the adder device signs that names the Welcome by SHA-256, in place of its whole `handshake` deposit; `ws/2.0` envelopes are 524,288 bytes |
| 199 | M§6.9, M§14.1 | sealed introductions use `hpke-base-xwing-sha256-aes256gcm`; no key agreement key is derived from a signing key |
| 256 | M§6.2, M§8.1, M§12.3 | a device holding the identity's controller key renews its siblings' delegations and sends each in a `delegation-renewal` object in the personal group (new object), one at a time for a device; pinned as `delegation-renewal` and `delegation-renewal-send` |
| 251 | M§8.1, M§12.4 | a replaced key agreement key reaches the identity's other devices in a `key-agreement-key` object in the personal group (new object), once no excluded device has a leaf there; pinned as `own-key` and `own-key-send` |
| 253 | M§5.4, M§16 | an `ack_through` the mailbox never issued is refused `mailbox.cursor-invalid` and changes nothing |
| 225 | M§7.1 | a personal group is a group of `kind: personal` whose every leaf is the identity's own; a device takes no second one, and accepts nothing in it from another identity; pinned as `personal-group` |
| 226 | M§7.5, M§14.1, M§14.2 | `successor_of` authorizes nothing at a mailbox; the member's device grants a successor's creator that was a member of the group it holds (`successor-introduction`), once per predecessor per identity |
| 227 | M§5.1, M§5.4, M§6.5 | `MAX_DEPOSIT_BYTES` 294,912 over a deposit's bulk values as text; at most 16 `blobs` and 16 `grants`; a hub drops, for one member, an item that member's mailbox refuses as too large |
| 258 | M§5.1, M§5.4, M§6.5 | a URI and a DID are at most 2,048 characters and a group id 128 of base64url; an item that fits no envelope of a hop is left out by that hop, not retried or sent |
| 260 | M§5.5 | a KeyPackage is kept and served until its MLS lifetime or its delegation ends; past the bound the oldest give way to the new; one that does not verify is refused `policy.blocked` |
| 261 | M§6.5 | what a commit may carry is a closed list, and it changes no group extension but `dsip_conversation` (`commit-form`); a device that cannot process an ordered commit re-joins at once |
| 263 | M§7.2 | the leaves of a direct conversation belong to two identities at most (`direct-group`) |
| 264 | M§6.8 | a `group-record` counts while the device that sent it has a leaf in the personal group (`group-records`); the others send theirs again when a device is removed |
| 265 | M§6.2 | a lapsed leaf does not refuse a Welcome, an invalid one does (`welcome-leaves`) |
| 267 | M§6.5 | a hub sends a `welcome` for every device a commit adds, one the same commit removed too |
| 269 | M§6.2, M§6.8, M§16 | a leaf whose identity's document is not held is unresolved: a device keeps what needs it and asks again, for a day at most; a hub refuses `mailbox.member-unresolved` |
| 268 | M§8.4 | what a device fetches without its user: its own mailbox's copy, within a bound |
| 228 | M§6.2 | how a leaf's delegation stands (`leaf-delegation`): one under a key its subject has since retired is lapsed, not invalid, to a device that held that key, and invalid to one that never did (it re-joins); such a leaf is removed at once after a `compromised` or `lost` rotation, else as an expired one |
| 229 | M§7.5 | a successor may be created before every member has granted; the others are added by an ordinary Add as they grant |
| 230 | M§6.5 | a hub may reuse a member's mailbox resolution briefly for sequenced items only; a `welcome` and a `group-info` are delivered on a fresh one |
| 224 | M§6.5, M§7.3 | the one standalone proposal is a leave (a Remove of a leaf of the proposer's own identity); every other change is a commit carrying its own proposals; pinned as `standalone-proposal` |
| 223 | M§6.4, M§6.5 | a receiver holds an item to its class (`item-form`); the sender of a message of the epoch before is the leaf at its index in that epoch's tree, and only while its device still has a leaf (`epoch-sender`); the hub takes an application message only from a device with a leaf now and in the message's epoch |
| 222 | M§6.2, M§7.3 | the leaves a commit brings (Add, Update, the committer's path leaf) are authenticated and replace only a leaf of the same device and identity; the hub also refuses what is not live, and a commit from a lapsed leaf other than its renewal; lapsed leaves are removed; pinned as `commit-leaves` and `lapsed-leaf` |
| 221 | M§6.5 | a hub takes a `group-info` deposit only when it describes the hub's own view (group id, epoch, tree hash, confirmed transcript hash, a signer that is the depositor's leaf); a refused commit changes nothing in the view |
| 220 | M§6.8, M§8.1, M§8.5, M§12.3 | a device checks the GroupInfo it would join from against what it knows of the group — its own state, or a sibling's `group-record` in the personal group (new object) — and keeps its state until the hub it knew answers `accepted`; pinned as `check: "external-join-from"` |
| 200 | M§4.3, M§5.1, M§5.5, M§6.4, M§14.1 | the binding is `ws/2.0` (524,288-byte envelopes) and `MAX_MLS_BYTES` is 131,072; MLS values are carried inline as in 1.0; a `key-package-fetch` whose KeyPackages do not fit one envelope is answered in parts with `remaining`; introduction caps 32,768 / 45,056 |
| 278 | M§4.1, M§5.4 | a device whose cursor its mailbox no longer knows registers its groups again before it syncs from `null` |
| 277 | M§6.7 | a device keeps the private keys of its `last_resort` KeyPackage when it is used, and joins every group it is added to by it |
| 276 | M§13.2, M§13.4 | the line of text a contact is shown when nobody answers: on the profile card, beside the offer of a voicemail, never in its way; a message offered while the call rings |
