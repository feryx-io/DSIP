**Status:** DRAFT, companion document to DSIP 2.0 (the `reachability-hint` schema is in the v0.8 schema set; the DHT is a hints tier only, §8.1). v0.8 adds `endpoints[].service` (spec-gap 37).

# Draft: DSIP Reachability Hints Profile (`dht-hints/0.1`)

**Status:** draft carried from the v0.7 spec feedback loop (plan §10.4 deliverable 4). Candidate text
for an *optional* profile under §8.5. Nothing here changes §8.1: a hint is never authoritative.

## 1. Purpose

An endpoint whose DID has no DID document (`did:dsip`, core §7.2) — or whose document does not advertise a
reachable signaling endpoint — can publish a **reachability hint**: a signed, expiring statement
of where it can currently be reached. Other endpoints use the hint only to choose which
signaling endpoint to dial; identity, delegation, and session security come entirely from the
signed envelopes of the session itself (§10.2, §12).

## 2. Record format

A hint is a DSIP-JOSE envelope (§10.2) whose payload is:

```json
{
  "dsip": {"core": "2.0", "min_core": "2.0", "profiles": [], "extensions": [], "critical": []},
  "type": "reachability-hint",
  "id": "<ULID>",
  "from": "<subject DID>",
  "subject": "<subject DID>",
  "endpoints": [{"uri": "wss://relay.example/dsip", "bindings": ["ws/2.0"]}],
  "credentials": "<unpadded base64url of SHA-256 of the credential bundle, 43 characters>",
  "seq": 1787262059,
  "issued_at": 1787262059,
  "expires_at": 1787265659
}
```

- `from` MUST equal `subject`. The signing key (`kid`) MUST be a key of the subject or a device
  delegated by the subject (§7.4).
- (2.0, spec-gap 205) A hint's protected header carries `alg` and `kid` and nothing else: no
  `delegations` and no `dsip_keys`. What its verification needs is in its **credential bundle**
  (§2.1), which the hint names in `credentials` by SHA-256. A hint is signed every hour and scheduled
  days ahead (Wake Profile W§4.5), while the keys and delegations that verify it change about once a
  week; carried in every hint they made it about 36 KB, and a week's schedule 9 MB. A hint is now
  about 5.5 KB and the bundle, about 23 KB, is published once. `credentials` is absent only when the
  hint needs nothing: the subject has a DID document and a key of that document signs.
- A hint's encoded envelope MUST NOT exceed 8,192 bytes.
- `endpoints[].uri` MUST be `wss://` (§13.2). `bindings` lists signaling bindings.
- `endpoints[].service` (optional, v0.8) names the DID service type the endpoint stands in for:
  `DSIPSignaling` when absent, `DSIPMailbox` for a Messaging Profile mailbox (which then carries that
  service entry's fields, M§4.2). Hints serve only identities with no document entry of that type,
  and never override one (§8.1).
- The subject's current key agreement delegation (core §7.3; 1.x, spec-gap 179) travels in the bundle (§2.1), not
  in the hint: 1.x's hint member `key_agreement` is not a 2.0 member.
- `dsip.extensions` (1.x, spec-gap 189): a publisher lists here the extensions its identity supports where the
  extension's own text says a hint may state it (core §19.4, `profile-card/1.0`). A node stores and returns such a
  hint as any other and need not know the extension; a hint never lists one in `dsip.critical` for this.
- `seq` MUST equal `issued_at` *(2.0, spec-gap 233; before, any strictly increasing number)*. A node, a reader and
  a waker refuse a hint whose `seq` is another number (`hint-seq`), so no hint outranks the present by more than
  the 300 s a clock may run ahead (§12.9), and among a subject's devices the latest clock wins. Two hints signed in
  one second have one `seq`: §4's rule for that case stands (the held record is kept).
- `expires_at − issued_at` MUST be ≤ 3,600 s (v0.8, spec-gap 96). Publishers SHOULD re-sign at ⅔ of
  the lifetime. A device that will sleep signs the hints of that time beforehand and leaves them with a waker, which
  publishes each at its `issued_at` (1.x, spec-gap 196; Wake Profile W§4.5): they are hints like any other.
- Envelope rules apply, with the core §12.9 exception for hints: the age bound is the record's own
  `expires_at`, not the 300 s replay window — a node stores, replicates and returns a hint, and a
  reader accepts it, while `issued_at` is no more than 300 s in the future and `now < expires_at`.
  The 300 s window would otherwise make every hint unusable 300 s after signing, whatever its TTL,
  and no node that missed the first 300 s could ever store it (measured on the WAN testbed). Replay
  of a hint is harmless: §8.3 discards a lower `seq` and treats identical content as a no-op, so
  `id` deduplication does not apply. ULID/`issued_at` consistency applies unchanged.

Schema: `reachability-hint.schema.json` in the spec schema set.

### 2.1 The credential bundle (2.0, spec-gap 205)

A credential bundle holds what verifies a subject's hints. It is a UTF-8 JSON object obeying core §10.3, of at
most 32,768 bytes:

```json
{
  "subject": "did:dsip:…",
  "keys": ["<key record of the subject>", "<key record of the signing device>"],
  "delegation": {"protected": "…", "payload": "…", "signature": "…"},
  "key_agreement": {"protected": "…", "payload": "…", "signature": "…"}
}
```

- `subject`: the DID whose hints name this bundle.
- `subject` and `keys` are always present; `keys` is empty when no `did:dsip` is involved.
- `keys`: at most 2 key records (core §7.2), unpadded base64url: the subject's when it is a `did:dsip`, and the
  signing device's when a `did:dsip` device signs the hints. A record that is neither is not allowed.
- `delegation` (when a device signs the hints): the DeviceDelegation from the subject to that device (core §7.4),
  an envelope object. Its own protected header carries no `dsip_keys`: the bundle's `keys` serve it.
- `key_agreement` (optional): the subject's current key agreement delegation (core §7.3), an envelope object.
  Publishers whose identity has one SHOULD carry it, so that senders find the key they seal to where they find
  the subject's devices.
- `revocations` *(optional; 2.0, spec-gap 232)*: at most 2 `delegation-revocation` records of the subject (core §7.4),
  envelope objects. A publisher whose identity has revoked a device SHOULD carry them, newest first, until
  D-Delegation after each one's `revoked_at`. Two fit beside the other members within the cap.
- A receiver ignores members it does not know.

Schema: `credential-bundle.schema.json` in the spec schema set.

**A bundle is its bytes.** It is named by SHA-256 of the bytes its publisher made, and it is stored, forwarded and
returned as those bytes, never parsed and written again. It is not signed as a whole and needs no signature: a key
record is checked against the DID it hashes to, and each delegation against its subject's key. Nothing else in a
bundle is believed.

**Checking a bundle.** In this order, refusing the bundle as a whole on the first failure: it is at most 32,768
bytes and parses as that object (`credentials-invalid`); each of `keys` is a key record of the `subject` or of the
`delegation`'s `device` (`credentials-invalid`); `delegation`, when present, verifies as core §7.4 requires with
`subject` the bundle's (`delegation-invalid`); `key_agreement`, when present, verifies as a key agreement
delegation (core §7.3) whose `subject` is the bundle's (`key-agreement-invalid`). Expiry is not checked here: a
delegation's time is judged when a hint is verified with it (§4), at that hint's time. An entry of `revocations`
that does not verify as a revocation by the subject is ignored and refuses nothing.

**When it changes.** A bundle changes when the device's delegation is renewed or the key agreement delegation
changes. A hint names one bundle, so a publisher signs the hints that follow a change with the new bundle's name;
hints already signed keep naming the old one, and stay verifiable for as long as a node holds it.

## 3. Keying and transport

- DHT key = multihash `sha2-256` (`0x12 0x20` ‖ digest) of the **normalized** subject DID:
  `did:` prefix and method lower-cased, method-specific id untouched (so a publisher and a reader need the same
  spelling of the DID).
- Value = the envelope's text frame (compact JSON), forwarded byte-for-byte.
- A credential bundle is a record of its own: DHT key = multihash `sha2-256` of the bundle's bytes, value = those
  bytes. It is content-addressed, so a node checks that the value hashes to the key, and then §2.1, before it
  stores or returns it. A publisher puts the bundle before the first hint that names it, and puts it again as it
  does its hints.
- **Where a record is put (2.0, spec-gap 252).** A Kademlia put stores a record at the nodes closest to a key. A
  bundle is put at the nodes closest to its own key. A hint is put, under its own key, at two places: at the nodes
  closest to that key, and at the nodes closest to the key of the bundle it names. In an overlay with more nodes than
  hold one record the two are different nodes, and a node that held a bundle and no hint that names it would drop
  the bundle after T-Bundle (§4) while the hint is still being read elsewhere. A hint that names no bundle goes to its
  own key's nodes only. Whoever puts a hint on the overlay MUST do all of this each time: a publisher that is a node,
  a node a client publishes through (§10; the client need not post the bundle again), and a node that puts again what
  it holds. The bundle goes first, so that a node that is sent the hint can verify it; a put that fails does not stop
  the others, and the next time repeats them all. A node SHOULD put again what it holds at least every 1,200 s, a
  third of a hint's longest validity: a node that has come nearest to a key since has it from then. A node MUST NOT
  refuse a record because other nodes are closer to its key (what a full store sheds is §4's). Common
  libp2p Kademlia implementations shorten a record's lifetime for each closer node they know, to nothing in the end, and
  acknowledge a record they have not kept (rust-libp2p's `set_record_ttl`, on by default): they must be configured not
  to, a hint having its own `expires_at`. A reader asks for a hint
  by the subject's key alone: the copies beside a bundle are there to keep it.
- Overlay: libp2p Kademlia, protocol `/dsip/hints/2.0` (2.0, spec-gap 200), server mode for nodes that
  accept storage. A node MUST accept Kademlia messages of up to 65,536 bytes, so that a response holds a
  bundle at its 32,768-byte cap and its closer peers. Common libp2p Kademlia implementations default to
  16 KiB messages (rust-libp2p's `DEFAULT_MAX_PACKET_SIZE`), which a bundle exceeds: they must be
  configured for this. `/dsip/hints/0.6` carries 1.0 hints and is not spoken by a 2.0 node. Bootstrap peers are configuration; implementations SHOULD accept several and SHOULD
  persist learned peers across restarts.

## 4. Verification (MUST, at every hop)

Before a node stores, forwards, or returns a record it MUST:

1. (2.0, spec-gap 205) Hold the bundle the hint names in `credentials`: bytes whose SHA-256 is that value, checked
   as §2.1 requires, with `subject` the hint's. A node that does not hold it obtains it, from the publisher (§10)
   or from the overlay by its key (§3), and a hint whose bundle it cannot obtain is not stored
   (`credentials-missing`). A protected header that carries `delegations`, `dsip_keys` or `revocations` is refused (`hint-header`),
   as is a hint over the 8,192-byte cap (`hint-too-large`). A hint whose `seq` is not its `issued_at` is refused in step 2
   (`hint-seq`, §2), after the validity cap and before the future bound. The order of these checks is in the vectors README, kind `dht`.
2. Verify the envelope (§10.2 pipeline) with the bundle's key records and delegation as the ones presented, and
   that `from == subject == verified identity`. The delegation is live at the hint's own time. *(2.0, spec-gap 232)*
   Every revocation that verifies, from **every** bundle the node or reader holds for this subject that passes its
   check (not only the one this hint names), counts in that verification: a hint signed under a delegation one of
   them covers is refused (`delegation-revoked`), whichever bundle it names; each is verified with the key records
   the hint itself is verified with. A record the subject signed can only
   remove authority (core §7.4), so this gives a node and a hint none (§8.1). A node SHOULD keep the revocations it
   has verified for as long as it holds any hint of their subject.
3. Validate the payload against the hint schema.
4. Apply §8.3 against any live record it holds for the key:
   higher `seq` replaces; lower `seq` is discarded; identical content is a no-op; same `seq` with
   different content is a conflict — keep the held record, surface a warning.
5. Treat records past `expires_at` as absent.

A node MUST NOT store a record that fails 1–3 (this is the poisoning defense) and SHOULD count
rejections per remote peer for rate limiting. **Which bundles a node keeps (2.0, spec-gap 244).** A bundle is stored on its own check (§2.1), before the hint
that names it (§3), and any number of distinct valid bundles can be made for a subject. So:

- a bundle that a held, unexpired hint names is **kept**, whatever else arrives. A node holds one record a subject
  (§8.3), so at most one bundle a subject is named at a time;
- a bundle that no held hint names is **provisional**: a node keeps it for T-Bundle (300 s) from when it was put,
  or from when it stopped being named (its hint expired, or a newer hint names another bundle), and then drops
  it. Putting a bundle the node already holds changes nothing;
- a node holds at most 4 provisional bundles for one subject: a fifth makes room by dropping the one that has been
  provisional longest (of two as old, the one put first). The named bundle is not counted and never dropped for it.

A publisher puts the bundle immediately before the hint that names it, and again with each renewal; a waker posts
the bundle a scheduled hint names where a node lacks it (W§4.5). The hint is put beside its bundle too (§3), so the nodes
that hold the bundle hold what names it.

**A full store (2.0, spec-gap 245).** A node's store is bounded, in bytes, at a size the node chooses. At the bound
a node SHOULD shed and not refuse: it makes room for a record that verifies by dropping the hint, with the bundle
it names, that is farthest from the node's own id (the one a node of the overlay is least responsible for,
and that nodes nearer still hold), and drops the newcomer only when the newcomer is the farthest. *(2.0, spec-gap
252)* A hint is as far as the nearer of two keys, its own and that of the bundle it names: a node near the bundle's
key holds the pair for the bundle's sake (§3), and would otherwise shed it first. A
node that only serves the HTTP interface (§10) and has no id sheds the hint nearest its `expires_at`. A node SHOULD
also limit the records it accepts from one remote peer and from one HTTP client in a period, not only the ones it
rejects. None of this is a verdict on a record: a shed record was valid, and its publisher's renewal (§3) restores
it.

A bundle that no held hint names MUST NOT take the place of a hint and its bundle: any number of such bundles can be
made, and no hint need ever name them. A publisher puts a bundle before the hint that names it (§3), so a node SHOULD
keep a part of its bound for them, small beside the rest, in which they give way to each other only.

## 5. Reading

A reader MUST collect **all** records returned for a key, apply §4 to each (obtaining each bundle as a node
does), and select the
winner by §8.3. The winner's bundle is where the reader takes the subject's key record and key agreement
delegation from. Taking the first record returned is non-conformant. The selected hint MUST be
presented to users and logs as hint-sourced, never as an authoritative endpoint.

## 6. Privacy statement (normative)

Publishing a hint discloses, to anyone who knows the subject DID, the subject's current relay
and the fact that it published recently. It is an explicit opt-in. Presence records (§9.4) MUST
NOT be published to this overlay. Querying a key discloses interest in that DID to the nodes
closest to the key.

## 7. Known limits (informative)

Sybil and eclipse are not addressed: a hostile majority near a key can withhold records or
serve stale-but-valid ones; it cannot forge them. Bootstrap entry points are a censorship point
for newcomers. Identities cost nothing and each may hold a hint and its bundle for an hour, so a party with many can
fill nodes; §4's shedding keeps a full node serving the keys nearest it and claims nothing more. See `docs/dht-findings.md`.

## 8. Registry entries requested

- `dsip-profile`: `dht-hints/0.1` (optional).
- message type `reachability-hint` (not a session message; §12.1 unaffected).
- `dsip-info-about` unchanged.

## 9. Pkarr carrier (withdrawn in 2.0, spec-gap 201)

1.0 let a `did:key` identity carry its hint, and a pointer to its devices, on the BitTorrent Mainline DHT through
Pkarr (v0.9–v0.10, spec-gap 105). 2.0 withdraws it. BEP 44 fixes the item's key and signature to Ed25519 and its value
to 1,000 bytes: a 2.0 hint cannot be signed there, and a `did:dsip` key record alone is three times too big. A Pkarr hint would be
the one record in 2.0 a quantum adversary could forge. A hint never carries authority (§8.1), so such a forgery would
cost misdirection, not impersonation, but it would also be a classical-only path left in a post-quantum protocol.
Hints travel on the overlay (§3) and over HTTP (§10).

## 10. HTTP access (v0.11)

A node MAY serve hints over HTTP for clients that cannot join a DHT: browsers, which have no UDP and no libp2p, and
light clients. It is the same tier as the DHT. A client verifies everything it receives exactly as it would from the
DHT (§4). **Withholding, or serving an older hint, is a node's only power**: it cannot forge one.

| request | answer |
|---|---|
| `GET /dsip/v1/hints/<did>` | 200 `{"hints": ["<record>", …], "credentials": ["<bundle>", …]}`: the §2 records held for the DID, each verified and unexpired, and the bundles they name, each as a JSON string of its bytes; `[]` when there are none |
| `POST /dsip/v1/hints` | a §2 record: 202 stored, or put at other nodes only, which a body with `"held": false` says; 409 a held record wins (§8.3); 424 the node does not hold the bundle it names; 503 no place for it here (§4 "A full store") and no other node took it; 400 rejected |
| `POST /dsip/v1/credentials` | a §2.1 bundle, as its bytes: 204 stored, or held already; 503 no place for it (§4); 400 rejected |
| `GET /dsip/v1/tn/<tn>` | 200 `{"bindings": [...]}`: number bindings (Number Attestation N§6, draft), when the node serves numbers; else 404 |
| `PUT /dsip/v1/tn/<tn>` | a number binding: 204 stored or the same one held; 409 an older one, or the set is full; 400 rejected |

- The Pkarr relay interface (`/<z32>`) of 1.0 is withdrawn with §9 (spec-gap 201).
- **`/dsip/v1/hints` is the overlay's.** A posted record is verified as §4 requires before it is stored or put on the
  overlay, and §8.3 decides between it and a held record.
- **503 is no verdict on the record** (2.0, spec-gap 245). It SHOULD carry `Retry-After`, and a publisher then tries
  another node it knows.
- **Bundles (2.0, spec-gap 205).** A publisher posts a hint; answered 424, it posts the bundle and then the hint
  again. It never assumes a node still holds a bundle. A posted bundle is checked as §2.1 requires and put on the
  overlay under its own key (§3).
- **Answers** carry `Access-Control-Allow-Origin: *`. A node MAY limit request rates, answering 429.
- **Pointing a client at a node** is configuration (spec-gap 114: a client is given its nodes by
  the origin that serves it or by hand, never by its relay's `hello`). Nothing in DSIP makes any node authoritative.

