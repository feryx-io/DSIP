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
  "endpoints": [{"uri": "wss://relay.example/dsip", "bindings": ["ws/1.0"]}],
  "seq": 1787262059,
  "issued_at": 1787262059,
  "expires_at": 1787265659
}
```

- `from` MUST equal `subject`. The signing key (`kid`) MUST be a key of the subject or a device
  delegated by the subject (§7.4); the delegation MAY be presented in the protected header
  `delegations` array so that nodes can verify without any external lookup.
- (2.0, spec-gap 197) A hint of a `did:dsip` subject MUST carry in `dsip_keys` (core §7.2) the key
  record of the subject and, when a device signs, of the device. A hint is where a stranger first
  meets a `did:dsip` identity's keys, so nodes and readers verify it without any other source.
- `endpoints[].uri` MUST be `wss://` (§13.2). `bindings` lists signaling bindings.
- `endpoints[].service` (optional, v0.8) names the DID service type the endpoint stands in for:
  `DSIPSignaling` when absent, `DSIPMailbox` for a Messaging Profile mailbox (which then carries that
  service entry's fields, M§4.2). Hints serve only identities with no document entry of that type,
  and never override one (§8.1).
- `key_agreement` (optional, 1.x, spec-gap 179): the subject's current key agreement delegation (core §7.3; an
  X-Wing key in 2.0), an envelope object (`{protected, payload, signature}`, §10.2) as the `delegations` header carries delegations. Publishers whose identity has one SHOULD carry it, so that senders find the key they seal to where they
  find the subject's devices.
- `dsip.extensions` (1.x, spec-gap 189): a publisher lists here the extensions its identity supports where the
  extension's own text says a hint may state it (core §19.4, `profile-card/1.0`). A node stores and returns such a
  hint as any other and need not know the extension; a hint never lists one in `dsip.critical` for this.
- `seq` MUST be strictly increasing per subject across publications. Using `issued_at` as `seq`
  satisfies this for a single publisher clock; multi-device publishers SHOULD coordinate or
  accept that the latest clock wins.
- `expires_at − issued_at` MUST be ≤ 3,600 s (v0.8, spec-gap 96). Publishers SHOULD re-sign at ⅔ of
  the lifetime. A device that will sleep signs the hints of that time beforehand and leaves them with a waker, which
  publishes each at its `issued_at` (1.x, spec-gap 196; Wake Profile W§4.5): they are hints like any other.
- Envelope rules apply, with the core §12.9 exception for hints: the age bound is the record's own
  `expires_at`, not the 300 s replay window — a node stores, replicates and returns a hint, and a
  reader accepts it, while `issued_at` is no more than 300 s in the future and `now < expires_at`.
  The 300 s window would otherwise make every hint unusable 300 s after signing, whatever its TTL,
  and no node that missed the first 300 s could ever store it (measured on the WAN testbed). Replay
  of a hint is harmless: §8.3 discards a lower `seq` and treats identical content as a no-op, so
  `id` deduplication does not apply. ULID/`issued_at` consistency and the 65,536-byte cap apply
  unchanged. (2.0, spec-gap 200) A hint that carries a delegation, two key records and a
  `key_agreement` is about 34 KB; the cap still holds it.

Schema: `reachability-hint.schema.json` in the v0.8 spec schema set.

## 3. Keying and transport

- DHT key = multihash `sha2-256` (`0x12 0x20` ‖ digest) of the **normalized** subject DID:
  `did:` prefix and method lower-cased, method-specific id untouched.
- Value = the envelope's text frame (compact JSON), forwarded byte-for-byte.
- Overlay: libp2p Kademlia, protocol `/dsip/hints/2.0` (2.0, spec-gap 200), server mode for nodes that
  accept storage. A node MUST accept Kademlia messages of up to 131,072 bytes, so that a response holds a
  hint at the 65,536-byte cap and its closer peers. Common libp2p Kademlia implementations default to
  16 KiB messages (rust-libp2p's `DEFAULT_MAX_PACKET_SIZE`), which a 2.0 hint exceeds: they must be
  configured for this. `/dsip/hints/0.6` carries 1.0 hints and is not spoken by a 2.0 node. Bootstrap peers are configuration; implementations SHOULD accept several and SHOULD
  persist learned peers across restarts.

## 4. Verification (MUST, at every hop)

Before a node stores, forwards, or returns a record it MUST:

1. Verify the envelope (§10.2 pipeline) and that `from == subject == verified identity`.
2. Validate the payload against the hint schema. A `key_agreement` member must verify as a key agreement delegation
   (core §7.3) whose `subject` is the hint's `subject`; a hint whose member does not is refused as a whole
   (`key-agreement-invalid`), as its publisher signed it.
3. Apply §8.3 against any live record it holds for the key:
   higher `seq` replaces; lower `seq` is discarded; identical content is a no-op; same `seq` with
   different content is a conflict — keep the held record, surface a warning.
4. Treat records past `expires_at` as absent.

A node MUST NOT store a record that fails 1–2 (this is the poisoning defense) and SHOULD count
rejections per remote peer for rate limiting.

## 5. Reading

A reader MUST collect **all** records returned for a key, apply §4 to each, and select the
winner by §8.3. Taking the first record returned is non-conformant. The selected hint MUST be
presented to users and logs as hint-sourced, never as an authoritative endpoint.

## 6. Privacy statement (normative)

Publishing a hint discloses, to anyone who knows the subject DID, the subject's current relay
and the fact that it published recently. It is an explicit opt-in. Presence records (§9.4) MUST
NOT be published to this overlay. Querying a key discloses interest in that DID to the nodes
closest to the key.

## 7. Known limits (informative)

Sybil and eclipse are not addressed: a hostile majority near a key can withhold records or
serve stale-but-valid ones; it cannot forge them. Bootstrap entry points are a censorship point
for newcomers. See `docs/dht-findings.md`.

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
| `GET /dsip/v1/hints/<did>` | 200 `{"hints": ["<record>", …]}`, the §2 records held for the DID, each verified and unexpired; `[]` when there are none |
| `POST /dsip/v1/hints` | a §2 record: 202 stored; 409 a held record wins (§8.3); 400 rejected |
| `GET /dsip/v1/tn/<tn>` | 200 `{"bindings": [...]}`: number bindings (Number Attestation N§6, draft), when the node serves numbers; else 404 |
| `PUT /dsip/v1/tn/<tn>` | a number binding: 204 stored or the same one held; 409 an older one, or the set is full; 400 rejected |

- The Pkarr relay interface (`/<z32>`) of 1.0 is withdrawn with §9 (spec-gap 201).
- **`/dsip/v1/hints` is the overlay's.** A posted record is verified as §4 requires before it is stored or put on the
  overlay, and §8.3 decides between it and a held record.
- **Answers** carry `Access-Control-Allow-Origin: *`. A node MAY limit request rates, answering 429.
- **Pointing a client at a node** is configuration (spec-gap 114: a client is given its nodes by
  the origin that serves it or by hand, never by its relay's `hello`). Nothing in DSIP makes any node authoritative.

