# DSIP Wake Profile (`wake/0.1`)

**Status:** DRAFT, companion profile to DSIP 2.0. Cite as `W§n`. It collects spec-gaps 169–175, decided 2026-10-31
("all (a)") on the outline (`impl/docs/wake-profile-outline.md`); erratum 2026-10-31 (W§5.2 `session`, W§6
`on_behalf_of`: an invite carries neither field), found implementing the relay; spec-gap 176 (W§4.2, a mailbox's
owner operation) decided 2026-11-01, found implementing the mailbox; spec-gap 178 (W§3, W§5.3: an iOS device's two
APNs tokens) decided 2026-11-06, found implementing the iOS app; spec-gap 196 (W§4.5, the hint schedule) decided
2026-11-30, found on the public mailboxes. It adds message types, a credential
and a capability member, which §11.4 allows in 1.x (spec-gap 163 (a)). Schemas: `v1.0/dsip-wake-schemas-draft/`.
Conformance: the `wake/` vectors.

The core already assigns the job: reaching a device that is asleep "is the responsibility of the relay
store-and-forward layer", mobile wake-up "requires platform push services, which are centralized", and "the push
payload need carry nothing but a wake signal" (§13.3). This profile says how a device asks to be woken, who may wake
it, and what a wake carries. iOS and Android end a background app's sockets; without a wake, a phone rings only while
its app is open.

## W§1 Scope

This profile defines:

- the **push gateway**, a service identity that holds an app publisher's push credentials and forwards wakes (W§2);
- **enrolment**: a device gives a gateway its platform push token and receives an opaque **handle** (W§3);
- **registration**: a device permits each of its **wakers**, its relay and its mailbox, to wake it (W§4);
- **waking**: when a waker wakes a device, and what a wake carries (W§5, W§6);
- the profile's timers (W§7), reason tokens (W§8) and security considerations (W§9).

Out of scope: Web Push (RFC 8030), which needs no gateway; notifications shown to the person (a wake is not a
notification; the woken app decides what to show); how an app reports a call to the platform's call screen.
Reachability never depends on a wake: a waker that does not implement this profile delivers as §13.3 says.

## W§2 Roles

- **Device**: one app install, a delegated device (§7.4). It holds a platform push token: an FCM registration token on
  Android; on iOS two, a PushKit VoIP token for calls and an APNs alert token for messages, as APNs takes each for
  its own topic only (spec-gap 178).
- **Push gateway**: a `service`-class identity (§7.1) run by the app's publisher, the only party holding the APNs key
  and FCM account the app's pushes need. Its DID document names a service entry of type `DSIPWake` whose
  `serviceEndpoint` is an `https` URI.
- **Waker**: a relay (§13.6) for calls, or a mailbox (M§4) for messages, that serves the device's identity.

```
device ──wake-enrol (platform token)───────────────────────► gateway
device ◄────────────────────────────── wake-accepted (handle) gateway
device ──wake-register (registration naming the waker)─────► relay / mailbox
         … the device sleeps; an invite for it is held (§13.3) …
relay ───wake (registration, kind, session, sealed hint)───► gateway ──► APNs / FCM ──► device
device ──hello (§13.2)─────────────────────────────────────► relay, which flushes the held invite as usual
```

A wake never carries the traffic: the woken device binds and receives it through DSIP, signed end to end.

Every message of this profile names `wake/0.1` in `dsip.profiles`.

### W§2.1 Reaching the gateway (spec-gap 173)

A device or a waker sends the gateway one signed envelope (§10.2) as the body of an HTTPS `POST` to its `DSIPWake`
endpoint, `Content-Type: application/dsip+json`. The gateway answers `200` with one signed envelope: `wake-accepted`,
or a core `error` whose `in_reply_to` names the request and whose `reason` is a W§8 token. Every other HTTP status is
a transport failure. The gateway verifies the request as any receiver does (§10.2, §12.9, the 300 s replay window,
its own `seen_ids`); `to` is the gateway's DID.

## W§3 Enrolment at the gateway (spec-gaps 173, 175, 178)

A device makes a **wake key**: a `did:dsip` (§7.2) for this enrolment, never used for anything else (2.0, spec-gap 197). It sends, with the wake key's record in `dsip_keys`:

```json
{
  "dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["wake/0.1"], "extensions": [], "critical": []},
  "type": "wake-enrol",
  "id": "01K8S0E8M0000000000ENROL001",
  "from": "did:dsip:wakekey",
  "to": "did:web:push.dsip.example",
  "provider": "apns",
  "app": "org.dsip.app.voip",
  "environment": "production",
  "token": "<the platform token>",
  "issued_at": 1790000000,
  "expires_at": 1790000030
}
```

- `from` is the `did:dsip` of the wake key, which signs the envelope. It has no delegation and names no identity: the
  gateway never learns the device's DID (spec-gap 175).
- `provider`: registry `dsip-wake-provider` (W§8.2), `apns` or `fcm`.
- `app`: the APNs topic of the token, the bundle ID with `.voip` for a PushKit VoIP token or the bundle ID for an
  alert token, or the FCM project ID.
- `environment`: APNs only, `production` (the default) or `sandbox`. Ignored for `fcm`.
- `token`: the platform token, at most 4,096 characters.

The gateway refuses an app or provider it does not push for with `wake.unsupported-app`, and otherwise answers
`wake-accepted` with `handle`: an opaque string of at most 512 base64url characters that only it can read, standing
for the provider, the app, the environment, the token and the wake key. How it makes one is its own choice (an AEAD
of those values under a key of its own keeps it stateless). A new platform token means a new enrolment. An enrolment
is one token: an iOS device enrols its VoIP token and its alert token apart, each under its own wake key, and has a
handle for each (spec-gap 178).

```json
{
  "dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["wake/0.1"], "extensions": [], "critical": []},
  "type": "wake-accepted",
  "id": "01K8S0E8M1000000000ACCEPT01",
  "from": "did:web:push.dsip.example",
  "to": "did:dsip:wakekey",
  "in_reply_to": "01K8S0E8M0000000000ENROL001",
  "handle": "<opaque>",
  "issued_at": 1790000001,
  "expires_at": 1790000031
}
```

## W§4 Registration with a waker (spec-gaps 169, 170, 174)

### W§4.1 The registration

A **registration** is a credential in the delegation's form (§7.4): a DSIP-JOSE envelope whose payload is

```json
{
  "type": "WakeRegistration",
  "key": "did:dsip:wakekey",
  "waker": "did:web:relay.example.com",
  "gateway": "did:web:push.dsip.example",
  "handle": "<opaque>",
  "issued_at": 1790000002,
  "expires_at": 1792592002
}
```

signed by the wake key, `kid` a key of `key`. It is the named waker's permission to ask the named gateway to wake
the handle, and no one else's (spec-gap 169). Like a delegation it is verified by its signature and its fields, with
no replay window: it is presented for its whole lifetime. `expires_at` − `issued_at` is at most W-Registration
(W§7).

### W§4.2 `wake-register` (spec-gaps 170, 176)

A device sends its registration to a waker over its binding (§13.2):

```json
{
  "dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["wake/0.1"], "extensions": [], "critical": []},
  "type": "wake-register",
  "id": "01K8S0E8M2000000000REGIST01",
  "from": "did:dsip:bobphone",
  "to": "did:web:relay.example.com",
  "registration": {"protected": "…", "payload": "…", "signature": "…"},
  "seal_key": "<unpadded base64url of a 1,216-byte X-Wing encapsulation key>",
  "kinds": ["call", "call-ended"],
  "issued_at": 1790000002,
  "expires_at": 1790000032
}
```

- `seal_key` (optional): the X-Wing encapsulation key a relay seals W§6's hint to (2.0, spec-gap 199). Without it no hint is sent.
- `kinds` (optional): the W§5 kinds the device wants; absent, every kind the waker sends.
- `callers` (optional; 2.0, spec-gap 242): whom the device is woken for, a token of registry `dsip-wake-callers`: `any`
  (every held invite and stored item, as W§5.1 lists them) or `granted` (W§5.1 "Whose call"). Absent, it is `any`. A
  waker that does not know the token reads it as `granted`.
- `remove: true` in place of `registration`, `seal_key`, `kinds` and `callers` ends the device's registration at this waker.

The waker verifies the envelope as any message on the binding, then, in this order, refusing with a core `error`:

1. the registration verifies: its signature by a key of `key` (a `did:dsip`, resolved as §7.2 from the key record the registration's protected header carries in `dsip_keys`), its payload of the
   `WakeRegistration` schema; otherwise `wake.registration-invalid`;
2. `waker` is this waker's DID; otherwise `wake.waker-mismatch`;
3. `issued_at` < `expires_at` ≤ `issued_at` + W-Registration, `expires_at` > now, `issued_at` ≤ now + 300 s;
   otherwise `wake.registration-invalid`;
4. the waker will use `gateway`: its own policy, which MAY admit any; otherwise `wake.gateway-unknown`.

It answers `wake-accepted` and keeps one registration per device: the `wake-register` signer's device DID. A new one
replaces it. A device registers the handle whose push suits the waker's kinds: with a relay (`call`, `call-ended`) an
iOS device's VoIP handle, with a mailbox (`message`) its alert handle (spec-gap 178). No capability is needed beyond binding's (§13.2; M§4.3 for a mailbox). A mailbox treats `wake-register`
as an owner operation (M§4.1) before these checks: an identity it does not serve enrols by it, or is refused
`mailbox.not-served` (spec-gap 176).

### W§4.3 When a registration ends (spec-gap 174)

A waker forgets a device's registration:

- at its `expires_at`;
- when the device sends another (replaced) or `remove: true`;
- when the gateway answers a `wake` with `wake.registration-ended`, `wake.not-authorized`, or any `wake.*` token it
  does not know (W§8);
- when the device's delegation is revoked or expires (§7.4);
- when the waker forgets the device: a relay at the end of §13.3's retention window, a mailbox when the device stops
  being a registered device (M§4.4).

*(2.0, spec-gap 275)* A relay that keeps resting presence records drops a device's when its registration ends, or no longer
wakes it for calls (P§13.2).

A device registers again on every binding at which its registration has less than half its lifetime left, and at
once when its platform token changes.

### W§4.4 Advertising

A waker that implements this profile says so in its `hello` capabilities (§13.2, §11.4):

```json
"wake": {"profiles": ["wake/0.1"], "kinds": ["call", "call-ended"]}
```

`kinds` lists the W§5 kinds it sends. A device does not send `wake-register` to a waker that does not advertise the
profile. The core's informative `push_wake` capability is not read by this profile.

A waker that keeps hint schedules (W§4.5) adds `"hint_schedule": true` to the member. A device does not send
`hint-schedule` to a waker that does not.

### W§4.5 The hint schedule (spec-gap 196)

An identity with no DID document is found through its reachability hint (§8.1; the DHT Hints Profile), for its relay
and for its mailbox (M§4.2). A hint lives at most an hour and only a device of the identity signs one, so an hour
after its devices sleep nothing finds the identity: nothing is then held for it, and W§5 never wakes it. A device
therefore leaves the hints of the time it will be asleep with a waker, which publishes each when its time comes.

A device signs **scheduled hints**: reachability hints exactly as the Hints Profile §2 defines them, each with an
`issued_at` in the future, `seq` equal to its `issued_at`, and the endpoints the device has now. It sends them over
its binding:

```json
{
  "dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["wake/0.1"], "extensions": [], "critical": []},
  "type": "hint-schedule",
  "id": "01K8S0E8M2000000000SCHEDL01",
  "from": "did:dsip:bobphone",
  "to": "did:web:mbx.example.com",
  "replace": true,
  "credentials": "<the credential bundle the hints name, as a JSON string of its bytes>",
  "hints": [{"protected": "…", "payload": "…", "signature": "…"}],
  "issued_at": 1790000002,
  "expires_at": 1790000032
}
```

- `hints`: at most 64 scheduled hints, each an envelope object as the `delegations` header carries delegations. The
  §13.2 frame cap bounds a message: about 26 fit one with their bundle and 30 without (2.0: a hint is about 5.5 KB, Hints Profile §2).
- `credentials` (optional; 2.0, spec-gap 205): the credential bundle the hints name (Hints Profile §2.1). The
  waker checks it as that section requires and keeps it with the schedule. A message whose hints name a bundle the
  waker does not hold for this device, and that does not carry it, is refused (`wake.schedule-invalid`); the device
  then sends the message again with the bundle. A waker keeps a bundle for as long as it holds a hint that names it.
- `replace: true` (optional): the waker first drops every scheduled hint it holds for this device. With an empty
  `hints` it ends the schedule.

The waker verifies the envelope as any message on the binding, then, in this order, refusing with a core `error`:

1. every hint verifies as the Hints Profile §4 steps 1–2 require, with the clock at that hint's own `issued_at`
   (so its delegation is live then, and `expires_at` − `issued_at` ≤ 3,600 s), and its `subject` is the identity the
   device is bound for; otherwise `wake.schedule-invalid`;
2. the hints are in order: each `seq`, and each `issued_at`, is greater than that of the one before it; otherwise
   `wake.schedule-invalid`;
3. no hint's `issued_at` is more than W-Schedule after now, and the device would hold at most 256 scheduled hints;
   otherwise `wake.schedule-too-long`.

The checks of 1 and 2 are made of every hint before 3 is looked at. A waker checks nothing else of a hint: any device
of the identity may have signed it. (That its `seq` is its `issued_at` is part of verifying it: Hints Profile §2, spec-gap 233.)

It answers `wake-accepted` and keeps the hints for the device, by `seq`: one it already holds with the same `seq` is
replaced. A mailbox treats `hint-schedule` as an owner operation (M§4.1), as it does `wake-register`.

**Publishing.** When a scheduled hint's `issued_at` has come, the waker publishes it to the hints tier as its
publisher would (Hints Profile §3, §10), with the bundle it names where a node lacks it, and holds it no longer. Of several whose time has come at once (the waker
was away), only the one with the highest `seq` is published, and none that has expired. The waker signs nothing and
changes nothing: it can publish a scheduled hint, or withhold it, and that is all (Hints Profile §10).

**When a schedule ends.** A waker drops a device's scheduled hints when the device sends `replace: true`, when the
device's delegation is revoked (§7.4), and when the waker forgets the device (W§4.3).

**The device.**

- It spaces scheduled hints so that each is published before the one before it expires: `issued_at` values at most
  ⅔ of the hint's lifetime apart (Hints Profile §2).
- A scheduled hint outranks, when its time comes, any hint the device published before then (§8.3: a higher `seq`
  wins). A device whose endpoints change (another relay, another mailbox) MUST replace its schedule before it
  publishes a hint that names them, and a device that leaves a waker ends its schedule there.
- It renews the schedule when less than half of it is left, and a schedule never reaches past the device's
  delegation.
- (2.0, spec-gap 205) It renews by **adding** the hints of the time not yet covered, without `replace`: the hints
  it left before stay as they are. It replaces a schedule only when what the hints say has changed: its endpoints,
  or the bundle they name (a renewed delegation). A day's 36 hints are about 200 KB; a week's 252, sent again every
  day, would be 1.4 MB a day for nothing.
- While awake it publishes its own hints as before. One with the same endpoints as the schedule's needs no change to
  the schedule.

One identity has one hint (§8.3). The devices of an identity that keep schedules at different wakers, or name
different relays, take turns as the latest clock wins, as multi-device publishers already do (Hints Profile §2).

## W§5 Waking (spec-gaps 172, 173, 195)

### W§5.1 When

A waker wakes a device that has a registration, is not bound, and whose registration's `kinds` (if any) include the
kind:

- **`call`** (a relay): when it holds an `invite` for the device (§13.3): addressed to the device, or to its identity
  and held for the device as one of the attempt's legs (§12.7). One per held invite per device.
- **`call-ended`** (a relay): when an `invite` it woke the device for stops being held before the device bound: the
  initiator's `cancel` dropped it, or it expired. Apple requires a woken app to report a call at once; this ends that
  call on the screen. Once the device binds, the held invite is flushed and the call proceeds, or ends, through DSIP.
- **`message`** (a mailbox): when it stores an item for the device's identity (M§5.2), other than an `ephemeral`
  deposit (M§11.2), which is never stored. At most one per W-Coalesce per device; the device's binding starts the
  count afresh.

**Whose call (2.0, spec-gap 242).** A first-contact request never rings (core §19.4), and a wake is sent before the
device has judged anything. A device that registers `callers: granted` is therefore woken only for what its
identity asked for:

- a relay sends it a `call` wake only for an `invite` that presents a grant which admits the caller. An `invite` MAY
  carry `claims` with `{"type": "dsip-grant", "grant": <the signed grant envelope>}`, as a `subscribe` does (core
  §9.3); the `grant` member stays the id it is. The grant admits when it verifies as a `grant` (core §19.4) signed by
  a device the relay knows to act for the invited identity (core §7.4, with what the relay holds: it asks nobody),
  its `to` is the caller's identity, its `scope` contains `dsip.invite`, its `valid_until` is ahead, and the relay
  holds no revocation of it. An invite that presents none, or one that does not admit, is held and delivered like
  any other (§13.3) and wakes nobody, so the caller sees what it sees of any sleeping callee. A relay keeps no
  record of grants for this: what admits is presented each time;
- a mailbox sends it no `message` wake for a stored `introduction`, nor for a `grant` that answers no introduction
  its owner sent (M§14.1); both wait for the device's next sync.

A device whose policy admits callers without a grant (an allow list, an open line) registers `any`, or is not woken
for them. A caller SHOULD present the grant it holds on every `invite` it sends under one.

**Knowing a device is gone (spec-gap 195).** A device that sleeps or changes network seldom closes its connection,
and while the connection stands the device is bound and is not woken. A waker therefore MUST do what §13.2 recommends
of a relay: send a WebSocket Ping after W-Ping without a frame from the device, and close a connection from which no
frame arrived for W-Silent, neither a Ping nor a Pong. The binding ends with the connection, and the device is woken
from then on. A mailbox's connections are §13.2's, and the same holds for it.

Nothing about a wake changes call signaling. A device that binds in time receives the held invite as §13.3 says; one
that does not is unreachable like any other, and the initiator's T-Establish (§12.9) ends the attempt.

**Time to wake (2.0, spec-gap 266).** A push can take longer to reach a device than T-Establish's default of 15 s, and
nothing tells the initiator that the device it calls sleeps: until the device binds, an attempt that is held looks like
any other (§19.4). An initiator that calls people's devices SHOULD therefore run T-Establish longer than the default, within
§12.9's bounds: 45 s is RECOMMENDED. Its invite's validity SHOULD be at least as long: the relay holds the invite, and the
gateway's push lives, only until `expires_at` (W§5.2), so a longer wait for a shorter invite waits for nothing. Its user
interface SHOULD NOT present the attempt as ringing before a `ringing` progress arrives (§12.10).

### W§5.2 `wake`

```json
{
  "dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["wake/0.1"], "extensions": [], "critical": []},
  "type": "wake",
  "id": "01K8S0E8M3000000000WAKE0001",
  "from": "did:web:relay.example.com",
  "to": "did:web:push.dsip.example",
  "registration": {"protected": "…", "payload": "…", "signature": "…"},
  "kind": "call",
  "session": "01K8S0E8M3000000000INVITE01",
  "sealed": {"alg": "hpke-base-xwing-sha256-aes256gcm", "enc": "…", "ct": "…"},
  "deliver_by": 1790000060,
  "issued_at": 1790000030,
  "expires_at": 1790000060
}
```

- `registration`: the device's, exactly as received.
- `kind`: registry `dsip-wake-kind` (W§8.2). An unknown kind is treated as `message`.
- `session`: the session id, which is the invite's `id` (§12.2), required for `call` and `call-ended`, absent
  otherwise.
- `sealed`: W§6, `call` only, optional.
- `deliver_by`: after it the wake is useless. For `call` the held invite's `expires_at`; for `call-ended` the time
  of the drop plus W-Call-Ended; for `message` the time of the item plus W-Coalesce.

A waker MAY retry a `wake` that failed in transport (W§2.1) once, before `deliver_by`. It never resends one that was
answered.

### W§5.3 At the gateway

The gateway verifies the envelope (W§2.1), then refuses in this order:

1. `wake.not-authorized` unless every one holds: `handle` is one it issued; the registration verifies (W§4.2 step 1)
   and its `key` is the handle's wake key; its `waker` is the `wake`'s `from`; its `gateway` is the gateway's own
   DID; its times are those W§4.2 step 3 asks of a waker (`issued_at` < `expires_at` ≤ `issued_at` + W-Registration,
   `expires_at` after now, `issued_at` ≤ now + 300 s; 2.0, spec-gap 243: the bound was asked of the waker only);
2. `wake.registration-ended` when the device has revoked the waker at this gateway (below);
3. `wake.expired` when `deliver_by` ≤ now.

**`wake-revoke` (2.0, spec-gap 243).** A device ends a waker's permission at the gateway itself, whatever the waker
does with a `remove`. It sends the gateway, as it sends `wake-enrol` (W§2.1) and signed by the same wake key, a
`wake-revoke` with `handle` and, optionally, `waker` (a DID). The gateway refuses it with `wake.not-authorized` unless
`handle` is one it issued and `from` is that handle's wake key, and otherwise answers `wake-accepted`. From then,
and until W-Registration + 300 s after it received the revocation (a registration may be issued up to 300 s ahead,
W§4.2 step 3, so by then none that could have been accepted when the revocation came is still live), it answers every `wake` under that handle from that waker, or from any waker when `waker` is absent, with
`wake.registration-ended`, which a waker already acts on (W§4.3). A wake under a registration the device signs afterwards for
the same handle and waker is answered the same until then: a device that returns to a waker enrols again and uses
the new handle. A device SHOULD send `wake-revoke` when it sends `remove`, when it stops using a waker, and when a
`remove` is not acknowledged. The gateway keeps the revocation across a restart (core §12.9).

Otherwise it forwards to the handle's provider and answers `wake-accepted` with no `handle`. "Accepted" means
handed to the provider, never delivered: neither APNs nor FCM reports delivery. The push's **class** is `call` for
`call` and `call-ended`, `message` otherwise:

| class | APNs | FCM |
|---|---|---|
| `call` | `apns-push-type: voip`, priority 10, topic the handle's `app` | `priority: high` data message |
| `message` | `apns-push-type: alert` with `mutable-content: 1`, priority 10, topic the handle's `app` | `priority: high` data message |

The expiry is `deliver_by` (APNs `apns-expiration`, FCM `ttl`, at least 0). The data the app receives is, as compact
JSON (APNs: a top-level key beside `aps`; FCM: one data field, `dsip-wake`, holding it as a string):

```json
{"dsip-wake": {"kind": "call", "waker": "did:web:relay.example.com", "session": "01K8S0E8M3000000000INVITE01", "sealed": {"alg": "…", "enc": "…", "ct": "…"}}}
```

with `session` and `sealed` only when the `wake` had them. When the provider reports the token unknown (APNs 410,
FCM `UNREGISTERED`), the gateway answers that and every later wake for the handle `wake.registration-ended`. It
bounds wakes per handle and per waker, answering `transport.rate-limited` with `retry_after`.

### W§5.4 At the device

The woken app binds to the waker named in the data (and its other relays, as usual). On iOS a `call` is reported to
CallKit at once, a `call-ended` reports the call it names ended (or a call ended at once, if none is shown), and a
`message` is handled by a notification service extension that may sync before showing anything. A call shown from
a wake whose invite has not arrived within T-Establish's maximum (60 s, §12.9) is ended. A wake proves nothing: the
app trusts only what arrives through DSIP and verifies (§8.1).

## W§6 What a wake shows (spec-gap 171)

The gateway and the provider see every wake, so a `call`'s caller travels sealed. `sealed` is HPKE base mode with the
suite of §10.4 (`hpke-base-xwing-sha256-aes256gcm`) to the registration's `seal_key`, `info`
`"dsip wake hint v1"`, AAD the UTF-8 of the `session`. The plaintext is the compact JSON
`{"from":"<the invite's from>","on_behalf_of":"<the identity its signer acts for>"}`, followed by spaces to exactly
256 bytes; a hint that would be longer is not sent. An invite carries no `on_behalf_of`: the identity is the subject of
the delegation binding its signer (§7.4), which the relay knows from the caller's binding (§13.2); it is left out
when it is the `from` itself.

(2.0, spec-gap 200) With X-Wing the `sealed` member is about 1.9 KB (a 1,120-byte `enc`), and the data the app
receives about 2.2 KB, within the 4 KB of an APNs alert or FCM data message and the 5 KB of a VoIP push.

The app opens it, shows the contact it already holds for the DID (or "unknown"), and replaces that with what the
verified invite says once it arrives. The hint is the relay's claim: the app MUST NOT treat it as the caller's
identity, and MUST show a call from a DID it does not know as from an unknown caller.

## W§7 Timers

| timer | value | meaning |
|---|---|---|
| W-Registration | 2,592,000 s (30 days) | the longest registration, `expires_at` − `issued_at` |
| W-Coalesce | 60 s | a mailbox's minimum gap between `message` wakes to one device |
| W-Call-Ended | 60 s | how long a `call-ended` wake is worth delivering |
| W-Schedule | 604,800 s (7 days) | how far ahead a scheduled hint's `issued_at` may be (W§4.5) |
| W-Ping | 30 s | a waker's Ping to a device from which no frame came (W§5.1; §13.2's number) |
| W-Silent | 90 s | a waker closes a connection from which no frame came, and the binding ends (W§5.1; §13.2's number) |

## W§8 Registries

### W§8.1 Reason tokens

Category **`wake`** (new in §15.1). Fallback for an unknown `wake.*` condition: the registration is ended (W§4.3);
the device registers again on its next binding.

| token | meaning | valid on |
|---|---|---|
| `wake.registration-invalid` | the registration does not verify, or its lifetime is outside W§4.2 | error |
| `wake.waker-mismatch` | the registration names another waker | error |
| `wake.gateway-unknown` | the waker will not use this gateway | error |
| `wake.unsupported-app` | the gateway does not push for this provider and app | error |
| `wake.not-authorized` | the registration does not authorize this waker at this gateway | error |
| `wake.expired` | `deliver_by` has passed | error |
| `wake.registration-ended` | the provider no longer knows the platform token, or the device revoked this waker at the gateway (W§5.3) | error |
| `wake.schedule-invalid` | a scheduled hint does not verify, is not the device's identity's, or is out of order (W§4.5) | error |
| `wake.schedule-too-long` | a scheduled hint is more than W-Schedule ahead, or the device would hold more than 256 | error |

### W§8.2 Registries requested

- `dsip-wake-provider`: shape `[a-z][a-z0-9-]*`; `apns`, `fcm`. A gateway refuses one it does not push through
  (`wake.unsupported-app`).
- `dsip-wake-kind`: shape `[a-z][a-z0-9-]*`; `call`, `call-ended`, `message`; fallback `message`.
- `dsip-message-type`: `wake-enrol`, `wake-accepted`, `wake-register`, `wake`, `wake-revoke`, `hint-schedule`.
- `dsip-profile`: `wake/0.1`.
- DID service type `DSIPWake`.

## W§9 Security and privacy considerations

- **The gateway learns** the platform tokens, which wakers wake which handles, and when: when a person is called or
  messaged, and through which relay and mailbox. It does not learn the device's DID or identity (W§3), the caller
  (W§6), or any content. This is the platform dependency §13.3 states, for delivery latency and not for trust.
- **The waker learns** the gateway, so which app the device runs; it already holds the traffic.
- **A handle alone wakes nothing**: the gateway needs a registration, signed by the handle's wake key, naming the
  waker that signed the wake. A waker that misuses its registration is bounded by the gateway's rate limits, ended at the gateway by the device's `wake-revoke` (W§5.3), and
  ended by the device's `remove`.
- **A false wake** (one with nothing held) costs battery and, on iOS, a call shown and ended. Rate limits bound it.
- **No authority** (§8.1): a wake and its hint prove nothing; only verified DSIP traffic does.
- **A hint schedule gives a waker no power it lacked** (W§4.5): every scheduled hint is signed by a device of the
  identity and lives an hour, and a node refuses one published more than 300 s early. A waker the identity has left
  can go on publishing the schedule it was given, for at most W-Schedule: a hint the identity's devices publish
  later outranks each one as it appears, and a hint misdirects at worst (§8.1). The waker learns nothing new: it is
  the relay or the mailbox the hints name.

## W§10 Spec-gaps

| gap | section | decision |
|---|---|---|
| 169 | W§4.1 | a device-signed registration naming the waker, shown with each wake |
| 170 | W§4.2 | a `wake-register` message, held beyond the binding |
| 171 | W§6 | kind and session, plus the caller's DID sealed to the device |
| 172 | W§5.1 | `call` per held invite, `call-ended`, `message` coalesced, one transport retry |
| 173 | W§2.1 | an HTTPS `POST` of a signed envelope to `DSIPWake` |
| 174 | W§4.3 | `expires_at` (W-Registration), replacement, `remove`, gateway answers, revocation, retention |
| 175 | W§3 | a per-enrolment wake key, not the device DID |
| 176 | W§4.2 | at a mailbox, `wake-register` is an owner operation (M§4.1) |
| 178 | W§3, W§4.2, W§5.3 | one APNs token per enrolment: an iOS device enrols its VoIP and alert tokens apart, registering each with the waker whose kinds it suits |
| 195 | W§5.1 | a waker MUST ping a silent device and close a connection silent for 90 s: only then is the device unbound, and woken |
| 196 | W§4.5 | a device leaves pre-signed hints with a waker, which publishes each at its time: a sleeping identity stays findable |
| 266 | W§5.1 | an initiator waits longer than T-Establish's default for a device that may sleep, and its invite is valid as long |
