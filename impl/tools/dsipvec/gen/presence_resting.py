"""Resting records (`presence/0.3`, Presence Profile P§13; 2.0, spec-gap 275): what is shown of a device that sleeps and
can be woken. One function per vector kind, called from `presence_vectors`. Every expectation is written from the text.
"""
from __future__ import annotations

from .. import fixtures as F
from .common import NOW, base, signed, default_context, vector, accept, reject, uid

APH, BPH, BLA = F.did("alice-phone"), F.did("bob-phone"), F.did("bob-laptop")
ALICE, BOB = F.did("alice"), F.did("bob")
AUTH = "did:dsip:authorityrelayxxxxxxxxxxxxxxxxxxxxxxxxxxaaaaaaaaaaaa"
P03 = "presence/0.3"
DAY = 86400
# what a processor of presence records supports (P§3, §11.2)
SUPPORTED = {**F.SUPPORTED, "profiles": [*F.SUPPORTED["profiles"], "presence/0.1", "presence/0.2", P03]}
REFS = ["P§13.1", "P§13.2"]


def record(label, profiles=(P03,), at=NOW, ttl=DAY, state="reachable", **kw):
    r = base("presence", label, BPH, at, ttl, to=F.RELAY_WEB, subject=F.BOB_WEB, device=BPH, state=state, seq=1, resting=True, **kw)
    r["dsip"] = {**r["dsip"], "profiles": list(profiles)}
    return r


# ---------------------------------------------------------------- envelope: §12.9 age rule

def envelope_vectors() -> list[dict]:
    def ev(vid, desc, env, expect):
        return vector(f"envelope/{vid}", "envelope", desc, ["§12.9", "P§13.2"], default_context(supported=SUPPORTED), {"envelope": signed(env, "bob-phone")}, expect)

    r = record
    return [
        ev("presence-resting-held-accepted", "A resting record signed 5,000 s ago with a day's lifetime, exactly its cap: accepted, as its age is "
           "bounded by its expires_at.", r("rva", at=NOW - 5000), accept(type="presence", signer=BPH, identity=BPH, effective={"state": "reachable"})),
        ev("presence-ordinary-keeps-its-cap", "Without resting, the same lifetime is over the cap of 3,600 s, whatever the profile named.",
           {k: v for k, v in r("rvo", at=NOW - 5000).items() if k != "resting"}, reject("presence-validity")),
        ev("presence-resting-validity-over-cap", "A resting record whose expires_at − issued_at is 86,401 s is over its cap of 86,400 s.",
           r("rvc", ttl=DAY + 1), reject("presence-validity")),
        ev("presence-resting-expired", "A resting record signed a day ago with a day's lifetime is expired: neither its age nor its "
           "lifetime refuses it first.", r("rvx", at=NOW - DAY), reject("expired")),
        ev("presence-resting-false-keeps-the-ordinary-cap", "Only resting true raises the cap: with false the validity rule refuses it, before the "
           "schema does.", {**r("rvf", at=NOW - 5000), "resting": False}, reject("presence-validity")),
        ev("presence-resting-names-its-profile", "A resting record that names presence/0.1 alone passes the age rule, which reads resting, and is "
           "refused by the payload check after it.", r("rvp", profiles=("presence/0.1",), at=NOW - 5000),
           reject("presence-resting-invalid", "presence.resting-invalid")),
    ]


# ---------------------------------------------------------------- payload: the schema

def payload_vectors() -> list[dict]:
    def pv(vid, desc, payload, ok=True):
        return vector(f"payload/{vid}", "payload", desc, ["P§13.1"], {}, {"schema": "presence", "payload": payload},
                      accept() if ok else reject("schema-invalid"))

    r = record("rpp")
    return [
        pv("presence-resting-valid", "A resting record: a presence record with resting true.", r),
        pv("presence-resting-false-invalid", "resting is true or absent.", {**r, "resting": False}, ok=False),
        pv("presence-resting-not-boolean-invalid", "resting is the boolean true, not 1.", {**r, "resting": 1}, ok=False),
        pv("presence-resting-other-token-invalid", "resting is not a string.", {**r, "resting": "true"}, ok=False),
        pv("presence-resting-without-state-invalid", "A resting record names its state, as any record does.",
           {k: v for k, v in r.items() if k != "state"}, ok=False),
    ]


# ---------------------------------------------------------------- semantic

def semantic_vectors() -> list[dict]:
    def sv(vid, desc, refs, payload, expect):
        return vector(f"semantic/{vid}", "semantic", desc, refs, {"now": NOW, "supported": SUPPORTED}, {"payload": payload}, expect)

    r = record("rps")
    bad = reject("presence-resting-invalid", "presence.resting-invalid")
    sealed = {k: v for k, v in r.items() if k != "state"} | {"kid": "main.0", "sealed_state": "c2VhbGVk"}
    both = {**sealed, "dsip": {**r["dsip"], "profiles": ["presence/0.2", P03]}}
    err = base("error", "rperr", F.RELAY_WEB, NOW + 1, to=BPH, in_reply_to=r["id"], reason="presence.stale")
    out = [
        sv("presence-reachable-registered", "reachable is a registered state: it is its own effective state (P§5).", ["P§5", "P§13.1"], r,
           accept(effective={"state": "reachable"})),
        sv("presence-reachable-in-an-ordinary-record", "The state is not bound to resting records.", ["P§5"],
           {k: v for k, v in r.items() if k != "resting"}, accept(effective={"state": "reachable"})),
        sv("presence-resting-other-state", "A resting record says what its device wants shown: dnd, when its user chose it.", ["P§13.1"],
           {**r, "state": "dnd"}, accept(effective={"state": "dnd"})),
        sv("presence-resting-without-its-profile", "A resting record names presence/0.3.", ["P§13.1"],
           {**r, "dsip": {**r["dsip"], "profiles": ["presence/0.1"]}}, bad),
        sv("presence-resting-sealed", "A sealed resting record names both profiles.", ["P§13.1", "P§12.2"], both, accept()),
        sv("presence-resting-sealed-without-presence-0-3", "One that names only presence/0.2 is refused as resting.", ["P§13.1", "P§12.2"],
           {**both, "dsip": {**r["dsip"], "profiles": ["presence/0.2"]}}, bad),
        sv("presence-resting-sealed-without-either", "One that names neither is refused as sealed: that check comes first.",
           ["P§13.1", "P§12.2"], {**both, "dsip": {**r["dsip"], "profiles": []}}, reject("presence-sealed-invalid", "presence.sealed-invalid")),
    ]
    for token in ("presence.not-wakeable", "presence.resting-invalid"):
        out.append(sv(f"reason-{token.replace('.', '-')}-registered", f"{token} is registered for error (P§9).", ["§15.4", "P§9"],
                      {**err, "reason": token}, accept(effective={"reason": token, "fallback": "none"})))
    return out


# ---------------------------------------------------------------- state: the authority

def state_vectors() -> list[dict]:
    from .state import IDENTITIES

    def step(event, emit=(), **snaps):
        return {"event": event, "expect": {"emit": list(emit), **snaps}}

    def trace(vid, desc, refs, steps, grace=None):
        ctx = {"component": "authority", "start": NOW, "identities": IDENTITIES}
        if grace is not None:
            ctx["presence_grace"] = grace
        return vector(f"state/{vid}", "state", desc, refs, ctx, {"steps": steps}, {})

    def rec(label, state="busy", device=BPH, seq=1, at=NOW, ttl=300, audience=None, resting=False, sealed=None):
        m = {"type": "presence", "id": uid(label, at), "from": device, "to": AUTH, "subject": BOB, "device": device, "seq": seq,
             "issued_at": at, "expires_at": at + ttl}
        m |= {"kid": sealed, "sealed_state": "c2VhbGVk"} if sealed else {"state": state}
        if audience is not None:
            m["audience"] = audience
        if resting:
            m["resting"] = True
        return m

    rest = lambda label, state="reachable", ttl=DAY, **kw: rec(label, state, ttl=ttl, resting=True, **kw)

    def body(asserted, *recs):
        b = {"event": "presence", "state": asserted}
        if recs:
            b["records"] = [{k: r[k] for k in ("id", "device", "seq", "expires_at", "state", "kid", "sealed_state", "audience", "resting") if k in r}
                            for r in sorted(recs, key=lambda r: (r["device"], r.get("audience", "")))]
        return b

    def subscribe(label, frm=APH, profiles=("presence/0.1", P03), at=NOW):
        m = {"type": "subscribe", "id": uid(label, at), "from": frm, "to": AUTH, "target": BOB, "events": ["presence"], "expires_in": 3600}
        if profiles is not None:
            m["profiles"] = list(profiles)
        return m

    def notify(sub, seq, b):
        return {"send": {"type": "notify", "to": sub["from"], "subscription": sub["id"], "seq": seq, "state": "active", "body": b}}

    def error(r, reason, **extra):
        return {"send": {"type": "error", "to": r["from"], "in_reply_to": r["id"], "reason": reason, **extra}}

    def snap(*recs, grace=None):
        out: dict = {}
        for r in recs:
            s = {"seq": r["seq"], **({"state": r["state"]} if "state" in r else {"kid": r["kid"]}), "expires_at": r["expires_at"]}
            if grace is not None:
                s["grace_until"] = grace
            out.setdefault(BOB, {})[f"{r['device']}/{r['audience']}" if "audience" in r else r["device"]] = s
        return out

    policy = step({"local": "policy", "target": BOB, "mode": "public"})
    registered = lambda d=BPH, emit=(), kinds=None, **s: step({"wake": "registered", "device": d, **({"kinds": kinds} if kinds is not None else {})}, emit, **s)
    ended = lambda d=BPH, emit=(), **s: step({"wake": "ended", "device": d}, emit, **s)
    bind = lambda emit=(), d=BPH, **s: step({"relay": "bind", "device": d, "identity": BOB}, emit, **s)
    unbind = lambda emit=(), d=BPH, **s: step({"relay": "unbind", "device": d, "identity": BOB}, emit, **s)
    adv = lambda s, emit=(), **snaps: step({"advance": s}, emit, **snaps)
    recv = lambda m, emit=(), **s: step({"recv": m}, emit, **s)
    W = subscribe("rs-watch")
    watch = recv(W, [notify(W, 1, body("offline"))])
    up = bind([notify(W, 2, body("available"))])
    out = []

    o1, r1 = rec("rs-o1", "available"), rest("rs-r1")
    out.append(trace("presence-resting-shown-when-the-device-is-gone",
                     "A phone in use leaves a resting record beside its ordinary one, at the same moment and under the same seq: it changes no "
                     "body. The phone goes; its ordinary record stands through the grace, and then the resting one takes its place: "
                     "reachable, never offline between.", REFS + ["P§3", "P§8"], [
        policy, watch, registered(), up,
        recv(o1, [notify(W, 3, body("offline", o1))]),
        recv(r1, presence=snap(o1), resting=snap(r1)),
        adv(10), unbind(),
        adv(59, presence=snap(o1, grace=NOW + 70)),
        adv(1, [notify(W, 4, body("offline", r1))], presence={}, resting=snap(r1)),
    ]))

    o2 = rec("rs-o2", "available", at=NOW + 200, seq=1)
    out.append(trace("presence-resting-binding-alone-shows-nothing-new",
                     "A phone that a push wakes binds and publishes nothing: with a resting record held it does not count in the assertion, so its "
                     "subscribers hear nothing. When its user opens the app it publishes an ordinary record, which is shown in place of "
                     "the resting one.", REFS + ["P§13.3"], [
        policy, watch, registered(), up,
        recv(r1, [notify(W, 3, body("offline", r1))]),
        unbind(resting=snap(r1)), adv(200), bind(), unbind(), bind(),
        recv(o2, [notify(W, 4, body("offline", o2))], presence=snap(o2), resting=snap(r1)),
    ]))

    s1 = rec("rs-s1", "available", ttl=60)
    out.append(trace("presence-resting-after-the-ordinary-record-expires",
                     "The ordinary record of a bound device expires: the resting one stands in its place, not the assertion.", REFS, [
        policy, watch, registered(), up,
        recv(s1, [notify(W, 3, body("offline", s1))]), recv(r1),
        adv(59), adv(1, [notify(W, 4, body("offline", r1))], presence={}, resting=snap(r1)),
    ]))

    n1 = rest("rs-n1")
    out.append(trace("presence-resting-needs-a-registration",
                     "A resting record of a device the authority cannot wake is refused presence.not-wakeable: with no registration, with one "
                     "whose kinds leave out call or are empty, and with one that has ended. With one that names call it is accepted.", REFS + ["P§9", "W§4.2"], [
        bind(),
        recv(n1, [error(n1, "presence.not-wakeable")], resting={}),
        registered(kinds=["message"]),
        recv(n1, [error(n1, "presence.not-wakeable")]),
        registered(kinds=[]),
        recv(n1, [error(n1, "presence.not-wakeable")]),
        registered(), ended(),
        recv(n1, [error(n1, "presence.not-wakeable")]),
        registered(kinds=["call", "call-ended"]),
        recv(n1, resting=snap(n1)),
    ]))

    long_, edge, short = rest("rs-long", ttl=DAY + 1), rest("rs-edge"), rest("rs-short", ttl=59)
    plain = rec("rs-plain", ttl=3601)
    out.append(trace("presence-resting-lifetime",
                     "A resting record lives 60 to 86,400 s: 59 and 86,401 are refused presence.lifetime, before the registration is looked at; an "
                     "ordinary record keeps its cap of 3,600 s.", REFS + ["P§8"], [
        bind(),
        recv(long_, [error(long_, "presence.lifetime")]),
        registered(),
        recv(short, [error(short, "presence.lifetime")]),
        recv(plain, [error(plain, "presence.lifetime")]),
        recv(edge, resting=snap(edge)),
    ]))

    a5, a4 = rest("rs-a5", seq=5), rest("rs-a4", seq=4, at=NOW + 5)
    q6, b1 = rest("rs-q6", seq=6, at=NOW + 3), rec("rs-b1", seq=1, at=NOW + 3)
    out.append(trace("presence-resting-own-seq-and-interval",
                     "seq and the publish interval of resting records run apart from those of ordinary ones: 3 s after a resting record of seq 5 "
                     "another is refused policy.rate-limited and an ordinary one of seq 1 is accepted; at 5 s a resting one of seq 4 "
                     "is stale.", REFS + ["P§8"], [
        registered(), bind(),
        recv(a5, resting=snap(a5)),
        adv(3),
        recv(q6, [error(q6, "policy.rate-limited", retry_after=2)]),
        recv(b1, presence=snap(b1), resting=snap(a5)),
        adv(2),
        recv(a4, [error(a4, "presence.stale")], resting=snap(a5)),
    ]))

    out.append(trace("presence-resting-ends-with-the-registration",
                     "The phone sleeps and is reachable. The platform no longer knows the app, so the registration ends and the resting record "
                     "with it: offline at once.", REFS + ["W§4.3"], [
        policy, watch, registered(), up,
        recv(r1, [notify(W, 3, body("offline", r1))]),
        unbind(), adv(100),
        ended(emit=[notify(W, 4, body("offline"))], resting={}),
        ended(),
    ]))

    out.append(trace("presence-resting-ends-with-a-registration-without-call",
                     "The device registers again, for messages only: a call would no longer ring, and its resting record is dropped. It is bound, so it "
                     "counts in the assertion again.", REFS + ["W§4.2"], [
        policy, watch, registered(), up,
        recv(r1, [notify(W, 3, body("offline", r1))]),
        registered(resting=snap(r1)),
        registered(kinds=["message"], emit=[notify(W, 4, body("available"))], resting={}),
    ]))

    x1 = rest("rs-x1", ttl=120)
    x2 = rest("rs-x2", at=NOW + 120)
    out.append(trace("presence-resting-expires",
                     "A resting record is dropped at its expires_at, its seq forgotten.", REFS, [
        policy, watch, registered(), up,
        recv(x1, [notify(W, 3, body("offline", x1))]),
        unbind(), adv(119, resting=snap(x1)),
        adv(1, [notify(W, 4, body("offline"))], resting={}),
        recv(x2, [notify(W, 5, body("offline", x2))]),
    ]))

    i1, i2 = rec("rs-i1", "offline", seq=2, at=NOW + 10), rest("rs-i2", "offline", seq=2, at=NOW + 10)
    out.append(trace("presence-resting-invisible",
                     "A user becomes invisible: the device replaces its ordinary record and its resting one by records that say offline, and "
                     "nothing says reachable when it sleeps.", ["P§13.3", "P§13.2", "P§5"], [
        policy, watch, registered(), up,
        recv(o1, [notify(W, 3, body("offline", o1))]), recv(r1),
        adv(10),
        recv(i1, [notify(W, 4, body("offline", i1))]), recv(i2),
        unbind(), adv(60, [notify(W, 5, body("offline", i2))], presence={}, resting=snap(i2)),
    ]))

    old = subscribe("rs-old", frm=F.did("carol-phone"), profiles=None)
    own = subscribe("rs-own", frm=BLA, profiles=("presence/0.2",))
    order = lambda *e: sorted(e, key=lambda x: x["send"]["subscription"])
    out.append(trace("presence-resting-by-profile",
                     "A subscription that did not list presence/0.3 is given no resting record, the subject's own included, and its body is as if "
                     "there were none: the bound phone counts in the assertion, and when it goes it is offline.", REFS + ["P§12.6"], [
        policy, registered(),
        bind(),
        recv(W, [notify(W, 1, body("available"))]), recv(old, [notify(old, 1, body("available"))]), recv(own, [notify(own, 1, body("available"))]),
        recv(r1, [notify(W, 2, body("offline", r1))], subscriptions={
            W["id"]: {"subscriber": ALICE, "target": BOB, "events": ["presence"], "seq": 2, "expires_at": NOW + 3600, "resting": True},
            old["id"]: {"subscriber": F.did("carol"), "target": BOB, "events": ["presence"], "seq": 1, "expires_at": NOW + 3600},
            own["id"]: {"subscriber": BOB, "target": BOB, "events": ["presence"], "seq": 1, "expires_at": NOW + 3600, "own": True, "sealed": True}}),
        unbind(order(notify(old, 2, body("offline")), notify(own, 2, body("offline")))),
    ]))

    mine = subscribe("rs-mine", frm=BLA)
    fo, fr = rec("rs-fo", "dnd", audience="family"), rest("rs-fr", audience="family")
    out.append(trace("presence-resting-per-audience",
                     "Resting records are kept per audience, and one stands only for the ordinary record of its own: with an ordinary record for "
                     "family alone, the resting one for everybody is shown beside it.", REFS + ["P§6"], [
        policy, registered(), bind(),
        recv(mine, [notify(mine, 1, body("available"))]),
        recv(r1, [notify(mine, 2, body("offline", r1))]),
        recv(fr, [notify(mine, 3, body("offline", r1, fr))]),
        recv(fo, [notify(mine, 4, body("offline", r1, fo))], presence=snap(fo), resting=snap(r1, fr)),
        unbind(), adv(60, [notify(mine, 5, body("offline", r1, fr))]),
    ]))

    lo = rec("rs-lo", "away", device=BLA, seq=9)
    out.append(trace("presence-resting-beside-another-device",
                     "The laptop is in use while the phone sleeps: the body carries the laptop's ordinary record and the phone's resting one, by "
                     "device; the laptop's registration, which it never made, changes nothing of the phone's.", REFS + ["P§4"], [
        policy, watch, registered(), up,
        recv(r1, [notify(W, 3, body("offline", r1))]),
        unbind(),
        bind([notify(W, 4, body("available", r1))], d=BLA),
        recv(lo, [notify(W, 5, body("offline", r1, lo))]),
        ended(d=BLA, resting=snap(r1)),
    ]))

    watch2 = subscribe("rs-watch2", at=NOW + 20)
    out.append(trace("presence-resting-restart",
                     "A restart keeps the registrations and the resting records. For the ordinary records it is an unbind; when their grace has run "
                     "out, the resting one is shown. The registration still counts: a new resting record is accepted.", REFS + ["§12.9"], [
        policy, registered(), bind(),
        recv(o1), recv(r1),
        step({"restart": True}, resting=snap(r1), presence=snap(o1, grace=NOW + 60)),
        adv(20), recv(watch2, [notify(watch2, 1, body("offline", o1))]),
        adv(40, [notify(watch2, 2, body("offline", r1))]),
        recv((r9 := rest("rs-r9", seq=2, at=NOW + 60)), [notify(watch2, 3, body("offline", r9))], resting=snap(r9)),
    ]))

    out.append(trace("presence-resting-grace-zero",
                     "With a grace of 0 the resting record is shown at the unbind. It starts no grace of its own: a record accepted after the next "
                     "unbind lives to its expires_at.", REFS + ["P§8"], [
        policy, watch, registered(), up,
        recv(o1, [notify(W, 3, body("offline", o1))]), recv(r1),
        unbind([notify(W, 4, body("offline", r1))], presence={}, resting=snap(r1)),
        bind(), unbind(),
        adv(5), recv((o5 := rec("rs-o5", "away", at=NOW + 5)), [notify(W, 5, body("offline", o5))], presence=snap(o5)),
    ], grace=0))

    k1 = rest("rs-k1", sealed="main.0")
    both, only3 = subscribe("rs-both", profiles=("presence/0.2", P03)), subscribe("rs-only3", frm=F.did("carol-phone"))
    out.append(trace("presence-resting-sealed-record",
                     "A sealed resting record is kept and routed as a plain one, to a subscription that lists both profiles. One that lists only "
                     "presence/0.3 is not given it.", REFS + ["P§12.6"], [
        policy, registered(), bind(),
        recv(both, [notify(both, 1, body("available"))]), recv(only3, [notify(only3, 1, body("available"))]),
        recv(k1, [notify(both, 2, body("offline", k1))], resting=snap(k1)),
        unbind([notify(only3, 2, body("offline"))]),
    ]))

    so = rec("rs-so", sealed="main.0")
    three = subscribe("rs-three", frm=F.did("carol-phone"))
    out.append(trace("presence-resting-behind-an-unseen-record",
                     "An ordinary record a subscription may not see still stands before the resting one: the sealed record is held, so a subscription "
                     "that lists presence/0.3 alone is shown neither, and the bound phone counts in its assertion. The grace ends and "
                     "it is shown the resting one.", REFS + ["P§12.6"], [
        policy, registered(), bind(),
        recv(three, [notify(three, 1, body("available"))]),
        recv(r1, [notify(three, 2, body("offline", r1))]),
        recv(so, [notify(three, 3, body("available"))], presence=snap(so), resting=snap(r1)),
        unbind([notify(three, 4, body("offline"))]),
        adv(60, [notify(three, 5, body("offline", r1))]),
    ]))

    v2, v3 = rest("rs-v2", seq=2, at=NOW + 2), rest("rs-v3", seq=2, at=NOW + 5)
    out.append(trace("presence-resting-interval-outlives-the-record",
                     "The publish interval of resting records runs on when the record is dropped with its registration, and over a restart: 2 s after "
                     "the last accepted one, 3 s are left.", REFS + ["P§8", "§12.9"], [
        registered(), bind(),
        recv(r1), ended(resting={}), registered(),
        step({"restart": True}), adv(2),
        recv(v2, [error(v2, "policy.rate-limited", retry_after=3)], resting={}),
        adv(3), recv(v3, resting=snap(v3)),
    ]))

    out.append(trace("presence-resting-push-within-the-grace",
                     "A push wakes the phone 30 s into the grace: its ordinary record stays, as at any bind within the grace, and the next unbind begins a new "
                     "grace. The resting record is shown 60 s after that one.", REFS + ["P§3"], [
        policy, watch, registered(), up,
        recv(o1, [notify(W, 3, body("offline", o1))]), recv(r1),
        unbind(presence=snap(o1, grace=NOW + 60)), adv(30),
        bind(presence=snap(o1)), unbind(presence=snap(o1, grace=NOW + 90)),
        adv(59), adv(1, [notify(W, 4, body("offline", r1))], presence={}),
    ]))

    # mallory: an identity that is its own device, with no policy, no capability and no other device here
    MAL = F.did("mallory")
    late = NOW + 3601
    g = {"id": uid("rs-seen-g", NOW - 1000), "from": MAL, "identity": MAL, "to": ALICE, "scope": ["dsip.subscribe"], "valid_until": NOW + 604800}
    ask = lambda label, at: {**subscribe(label, at=at), "target": MAL, "claims": [{"type": "dsip-grant", "grant": g}]}
    mr = {**rest("rs-mr", device=MAL), "subject": MAL}
    m1, m2 = ask("rs-m1", late), ask("rs-m2", late)
    out.append(trace("presence-resting-keeps-its-target-seen",
                     "A phone has slept for longer than offline_retention_s (3600): while its resting record is held the authority has still seen its "
                     "identity, and a grant of that identity admits. The registration ends, the record goes, and the next subscribe is "
                     "answered policy.blocked.", ["P§13.2", "§9.3"], [
        registered(MAL),
        step({"relay": "bind", "device": MAL, "identity": MAL}), recv(mr),
        step({"relay": "unbind", "device": MAL, "identity": MAL}), adv(3601),
        recv(m1, [notify(m1, 1, body("offline", mr))]),
        ended(MAL, [notify(m1, 2, body("offline"))], resting={}),
        recv(m2, [{"send": {"type": "reject", "to": APH, "session": m2["id"], "reason": "policy.blocked"}}]),
    ]))
    out[-1]["context"]["offline_retention_s"] = 3600
    return out


# ---------------------------------------------------------------- presence: the combining rule (P§4)

def presence_vectors() -> list[dict]:
    def agg(vid, desc, records, expect, asserted=None):
        inp = {"check": "aggregate", "records": records}
        if asserted is not None:
            inp["asserted"] = asserted
        return vector(f"presence/{vid}", "presence", desc, ["P§4", "P§13.4"], {"now": NOW}, inp, expect)

    r = lambda state, device=BPH: {"state": state, "expires_at": NOW + 100, "device": device}
    win = lambda state, source="record": {"state": state, "token": state, "source": source}
    return [
        agg("aggregate-reachable", "A phone that sleeps, and nothing else: reachable.", [r("reachable")], win("reachable"), asserted="offline"),
        agg("aggregate-reachable-beats-offline", "reachable ranks above offline.", [r("offline", BLA), r("reachable")], win("reachable")),
        agg("aggregate-away-beats-reachable", "away ranks above reachable: a laptop left alone says more than a phone asleep.",
            [r("reachable"), r("away", BLA)], win("away")),
        agg("aggregate-assertion-beats-reachable", "An available assertion ranks above reachable: another device is bound.",
            [r("reachable")], win("available", source="assertion"), asserted="available"),
    ]
