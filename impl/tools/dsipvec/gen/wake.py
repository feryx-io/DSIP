"""`wake/` vectors — Wake Profile draft (W§3–W§6; spec-gaps 169–176, 178). Expectations are written out by hand."""
from __future__ import annotations

import copy

from .. import envelope as E
from .. import fixtures as F
from ..crypto import b64url_encode, keypair_from_seed_name
from ..messaging import hpke_seal, xwing_public
from .common import NOW, uid, vector

PROFILE_VERSION = {"core": "2.0", "min_core": "2.0", "profiles": ["wake/0.1"], "extensions": [], "critical": []}
RELAY = F.RELAY_WEB
MAILBOX = "did:web:mbx.example.com"
GW = "did:web:push.dsip.example"
GW2 = "did:web:push.other.example"
BOB = F.BOB_WEB
PHONE, LAPTOP, TABLET = F.did("bob-phone"), F.did("bob-laptop"), "did:dsip:haxgbzdvotdkl5257faiztigic2qtklgpbnnegta2dokaaaaaaaa"
CALLER = F.did("alice-phone")

WK = keypair_from_seed_name("wake-key-bob-phone")       # the phone's wake key (W§3)
WK2 = keypair_from_seed_name("wake-key-bob-laptop")
WK3 = keypair_from_seed_name("wake-key-bob-phone-alert")  # the phone's alert token, its own enrolment (spec-gap 178)
HANDLE, HANDLE2 = "h-apns-bob-phone-0001", "h-fcm-bob-laptop-0001"
APNS_TOKEN = "7d1f" * 16
APNS_ALERT_TOKEN = "c0de" * 16
FCM_TOKEN = "fcm:APA91bH-bob-laptop-" + "x" * 120
SEAL_SECRET = bytes(range(1, 33))                         # the device's X-Wing seed for hints (W§6)
SEAL_KEY = b64url_encode(xwing_public(SEAL_SECRET))
EPHEMERAL = bytes(range(101, 133))
SESSION = uid("wake-invite")
REFS = {"enrol": ["W§3"], "register": ["W§4.1", "W§4.2"], "gateway": ["W§5.2", "W§5.3"], "hint": ["W§6"],
        "trace": ["W§4.3", "W§5.1"]}


def wv(vid, desc, refs, inp, expect, ctx=None):
    return vector(f"wake/{vid}", "wake", desc, refs, ctx or {}, inp, expect)


def acc(**extra):
    return {"verdict": "accept", **extra}


def rej(code, reason=None):
    out = {"verdict": "reject", "code": code}
    if reason:
        out["reason"] = reason
    return out


def refused(token):
    return rej(token.split(".", 1)[1], token)


def msg(msg_type, label, frm, to, at=NOW, ttl=30, **fields):
    p = {"dsip": copy.deepcopy(PROFILE_VERSION), "type": msg_type, "id": uid(label, at), "from": frm, "to": to}
    p.update(fields)
    p["issued_at"] = at
    p["expires_at"] = at + ttl
    return p


def registration_payload(key=WK, waker=RELAY, gateway=GW, handle=HANDLE, issued_at=NOW - 60, life=2_592_000, **over):
    p = {"type": "WakeRegistration", "key": key.did, "waker": waker, "gateway": gateway, "handle": handle,
         "issued_at": issued_at, "expires_at": issued_at + life}
    p.update(over)
    return p


def rec(signer) -> dict:
    """A registration's protected header carries its wake key's record in `dsip_keys` (W§4.2; 2.0, spec-gap 197):
    the wake key is a did:dsip nobody holds a record of."""
    return {"dsip_keys": [signer.record_b64]}


def registration(signer=WK, **kw):
    return E.sign(registration_payload(**kw), signer, signer.kid, rec(signer))


# ---------------------------------------------------------------- schema

def schema_vectors() -> list[dict]:
    out = []

    def sv(vid, desc, schema, value, ok, refs):
        out.append(wv(f"schema-{vid}", desc, refs, {"check": "schema", "schema": schema, "value": value},
                      acc() if ok else rej("schema-invalid")))

    enrol = msg("wake-enrol", "enrol", WK.did, GW, provider="apns", app="org.dsip.app.voip", environment="production",
                token=APNS_TOKEN)
    sv("enrol-valid", "A wake-enrol signed by its wake key, a did:dsip made for this enrolment.", "wake-enrol", enrol, True, REFS["enrol"])
    sv("enrol-from-not-did-dsip", "A wake-enrol's `from` must be a did:dsip, the wake key: the gateway never learns a device's DID.",
       "wake-enrol", {**enrol, "from": BOB}, False, REFS["enrol"])
    sv("enrol-token-too-long", "A platform token longer than 4,096 characters.", "wake-enrol",
       {**enrol, "token": "a" * 4097}, False, REFS["enrol"])
    sv("enrol-environment-unknown", "`environment` is `production` or `sandbox`.", "wake-enrol",
       {**enrol, "environment": "staging"}, False, REFS["enrol"])
    sv("enrol-provider-shape", "A provider is a registry token: shape only, membership is the gateway's.", "wake-enrol",
       {**enrol, "provider": "Apple Push"}, False, REFS["enrol"])
    accepted = msg("wake-accepted", "accepted", GW, WK.did, in_reply_to=enrol["id"], handle=HANDLE)
    sv("accepted-valid", "A gateway's wake-accepted with a handle.", "wake-accepted", accepted, True, REFS["enrol"])
    sv("accepted-handle-too-long", "A handle is at most 512 characters.", "wake-accepted",
       {**accepted, "handle": "h" * 513}, False, REFS["enrol"])
    reg = msg("wake-register", "register", PHONE, RELAY, registration=registration(), seal_key=SEAL_KEY,
              kinds=["call", "call-ended"])
    sv("register-valid", "A wake-register with a registration, a seal key and kinds.", "wake-register", reg, True,
       ["W§4.2"])
    sv("register-remove-valid", "`remove: true` alone ends a registration.", "wake-register",
       msg("wake-register", "remove", PHONE, RELAY, remove=True), True, ["W§4.2"])
    sv("register-remove-with-registration", "`remove` stands in place of the registration, never beside it.",
       "wake-register", {**reg, "remove": True}, False, ["W§4.2"])
    sv("register-remove-with-kinds", "`remove` carries no kinds.", "wake-register",
       msg("wake-register", "remove-kinds", PHONE, RELAY, remove=True, kinds=["call"]), False, ["W§4.2"])
    sv("register-callers-granted", "`callers` says whom the device is woken for (spec-gap 242).", "wake-register",
       {**reg, "callers": "granted"}, True, REFS["register"])
    sv("register-callers-unknown-token", "`callers` is a registry token: shape only.", "wake-register",
       {**reg, "callers": "contacts"}, True, REFS["register"])
    sv("register-callers-not-a-token", "`callers` is one token, not a list.", "wake-register",
       {**reg, "callers": ["granted"]}, False, REFS["register"])
    sv("register-neither", "A wake-register with neither a registration nor `remove`.", "wake-register",
       msg("wake-register", "neither", PHONE, RELAY, kinds=["call"]), False, ["W§4.2"])
    sv("register-remove-false", "`remove` is `true` or absent.", "wake-register",
       {**reg, "remove": False}, False, ["W§4.2"])
    sv("register-seal-key-short", "A seal key is exactly 32 bytes: 31 is refused.", "wake-register",
       {**reg, "seal_key": b64url_encode(bytes(31))}, False, ["W§4.2"])
    sv("register-seal-key-noncanonical", "A seal key's last character carries no stray bits.", "wake-register",
       {**reg, "seal_key": SEAL_KEY[:42] + ("B" if SEAL_KEY[42] != "B" else "C")}, False, ["W§4.2"])
    wake = msg("wake", "wake", RELAY, GW, registration=registration(), kind="call", session=SESSION,
               deliver_by=NOW + 30)
    sv("wake-call-valid", "A call wake with its session.", "wake", wake, True, ["W§5.2"])
    sv("wake-call-without-session", "`call` requires `session`.", "wake",
       {k: x for k, x in wake.items() if k != "session"}, False, ["W§5.2"])
    sv("wake-call-ended-without-session", "`call-ended` requires `session`.", "wake",
       {**{k: x for k, x in wake.items() if k != "session"}, "kind": "call-ended"}, False, ["W§5.2"])
    sv("wake-message-without-session", "`message` needs no session.", "wake",
       {**{k: x for k, x in wake.items() if k != "session"}, "kind": "message"}, True, ["W§5.2"])
    sv("wake-unknown-kind-valid", "An unknown kind is a valid token: the schema checks shape only.", "wake",
       {**{k: x for k, x in wake.items() if k != "session"}, "kind": "typing"}, True, ["W§5.2", "W§8.2"])
    sv("wake-without-deliver-by", "`deliver_by` is required.", "wake",
       {k: x for k, x in wake.items() if k != "deliver_by"}, False, ["W§5.2"])
    sv("wake-registration-not-envelope", "The registration rides as a DSIP-JOSE envelope, nothing else.", "wake",
       {**wake, "registration": {**wake["registration"], "header": {}}}, False, ["W§5.2", "W§4.1"])
    rp = registration_payload()
    sv("registration-valid", "A WakeRegistration payload.", "wake-registration", rp, True, ["W§4.1"])
    sv("registration-extra-field", "A WakeRegistration has no other fields.", "wake-registration",
       {**rp, "identity": BOB}, False, ["W§4.1"])
    sv("registration-key-not-did-dsip", "A registration's key is a did:dsip.", "wake-registration",
       {**rp, "key": BOB}, False, ["W§4.1"])
    sv("hint-valid", "An opened hint with on_behalf_of.", "wake-hint", {"from": CALLER, "on_behalf_of": F.did("alice")},
       True, ["W§6"])
    sv("hint-extra-field", "An opened hint carries only `from` and `on_behalf_of`.", "wake-hint",
       {"from": CALLER, "display_name": "Alice"}, False, ["W§6"])
    return out


# ---------------------------------------------------------------- enrolment at the gateway

# An iOS app's two APNs topics: PushKit's VoIP token for calls, the alert token for messages (spec-gap 178).
APPS = [{"provider": "apns", "app": "org.dsip.app.voip"}, {"provider": "apns", "app": "org.dsip.app"},
        {"provider": "fcm", "app": "dsip-app-prod"}]


def enrol_vectors() -> list[dict]:
    ctx = {"apps": APPS}
    out = []

    def ev(vid, desc, p, expect):
        out.append(wv(f"enrol-{vid}", desc, REFS["enrol"], {"check": "enrol", "enrol": p}, expect, ctx))

    apns = msg("wake-enrol", "enrol-apns", WK.did, GW, provider="apns", app="org.dsip.app.voip", token=APNS_TOKEN)
    ev("apns-default-production", "An APNs enrolment without `environment` is for production.", apns,
       acc(enrolment={"key": WK.did, "provider": "apns", "app": "org.dsip.app.voip", "token": APNS_TOKEN,
                      "environment": "production"}))
    ev("apns-sandbox", "An APNs enrolment for the sandbox.", {**apns, "environment": "sandbox"},
       acc(enrolment={"key": WK.did, "provider": "apns", "app": "org.dsip.app.voip", "token": APNS_TOKEN,
                      "environment": "sandbox"}))
    ev("apns-alert-token", "An iOS device's alert token is enrolled on its own, on the bundle ID's topic (spec-gap 178).",
       {**msg("wake-enrol", "enrol-apns-alert", WK3.did, GW, provider="apns", app="org.dsip.app",
              token=APNS_ALERT_TOKEN)},
       acc(enrolment={"key": WK3.did, "provider": "apns", "app": "org.dsip.app", "token": APNS_ALERT_TOKEN,
                      "environment": "production"}))
    fcm = msg("wake-enrol", "enrol-fcm", WK2.did, GW, provider="fcm", app="dsip-app-prod", token=FCM_TOKEN,
              environment="sandbox")
    ev("fcm-ignores-environment", "`environment` is APNs only: an FCM enrolment ignores it.", fcm,
       acc(enrolment={"key": WK2.did, "provider": "fcm", "app": "dsip-app-prod", "token": FCM_TOKEN}))
    ev("unsupported-app", "The gateway does not push for this APNs topic.", {**apns, "app": "com.other.voip"},
       refused("wake.unsupported-app"))
    ev("unsupported-provider", "An unregistered provider is refused as an app the gateway does not push for.",
       {**apns, "provider": "hms"}, refused("wake.unsupported-app"))
    ev("provider-app-pair", "The provider and app are matched together: an FCM project under APNs is refused.",
       {**apns, "app": "dsip-app-prod"}, refused("wake.unsupported-app"))
    ev("from-upper-case", "A wake key is a did:dsip, which has one spelling (§7.2, spec-gap 246).",
       {**apns, "from": "did:dsip:" + apns["from"][len("did:dsip:"):].upper()}, rej("schema-invalid"))
    ev("from-not-did-key", "A wake-enrol from a device DID fails the schema before anything else.",
       {**apns, "from": BOB, "app": "com.other.voip"}, rej("schema-invalid"))
    return out


# ---------------------------------------------------------------- registration at a waker

def register_vectors() -> list[dict]:
    out = []
    ctx = {"waker": RELAY, "now": NOW, "gateways": [GW]}

    def rv(vid, desc, p, expect, c=None, refs=None):
        out.append(wv(f"register-{vid}", desc, refs or REFS["register"],
                      {"check": "register", "register": p, "device": PHONE}, expect, c or ctx))

    def reg_msg(label="r", **fields):
        fields.setdefault("registration", registration())
        return msg("wake-register", f"register-{label}", PHONE, RELAY, **fields)

    def held(**extra):
        return {"device": PHONE, "key": WK.did, "gateway": GW, "handle": HANDLE, "expires_at": NOW - 60 + 2_592_000,
                **extra}

    rv("accepted", "A registration naming this relay; kinds deduplicated and sorted, the seal key kept.",
       reg_msg(seal_key=SEAL_KEY, kinds=["call-ended", "call", "call"]),
       acc(registration=held(kinds=["call", "call-ended"], seal_key=SEAL_KEY)))
    rv("accepted-callers", "`callers` is kept with the registration as it was sent, a token the waker does not know "
       "included (spec-gap 242).", reg_msg("callers", callers="contacts"), acc(registration={**held(), "callers": "contacts"}))
    rv("accepted-plain", "No kinds and no seal key: every kind, and no hint.", reg_msg("plain"), acc(registration=held()))
    rv("accepted-unknown-kind-kept", "An unknown kind is kept: the waker never sends it, and it harms nothing.",
       reg_msg("unknown-kind", kinds=["typing"]), acc(registration=held(kinds=["typing"])))
    rv("accepted-any-gateway", "A waker with no gateway policy admits any gateway.",
       reg_msg("any-gw", registration=registration(gateway=GW2)),
       acc(registration={**held(), "gateway": GW2}), {"waker": RELAY, "now": NOW})
    rv("remove", "`remove: true` ends the registration; nothing else is read.",
       msg("wake-register", "register-remove", PHONE, RELAY, remove=True), acc(removed=True))
    rv("schema-invalid", "Neither a registration nor `remove`.", msg("wake-register", "register-none", PHONE, RELAY),
       rej("schema-invalid"))
    other = keypair_from_seed_name("wake-key-mallory")
    forged = registration()
    forged = {**forged, "signature": E.sign(registration_payload(), other, other.kid, rec(other))["signature"]}
    rv("bad-signature", "A registration whose signature does not verify under its kid.",
       reg_msg("badsig", registration=forged), refused("wake.registration-invalid"))
    rv("key-record-not-presented", "A registration whose protected header carries no `dsip_keys`: nobody holds a wake "
       "key's record, so its kid does not resolve.",
       reg_msg("norec", registration=E.sign(registration_payload(), WK, WK.kid)), refused("wake.registration-invalid"))
    rv("signer-not-key", "A registration signed by a key other than the one it names.",
       reg_msg("signer", registration=registration(signer=other)), refused("wake.registration-invalid"))
    rv("payload-extra-field", "A registration payload outside the WakeRegistration schema.",
       reg_msg("extra", registration=E.sign({**registration_payload(), "identity": BOB}, WK, WK.kid, rec(WK))),
       refused("wake.registration-invalid"))
    rv("payload-wrong-type", "A delegation is not a registration.",
       reg_msg("deleg", registration=E.sign({**registration_payload(), "type": "DeviceDelegation"}, WK, WK.kid, rec(WK))),
       refused("wake.registration-invalid"))
    rv("payload-float", "A registration payload with a float fails the §10.3 rules.",
       reg_msg("float", registration=E.sign_bytes(E.encode_payload(registration_payload()).replace(
           b'"issued_at":' + str(NOW - 60).encode(), b'"issued_at":' + str(NOW - 60).encode() + b".0"), WK, WK.kid, rec(WK))),
       refused("wake.registration-invalid"))
    rv("waker-mismatch", "A registration naming the mailbox, sent to the relay.",
       reg_msg("mbx", registration=registration(waker=MAILBOX)), refused("wake.waker-mismatch"))
    rv("waker-before-lifetime", "The waker is checked before the lifetime: both wrong is a waker mismatch.",
       reg_msg("mbx-long", registration=registration(waker=MAILBOX, life=2_592_001)), refused("wake.waker-mismatch"))
    rv("signature-before-waker", "The signature is checked before the waker.",
       reg_msg("mbx-signer", registration=registration(signer=other, waker=MAILBOX)), refused("wake.registration-invalid"))
    rv("lifetime-at-cap", "A registration of exactly W-Registration (30 days).", reg_msg("cap"), acc(registration=held()))
    rv("lifetime-over-cap", "One second over W-Registration.",
       reg_msg("over", registration=registration(life=2_592_001)), refused("wake.registration-invalid"))
    rv("expires-not-after-issued", "`expires_at` must be after `issued_at`.",
       reg_msg("order", registration=registration(life=0)), refused("wake.registration-invalid"))
    rv("expired", "A registration whose `expires_at` is now has expired (§12.9).",
       reg_msg("expired", registration=registration(issued_at=NOW - 3600, life=3600)), refused("wake.registration-invalid"))
    rv("not-yet-expired", "One second before `expires_at` it is live.",
       reg_msg("live", registration=registration(issued_at=NOW - 3600, life=3601)),
       acc(registration={**held(), "expires_at": NOW + 1}))
    rv("issued-in-future-bound", "`issued_at` up to 300 s ahead is accepted.",
       reg_msg("future-ok", registration=registration(issued_at=NOW + 300, life=3600)),
       acc(registration={**held(), "expires_at": NOW + 3900}))
    rv("issued-in-future", "`issued_at` more than 300 s ahead is refused.",
       reg_msg("future", registration=registration(issued_at=NOW + 301, life=3600)), refused("wake.registration-invalid"))
    rv("gateway-unknown", "A gateway the relay will not use.",
       reg_msg("gw2", registration=registration(gateway=GW2)), refused("wake.gateway-unknown"))
    rv("lifetime-before-gateway", "The lifetime is checked before the gateway policy.",
       reg_msg("gw2-long", registration=registration(gateway=GW2, life=2_592_001)), refused("wake.registration-invalid"))
    mctx = {"waker": MAILBOX, "now": NOW, "gateways": [GW]}
    rv("mailbox-accepted", "The same checks at a mailbox, for a registration naming it.",
       msg("wake-register", "register-mbx", PHONE, MAILBOX, registration=registration(waker=MAILBOX), kinds=["message"]),
       acc(registration=held(kinds=["message"])), mctx)
    return out


# ---------------------------------------------------------------- the gateway

HANDLES = {
    HANDLE: {"key": WK.did, "provider": "apns", "app": "org.dsip.app.voip", "token": APNS_TOKEN},
    "h-apns-bob-phone-alert": {"key": WK3.did, "provider": "apns", "app": "org.dsip.app", "token": APNS_ALERT_TOKEN},
    HANDLE2: {"key": WK2.did, "provider": "fcm", "app": "dsip-app-prod", "token": FCM_TOKEN},
    "h-apns-bob-tablet-sandbox": {"key": WK.did, "provider": "apns", "app": "org.dsip.app.voip", "token": "ab" * 32,
                                  "environment": "sandbox"},
}


def seal(session: str, hint: dict, secret_pub=None, pad=256, eph=EPHEMERAL, info=b"dsip wake hint v1", raw=None):
    pt = raw if raw is not None else E.encode_payload(hint)
    if raw is None:
        pt = pt + b" " * (pad - len(pt))
    enc, ct = hpke_seal(secret_pub or xwing_public(SEAL_SECRET), info, session.encode("utf-8"), pt, eph)
    return {"alg": "hpke-base-xwing-sha256-aes256gcm", "enc": b64url_encode(enc), "ct": b64url_encode(ct)}


def gateway_vectors() -> list[dict]:
    out = []
    ctx = {"gateway": GW, "now": NOW, "handles": HANDLES}

    def gv(vid, desc, p, expect, signer=RELAY, refs=None):
        out.append(wv(f"gateway-{vid}", desc, refs or REFS["gateway"], {"check": "gateway", "wake": p, "signer": signer},
                      expect, ctx))

    sealed = seal(SESSION, {"from": CALLER, "on_behalf_of": F.did("alice")})
    call = msg("wake", "gw-call", RELAY, GW, registration=registration(), kind="call", session=SESSION, sealed=sealed,
               deliver_by=NOW + 30)

    def fwd(cls, data, h=HANDLE, deliver_by=NOW + 30):
        hh = HANDLES[h]
        f = {"provider": hh["provider"], "app": hh["app"], "token": hh["token"], "class": cls, "deliver_by": deliver_by,
             "data": {"dsip-wake": data}}
        if hh["provider"] == "apns":
            f["environment"] = hh.get("environment", "production")
        return acc(forward=f)

    gv("call", "A call wake: the call class, the session and the sealed hint passed through, the waker named.", call,
       fwd("call", {"kind": "call", "waker": RELAY, "session": SESSION, "sealed": sealed}))
    nos = {k: x for k, x in call.items() if k != "sealed"}
    gv("call-ended", "A call-ended wake is of the call class.", {**nos, "kind": "call-ended"},
       fwd("call", {"kind": "call-ended", "waker": RELAY, "session": SESSION}))
    m = msg("wake", "gw-msg", MAILBOX, GW, registration=registration(key=WK2, signer=WK2, waker=MAILBOX, handle=HANDLE2),
            kind="message", deliver_by=NOW + 60)
    gv("message-fcm", "A message wake through FCM: the message class, no environment.", m,
       fwd("message", {"kind": "message", "waker": MAILBOX}, HANDLE2, NOW + 60), MAILBOX)
    ma = msg("wake", "gw-msg-apns", MAILBOX, GW,
             registration=registration(key=WK3, signer=WK3, waker=MAILBOX, handle="h-apns-bob-phone-alert"), kind="message",
             deliver_by=NOW + 60)
    gv("message-apns-alert-token", "A message wake to an iOS device goes to the handle of its alert token, the "
       "handle's `app` as given (spec-gap 178).", ma,
       fwd("message", {"kind": "message", "waker": MAILBOX}, "h-apns-bob-phone-alert", NOW + 60), MAILBOX,
       ["W§3", "W§5.3"])
    gv("unknown-kind-is-message", "An unknown kind is forwarded as raw, in the message class (W§8.2 fallback).",
       {**m, "kind": "typing"}, fwd("message", {"kind": "typing", "waker": MAILBOX}, HANDLE2, NOW + 60), MAILBOX,
       ["W§5.3", "W§8.2"])
    sb = msg("wake", "gw-sandbox", RELAY, GW, registration=registration(handle="h-apns-bob-tablet-sandbox"), kind="call",
             session=SESSION, deliver_by=NOW + 30)
    gv("apns-sandbox", "The handle's environment is the push's.", sb,
       fwd("call", {"kind": "call", "waker": RELAY, "session": SESSION}, "h-apns-bob-tablet-sandbox"))
    gv("unknown-handle", "A handle the gateway did not issue.",
       {**nos, "registration": registration(handle="h-forged-0001")}, refused("wake.not-authorized"))
    gv("key-not-handle-key", "A registration signed by a wake key other than the handle's.",
       {**nos, "registration": registration(key=WK2, signer=WK2)}, refused("wake.not-authorized"))
    gv("waker-not-signer", "A registration naming the relay, presented by the mailbox.", nos,
       refused("wake.not-authorized"), MAILBOX)
    gv("other-gateway", "A registration for another gateway.", {**nos, "registration": registration(gateway=GW2)},
       refused("wake.not-authorized"))
    gv("registration-31-days", "A registration that lasts longer than W-Registration is refused at the gateway as it is "
       "at a waker (spec-gap 243).", {**nos, "registration": registration(life=2_592_001)}, refused("wake.not-authorized"))
    gv("registration-30-days", "Exactly W-Registration is the most.", {**nos, "registration": registration(life=2_592_000)},
       fwd("call", {"kind": "call", "waker": RELAY, "session": SESSION}))
    gv("registration-issued-ahead", "A registration issued more than 300 s ahead.",
       {**nos, "registration": registration(issued_at=NOW + 301)}, refused("wake.not-authorized"))
    gv("registration-zero-life", "`expires_at` equal to `issued_at`.",
       {**nos, "registration": registration(issued_at=NOW + 100, life=0)}, refused("wake.not-authorized"))

    def rgv(vid, desc, p, expect, revoked, signer=RELAY):
        out.append(wv(f"gateway-{vid}", desc, ["W§5.3"], {"check": "gateway", "wake": p, "signer": signer}, expect,
                      {**ctx, "revoked": revoked}))
    ended = refused("wake.registration-ended")
    until = NOW + 2_592_300  # W-Registration, and the 300 s a registration may be issued ahead
    rgv("revoked-waker", "The device revoked this waker under this handle: its wake is answered "
        "wake.registration-ended (spec-gap 243).", nos, ended, [{"handle": HANDLE, "waker": RELAY, "until": until}])
    rgv("revoked-another-waker", "A revocation naming another waker of the handle changes nothing for this one.", nos,
        fwd("call", {"kind": "call-ended" if False else "call", "waker": RELAY, "session": SESSION}),
        [{"handle": HANDLE, "waker": MAILBOX, "until": until}])
    rgv("revoked-every-waker", "A revocation with no waker ends the handle for all of them.", nos, ended,
        [{"handle": HANDLE, "waker": None, "until": until}])
    rgv("revoked-another-handle", "A revocation of another handle.", nos,
        fwd("call", {"kind": "call", "waker": RELAY, "session": SESSION}), [{"handle": HANDLE2, "waker": None, "until": until}])
    rgv("revocation-over", "A revocation is kept until W-Registration + 300 s after it came: at `until` it no longer refuses.", nos,
        fwd("call", {"kind": "call", "waker": RELAY, "session": SESSION}), [{"handle": HANDLE, "waker": RELAY, "until": NOW}])
    rgv("revoked-and-unauthorized", "not-authorized comes first.", nos, refused("wake.not-authorized"),
        [{"handle": HANDLE, "waker": None, "until": until}], MAILBOX)
    rgv("revoked-and-late", "registration-ended comes before expired.", {**nos, "deliver_by": NOW}, ended,
        [{"handle": HANDLE, "waker": None, "until": until}])

    def rv(vid, desc, p, expect):
        out.append(wv(f"gateway-revoke-{vid}", desc, ["W§5.3"], {"check": "gateway-revoke", "revoke": p}, expect, ctx))
    rev = msg("wake-revoke", "gw-revoke", WK.did, GW, handle=HANDLE, waker=RELAY)
    rv("waker", "The handle's wake key ends one waker.", rev,
       acc(revocation={"handle": HANDLE, "waker": RELAY, "until": until}))
    rv("every-waker", "With no waker it ends them all.", {k: x for k, x in rev.items() if k != "waker"},
       acc(revocation={"handle": HANDLE, "waker": None, "until": until}))
    rv("another-key", "A wake-revoke signed by a wake key that is not the handle's.", {**rev, "from": WK2.did},
       refused("wake.not-authorized"))
    rv("unknown-handle", "A handle the gateway did not issue.", {**rev, "handle": "h-forged-0001"}, refused("wake.not-authorized"))
    rv("from-a-device", "`from` is a wake key, a did:dsip.", {**rev, "from": BOB}, rej("schema-invalid"))
    rv("without-handle", "A wake-revoke names its handle.", {k: x for k, x in rev.items() if k != "handle"}, rej("schema-invalid"))
    gv("registration-expired", "A registration whose `expires_at` is now.",
       {**nos, "registration": registration(issued_at=NOW - 3600, life=3600)}, refused("wake.not-authorized"))
    gv("registration-bad-signature", "A registration whose signature does not verify.",
       {**nos, "registration": {**registration(), "signature": registration(issued_at=NOW - 61)["signature"]}},
       refused("wake.not-authorized"))
    gv("lifetime-cap-checked", "The lifetime cap is the gateway's as much as the waker's (spec-gap 243; this vector was "
       "`gateway-lifetime-cap-not-checked` and accepted).",
       {**nos, "registration": registration(life=2_592_001 * 2)}, refused("wake.not-authorized"))
    gv("deliver-by-passed", "`deliver_by` is now: the wake is useless.", {**nos, "deliver_by": NOW},
       refused("wake.expired"))
    gv("not-authorized-before-expired", "Authorization is checked before `deliver_by`.",
       {**nos, "deliver_by": NOW}, refused("wake.not-authorized"), MAILBOX)
    gv("schema-invalid", "A call wake without its session.", {k: x for k, x in nos.items() if k != "session"},
       rej("schema-invalid"))
    return out


# ---------------------------------------------------------------- the sealed hint

def hint_vectors() -> list[dict]:
    out = []

    def hv(vid, desc, sealed, expect, session=SESSION, secret=SEAL_SECRET):
        out.append(wv(f"hint-{vid}", desc, REFS["hint"],
                      {"check": "open-hint", "sealed": sealed, "session": session, "secret_hex": secret.hex()}, expect))

    full = {"from": CALLER, "on_behalf_of": F.did("alice")}
    hv("opens", "A hint with the caller's device and identity, padded to 256 bytes.", seal(SESSION, full),
       acc(hint=full))
    hv("opens-without-on-behalf-of", "A hint from a caller that is its own identity.", seal(SESSION, {"from": CALLER}),
       acc(hint={"from": CALLER}))
    hv("wrong-key", "Opened with another device's secret.", seal(SESSION, full), rej("sealed-open-failed"),
       secret=bytes(range(2, 34)))
    hv("wrong-session", "The AAD is the session: a hint moved to another wake does not open.", seal(SESSION, full),
       rej("sealed-open-failed"), session=uid("wake-other"))
    hv("wrong-info", "Sealed under another info string.", seal(SESSION, full, info=b"dsip sealed introduction v1"),
       rej("sealed-open-failed"))
    hv("alg-unsupported", "Only the M§6.9 suite.", {**seal(SESSION, full), "alg": "hpke-base-p256-sha256-aes128gcm"},
       rej("sealed-alg-unsupported"))
    hv("enc-not-base64url", "An `enc` that does not decode does not open.", {**seal(SESSION, full), "enc": "!!"},
       rej("sealed-open-failed"))
    hv("short-padding", "A hint padded to 255 bytes.", seal(SESSION, full, pad=255), rej("sealed-plaintext-invalid"))
    hv("long-padding", "A hint padded to 257 bytes.", seal(SESSION, full, pad=257), rej("sealed-plaintext-invalid"))
    hv("extra-field", "A hint with a display name, which the hint never carries.",
       seal(SESSION, {"from": CALLER, "display_name": "Alice"}), rej("sealed-plaintext-invalid"))
    hv("not-json", "256 bytes that are not JSON.", seal(SESSION, {}, raw=b"x" * 256), rej("sealed-plaintext-invalid"))
    hv("not-utf8", "256 bytes that are not UTF-8.", seal(SESSION, {}, raw=b'{"from":"\xff"}' + b" " * 242),
       rej("sealed-plaintext-invalid"))
    hv("leading-spaces", "Leading spaces are JSON whitespace: the hint opens.",
       seal(SESSION, {}, raw=(b"  " + E.encode_payload(full)).ljust(256, b" ")), acc(hint=full))
    hv("repeated-member", "A hint that names a member twice is no §10.3 JSON (spec-gap 255).",
       seal(SESSION, {}, raw=(b'{"from":"' + CALLER.encode() + b'","from":"' + CALLER.encode() + b'"}').ljust(256, b" ")),
       rej("sealed-plaintext-invalid"))
    hv("float", "A number in a hint is refused by §10.3 before the schema.",
       seal(SESSION, {}, raw=(b'{"from":"' + CALLER.encode() + b'","n":1.5}').ljust(256, b" ")),
       rej("sealed-plaintext-invalid"))
    return out


# ---------------------------------------------------------------- the waker's trace

def wake(device, kind, deliver_by, session=None):
    w = {"device": device, "kind": kind}
    if session is not None:
        w["session"] = session
    w["deliver_by"] = deliver_by
    return {"wake": w}


def ended(device, cause):
    return {"ended": {"device": device, "cause": cause}}


def reg_ev(device, identity=BOB, expires_at=NOW + 86400, kinds=None, callers=None):
    r = {"device": device, "identity": identity, "expires_at": expires_at}
    if kinds is not None:
        r["kinds"] = kinds
    if callers is not None:
        r["callers"] = callers
    return {"register": r}


def trace(vid, desc, component, steps, refs=None):
    """steps: (at, event, emit, registrations)."""
    evs = [{"event": {"at": at, **ev}} for at, ev, _, _ in steps]
    exp = [{"emit": emit, "registrations": regs} for _, _, emit, regs in steps]
    return wv(f"trace-{vid}", desc, refs or REFS["trace"], {"steps": evs}, exp, {"component": component})


def caller_vectors() -> list[dict]:
    """W§5.1 "Whose call" (spec-gap 242): does the grant an invite presents admit its caller."""
    out = []
    G1 = uid("caller-grant")
    ALICE = F.did("alice")
    inv = {"from_identity": ALICE, "to_identity": BOB}
    good = {"id": G1, "verified": True, "identity": BOB, "to": ALICE, "scope": ["dsip.invite"], "valid_until": NOW + 86400}

    def cv(vid, desc, grant, admitted, **ctx):
        out.append(wv(f"caller-{vid}", desc, ["W§5.1", "§19.4"], {"check": "caller-admitted", "invite": inv, "grant": grant},
                      acc(admitted=admitted), {"now": NOW, **ctx}))
    cv("admitted", "A verified grant from the invited identity to the caller's, with dsip.invite, still valid.", good, True)
    cv("no-grant", "An invite that presents nothing.", None, False)
    cv("unverified", "A grant that did not verify at the relay (its signer is no device the relay knows to act for the "
       "invited identity).", {**good, "verified": False}, False)
    cv("another-grantor", "A grant from another identity.", {**good, "identity": F.did("carol")}, False)
    cv("another-grantee", "A grant to another identity.", {**good, "to": F.did("carol")}, False)
    cv("scope-without-invite", "A grant to subscribe is not a grant to call.", {**good, "scope": ["dsip.subscribe"]}, False)
    cv("scope-with-more", "`dsip.invite` among other scopes.", {**good, "scope": ["dsip.subscribe", "dsip.invite"]}, True)
    cv("at-valid-until", "`valid_until` is the first instant the grant is over.", {**good, "valid_until": NOW}, False)
    cv("one-second-left", "One second before `valid_until`.", {**good, "valid_until": NOW + 1}, True)
    cv("revoked", "The relay holds a revocation of the grant.", good, False, revoked=[G1])
    cv("another-revoked", "A revocation of another grant changes nothing.", good, True, revoked=[uid("caller-other")])
    return out


def trace_vectors() -> list[dict]:
    S1, S2 = uid("trace-invite-1"), uid("trace-invite-2")
    P, L = [PHONE], [LAPTOP]
    PL = sorted([PHONE, LAPTOP])
    t = NOW
    out = [
        trace("call-held-wakes", "An invite held for a registered, unbound device wakes it once, until the invite's "
              "expiry.", "relay", [
                  (t, reg_ev(PHONE), [], P),
                  (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 31}},
                   [wake(PHONE, "call", t + 31, S1)], P),
                  (t + 2, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 31}}, [], P),
              ]),
        trace("callers-granted-wakes-for-an-admitted-invite", "A device registered `callers: granted` is woken for an invite "
              "whose presented grant admits the caller, and told when it stops being held (W§5.1, spec-gap 242).", "relay", [
                  (t, reg_ev(PHONE, callers="granted"), [], P),
                  (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 31, "admitted": True}},
                   [wake(PHONE, "call", t + 31, S1)], P),
                  (t + 5, {"drop": S1}, [wake(PHONE, "call-ended", t + 65, S1)], P),
              ]),
        trace("callers-granted-not-woken-otherwise", "The same device is not woken for an invite that is not admitted, by "
              "`admitted: false` or by its absence; the invite is held all the same, and its drop tells the device "
              "nothing. A later hold of the same session does not change what the first one said.", "relay", [
                  (t, reg_ev(PHONE, callers="granted"), [], P),
                  (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 31, "admitted": False}}, [], P),
                  (t + 2, {"hold": {"session": S2, "devices": [PHONE], "expires_at": t + 32}}, [], P),
                  (t + 3, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 31, "admitted": True}}, [], P),
                  (t + 5, {"drop": S1}, [], P),
                  (t + 32, {"tick": True}, [], P),
              ]),
        trace("callers-any-or-absent-wakes-for-every-invite", "`callers: any`, like no `callers`, wakes for every held "
              "invite; of two legs of one invite that is not admitted, the `granted` one sleeps.", "relay", [
                  (t, reg_ev(PHONE, callers="any"), [], P),
                  (t, reg_ev(LAPTOP, callers="granted"), [], PL),
                  (t + 1, {"hold": {"session": S1, "devices": [PHONE, LAPTOP], "expires_at": t + 31, "admitted": False}},
                   [wake(PHONE, "call", t + 31, S1)], PL),
                  (t + 2, {"hold": {"session": S2, "devices": [PHONE, LAPTOP], "expires_at": t + 32, "admitted": True}},
                   sorted([wake(PHONE, "call", t + 32, S2), wake(LAPTOP, "call", t + 32, S2)], key=lambda w: w["wake"]["device"]), PL),
              ]),
        trace("callers-unknown-token-is-granted", "A waker that does not know the token reads it as `granted`.", "relay", [
            (t, reg_ev(PHONE, callers="contacts"), [], P),
            (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 31}}, [], P),
            (t + 2, {"hold": {"session": S2, "devices": [PHONE], "expires_at": t + 32, "admitted": True}},
             [wake(PHONE, "call", t + 32, S2)], P),
        ]),
        trace("callers-granted-mailbox", "At a mailbox a `granted` device is not woken for a stored introduction, nor for a "
              "grant that answers nothing its owner sent; a solicited grant and a message wake it. A device registered "
              "`any` is woken for each.", "mailbox", [
                  (t, reg_ev(PHONE, callers="granted"), [], P),
                  (t + 1, {"store": {"identity": BOB, "class": "introduction"}}, [], P),
                  (t + 2, {"store": {"identity": BOB, "class": "grant"}}, [], P),
                  (t + 3, {"store": {"identity": BOB, "class": "grant", "solicited": True}}, [wake(PHONE, "message", t + 63)], P),
                  (t + 70, {"store": {"identity": BOB, "class": "application"}}, [wake(PHONE, "message", t + 130)], P),
                  (t + 200, reg_ev(PHONE, callers="any"), [], P),
                  (t + 201, {"store": {"identity": BOB, "class": "introduction"}}, [wake(PHONE, "message", t + 261)], P),
              ]),
        trace("call-bound-no-wake", "A bound device is delivered to, never woken.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"bind": PHONE}, [], P),
            (t + 2, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 31}}, [], P),
        ]),
        trace("call-unregistered-no-wake", "A device with no registration is held for and not woken.", "relay", [
            (t, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [], []),
            (t + 1, {"drop": S1}, [], []),
        ]),
        trace("identity-invite-wakes-each-offline-device", "An identity-addressed invite held for two legs wakes each, in "
              "DID order; a bound third leg is not.", "relay", [
                  (t, reg_ev(PHONE), [], P),
                  (t, reg_ev(LAPTOP), [], PL),
                  (t, reg_ev(TABLET), [], sorted(PL + [TABLET])),
                  (t + 1, {"bind": TABLET}, [], sorted(PL + [TABLET])),
                  (t + 2, {"hold": {"session": S1, "devices": [PHONE, TABLET, LAPTOP], "expires_at": t + 32}},
                   [wake(d, "call", t + 32, S1) for d in PL], sorted(PL + [TABLET])),
              ]),
        trace("leg-added-later-wakes", "A leg held later for the same invite is woken then.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t, reg_ev(LAPTOP), [], PL),
            (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [wake(PHONE, "call", t + 30, S1)], PL),
            (t + 2, {"hold": {"session": S1, "devices": [PHONE, LAPTOP], "expires_at": t + 30}},
             [wake(LAPTOP, "call", t + 30, S1)], PL),
        ]),
        trace("cancel-before-bind-call-ended", "The initiator's cancel drops the held invite: the woken device gets "
              "call-ended.", "relay", [
                  (t, reg_ev(PHONE), [], P),
                  (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}},
                   [wake(PHONE, "call", t + 30, S1)], P),
                  (t + 5, {"drop": S1}, [wake(PHONE, "call-ended", t + 65, S1)], P),
                  (t + 6, {"drop": S1}, [], P),
              ]),
        trace("expiry-before-bind-call-ended", "The held invite expires unbound: call-ended at its expiry, settled at the "
              "next event.", "relay", [
                  (t, reg_ev(PHONE), [], P),
                  (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}},
                   [wake(PHONE, "call", t + 30, S1)], P),
                  (t + 29, {"tick": True}, [], P),
                  (t + 30, {"tick": True}, [wake(PHONE, "call-ended", t + 90, S1)], P),
              ]),
        trace("bind-then-cancel-no-call-ended", "Once the device binds the invite is flushed: a cancel is delivered "
              "through DSIP, not as a wake.", "relay", [
                  (t, reg_ev(PHONE), [], P),
                  (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}},
                   [wake(PHONE, "call", t + 30, S1)], P),
                  (t + 3, {"bind": PHONE}, [], P),
                  (t + 4, {"unbind": PHONE}, [], P),
                  (t + 5, {"drop": S1}, [], P),
              ]),
        trace("call-ended-only-to-woken", "call-ended goes only to the legs that were woken.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"hold": {"session": S1, "devices": [PHONE, LAPTOP], "expires_at": t + 30}},
             [wake(PHONE, "call", t + 30, S1)], P),
            (t + 2, reg_ev(LAPTOP), [], PL),
            (t + 3, {"drop": S1}, [wake(PHONE, "call-ended", t + 63, S1)], PL),
        ]),
        trace("two-invites-two-wakes", "Each held invite wakes the device; each ends separately.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [wake(PHONE, "call", t + 30, S1)], P),
            (t + 2, {"hold": {"session": S2, "devices": [PHONE], "expires_at": t + 40}}, [wake(PHONE, "call", t + 40, S2)], P),
            (t + 35, {"drop": S2}, [wake(PHONE, "call-ended", t + 90, S1), wake(PHONE, "call-ended", t + 95, S2)], P),
        ]),
        trace("expired-invite-no-wake", "An invite already expired when held wakes nothing.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 30, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [], P),
        ]),
        trace("kinds-filter", "A device that asked for calls only gets no call-ended.", "relay", [
            (t, reg_ev(PHONE, kinds=["call"]), [], P),
            (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [wake(PHONE, "call", t + 30, S1)], P),
            (t + 2, {"drop": S1}, [], P),
        ]),
        trace("kinds-filter-no-call", "A device that asked for messages only is never woken for a call.", "relay", [
            (t, reg_ev(PHONE, kinds=["message"]), [], P),
            (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [], P),
        ]),
        trace("register-replaces", "A new registration replaces the old: its kinds now apply.", "relay", [
            (t, reg_ev(PHONE, kinds=["message"]), [], P),
            (t + 1, reg_ev(PHONE), [], P),
            (t + 2, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [wake(PHONE, "call", t + 30, S1)], P),
        ]),
        trace("remove-ends", "`remove` ends the registration; a held invite then wakes nothing.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"remove": PHONE}, [ended(PHONE, "removed")], []),
            (t + 2, {"remove": PHONE}, [], []),
            (t + 3, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [], []),
        ]),
        trace("expires-ends", "A registration ends at its `expires_at` (§12.9), before the event at that instant.", "relay", [
            (t, reg_ev(PHONE, expires_at=t + 10), [], P),
            (t + 9, {"tick": True}, [], P),
            (t + 10, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 40}}, [ended(PHONE, "expired")], []),
        ]),
        trace("expiry-same-instant-no-call-ended", "The invite and the registration expire together: the registration is "
              "not live, so no call-ended.", "relay", [
                  (t, reg_ev(PHONE, expires_at=t + 30), [], P),
                  (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}},
                   [wake(PHONE, "call", t + 30, S1)], P),
                  (t + 30, {"tick": True}, [ended(PHONE, "expired")], []),
              ]),
        trace("revoked-ends", "A revoked delegation ends the device's registration (§7.4).", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t, reg_ev(LAPTOP), [], PL),
            (t + 1, {"revoke": PHONE}, [ended(PHONE, "revoked")], L),
        ]),
        trace("forgotten-ends", "A device the relay forgets (§13.3 retention) loses its registration.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"forget": PHONE}, [ended(PHONE, "forgotten")], []),
        ]),
        trace("gateway-registration-ended-ends", "`wake.registration-ended` from the gateway ends it.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"hold": {"session": S1, "devices": [PHONE], "expires_at": t + 30}}, [wake(PHONE, "call", t + 30, S1)], P),
            (t + 2, {"answer": {"device": PHONE, "reason": "wake.registration-ended"}}, [ended(PHONE, "gateway")], []),
            (t + 3, {"drop": S1}, [], []),
        ]),
        trace("gateway-unknown-wake-token-ends", "An unknown `wake.*` answer ends it too (W§8.1 fallback).", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"answer": {"device": PHONE, "reason": "wake.token-revoked"}}, [ended(PHONE, "gateway")], []),
        ], ["W§4.3", "W§8.1"]),
        trace("gateway-rate-limited-keeps", "`transport.rate-limited` keeps the registration.", "relay", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"answer": {"device": PHONE, "reason": "transport.rate-limited"}}, [], P),
        ]),
        trace("message-wakes", "An item stored for the identity wakes each registered, unbound device.", "mailbox", [
            (t, reg_ev(PHONE), [], P),
            (t, reg_ev(LAPTOP), [], PL),
            (t + 1, {"bind": LAPTOP}, [], PL),
            (t + 2, {"store": {"identity": BOB, "class": "application"}}, [wake(PHONE, "message", t + 62)], PL),
        ]),
        trace("message-coalesced", "One message wake per W-Coalesce (60 s) per device.", "mailbox", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"store": {"identity": BOB, "class": "application"}}, [wake(PHONE, "message", t + 61)], P),
            (t + 30, {"store": {"identity": BOB, "class": "welcome"}}, [], P),
            (t + 60, {"store": {"identity": BOB, "class": "application"}}, [], P),
            (t + 61, {"store": {"identity": BOB, "class": "application"}}, [wake(PHONE, "message", t + 121)], P),
        ]),
        trace("message-after-bind-wakes-again", "A binding starts the count afresh.", "mailbox", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"store": {"identity": BOB, "class": "application"}}, [wake(PHONE, "message", t + 61)], P),
            (t + 5, {"bind": PHONE}, [], P),
            (t + 6, {"store": {"identity": BOB, "class": "application"}}, [], P),
            (t + 7, {"unbind": PHONE}, [], P),
            (t + 8, {"store": {"identity": BOB, "class": "application"}}, [wake(PHONE, "message", t + 68)], P),
        ]),
        trace("ephemeral-no-wake", "An ephemeral deposit is never stored, so it wakes nothing.", "mailbox", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"store": {"identity": BOB, "class": "ephemeral"}}, [], P),
        ]),
        trace("message-other-identity", "An item for another identity wakes none of Bob's devices.", "mailbox", [
            (t, reg_ev(PHONE), [], P),
            (t + 1, {"store": {"identity": F.did("carol"), "class": "application"}}, [], P),
        ]),
        trace("message-kinds-filter", "A device that asked for calls only is not woken for messages.", "mailbox", [
            (t, reg_ev(PHONE, kinds=["call", "call-ended"]), [], P),
            (t + 1, {"store": {"identity": BOB, "class": "application"}}, [], P),
        ]),
        trace("message-expired-registration", "A registration expired before the item wakes nothing.", "mailbox", [
            (t, reg_ev(PHONE, expires_at=t + 5), [], P),
            (t + 5, {"store": {"identity": BOB, "class": "application"}}, [ended(PHONE, "expired")], []),
        ]),
    ]
    return out


# ---------------------------------------------------------------- the hint schedule (W§4.5, spec-gap 196)

ALICE, APH, ALAP = F.did("alice"), F.did("alice-phone"), F.did("alice-laptop")
STEP = 2400            # ⅔ of a hint's hour


def sched_bundle(signer: str) -> str:
    """The credential bundle a fixture signer's hints name (Hints Profile §2.1)."""
    from .dht import bundle
    owner = {"alice": ("alice", None), "alice-phone": ("alice", "alice-phone"), "alice-laptop": ("alice", "alice-laptop"),
             "mallory": ("alice", "alice-phone"), "bob-phone": ("bob", "bob-phone")}[signer]
    return bundle(*owner)


def sched_hint(label, at, signer="alice-phone", subject=None, seq=None, ttl=3600, credentials=None, **over):
    """A scheduled hint: a reachability hint (Hints Profile §2) issued at `at`, its `seq` its `issued_at`, naming the
    bundle of its signer; its protected header presents nothing."""
    from .dht import hint, signed
    subject = subject or ALICE
    p = hint(f"sched-{label}", subject, subject, at=at, seq=seq, ttl=ttl,
             uri="wss://relay.example.com/dsip", credentials=credentials or sched_bundle(signer))
    p.update(over)
    return signed(p, signer)


def entry(at, seq=None, ttl=3600):
    return {"seq": at if seq is None else seq, "issued_at": at, "expires_at": at + ttl}


def schedule_vectors() -> list[dict]:
    from .common import default_context, signed
    out = []
    t = NOW
    ref = ["W§4.5"]

    def sched_msg(label, hints, **fields):
        return msg("hint-schedule", f"schedule-{label}", APH, MAILBOX, hints=hints, **fields)

    def sv(vid, desc, value, ok):
        out.append(wv(f"schema-hint-schedule-{vid}", desc, ref, {"check": "schema", "schema": "hint-schedule", "value": value},
                      acc() if ok else rej("schema-invalid")))

    three = [sched_hint("a", t + 60), sched_hint("b", t + 60 + STEP), sched_hint("c", t + 60 + 2 * STEP)]
    three_entries = [entry(t + 60), entry(t + 60 + STEP), entry(t + 60 + 2 * STEP)]
    sv("valid", "A hint-schedule with three scheduled hints and `replace`.", sched_msg("valid", three, replace=True), True)
    sv("empty-valid", "No hints, with `replace`: the schedule ends.", sched_msg("empty", [], replace=True), True)
    sv("no-hints", "`hints` is required, even when empty.",
       {k: v for k, v in sched_msg("nohints", []).items() if k != "hints"}, False)
    sv("replace-false", "`replace` is `true` or absent.", sched_msg("replace-false", three, replace=False), False)
    sv("too-many", "At most 64 hints a message.", sched_msg("many", [three[0]] * 65), False)
    sv("hint-a-frame", "A hint is an envelope object, not its compact text.", sched_msg("frame", ["a.b.c"]), False)

    def cv(vid, desc, value, expect, **ctx):
        # the waker holds no key records and no delegations of its own: only the bundles it was given for the device
        context = {"now": NOW, "did_documents": F.did_documents(), "bundles": [sched_bundle("alice-phone")],
                   "seen_ids": [], "supported": F.SUPPORTED, "identity": ALICE}
        context.update(ctx)
        out.append(wv(f"schedule-{vid}", desc, ref, {"check": "schedule", "schedule": value, "device": APH}, expect, context))

    def ok(entries, replace=False):
        return acc(schedule={"device": APH, "replace": replace, "entries": entries})

    bad, long = refused("wake.schedule-invalid"), refused("wake.schedule-too-long")
    cv("accepted", "Three hints of the coming hours, each valid at its own `issued_at` though none is yet.",
       sched_msg("ok", three), ok(three_entries))
    cv("accepted-replace", "`replace: true` is told with the entries.", sched_msg("ok-replace", three, replace=True),
       ok(three_entries, True))
    cv("accepted-empty-replace", "No hints and `replace`: the schedule ends.", sched_msg("ok-empty", [], replace=True),
       ok([], True))
    cv("accepted-empty", "No hints and no `replace`: nothing changes.", sched_msg("ok-nothing", []), ok([]))
    cv("accepted-first-already-due", "The first hint is of a minute ago: due at once.",
       sched_msg("ok-due", [sched_hint("due", t - 60), three[1]]), ok([entry(t - 60), three_entries[1]]))
    cv("accepted-expired-hint", "A hint that expired before now still verifies at its own `issued_at`: it is accepted, "
       "and never published (the trace drops it).", sched_msg("ok-old", [sched_hint("old", t - 7200), three[0]]),
       ok([entry(t - 7200), three_entries[0]]))
    cv("accepted-signed-by-sibling", "A hint signed by another device of the identity is the identity's hint.",
       sched_msg("ok-sibling", [sched_hint("sib", t + 60, signer="alice-laptop")]), ok([entry(t + 60)]),
       bundles=[sched_bundle("alice-laptop")])
    cv("accepted-signed-by-identity", "A hint signed by the identity key itself.",
       sched_msg("ok-self", [sched_hint("self", t + 60, signer="alice")]), ok([entry(t + 60)]),
       bundles=[sched_bundle("alice")])
    cv("seq-not-issued-at", "A scheduled hint is a hint: its `seq` is its `issued_at`, and one that only rises does not "
       "verify (Hints §2, spec-gap 233).",
       sched_msg("ok-seq", [sched_hint("s1", t + 60, seq=5), sched_hint("s2", t + 61, seq=6)]), bad)
    cv("accepted-horizon-bound", "A hint exactly W-Schedule (7 days) ahead.",
       sched_msg("ok-horizon", [sched_hint("h", t + 604_800)]), ok([entry(t + 604_800)]))
    cv("accepted-count-bound", "250 held and 6 more is 256.", sched_msg("ok-count", [sched_hint(f"n{k}", t + 60 + k) for k in range(6)]),
       ok([entry(t + 60 + k) for k in range(6)]), held=250)
    cv("accepted-replace-ignores-held", "With `replace`, what is held does not count.",
       sched_msg("ok-count-replace", three, replace=True), ok(three_entries, True), held=256)

    tampered = dict(three[0])
    tampered["signature"] = three[1]["signature"]
    cv("signature-invalid", "A hint whose signature is another hint's.", sched_msg("bad-sig", [tampered]), bad)
    cv("signer-not-delegated", "Mallory signs a hint for Alice.",
       sched_msg("bad-signer", [sched_hint("mal", t + 60, signer="mallory")]), bad)
    cv("other-identity", "Bob's hint, valid as a hint, in the schedule of Alice's device.",
       sched_msg("bad-identity", [sched_hint("bob", t + 60, signer="bob-phone", subject=F.did("bob"))]), bad,
       bundles=[sched_bundle("bob-phone")])
    cv("lifetime-over-an-hour", "A scheduled hint lives at most 3,600 s, as any hint.",
       sched_msg("bad-life", [sched_hint("life", t + 60, ttl=3601)]), bad)
    cv("not-a-hint", "A delegation is not a hint.", sched_msg("bad-type", [F.standard_delegations()[0]]), bad)
    floated = E.sign_bytes(E.encode_payload({**__import__("json").loads(__import__("base64").urlsafe_b64decode(
        three[0]["payload"] + "==")), }).replace(b'"issued_at":' + str(t + 60).encode(), b'"issued_at":' + str(t + 60).encode() + b".0"),
        F.KEYS["alice-phone"], F.KEYS["alice-phone"].kid)
    cv("issued-at-float", "A hint whose `issued_at` is written as a float has no clock to be verified at.",
       sched_msg("bad-float", [floated]), bad)
    cv("seq-not-rising", "Two hints with the same `seq`.",
       sched_msg("bad-seq", [sched_hint("q1", t + 60, seq=9), sched_hint("q2", t + 61, seq=9)]), bad)
    cv("seq-falling", "A later hint with a lower `seq`.",
       sched_msg("bad-seq-down", [sched_hint("d1", t + 60, seq=9), sched_hint("d2", t + 61, seq=8)]), bad)
    cv("issued-at-not-rising", "Two hints issued at the same second, their `seq` rising.",
       sched_msg("bad-at", [sched_hint("e1", t + 60, seq=1), sched_hint("e2", t + 60, seq=2)]), bad)
    cv("out-of-order", "The hints are in the order of their times, not sorted by the waker.",
       sched_msg("bad-order", [three[1], three[0]]), bad)
    from .dht import bundle
    short = bundle("alice", keys=F.key_records("alice", "alice-phone"),
                   delegation=F.make_delegation(F.KEYS["alice"], ALICE, APH, expires_at=t + 3600))
    cv("delegation-ends-before-hint", "The delegation in the bundle ends in an hour: a hint of two hours on does not verify "
       "at its own time.", sched_msg("bad-deleg", [sched_hint("dg", t + 7200, credentials=short)]), bad, bundles=[short])
    cv("delegation-covers-hint", "The same delegation covers a hint of half an hour on.",
       sched_msg("ok-deleg", [sched_hint("dg2", t + 1800, credentials=short)]), ok([entry(t + 1800)]), bundles=[short])

    # the credential bundle (2.0, spec-gap 205)
    B = sched_bundle("alice-phone")
    from ..hints import bundle_name
    carried_ok = acc(schedule={"device": APH, "replace": False, "entries": three_entries, "credentials": bundle_name(B)})
    cv("bundle-carried", "The waker holds no bundle for the device; the message carries the one its hints name, and the "
       "waker keeps it.", sched_msg("b-carried", three, credentials=B), carried_ok, bundles=[])
    cv("bundle-carried-already-held", "A bundle the waker already holds may be carried again.",
       sched_msg("b-again", three, credentials=B), carried_ok)
    cv("bundle-missing", "The hints name a bundle the waker does not hold and the message does not carry: refused, and the "
       "device sends the message again with the bundle.", sched_msg("b-missing", three), bad, bundles=[])
    cv("bundle-carried-is-another", "The message carries a bundle of the identity that is not the one its hints name.",
       sched_msg("b-other", three, credentials=sched_bundle("alice-laptop")), bad, bundles=[])
    cv("bundle-carried-other-subject", "The carried bundle is another identity's: refused before any hint is read, though "
       "the hints verify with a bundle the waker holds.", sched_msg("b-subject", three, credentials=sched_bundle("bob-phone")), bad)
    cv("bundle-carried-invalid", "The carried bundle holds a stray key record.",
       sched_msg("b-invalid", three, credentials=bundle("alice", "alice-phone", keys=F.key_records("alice", "alice-phone", "mallory")[:2] + F.key_records("mallory"))),
       bad)
    cv("bundle-not-a-string", "`credentials` is the bundle as a JSON string of its bytes, not an object.",
       sched_msg("b-object", three, credentials=__import__("json").loads(B)), rej("schema-invalid"))
    cv("hint-presents-in-header", "A scheduled hint whose protected header carries `dsip_keys` is not a 2.0 hint.",
       sched_msg("b-header", [E.sign(__import__("json").loads(__import__("base64").urlsafe_b64decode(three[0]["payload"] + "==")),
                                    F.KEYS["alice-phone"], F.KEYS["alice-phone"].kid, {"dsip_keys": F.key_records("alice-phone")})]), bad)
    cv("too-far", "One second past W-Schedule.", sched_msg("long-far", [sched_hint("far", t + 604_801)]), long)
    cv("too-many-held", "250 held and 7 more is 257.", sched_msg("long-count", [sched_hint(f"m{k}", t + 60 + k) for k in range(7)]),
       long, held=250)
    cv("invalid-before-too-long", "A hint too far ahead and one that does not verify: every hint is verified before the "
       "length is looked at.", sched_msg("order-1", [sched_hint("far2", t + 604_801), sched_hint("mal2", t + 604_900, signer="mallory")]), bad)
    cv("order-before-too-long", "Too far ahead and out of order: out of order.",
       sched_msg("order-2", [sched_hint("far3", t + 604_900), sched_hint("far4", t + 604_801)]), bad)
    cv("schema-before-hints", "A payload with an unknown member is refused before any hint is read.",
       {**sched_msg("order-3", [tampered]), "extra": 1}, rej("schema-invalid"))

    def st(vid, desc, steps):
        """steps: (at, event, emit, held)."""
        evs = [{"event": {"at": at, **ev}} for at, ev, _, _ in steps]
        exp = [{"emit": emit, "held": held} for _, _, emit, held in steps]
        out.append(wv(f"schedule-trace-{vid}", desc, ref, {"check": "schedule-trace", "steps": evs}, exp))

    def sch(device, entries, replace=None):
        return {"schedule": {"device": device, "entries": entries, **({"replace": True} if replace else {})}}

    def pub(device, seq):
        return {"publish": {"device": device, "seq": seq}}

    e1, e2, e3 = entry(t + 100), entry(t + 100 + STEP), entry(t + 100 + 2 * STEP)
    st("publishes-at-its-time", "Each scheduled hint is published when its `issued_at` has come, and held no longer.", [
        (t, sch(APH, [e1, e2, e3]), [], {APH: 3}),
        (t + 99, {"tick": True}, [], {APH: 3}),
        (t + 100, {"tick": True}, [pub(APH, e1["seq"])], {APH: 2}),
        (t + 101, {"tick": True}, [], {APH: 2}),
        (t + 100 + STEP, {"tick": True}, [pub(APH, e2["seq"])], {APH: 1}),
        (t + 100 + 2 * STEP, {"tick": True}, [pub(APH, e3["seq"])], {}),
        (t + 100 + 3 * STEP, {"tick": True}, [], {}),
    ])
    st("several-due-highest-only", "The waker was away: of the hints whose time has come only the latest is published.", [
        (t, sch(APH, [e1, e2, e3]), [], {APH: 3}),
        (t + 100 + STEP + 5, {"tick": True}, [pub(APH, e2["seq"])], {APH: 1}),
    ])
    st("due-and-expired", "Away for longer than the hints live: nothing is published, and they are dropped.", [
        (t, sch(APH, [e1, e2]), [], {APH: 2}),
        (t + 100 + STEP + 3600, {"tick": True}, [], {}),
    ])
    st("expires-at-the-instant", "A hint whose `expires_at` is now has expired (§12.9); one whose `issued_at` is now is due.", [
        (t, sch(APH, [entry(t + 10, ttl=20)]), [], {APH: 1}),
        (t + 30, {"tick": True}, [], {}),
        (t + 30, sch(APH, [entry(t + 30, ttl=1)]), [pub(APH, t + 30)], {}),
    ])
    st("highest-due-expired", "Only the due hint with the highest `seq` is looked at: when it has expired nothing is "
       "published, though one with a lower `seq` would still be live.", [
           (t, sch(APH, [entry(t + 10, seq=1, ttl=3600), entry(t + 20, seq=2, ttl=10)]), [], {APH: 2}),
           (t + 40, {"tick": True}, [], {}),
       ])
    st("due-on-arrival", "A hint already due when it arrives is published in the same step.", [
        (t, sch(APH, [entry(t - 60), e2]), [pub(APH, t - 60)], {APH: 1}),
    ])
    st("replace-drops", "`replace` drops what the device holds before the new entries are kept; without it they are added.", [
        (t, sch(APH, [e1, e2]), [], {APH: 2}),
        (t + 1, sch(APH, [e3]), [], {APH: 3}),
        (t + 2, sch(APH, [entry(t + 50)], replace=True), [], {APH: 1}),
        (t + 50, {"tick": True}, [pub(APH, t + 50)], {}),
        (t + 100, {"tick": True}, [], {}),
    ])
    st("replace-with-nothing-ends", "`replace` with no entries ends the schedule.", [
        (t, sch(APH, [e1, e2]), [], {APH: 2}),
        (t + 1, sch(APH, [], replace=True), [], {}),
        (t + 100, {"tick": True}, [], {}),
    ])
    st("same-seq-replaced", "An entry with a `seq` the device holds replaces it: its times are the new one's.", [
        (t, sch(APH, [entry(t + 100, seq=7)]), [], {APH: 1}),
        (t + 1, sch(APH, [entry(t + 200, seq=7)]), [], {APH: 1}),
        (t + 100, {"tick": True}, [], {APH: 1}),
        (t + 200, {"tick": True}, [pub(APH, 7)], {}),
    ])
    st("revoked-drops", "A revoked device's schedule is dropped (§7.4); its sibling's stays.", [
        (t, sch(APH, [e1]), [], {APH: 1}),
        (t, sch(ALAP, [e1]), [], dict(sorted({APH: 1, ALAP: 1}.items()))),
        (t + 1, {"revoke": APH}, [], {ALAP: 1}),
        (t + 100, {"tick": True}, [pub(ALAP, e1["seq"])], {}),
    ])
    st("forgotten-drops", "A device the waker forgets loses its schedule; forgetting one with none changes nothing.", [
        (t, sch(APH, [e1]), [], {APH: 1}),
        (t + 1, {"forget": APH}, [], {}),
        (t + 2, {"forget": APH}, [], {}),
        (t + 100, {"tick": True}, [], {}),
    ])
    st("devices-in-did-order", "Two devices with a hint due at once publish in code point order of their DIDs.", [
        (t, sch(APH, [e1]), [], {APH: 1}),
        (t, sch(ALAP, [entry(t + 100, seq=3)]), [], dict(sorted({APH: 1, ALAP: 1}.items()))),
        (t + 100, {"tick": True}, [pub(d, e1["seq"] if d == APH else 3) for d in sorted([APH, ALAP])], {}),
    ])
    st("event-then-due", "The event is applied before what is due is published: a revocation at a hint's time publishes "
       "nothing.", [
           (t, sch(APH, [e1]), [], {APH: 1}),
           (t + 100, {"revoke": APH}, [], {}),
       ])
    return out


def vectors() -> list[dict]:
    return (schema_vectors() + enrol_vectors() + register_vectors() + gateway_vectors() + hint_vectors() + caller_vectors() + trace_vectors()
            + schedule_vectors())
