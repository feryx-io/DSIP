"""DHT reachability-hint record vectors (spec §8.1, §8.3, §8.5; DHT Hints Profile §2, §2.1, §4; spec-gap 205).

A hint record is a DSIP-JOSE envelope whose payload is a `reachability-hint`. It presents nothing itself: what
verifies it is the credential bundle it names. It is never authoritative, and §8.3 decides between live records.
"""
from __future__ import annotations

import json

from .. import fixtures as F
from .. import envelope as E
from .. import hints as H
from ..crypto import b64url_decode, b64url_encode
from .common import NOW, default_context, vector, accept, reject, uid
from .key_agreement import ka, K1, K2

ALICE, APH = F.did("alice"), F.did("alice-phone")
BOB = F.did("bob")


def bundle(subject_name: str, device_name: str | None = None, *, subject: str | None = None, key_agreement="own",
           delegation=None, keys=None, **extra) -> str:
    """A credential bundle (§2.1) as its bytes' JSON string: the subject's key record (a `did:dsip` subject), the
    signing device's record and its delegation, and the subject's key agreement delegation."""
    k = F.KEYS[subject_name]
    subject = subject or k.did
    signer_kid = k.kid if subject == k.did else F.web_kid(subject)
    b = {"subject": subject, "keys": [k.record_b64] if subject == k.did else []}
    if device_name is not None:
        b["keys"].append(F.KEYS[device_name].record_b64)
        b["delegation"] = F.make_delegation(k, subject, F.did(device_name), signer_kid=signer_kid)
    if delegation is not None:
        b["delegation"] = delegation
    if keys is not None:
        b["keys"] = keys
    if key_agreement == "own":
        b["key_agreement"] = E.sign(ka(subject, K1), k, signer_kid)
    elif key_agreement is not None:
        b["key_agreement"] = key_agreement
    b.update(extra)
    return json.dumps(b, separators=(",", ":"))


B_ALICE = bundle("alice")
B_ALICE_PHONE = bundle("alice", "alice-phone")


def hint(label: str, subject: str, frm: str, at: int = NOW, ttl: int = 3600, uri="wss://relay.example.com/dsip",
         credentials: str | None = B_ALICE, seq: int | None = None) -> dict:
    """A hint's `seq` is its `issued_at` (Hints §2, spec-gap 233); `seq` is given only to break that."""
    p = {"dsip": F.VERSION_TRANSPORT, "type": "reachability-hint", "id": uid(label, at), "from": frm,
         "subject": subject, "endpoints": [{"uri": uri, "bindings": ["ws/2.0"]}]}
    if credentials is not None:
        p["credentials"] = H.bundle_name(credentials)
    p.update(seq=at if seq is None else seq, issued_at=at, expires_at=at + ttl)
    return p


def signed(payload: dict, signer_name: str, kid: str | None = None, **kw) -> dict:
    """A hint's protected header carries `alg` and `kid` and nothing else (§2)."""
    k = F.KEYS[signer_name]
    return E.sign(payload, k, kid or k.kid, **kw)


def node_context(*bundles: str, **over) -> dict:
    """What a hints node holds: no delegations and no key records of its own, only the bundles it was given."""
    ctx = {"now": NOW, "did_documents": F.did_documents(), "bundles": list(bundles or (B_ALICE, B_ALICE_PHONE)),
           "seen_ids": [], "supported": F.SUPPORTED}
    ctx.update(over)
    return ctx


def dv(vid, desc, refs, env, expect, existing=None, ctx=None):
    context = ctx or node_context()
    if existing is not None:
        context["existing"] = existing
    return vector(f"dht/{vid}", "dht", desc, refs, context, {"envelope": env}, expect)


def vectors() -> list[dict]:
    out = []
    h1 = signed(hint("h1", ALICE, ALICE), "alice")
    out.append(dv("valid-self-signed", "Hint for alice signed by alice's own did:dsip key, verified with the key record in the bundle it names — zero external resolution.",
                  ["§8.3", "§8.5"], h1, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="none")))
    h1_dev = signed(hint("h1d", ALICE, ALICE, at=NOW - 60, credentials=B_ALICE_PHONE), "alice-phone")
    out.append(dv("valid-delegated-device", "Hint for alice signed by alice-phone, verified with the two key records and the delegation in its bundle.", ["§8.3", "§7.4"],
                  h1_dev, accept(type="reachability-hint", signer=APH, identity=ALICE, winner="input", conflict="none")))
    # spec-gap 189: a hint may list the extensions its subject supports; a node that knows none of them stores it
    listing = {**hint("h1x", ALICE, ALICE, at=NOW - 60, credentials=B_ALICE_PHONE), "dsip": {**F.VERSION_TRANSPORT, "extensions": ["profile-card/1.0"]}}
    out.append(dv("hint-lists-extension", "A hint whose dsip.extensions lists profile-card/1.0: the subject's device saying it "
                  "supports the extension (§19.4). It is a hint like any other to a node, which need not know the extension.",
                  ["§8.3", "§19.4", "§11.2"], signed(listing, "alice-phone"),
                  accept(type="reachability-hint", signer=APH, identity=ALICE, winner="input", conflict="none")))
    raw = b64url_decode(h1["payload"]).decode().replace("relay.example.com", "evil.example.com")
    out.append(dv("tampered-endpoint", "Endpoint URI altered after signing.", ["§8.3"],
                  {**h1, "payload": b64url_encode(raw.encode())}, reject("signature-invalid")))
    out.append(dv("non-delegated-signer", "mallory publishes a hint for alice naming alice's bundle: the bundle holds no "
                  "record of mallory's key, so the kid does not resolve.", ["§8.3", "§7.4"],
                  signed(hint("hm", ALICE, ALICE), "mallory"), reject("kid-unresolvable")))
    out.append(dv("non-delegated-signer-known-key", "The same from mallory, to a verifier that holds mallory's key record: "
                  "the signature verifies and nothing links mallory to alice.", ["§8.3", "§7.4"],
                  signed(hint("hm", ALICE, ALICE), "mallory"), reject("signer-mismatch"),
                  ctx=node_context(key_records=F.key_records("mallory"))))
    out.append(dv("subject-not-signer-identity", "bob-phone (delegated by bob) publishes a hint whose subject is alice, with no "
                  "bundle, to a verifier that holds bob's records and delegations.", ["§8.3"],
                  signed(hint("hb", ALICE, BOB, credentials=None), "bob-phone"), reject("hint-subject-mismatch"),
                  ctx=default_context()))
    out.append(dv("expired-record", "Record past expiration is invalid.", ["§8.3"],
                  signed(hint("hx", ALICE, ALICE, at=NOW - 200, ttl=100), "alice"), reject("expired")))
    h2 = signed(hint("h2", ALICE, ALICE, at=NOW + 30), "alice")  # signed 30 s after h1: the higher seq
    out.append(dv("seq-newer-wins", "The input was signed 30 s after the existing record, so its seq is higher: the newer wins.", ["§8.3"],
                  h2, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="newer-seq"), existing=h1))
    out.append(dv("seq-older-loses", "The input was signed 30 s before the existing record: the existing record is kept.", ["§8.3"],
                  h1, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="existing", conflict="older-seq"), existing=h2))
    h1b = signed(hint("h1b", ALICE, ALICE, uri="wss://other.example.com/dsip"), "alice")
    out.append(dv("same-seq-live-conflict", "Two live records, same key, same seq, different content → warn; existing kept.", ["§8.3"],
                  h1b, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="existing", conflict="same-seq-live"), existing=h1))
    out.append(dv("same-record-duplicate", "Identical record re-observed: no conflict.", ["§8.3"],
                  h1, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="existing", conflict="none"), existing=h1))
    stale_existing = signed(hint("hs", ALICE, ALICE, at=NOW - 500, ttl=100), "alice")
    older_live = signed(hint("hsl", ALICE, ALICE, at=NOW - 1000), "alice")
    out.append(dv("existing-expired-ignored", "An expired existing record carries no authority: it was signed after the input, "
                  "so its seq is higher, and the live input wins all the same.",
                  ["§8.3"], older_live, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="none"),
                  existing=stale_existing))
    # --- Hints §2 (spec-gap 233): a hint's seq is its issued_at
    SQ = ["§8.3"]
    for vid, desc, at, seq in [
        ("seq-above-issued-at", "`seq` one above `issued_at`.", NOW, NOW + 1),
        ("seq-below-issued-at", "`seq` one below `issued_at`.", NOW, NOW - 1),
        ("seq-small-counter", "A counter is not a clock.", NOW, 7),
        ("seq-far-above", "A `seq` far above any clock.", NOW, 9_007_199_254_740_991),
        ("seq-of-a-future-hint", "A hint signed 200 s ahead with `seq` the receiver's clock.", NOW + 200, NOW),
    ]:
        out.append(dv(vid, desc + " A hint's `seq` is its `issued_at` (spec-gap 233).", SQ,
                      signed(hint(vid, ALICE, ALICE, at=at, seq=seq), "alice"), reject("hint-seq")))
    out.append(dv("seq-is-issued-at-ahead", "A hint signed 200 s ahead, inside the future bound, with `seq` its `issued_at`.", SQ,
                  signed(hint("sqa", ALICE, ALICE, at=NOW + 200), "alice"),
                  accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="none")))
    out.append(dv("seq-wrong-and-validity-over-cap", "Over the validity cap and with another `seq`: the cap is reported.", SQ,
                  signed(hint("sqv", ALICE, ALICE, ttl=3601, seq=7), "alice"), reject("hint-validity")))
    out.append(dv("seq-wrong-and-too-far-ahead", "Another `seq` on a hint 400 s ahead: `hint-seq` comes before the window.", SQ,
                  signed(hint("sqw", ALICE, ALICE, at=NOW + 400, seq=7), "alice"), reject("hint-seq")))
    out.append(dv("schema-missing-seq", "Hint without seq fails the hint schema.", ["§8.3"],
                  signed({k: v for k, v in hint("hq", ALICE, ALICE).items() if k != "seq"}, "alice"), reject("schema-invalid")))

    # Spec-gap 96 (§12.9 exception, DHT profile §2): a hint's age is bounded by its own expires_at,
    # not the 300 s replay window, under a 3,600 s cap; the future bound stays. The cap edge
    # (ttl exactly 3,600 s) is pinned by valid-self-signed-did-key.
    held = signed(hint("hh", ALICE, ALICE, at=NOW - 1000), "alice")
    out.append(dv("hint-held-accepted", "Hint signed 1,000 s ago with an hour's validity: stored and read while now < expires_at.",
                  ["§12.9", "§8.3", "§8.5"], held, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="none")))
    out.append(dv("hint-held-expired", "Hint signed 4,000 s ago with an hour's validity: expired, not a replay-window rejection.",
                  ["§12.9", "§8.3"], signed(hint("hhx", ALICE, ALICE, at=NOW - 4000), "alice"), reject("expired")))
    out.append(dv("hint-future-rejected", "Hint issued 400 s in the future: the future bound of the replay window still applies.",
                  ["§12.9"], signed(hint("hhf", ALICE, ALICE, at=NOW + 400), "alice"), reject("replay-window")))
    out.append(dv("hint-validity-over-cap", "Hint whose expires_at − issued_at is 3,601 s: over the 3,600 s cap.",
                  ["§12.9", "§8.5"], signed(hint("hhc", ALICE, ALICE, ttl=3601), "alice"), reject("hint-validity")))
    held_old = signed(hint("hho", ALICE, ALICE, at=NOW - 2000), "alice")
    out.append(dv("hint-held-newer-wins", "Two held live hints (signed 2,000 s and 1,000 s ago): §8.3 still decides — the higher seq wins.",
                  ["§12.9", "§8.3"], held, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="newer-seq"),
                  existing=held_old))
    out.append(dv("hint-held-duplicate", "A held hint re-observed (replication re-puts it): a no-op under §8.3, not a duplicate-id rejection.",
                  ["§12.9", "§8.3"], held, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="existing", conflict="none"),
                  existing=held))
    # Spec-gap 141 (a): expires_at is the first instant a record is invalid, and a hint's id is not deduplicated
    out.append(dv("hint-at-expiry", "A hint received at exactly its expires_at is expired (§12.9: valid while now < expires_at, "
                  "spec-gap 141).", ["§12.9", "§8.3"], signed(hint("hhe", ALICE, ALICE, at=NOW - 3600), "alice"), reject("expired")))
    edge_ok = signed(hint("hhl", ALICE, ALICE, at=NOW - 3599), "alice")
    out.append(dv("hint-one-second-before-expiry", "A hint received one second before its expires_at is live.", ["§12.9", "§8.3"],
                  edge_ok, accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="none")))
    out.append(dv("existing-at-expiry-ignored", "An existing record at exactly its expires_at carries no authority: the live input "
                  "wins though its seq is lower (§8.3, §12.9, spec-gap 141).", ["§8.3", "§12.9"], older_live,
                  accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="none"),
                  existing=signed(hint("hse", ALICE, ALICE, at=NOW - 500, ttl=500), "alice")))
    out.append(dv("hint-id-already-seen", "A hint whose id the receiver has already seen is not a duplicate-id rejection: hint ids are "
                  "not deduplicated, §8.3 decides a re-observed hint (§12.9, spec-gap 141).", ["§12.9", "§8.3"], held,
                  accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="none"),
                  ctx=node_context(seen_ids=[hint("hh", ALICE, ALICE, at=NOW - 1000)["id"]])))
    out += bundle_vectors() + store_vectors() + put_vectors()
    return out



def bundle_vectors() -> list[dict]:
    """Thin hints and the credential bundle (DHT Hints Profile §2, §2.1, §4 steps 1–2; 2.0, spec-gap 205)."""
    out = []
    R = ["§8.3", "§7.2", "§7.4"]
    ok_self = accept(type="reachability-hint", signer=ALICE, identity=ALICE, winner="input", conflict="none")
    ok_dev = accept(type="reachability-hint", signer=APH, identity=ALICE, winner="input", conflict="none")
    WEB = F.BOB_WEB
    BPH = F.did("bob-phone")

    def self_hint(label, b, **kw):
        return signed(hint(label, ALICE, ALICE, credentials=b, **kw), "alice")

    def dev_hint(label, b, at=NOW - 60, **kw):
        return signed(hint(label, ALICE, ALICE, at=at, credentials=b, **kw), "alice-phone")

    # --- which credentials a hint needs
    web = signed(hint("cw", WEB, WEB, credentials=None), "bob", F.web_kid(WEB))
    out.append(dv("no-credentials-document-key", "A did:web subject's hint signed by a key of its document needs nothing: "
                  "`credentials` is absent.", R, web,
                  accept(type="reachability-hint", signer=WEB, identity=WEB, winner="input", conflict="none"), ctx=node_context()))
    b_web = bundle("bob", "bob-phone", subject=WEB, key_agreement=None)
    out.append(dv("document-subject-device", "A did:web subject's hint signed by a did:dsip device: the bundle holds the "
                  "device's key record and its delegation, signed by the document's key.", R,
                  signed(hint("cwd", WEB, WEB, at=NOW - 60, credentials=b_web), "bob-phone"),
                  accept(type="reachability-hint", signer=BPH, identity=WEB, winner="input", conflict="none"),
                  ctx=node_context(b_web)))
    out.append(dv("credentials-absent-did-dsip", "A did:dsip subject's hint that names no bundle, to a node that holds no key "
                  "record: its kid does not resolve.", R, self_hint("cn", None), reject("kid-unresolvable")))
    other = bundle("alice", key_agreement=None)
    out.append(dv("credentials-missing", "The hint names a bundle the node does not hold (it holds two others of the "
                  "subject): not stored until the bundle is obtained.", R, self_hint("cm", other), reject("credentials-missing")))
    out.append(dv("credentials-not-a-hash", "`credentials` is not a string that names a held bundle: reported as missing, "
                  "before the schema is looked at.", R, signed({**hint("cx", ALICE, ALICE), "credentials": 7}, "alice"),
                  reject("credentials-missing")))
    out.append(dv("key-agreement-is-not-a-member", "1.x's `key_agreement` hint member is not a 2.0 member: the hint schema "
                  "refuses it.", R, signed({**hint("ck", ALICE, ALICE), "key_agreement": {"protected": "e30", "payload": "e30", "signature": "AA"}},
                                           "alice"), reject("schema-invalid")))

    # --- the protected header presents nothing
    out.append(dv("header-carries-delegations", "A hint whose protected header carries `delegations` is refused, whatever its "
                  "bundle.", R, signed(hint("hd", ALICE, ALICE, at=NOW - 60, credentials=B_ALICE_PHONE), "alice-phone",
                                       header_extra={"delegations": [json.loads(B_ALICE_PHONE)["delegation"]]}),
                  reject("hint-header")))
    def arev(device=APH, revoked_at=NOW - 60, signer="alice"):
        p = {"dsip": F.VERSION, "type": "delegation-revocation", "id": uid("arev", revoked_at), "from": ALICE, "subject": ALICE,
             "device": device, "revoked_at": revoked_at, "reason": "lost", "issued_at": revoked_at, "expires_at": revoked_at + 300}
        return signed(p, signer)
    RR = ["§8.3", "§7.4"]
    b_rev = bundle("alice", "alice-phone", revocations=[arev()])
    out.append(dv("bundle-revocation-covers-the-signer", "The bundle a device-signed hint names carries the subject's "
                  "revocation of that device: the hint is refused (spec-gap 232).", RR, dev_hint("rv1", b_rev),
                  reject("delegation-revoked"), ctx=node_context(b_rev)))
    b_self_rev = bundle("alice", revocations=[arev()])
    out.append(dv("bundle-revocation-from-another-held-bundle", "The hint names a bundle with no revocation; the node also "
                  "holds another bundle of the subject that carries one covering the signer, and it counts.", RR,
                  dev_hint("rv2", B_ALICE_PHONE), reject("delegation-revoked"), ctx=node_context(B_ALICE_PHONE, b_self_rev)))
    out.append(dv("bundle-revocation-self-signed-hint-unaffected", "A hint the identity signs itself needs no delegation, and a "
                  "revocation of a device does not touch it.", RR, self_hint("rv3", b_self_rev), ok_self, ctx=node_context(b_self_rev)))
    b_old = bundle("alice", "alice-phone", revocations=[arev(revoked_at=NOW - 86401)])
    out.append(dv("bundle-revocation-before-the-delegation", "A revocation from before the delegation was issued does not "
                  "cover it.", RR, dev_hint("rv4", b_old), ok_dev, ctx=node_context(b_old)))
    b_forged = bundle("alice", "alice-phone", revocations=[arev(signer="alice-laptop")])
    out.append(dv("bundle-revocation-not-by-the-subject", "An entry the subject did not sign is ignored and refuses nothing.", RR,
                  dev_hint("rv5", b_forged), ok_dev, ctx=node_context(b_forged)))
    b_three = bundle("alice", revocations=[arev(), arev(revoked_at=NOW - 70), arev(revoked_at=NOW - 80)])
    out.append(dv("bundle-revocations-three", "A bundle holds at most two revocations.", RR, self_hint("rv6", b_three),
                  reject("credentials-invalid"), ctx=node_context(b_three)))
    b_norec = bundle("alice", keys=[], key_agreement=None, revocations=[arev()])
    out.append(dv("bundle-revocation-verified-with-another-bundles-record", "A held bundle of the subject carries a revocation "
                  "and no key record; the record in the bundle the hint names verifies it.", RR, dev_hint("rv8", B_ALICE_PHONE),
                  reject("delegation-revoked"), ctx=node_context(B_ALICE_PHONE, b_norec)))
    b_other = bundle("bob", revocations=[arev()])
    out.append(dv("bundle-revocation-in-another-subjects-bundle", "A held bundle of another subject is not this subject's: what "
                  "it carries is not read.", RR, dev_hint("rv7", B_ALICE_PHONE), ok_dev, ctx=node_context(B_ALICE_PHONE, b_other)))
    out.append(dv("header-carries-revocations", "A hint whose protected header carries `revocations` is refused: they ride in "
                  "the bundle.", RR, signed(hint("hr", ALICE, ALICE), "alice", header_extra={"revocations": [arev()]}),
                  reject("hint-header")))
    out.append(dv("header-carries-dsip-keys", "A hint whose protected header carries `dsip_keys` is refused.", R,
                  signed(hint("hk", ALICE, ALICE), "alice", header_extra={"dsip_keys": F.key_records("alice")}),
                  reject("hint-header")))
    big = hint("hl", ALICE, ALICE)
    big["endpoints"] = [{"uri": f"wss://relay{i:03d}.example.com/dsip", "bindings": ["ws/2.0"]} for i in range(60)]
    out.append(dv("hint-too-large", "A hint whose encoded envelope is over 8,192 bytes.", ["§8.3"], signed(big, "alice"),
                  reject("hint-too-large")))

    # --- checking the bundle (§2.1), in its order
    def bad(vid, desc, b, code, hint_env=None):
        out.append(dv(vid, desc, R, hint_env or self_hint(vid, b), reject(code), ctx=node_context(b)))

    bad("bundle-not-json", "The named bytes are not JSON.", "not a bundle", "credentials-invalid")
    bad("bundle-float", "The bundle holds a float: it does not obey §10.3.", bundle("alice", version=1.5), "credentials-invalid")
    bad("bundle-integer-out-of-range", "The bundle holds an integer above 2^53−1: it does not obey §10.3 (spec-gap 247).",
        bundle("alice", version=2 ** 53), "credentials-invalid")
    bad("bundle-repeated-member", "The bundle names `subject` twice: it does not obey §10.3 (spec-gap 255).",
        bundle("alice").replace("{", '{"subject":' + json.dumps(ALICE) + ",", 1), "credentials-invalid")
    bad("bundle-too-large", "A bundle over 32,768 bytes.", bundle("alice", padding="x" * 30000), "credentials-invalid")
    bad("bundle-without-keys", "A bundle with no `keys` member does not match its schema.",
        json.dumps({"subject": ALICE}, separators=(",", ":")), "credentials-invalid")
    bad("bundle-three-keys", "More than 2 key records.", bundle("alice", keys=F.key_records("alice", "alice-phone", "alice-laptop")),
        "credentials-invalid")
    b_bob = bundle("bob", key_agreement=None)
    bad("bundle-other-subject", "The named bundle is another subject's.", b_bob, "credentials-invalid")
    bad("bundle-stray-key", "A key record that is neither the subject's nor the delegated device's.",
        bundle("alice", keys=F.key_records("alice", "mallory")), "credentials-invalid",
        signed(hint("bsk", ALICE, ALICE, credentials=bundle("alice", keys=F.key_records("alice", "mallory"))), "mallory"))
    bad("bundle-key-not-a-record", "A `keys` entry that is no key record of anything (a 32-byte value).",
        bundle("alice", keys=[b64url_encode(bytes(32))]), "credentials-invalid")
    mallory_deleg = F.make_delegation(F.KEYS["mallory"], ALICE, APH)
    b = bundle("alice", keys=F.key_records("alice", "alice-phone"), delegation=mallory_deleg)
    bad("bundle-delegation-not-by-subject", "The delegation names the subject and is signed by mallory, whose key the bundle "
        "does not hold.", b, "delegation-invalid", dev_hint("bdn", b))
    bob_deleg = F.make_delegation(F.KEYS["bob"], BOB, F.did("bob-phone"))
    b = bundle("alice", keys=F.key_records("alice", "bob-phone"), delegation=bob_deleg, key_agreement=None)
    bad("bundle-delegation-other-subject", "The delegation is bob's to bob-phone, in alice's bundle: bob's key record is not "
        "one the bundle may hold or the node holds.", b, "delegation-invalid")
    b = bundle("alice", key_agreement=E.sign(ka(BOB, K1), F.KEYS["bob"], F.kid("bob")))
    bad("bundle-key-agreement-other-subject", "The key agreement delegation is bob's.", b, "key-agreement-invalid")
    b = bundle("alice", "alice-phone", key_agreement=E.sign(ka(ALICE, K1), F.KEYS["alice-phone"], F.kid("alice-phone")))
    bad("bundle-key-agreement-device-signed", "The key agreement delegation is signed by the device, not the identity.", b,
        "key-agreement-invalid", dev_hint("bkd", b))
    good_ka = E.sign(ka(ALICE, K1), F.KEYS["alice"], F.kid("alice"))
    tampered = {**good_ka, "payload": b64url_encode(b64url_decode(good_ka["payload"]).decode().replace(
        b64url_encode(K1), b64url_encode(K2)).encode())}
    bad("bundle-key-agreement-tampered", "The key agreement delegation's key changed after signing.",
        bundle("alice", key_agreement=tampered), "key-agreement-invalid")
    b = bundle("alice", keys=F.key_records("alice", "mallory"), delegation=mallory_deleg, key_agreement=tampered)
    bad("bundle-order-keys-first", "A stray key, a bad delegation and a bad key agreement delegation at once: the keys are "
        "checked first.", b, "credentials-invalid")

    msg = F.make_delegation(F.KEYS["alice"], ALICE, APH, capabilities=("dsip.signaling", "dsip.messaging"), mls=None)
    b = bundle("alice", keys=F.key_records("alice", "alice-phone"), delegation=msg)
    bad("bundle-delegation-breaks-mls-key-rule", "The delegation grants dsip.messaging and names no `mls_key`: it is no "
        "DeviceDelegation (§7.4), and the bundle is refused though the hint is signed by the subject itself and needs "
        "no delegation.", b, "delegation-invalid")
    long = F.make_delegation(F.KEYS["alice"], ALICE, APH, issued_at=F.NOW - 86400, expires_at=F.NOW - 86400 + 2_592_001)
    b = bundle("alice", keys=F.key_records("alice", "alice-phone"), delegation=long)
    bad("bundle-delegation-lasts-too-long", "The delegation lasts a second more than 2,592,000 s: it is no "
        "DeviceDelegation (§7.4, spec-gap 231), and the bundle is refused though the hint is signed by the subject "
        "itself and needs no delegation.", b, "delegation-invalid")
    own = E.sign(ka(ALICE, K1), F.KEYS["alice"], F.kid("alice"), {"dsip_keys": F.key_records("alice")})
    b = bundle("alice", keys=[], key_agreement=own)
    bad("bundle-key-agreement-own-keys-serve-it-alone", "The bundle holds no key record; its key agreement delegation "
        "carries the subject's in its own header and verifies by it. That record serves the delegation alone: the "
        "hint's kid does not resolve.", b, "kid-unresolvable")

    # --- what the bundle check leaves to the hint's own time
    b = bundle("alice", key_agreement=E.sign(ka(ALICE, K1, issued_at=NOW - 1000, life=100), F.KEYS["alice"], F.kid("alice")))
    out.append(dv("bundle-key-agreement-expired-kept", "An expired key agreement delegation does not make the bundle invalid: "
                  "expiry is not a bundle check, and the hint verifies.", R, self_hint("bke", b), ok_self, ctx=node_context(b)))
    b = bundle("alice", note="a member this version does not know")
    out.append(dv("bundle-unknown-member", "A bundle member the receiver does not know is ignored.", R, self_hint("bum", b),
                  ok_self, ctx=node_context(b)))
    a = F.KEYS["alice"]
    ended = F.make_delegation(a, ALICE, APH, issued_at=NOW - 86400, expires_at=NOW - 500)
    b = bundle("alice", keys=F.key_records("alice", "alice-phone"), delegation=ended)
    out.append(dv("delegation-live-at-hint-time", "The delegation ended 500 s ago; the hint was signed 1,000 s ago and is still "
                  "live. A delegation's time is judged at the hint's own `issued_at`: accepted.", R,
                  dev_hint("dlt", b, at=NOW - 1000), ok_dev, ctx=node_context(b)))
    out.append(dv("delegation-ended-before-hint", "The same delegation, and a hint signed 100 s ago, after it ended.", R,
                  dev_hint("deb", b, at=NOW - 100), reject("delegation-expired"), ctx=node_context(b)))
    later = F.make_delegation(a, ALICE, APH, issued_at=NOW - 30, expires_at=NOW + 86400)
    b = bundle("alice", keys=F.key_records("alice", "alice-phone"), delegation=later)
    out.append(dv("delegation-not-yet-issued-at-hint-time", "The delegation was issued after the hint was signed.", R,
                  dev_hint("dny", b, at=NOW - 60), reject("delegation-expired"), ctx=node_context(b)))
    nosig = F.make_delegation(a, ALICE, APH, capabilities=("dsip.media.interactive",))
    b = bundle("alice", keys=F.key_records("alice", "alice-phone"), delegation=nosig)
    out.append(dv("delegation-without-signaling", "The bundle's delegation is the subject's and lacks `dsip.signaling`: the "
                  "bundle is good, the hint does not bind.", R, dev_hint("dws", b), reject("delegation-capability"),
                  ctx=node_context(b)))
    return out


def put_vectors() -> list[dict]:
    """Hints Profile §3 "Where a record is put" (spec-gap 252). The keys are written out: `1220` and what `sha256sum` says
    of the subject's DID, and of the 19 bytes `a credential bundle`."""
    alice = "122028b090364b41a229d65c9374b2567f56451375e2f764d8bacc955f66592f5707"
    web = "12201252c456820f1be69ba1d7da97b4f5659006b62f8c2b21a0110bbfed863c8281"
    web_cased = "122089939cb817f982670c1e27a0e4598b88bafe255fe970d7adcb8655231dd9549f"
    name, held = "7BJHDhk9piDsC4ZaReHOIbOLj3TkXQ410RXsSbf0e_Y", "1220ec12470e193da620ec0b865a45e1ce21b38b8f74e45d0e35d115ec49b7f47bf6"

    def pv(vid, desc, hint_, puts):
        return vector(f"dht/puts-{vid}", "dht", desc, ["§8.3", "§8.5"], {"now": NOW}, {"check": "puts", "hint": hint_},
                      {"verdict": "accept", "puts": [{"record": r, "key": k, "near": n} for r, k, n in puts]})
    return [
        pv("hint-beside-its-bundle", "A hint that names a bundle is put near its subject's key and near the bundle's, after "
           "the bundle: the nodes that hold the bundle hold what names it.", {"subject": ALICE, "credentials": name},
           [("bundle", held, held), ("hint", alice, alice), ("hint", alice, held)]),
        pv("hint-without-a-bundle", "A did:web subject's hint signed by a key of its document names no bundle: one put.",
           {"subject": "did:web:alice.example"}, [("hint", web, web)]),
        pv("subject-id-untouched", "The method-specific id goes into the key as it is written: no case folding.",
           {"subject": "did:web:Alice.Example:Home", "credentials": name},
           [("bundle", held, held), ("hint", web_cased, web_cased), ("hint", web_cased, held)]),
    ]


def store_vectors() -> list[dict]:
    """Hints Profile §4 "Which bundles a node keeps" (spec-gap 244): a trace of a node's bundle store. Every `held`
    and `stored` below is written by hand from the rule."""
    out = []
    A, B = ALICE, F.did("bob")

    def sv(vid, desc, steps):
        out.append(vector(f"dht/bundle-store-{vid}", "dht", desc, ["§8.3", "§8.5"], {"now": NOW},
                          {"check": "bundle-store", "steps": [s for s, _ in steps]},
                          {"verdict": "accept", "steps": [e for _, e in steps]}))
    put = lambda name, subject=A: {"put_bundle": {"subject": subject, "name": name}}
    hint_ = lambda name, exp, subject=A: {"put_hint": {"subject": subject, "credentials": name, "expires_at": exp}}
    adv = lambda n: {"advance": n}
    h = lambda *names, **more: {"held": ({A: sorted(names)} if names else {}), **more}

    sv("unnamed-kept-300-seconds", "A bundle no hint names is kept for T-Bundle and then dropped.", [
        (put("b-a"), h("b-a")), (adv(299), h("b-a")), (adv(1), h())])
    sv("named-kept-while-its-hint-lives", "A bundle a held hint names outlives T-Bundle; when the hint expires it is "
       "provisional from that instant, for T-Bundle more.", [
        (put("b-a"), h("b-a")), (hint_("b-a", NOW + 3600), h("b-a", stored=True)), (adv(3599), h("b-a")),
        (adv(1), h("b-a")), (adv(299), h("b-a")), (adv(1), h())])
    sv("fifth-unnamed-drops-the-oldest", "Four provisional bundles a subject: a fifth drops the one provisional longest.", [
        (put("b-a"), h("b-a")), (adv(1), h("b-a")), (put("b-b"), h("b-a", "b-b")), (adv(1), h("b-a", "b-b")),
        (put("b-c"), h("b-a", "b-b", "b-c")), (adv(1), h("b-a", "b-b", "b-c")),
        (put("b-d"), h("b-a", "b-b", "b-c", "b-d")), (adv(1), h("b-a", "b-b", "b-c", "b-d")),
        (put("b-e"), h("b-b", "b-c", "b-d", "b-e"))])
    sv("same-instant-first-put-goes", "Of provisional bundles put at one instant, the one put first is dropped: not the "
       "lowest name, and never the one just put.", [
        (put("b-d"), h("b-d")), (put("b-c"), h("b-c", "b-d")), (put("b-b"), h("b-b", "b-c", "b-d")),
        (put("b-z"), h("b-b", "b-c", "b-d", "b-z")), (put("b-a"), h("b-a", "b-b", "b-c", "b-z"))])
    sv("named-is-never-displaced", "The named bundle is not counted among the four and is not dropped for any number of "
       "others.", [
        (put("b-a"), h("b-a")), (hint_("b-a", NOW + 3600), h("b-a", stored=True)), (adv(1), h("b-a")),
        (put("b-b"), h("b-a", "b-b")), (adv(1), h("b-a", "b-b")), (put("b-c"), h("b-a", "b-b", "b-c")),
        (adv(1), h("b-a", "b-b", "b-c")), (put("b-d"), h("b-a", "b-b", "b-c", "b-d")),
        (adv(1), h("b-a", "b-b", "b-c", "b-d")), (put("b-e"), h("b-a", "b-b", "b-c", "b-d", "b-e")),
        (adv(1), h("b-a", "b-b", "b-c", "b-d", "b-e")), (put("b-f"), h("b-a", "b-c", "b-d", "b-e", "b-f")),
        (adv(1000), h("b-a"))])
    sv("hint-for-a-bundle-not-held", "A hint naming a bundle the node does not hold is not stored, and names nothing "
       "later either.", [
        (hint_("b-a", NOW + 3600), h(stored=False)), (put("b-a"), h("b-a")), (adv(300), h())])
    sv("putting-again-renews-nothing", "A bundle put again keeps its first time.", [
        (put("b-a"), h("b-a")), (adv(200), h("b-a")), (put("b-a"), h("b-a")), (adv(99), h("b-a")), (adv(1), h())])
    sv("renewal-moves-the-name", "A newer hint names a new bundle: the old one is provisional from then.", [
        (put("b-a"), h("b-a")), (hint_("b-a", NOW + 3600), h("b-a", stored=True)), (adv(1000), h("b-a")),
        (put("b-b"), h("b-a", "b-b")), (hint_("b-b", NOW + 4600), h("b-a", "b-b", stored=True)),
        (adv(299), h("b-a", "b-b")), (adv(1), h("b-b"))])
    sv("expired-hint-is-not-stored", "A hint at its `expires_at` is stored nowhere and names nothing.", [
        (put("b-a"), h("b-a")), (hint_("b-a", NOW), h("b-a", stored=False)), (adv(300), h())])
    sv("hint-expired-before-the-next", "A bundle is provisional from its hint's expiry, not from a later hint for another "
       "bundle: an expired hint is not held, so nothing replaces it.", [
        (put("b-a"), h("b-a")), (hint_("b-a", NOW + 100), h("b-a", stored=True)), (adv(200), h("b-a")),
        (put("b-b"), h("b-a", "b-b")), (hint_("b-b", NOW + 3800), h("b-a", "b-b", stored=True)),
        (adv(199), h("b-a", "b-b")), (adv(1), h("b-b"))])
    sv("expiry-makes-a-fifth", "A named bundle whose hint expires becomes a fifth provisional one: the one provisional "
       "longest goes, of those as old the one put first.", [
        (put("b-a"), h("b-a")), (hint_("b-a", NOW + 100), h("b-a", stored=True)), (adv(50), h("b-a")),
        (put("b-b"), h("b-a", "b-b")), (put("b-c"), h("b-a", "b-b", "b-c")), (put("b-d"), h("b-a", "b-b", "b-c", "b-d")),
        (put("b-e"), h("b-a", "b-b", "b-c", "b-d", "b-e")), (adv(50), h("b-a", "b-c", "b-d", "b-e")),
        (adv(250), h("b-a")), (adv(50), h())])
    sv("put-again-after-dropped", "A bundle dropped and put again is put anew: it is not the first put of its instant.", [
        (put("b-a"), h("b-a")), (adv(300), h()), (put("b-b"), h("b-b")), (put("b-a"), h("b-a", "b-b")),
        (put("b-c"), h("b-a", "b-b", "b-c")), (put("b-d"), h("b-a", "b-b", "b-c", "b-d")),
        (put("b-e"), h("b-a", "b-c", "b-d", "b-e"))])
    sv("subjects-apart", "The bound is a subject's: five bundles of two subjects are all held.", [
        (put("b-a"), h("b-a")), (put("b-b"), h("b-a", "b-b")), (put("b-c"), h("b-a", "b-b", "b-c")),
        (put("b-d"), h("b-a", "b-b", "b-c", "b-d")),
        (put("b-a", B), {"held": dict(sorted({A: ["b-a", "b-b", "b-c", "b-d"], B: ["b-a"]}.items()))})])
    return out
