"""`key-agreement/` vectors — key agreement delegation (core §7.3; spec-gaps 179, 199). Expectations are written out
by hand: verdicts from the rules, and keys taken from the fixture seeds, not from what the reference reads out of a
credential, a document or a key record."""
from __future__ import annotations

from .. import fixtures as F
from ..crypto import b64url_decode, b64url_encode, keypair_from_seed_name
from .common import NOW, default_context, signed, vector

ALICE, BOB, APH = F.did("alice"), F.did("bob"), F.did("alice-phone")
CAP = 31_536_000
REFS = ["§7.3"]


def xwing(name: str) -> bytes:
    """An independent X-Wing encapsulation key (1,216 bytes), not the `#ka` of any identity's record."""
    return keypair_from_seed_name(f"key-agreement-{name}").ka_public


def mb(pub: bytes) -> str:
    """`key` as the credential carries it: unpadded base64url (§7.3)."""
    return b64url_encode(pub)


K1, K2, K3 = xwing("one"), xwing("two"), xwing("three")
X25519_MULTIBASE = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc"   # 1.x's form of `key`: not a 2.0 key


def ka(subject: str, kpub: bytes, issued_at: int = NOW - 60, life: int = 86_400 * 30, **over) -> dict:
    p = {"type": "KeyAgreementDelegation", "subject": subject, "key": mb(kpub), "issued_at": issued_at,
         "expires_at": issued_at + life}
    p.update(over)
    return p


def cred(payload: dict, signer: str = "alice", kid: str | None = None) -> dict:
    return signed(payload, signer, kid)


def record_ka(name: str) -> bytes:
    return F.KEYS[name].ka_public


def accept_cred(subject: str, key: bytes, expires_at: int) -> dict:
    return {"verdict": "accept", "subject": subject, "key": mb(key), "expires_at": expires_at}


def rk(source: str, key: bytes | None = None) -> dict:
    out = {"verdict": "accept", "source": source}
    if key is not None:
        out["key"] = mb(key)
    return out


def jwk(key: bytes, alg: str = "X-Wing") -> dict:
    return {"kty": "AKP", "alg": alg, "pub": mb(key)}


def vectors() -> list[dict]:
    out = []
    ctx = default_context()

    def dv(vid, desc, c, expect, subject=None, refs=None):
        inp = {"check": "delegation", "delegation": c}
        if subject is not None:
            inp["subject"] = subject
        out.append(vector(f"key-agreement/{vid}", "key-agreement", desc, refs or REFS, ctx, inp, expect))

    good = ka(ALICE, K1)
    dv("valid", "An identity names an independent X-Wing key: the credential verifies.",
       cred(good), accept_cred(ALICE, K1, good["expires_at"]))
    dv("valid-for-the-subject-asked", "Asked for its own subject: it verifies.", cred(good),
       accept_cred(ALICE, K1, good["expires_at"]), subject=ALICE)
    dv("subject-mismatch", "Bob's credential, asked for as Alice's.", cred(ka(BOB, K1), "bob"),
       {"verdict": "reject", "code": "subject-mismatch"}, subject=ALICE)
    dv("device-signed", "Signed by alice-phone, a device Alice delegated: a device never signs it (§7.3, as §7.4).",
       cred(good, "alice-phone"), {"verdict": "reject", "code": "not-subject-signed"})
    dv("other-signer", "Mallory signs a credential naming Alice as subject.", cred(good, "mallory"),
       {"verdict": "reject", "code": "not-subject-signed"})
    web = ka(F.BOB_WEB, K2)
    dv("did-web-subject", "A did:web identity signs one with its document's key (it is ignored where the document names "
       "a keyAgreement method; verification is the same).", cred(web, "bob", F.web_kid(F.BOB_WEB)),
       accept_cred(F.BOB_WEB, K2, web["expires_at"]))
    c = cred(good)
    raw = b64url_decode(c["payload"]).decode().replace(mb(K1), mb(K2))
    dv("tampered", "The key changed after signing.", {**c, "payload": b64url_encode(raw.encode())},
       {"verdict": "reject", "code": "credential-invalid"})
    dv("not-an-envelope", "A string, not an envelope object.", "a.b.c", {"verdict": "reject", "code": "credential-invalid"})
    dv("x25519-key", "`key` is 1.x's X25519 multibase key (z6LS…), not an X-Wing key.",
       cred(ka(ALICE, K1, key=X25519_MULTIBASE)), {"verdict": "reject", "code": "schema-invalid"})
    dv("key-short", "`key` is the base64url of 1,215 bytes: refused as schema-invalid, before the signer.",
       cred(ka(ALICE, K1, key=mb(K1[:-1])), "mallory"), {"verdict": "reject", "code": "schema-invalid"})
    dv("key-stray-bits", "`key` has the right length but its last character holds bits no byte uses: not the "
       "unpadded base64url of 1,216 bytes.", cred(ka(ALICE, K1, key=mb(K1)[:-1] + "B")),
       {"verdict": "reject", "code": "schema-invalid"})
    dv("signing-key-as-key", "`key` is a composite signing key (1,984 bytes), not an X-Wing key.",
       cred(ka(ALICE, K1, key=mb(F.KEYS["bob"].public))), {"verdict": "reject", "code": "schema-invalid"})
    dv("extra-member", "A member the credential does not have.", cred(ka(ALICE, K1, purpose="all")),
       {"verdict": "reject", "code": "schema-invalid"})
    dv("other-type", "A DeviceDelegation-typed payload is not this credential.",
       cred(ka(ALICE, K1, type="DeviceDelegation")), {"verdict": "reject", "code": "schema-invalid"})
    dv("expires-before-issued", "`expires_at` not after `issued_at`.", cred(ka(ALICE, K1, life=0)),
       {"verdict": "reject", "code": "validity-invalid"})
    at_cap = ka(ALICE, K1, issued_at=NOW - 60, life=CAP)
    dv("lifetime-at-cap", "A lifetime of exactly one year (31,536,000 s) is allowed.", cred(at_cap),
       accept_cred(ALICE, K1, at_cap["expires_at"]))
    dv("lifetime-over-cap", "One second over a year.", cred(ka(ALICE, K1, life=CAP + 1)),
       {"verdict": "reject", "code": "validity-invalid"})
    soon = ka(ALICE, K1, issued_at=NOW + 300)
    dv("issued-at-window-edge", "`issued_at` 300 s ahead is within the replay window.", cred(soon),
       accept_cred(ALICE, K1, soon["expires_at"]))
    dv("not-yet-valid", "`issued_at` 301 s ahead.", cred(ka(ALICE, K1, issued_at=NOW + 301)),
       {"verdict": "reject", "code": "not-yet-valid"})
    dv("expired", "Now is its `expires_at`: expired at that second.", cred(ka(ALICE, K1, issued_at=NOW - 100, life=100)),
       {"verdict": "reject", "code": "expired"})
    dv("validity-before-timing", "A lifetime over the cap is refused as such even when it has expired too.",
       cred(ka(ALICE, K1, issued_at=NOW - CAP - 100, life=CAP + 1)), {"verdict": "reject", "code": "validity-invalid"})

    def rv(vid, desc, did, dels, expect, document=None, refs=None):
        inp = {"check": "recipient-key", "did": did, "delegations": dels}
        if document is not None:
            inp["document_key_agreement"] = document
        out.append(vector(f"key-agreement/{vid}", "key-agreement", desc, refs or ["§7.3", "§10.4", "M§6.9"], ctx, inp,
                          expect))

    rv("recipient-record", "A did:dsip identity with no delegation: the `#ka` key of its key record (§7.2).",
       ALICE, [], rk("record", record_ka("alice")))
    carol = F.did("carol")
    rv("recipient-record-not-held", "A did:dsip identity whose key record the verifier does not hold, and no "
       "delegation: no key to seal to.", carol, [], rk("none"))
    rv("recipient-delegation", "A did:dsip identity with a verified delegation: its key, not the record's.",
       ALICE, [cred(good)], rk("delegation", K1))
    newer = ka(ALICE, K2, issued_at=NOW - 30)
    rv("recipient-newest", "Two verified delegations: the greater `issued_at` is current, whatever the order given.",
       ALICE, [cred(newer), cred(good)], rk("delegation", K2))
    lo, hi = sorted([K2, K3], key=mb)
    rv("recipient-tie-smaller-key", "Two with the same `issued_at`: the smaller `key`, compared as strings.",
       ALICE, [cred(ka(ALICE, hi)), cred(ka(ALICE, lo))], rk("delegation", lo))
    rv("recipient-ignores-unverified", "Delegations that do not verify for the DID, expiry aside (a lifetime over the "
       "cap, another subject's, a device's) count for nothing: the record's key.", ALICE,
       [cred(ka(ALICE, K1, life=CAP + 1)), cred(ka(BOB, K2), "bob"), cred(ka(ALICE, K3), "alice-phone")],
       rk("record", record_ka("alice")))
    # spec-gap 236: a sender never goes back to a key the identity replaced
    rv("recipient-expired-newest-stays-current", "The newest has expired and an older one is still in force: the newest "
       "still supersedes it (spec-gap 236).",
       ALICE, [cred(ka(ALICE, K2, issued_at=NOW - 50, life=40)), cred(good)], rk("delegation", K2))
    rv("recipient-expired-not-the-record", "The only delegation has expired: its key, never the record's `#ka` again "
       "(spec-gap 236).", ALICE, [cred(ka(ALICE, K1, issued_at=NOW - 100, life=100))], rk("delegation", K1))
    rv("recipient-expired-did-web", "A did:web identity whose document names no keyAgreement, with one expired "
       "delegation: its key, so what is sent to it is still sealed (spec-gap 236).", F.BOB_WEB,
       [cred(ka(F.BOB_WEB, K2, issued_at=NOW - 100, life=50), "bob", F.web_kid(F.BOB_WEB))], rk("delegation", K2))
    rv("recipient-expired-older-replaced", "An expired delegation and a newer one in force: the newer (spec-gap 236).",
       ALICE, [cred(ka(ALICE, K1, issued_at=NOW - 100, life=50)), cred(ka(ALICE, K2, issued_at=NOW - 30))],
       rk("delegation", K2))
    rv("recipient-expired-tie-smaller-key", "Two with the same `issued_at`, the smaller `key` expired: expiry does not "
       "break the tie (spec-gap 236).", ALICE,
       [cred(ka(ALICE, hi, issued_at=NOW - 60)), cred(ka(ALICE, lo, issued_at=NOW - 60, life=30))], rk("delegation", lo))
    rv("recipient-document-before-expired", "The document's keyAgreement method comes before an expired delegation as "
       "before any (§8.1).", F.BOB_WEB,
       [cred(ka(F.BOB_WEB, K2, issued_at=NOW - 100, life=50), "bob", F.web_kid(F.BOB_WEB))], rk("document", K3),
       document=jwk(K3))
    rv("recipient-document-first", "A DID document's keyAgreement method comes first; a delegation is ignored (§8.1).",
       F.BOB_WEB, [cred(web, "bob", F.web_kid(F.BOB_WEB))], rk("document", K3), document=jwk(K3))
    rv("recipient-document-other-alg-ignored", "A keyAgreement JWK of another `alg` is not a method DSIP reads "
       "(§7.2): the delegation is used.", F.BOB_WEB, [cred(web, "bob", F.web_kid(F.BOB_WEB))], rk("delegation", K2),
       document=jwk(K3, alg="ML-KEM-768"))
    rv("recipient-document-stray-bits-ignored", "A keyAgreement JWK whose `pub` ends in a character holding stray bits is "
       "not the unpadded base64url of a key: ignored, and the delegation is used.", F.BOB_WEB,
       [cred(web, "bob", F.web_kid(F.BOB_WEB))], rk("delegation", K2), document={**jwk(K3), "pub": mb(K3)[:-1] + "B"})
    rv("recipient-document-multibase-ignored", "1.x's multibase X25519 key in the document is not a method DSIP "
       "reads: nothing to seal to.", F.BOB_WEB, [], rk("none"), document=X25519_MULTIBASE)
    rv("recipient-did-web-delegation", "A did:web identity whose document names no keyAgreement, with a delegation.",
       F.BOB_WEB, [cred(web, "bob", F.web_kid(F.BOB_WEB))], rk("delegation", K2))
    rv("recipient-did-web-none", "A did:web identity with neither: no key to seal to (nothing is derived).",
       F.BOB_WEB, [], rk("none"))

    # ---- a key that was not found (§10.4, spec-gap 257)
    A1, A2 = "attempt-1", "attempt-2"

    def bv(name: str, desc: str, to: str, source: str, want: str, **more):
        out.append(vector(f"key-agreement/bodies-{name}", "key-agreement", desc + " (spec-gap 257)", ["§10.4"], ctx,
                          {"check": "bodies", "to": to, "source": source, "attempt": A1, **more},
                          {"verdict": "accept", "bodies": want}))

    for source in ("document", "delegation", "record"):
        bv(f"key-from-{source}", f"A key is held ({source}): sealed.", F.BOB_WEB if source == "document" else BOB, source, "sealed")
    bv("held-key-lookup-failed", "The key is held and a new lookup got no answer: the held key is used.", BOB, "record", "sealed",
       lookup="no-answer")
    bv("held-key-clear-chosen", "The user chose clear, and the key was obtained during the attempt: sealed from then on.", BOB,
       "record", "sealed", clear_chosen=[A1])
    for lookup, said in (("no-answer", "no hints node answered"), ("refused", "the hints node answered 429 or 503"),
                         ("no-record", "the hints node answered that it holds nothing"), (None, "no hints node is known")):
        bv(f"dsip-{lookup or 'not-asked'}", f"A did:dsip whose key record is not held, and {said}: it has a key, not found, so nothing is sent.",
           BOB, "none", "not-sent", **({"lookup": lookup} if lookup else {}))
    bv("dsip-document-obtained", "A did:dsip has no document: a claim to have obtained one does not show that there is no key.", BOB,
       "none", "not-sent", document_obtained=True)
    bv("web-document-names-none", "A did:web whose document was obtained and names no key, with no delegation held: there is none, so clear.",
       F.BOB_WEB, "none", "clear", document_obtained=True)
    bv("web-document-not-obtained", "A did:web whose document could not be obtained: that says nothing about its keys.", F.BOB_WEB,
       "none", "not-sent", document_obtained=False)
    bv("web-document-not-said", "The same when nothing says whether the document was obtained.", F.BOB_WEB, "none", "not-sent")
    WEBVH = "did:webvh:QmExampleScid:example.com:users:bob"
    bv("other-method-document-names-none", "A DID of another method that has documents, as a did:web: its document was obtained and names no key.",
       WEBVH, "none", "clear", document_obtained=True)
    bv("other-method-document-not-obtained", "The same when its document could not be obtained.", WEBVH, "none", "not-sent",
       document_obtained=False)
    bv("clear-chosen", "The user chose clear for this attempt.", BOB, "none", "clear", lookup="no-answer", clear_chosen=[A1])
    bv("web-clear-chosen", "The same for a did:web whose document could not be obtained.", F.BOB_WEB, "none", "clear",
       document_obtained=False, clear_chosen=[A1])
    bv("clear-chosen-before", "The user chose clear for an earlier attempt to the same identity: it is not remembered.", BOB, "none",
       "not-sent", lookup="no-answer", clear_chosen=[A2])
    bv("clear-chosen-for-both", "Chosen for an earlier attempt and again for this one.", BOB, "none", "clear", lookup="no-answer",
       clear_chosen=[A2, A1])
    bv("clear-chosen-for-none", "Asked, and nothing was chosen.", BOB, "none", "not-sent", lookup="no-answer", clear_chosen=[])

    for reason, want in (("lost", "must"), ("compromised", "must"), ("retired", "should"), ("policy", "should"),
                         ("stolen", "should")):
        out.append(vector(f"key-agreement/after-revocation-{reason}", "key-agreement",
                          f"An identity revokes a device with reason `{reason}`"
                          + (", which the registry does not hold" if reason == "stolen" else "")
                          + f": it {want.upper()} replace its key agreement key (spec-gap 236).", ["§7.3", "§7.4"], ctx,
                          {"check": "after-revocation", "reason": reason}, {"verdict": "accept", "new_key": want}))

    # ---- the key-agreement-key object at a device of the identity (M§12.4, spec-gap 251)
    OK = ["M§12.4", "§7.3"]
    LAPTOP, OTHER = F.did("alice-laptop"), F.did("bob-phone")   # two device DIDs; nothing here is signed by them
    D30 = 2_592_000

    def seed(name: str) -> str:
        return b64url_encode(keypair_from_seed_name(f"key-agreement-{name}").ka_seed)

    def own(name: str, at: int, withheld: dict | None = None, signer: str = "alice", life: int = 86_400 * 30, **over) -> dict:
        o = {"key": seed(name), "delegation": cred(ka(ALICE, xwing(name), issued_at=at, life=life, **over), signer)}
        if withheld is not None:
            o["withheld"] = withheld
        return o

    def ov(vid, desc, held, offered, expect, who=ALICE):
        inp = {"check": "own-key", "identity": who, "offered": offered}
        if held is not None:
            inp["held"] = held
        out.append(vector(f"key-agreement/own-key-{vid}", "key-agreement", desc + " (spec-gap 251)", OK, ctx, inp, expect))

    def have(current: str, at: int, older=(), withheld: dict | None = None, unaccounted: dict | None = None) -> dict:
        return {"verdict": "accept", "current": seed(current), "issued_at": at, "older": [seed(n) for n in older],
                "withheld": withheld or {}, "unaccounted": unaccounted or {}}

    old, at = own("one", NOW - 1000), NOW - 100
    first = own("two", NOW - 60, {LAPTOP: at})
    ov("newer", "A sibling revoked the laptop and made a new key: it is this device's now, and the one before is kept.",
       old, first, have("two", NOW - 60, ["one"], {LAPTOP: at}))
    ov("none-held", "A device that holds no delegated key takes it.", None, first, have("two", NOW - 60, (), {LAPTOP: at}))
    ov("same", "The key it holds already: nothing changes.", first, first, have("two", NOW - 60, (), {LAPTOP: at}))
    ov("same-key-withheld-joined", "Two copies of one key that name different devices: the key excludes both, with the later time "
       "for a device in both.", own("two", NOW - 60, {LAPTOP: at}), own("two", NOW - 60, {LAPTOP: at - 5, OTHER: at}),
       have("two", NOW - 60, (), {LAPTOP: at, OTHER: at}))
    ov("same-key-delegated-again", "The key it holds, named again by a later delegation: it is current from that `issued_at`, as it "
       "is for a sender that has both.", first, own("two", NOW - 30), have("two", NOW - 30, (), {LAPTOP: at}))
    ov("same-key-earlier-delegation", "An earlier delegation of the key it holds takes nothing back.", own("two", NOW - 30), first,
       have("two", NOW - 30, (), {LAPTOP: at}))
    ov("older", "An older key that arrives late does not come back: it is kept to open what was sealed to it.",
       first, old, have("two", NOW - 60, ["one"], {LAPTOP: at}))
    lo, hi = sorted(["two", "three"], key=lambda n: mb(xwing(n)))
    ov("tie-smaller-key", "Two of the same `issued_at`: the smaller encapsulation key, as every sender chooses.",
       own(hi, NOW - 60), own(lo, NOW - 60), have(lo, NOW - 60, [hi]))
    ov("expired", "Expiry is not asked: an expired delegation still replaces the older key.", old,
       own("two", NOW - 60, life=50), have("two", NOW - 60, ["one"]))
    ov("held-not-verified-again", "The identity's document names another signing key since: the delegation held no longer "
       "verifies, and an older one signed by the new key does not bring its key back.",
       {"key": seed("two"), "delegation": cred(ka(F.BOB_WEB, K2, issued_at=NOW - 60), "mallory", F.web_kid(F.BOB_WEB))},
       {"key": seed("one"), "delegation": cred(ka(F.BOB_WEB, K1, issued_at=NOW - 1000), "bob", F.web_kid(F.BOB_WEB))},
       have("two", NOW - 60, ["one"]), who=F.BOB_WEB)
    ov("two-revocations", "Two devices revoked at once, each another device. The later key was made without knowing of the "
       "laptop's revocation: it does not account for it.", first, own("three", NOW - 50, {OTHER: at}),
       have("three", NOW - 50, ["two"], {OTHER: at}, {LAPTOP: at}))
    ov("two-revocations-older-arrives", "The same, seen from the other device: its key stays, and does not account for the "
       "laptop.", own("three", NOW - 50, {OTHER: at}), first, have("three", NOW - 50, ["two"], {OTHER: at}, {LAPTOP: at}))
    third = own("one", NOW - 40, {OTHER: at})
    ov("unaccounted-outlasts-a-third-key", "What the key before did not account for is not forgotten when a third key, which does "
       "not account for it either, arrives.", {**own("three", NOW - 50, {OTHER: at}), "unaccounted": {LAPTOP: at}}, third,
       have("one", NOW - 40, ["three"], {OTHER: at}, {LAPTOP: at}))
    ov("accounts-for-both", "The key made after that excludes both: nothing is left.",
       {**own("three", NOW - 50, {OTHER: at}), "unaccounted": {LAPTOP: at}}, own("one", NOW - 40, {LAPTOP: at, OTHER: at}),
       have("one", NOW - 40, ["three"], {LAPTOP: at, OTHER: at}))
    ov("revoked-again-later", "The current key excludes an earlier revocation of the laptop, not the one after it was enrolled "
       "again.", first, own("three", NOW - 50, {LAPTOP: at - 500}), have("three", NOW - 50, ["two"], {LAPTOP: at - 500}, {LAPTOP: at}))
    ov("unaccounted-ended", "D-Delegation after its revocation an entry is unaccounted no longer.",
       own("two", NOW - 60, {LAPTOP: NOW - D30}), own("three", NOW - 50), have("three", NOW - 50, ["two"]))
    ov("unaccounted-last-second", "One second before that it still is.", own("two", NOW - 60, {LAPTOP: NOW - D30 + 1}),
       own("three", NOW - 50), have("three", NOW - 50, ["two"], {}, {LAPTOP: NOW - D30 + 1}))
    ov("device-signed", "A delegation signed by a device of the identity is not the identity's: ignored, and the key held stays.",
       old, own("two", NOW - 60, signer="alice-phone"), {"verdict": "reject", "code": "not-subject-signed"})
    ov("other-identity", "Another identity's key.", old, {"key": seed("two"), "delegation": cred(ka(BOB, K2), "bob")},
       {"verdict": "reject", "code": "subject-mismatch"})
    ov("key-mismatch", "The delegation names another key than the one carried.", old, {**own("two", NOW - 60), "key": seed("three")},
       {"verdict": "reject", "code": "key-mismatch"})

    def sv(vid, desc, withheld, leaves, send):
        out.append(vector(f"key-agreement/own-key-send-{vid}", "key-agreement", desc + " (spec-gap 251)", ["M§12.4"], ctx,
                          {"check": "own-key-send", "withheld": withheld, "leaves": [{"device": d, "delegated_at": t} for d, t in leaves]},
                          {"verdict": "accept", "send": send}))
    sv("excluded-device-gone", "The revoked device has no leaf in the personal group.", {LAPTOP: at}, [(APH, NOW - 9000)], True)
    sv("excluded-device-there", "It still has one: the key waits for the commit that removes it.", {LAPTOP: at},
       [(APH, NOW - 9000), (LAPTOP, NOW - 5000)], False)
    sv("delegated-at-the-revocation", "A delegation issued in the second of the revocation is covered by it.", {LAPTOP: at}, [(LAPTOP, at)], False)
    sv("lapsed-leaf", "Its delegation ended long ago and its leaf was never removed: it still reads the group.", {LAPTOP: NOW - 2 * D30},
       [(LAPTOP, NOW - 2 * D30 - 100)], False)
    sv("enrolled-again", "Delegated anew after the revocation: it is a device of the identity again.", {LAPTOP: at}, [(LAPTOP, at + 1)], True)
    return out
