"""Envelope vectors — stages 1–11 (spec §10.2, §7.4, §8.1, §12.9, §20.6; schema README checks 1–3)."""
from __future__ import annotations

import json

from .. import fixtures as F
from .. import envelope as E
from ..crypto import b64url_encode, b64url_decode
from .common import (NOW, invite, hello_client, hello_relay, signed, default_context, vector, accept, reject,
                     session_msg, uid)

APH, ALA, BPH, BLA = F.did("alice-phone"), F.did("alice-laptop"), F.did("bob-phone"), F.did("bob-laptop")
ALICE, BOB = F.did("alice"), F.did("bob")


def env_vector(vid, desc, refs, env, expect, ctx=None, frame=None):
    inp = {"envelope": env}
    if frame is not None:
        inp["frame"] = frame
    return vector(f"envelope/{vid}", "envelope", desc, refs, ctx or default_context(), inp, expect)


def tamper_payload(env: dict) -> dict:
    raw = b64url_decode(env["payload"]).decode()
    raw = raw.replace('"intent":"interactive"', '"intent":"tampered"')
    return {**env, "payload": b64url_encode(raw.encode())}


def vectors() -> list[dict]:
    out = []
    ctx = default_context()
    inv = invite()
    good = signed(inv, "alice-phone")

    # --- signature and header
    out.append(env_vector("valid-composite", "Well-formed invite signed by alice-phone's own did:dsip key (ML-DSA-65-Ed25519); the receiver holds its key record and kid resolves to from.",
                          ["§10.2"], good, accept(type="invite", signer=APH, identity=APH)))
    out.append(env_vector("tampered-payload", "One payload byte changed after signing; signature must fail over the exact bytes.",
                          ["§10.2"], tamper_payload(good), reject("signature-invalid")))
    out.append(env_vector("wrong-signature-bytes", "Signature from a different key substituted into an otherwise valid envelope.",
                          ["§10.2"], {**good, "signature": signed(inv, "mallory")["signature"]}, reject("signature-invalid")))
    out.append(env_vector("alg-es256-rejected", "ES256 is not the 2.0 algorithm: anything but ML-DSA-65-Ed25519 is rejected.",
                          ["§10.2"], signed(inv, "alice-phone", alg="ES256"), reject("alg-unsupported")))
    out.append(env_vector("alg-eddsa-rejected", "EdDSA, 1.0's algorithm, is rejected: there is no classical fallback.",
                          ["§10.2", "§11.4"], signed(inv, "alice-phone", alg="EdDSA"), reject("alg-unsupported")))
    out.append(env_vector("alg-ml-dsa-65-rejected", "Pure ML-DSA-65 is not a 2.0 algorithm either.",
                          ["§10.2"], signed(inv, "alice-phone", alg="ML-DSA-65"), reject("alg-unsupported")))
    sig = b64url_decode(good["signature"])
    out.append(env_vector("signature-ed25519-half-invalid", "The ML-DSA-65 half verifies and the Ed25519 half (the last 64 "
                          "bytes) is another signature: both halves must verify.", ["§10.2"],
                          {**good, "signature": b64url_encode(sig[:3309] + b64url_decode(signed(invite("inv-other"), "alice-phone")["signature"])[3309:])},
                          reject("signature-invalid")))
    out.append(env_vector("signature-ml-dsa-half-invalid", "The Ed25519 half verifies and the ML-DSA-65 half is another "
                          "signature.", ["§10.2"],
                          {**good, "signature": b64url_encode(b64url_decode(signed(invite("inv-other"), "alice-phone")["signature"])[:3309] + sig[3309:])},
                          reject("signature-invalid")))
    out.append(env_vector("signature-ed25519-only", "A bare 64-byte Ed25519 signature, as 1.0 carried: not 3,373 bytes.",
                          ["§10.2"], {**good, "signature": b64url_encode(sig[3309:])}, reject("signature-invalid")))
    out.append(env_vector("alg-none-rejected", "alg=none must be rejected.", ["§10.2"],
                          signed(inv, "alice-phone", alg="none"), reject("alg-unsupported")))
    out.append(env_vector("header-missing-kid", "Protected header without kid.", ["§10.2"],
                          _custom_header(inv, "alice-phone", {"alg": E.ALG}), reject("header-invalid")))
    out.append(env_vector("kid-not-did-url", "kid is not a DID URL with a fragment.", ["§10.2"],
                          signed(inv, "alice-phone", kid="not-a-did"), reject("kid-invalid")))
    out.append(env_vector("kid-did-dsip-other-fragment", "A did:dsip kid whose fragment is not #sig: no other fragment resolves.",
                          ["§10.2", "§7.2"], signed(inv, "alice-phone", kid=f"{APH}#other"), reject("kid-unresolvable")))
    out.append(env_vector("kid-did-dsip-ka-fragment", "#ka is the key agreement key: it signs nothing.",
                          ["§10.2", "§7.2"], signed(inv, "alice-phone", kid=f"{APH}#ka"), reject("kid-unresolvable")))
    out.append(env_vector("kid-did-key-unresolvable", "did:key is not a 2.0 method: its kid is unresolvable.",
                          ["§7.2"], signed({**inv, "from": DID_KEY}, "alice-phone", kid=f"{DID_KEY}#{DID_KEY[8:]}"),
                          reject("kid-unresolvable")))
    out += key_record_vectors(inv)
    out.append(env_vector("kid-unknown-did-web", "did:web kid for a domain with no DID document available.",
                          ["§8.1"], signed(inv, "alice-phone", kid="did:web:nowhere.example#key-1"), reject("kid-unresolvable")))
    out.append(env_vector("envelope-extra-member", "Envelope object with a fourth member is not the §10.2 shape.",
                          ["§10.2"], {**good, "extra": 1}, reject("envelope-shape")))
    out.append(env_vector("envelope-bad-base64url", "payload member contains characters outside the base64url alphabet.",
                          ["§10.2"], {**good, "payload": good["payload"] + "+/="}, reject("envelope-shape")))

    # --- wire format at parse (§10.3): lone surrogates (spec-gap 188)
    raw_intro = lambda label, member: _raw_signed(
        '{"dsip":' + json.dumps(F.VERSION, separators=(",", ":")) + ',"type":"introduction","id":"' + uid(label) + '","from":"'
        + F.did("carol-phone") + '","to":"' + F.BOB_WEB + '","identity":{"display_name":"Carol"},' + member
        + ',"issued_at":%d,"expires_at":%d}' % (NOW, NOW + 604800), "carol-phone")
    carol_ok = accept(type="introduction", signer=F.did("carol-phone"), identity=F.did("carol-phone"))
    out.append(env_vector("payload-lone-surrogate-escape", "A string holding an escaped high surrogate with no low one after it "
                          "cannot be UTF-8: the text is not a payload.", ["§10.3"],
                          raw_intro("ls-high", '"purpose":"hi \\ud83d"'), reject("payload-not-json")))
    out.append(env_vector("payload-lone-low-surrogate-escape", "Nor a low surrogate with no high one before it.", ["§10.3"],
                          raw_intro("ls-low", '"purpose":"\\ude00 hi"'), reject("payload-not-json")))
    out.append(env_vector("payload-lone-surrogate-member-name", "Nor a member name that holds one.", ["§10.3"],
                          raw_intro("ls-name", '"x_\\ud83d":1'), reject("payload-not-json")))
    out.append(env_vector("payload-lone-surrogate-before-float", "It is not JSON for §10.3, so nothing later is looked at: "
                          "not the float beside it.", ["§10.3"],
                          raw_intro("ls-float", '"purpose":"\\ud83d","x":1.5'), reject("payload-not-json")))
    out.append(env_vector("payload-surrogate-pair-escape", "An escaped pair is one character and is accepted.", ["§10.3"],
                          raw_intro("ls-pair", '"purpose":"hi \\ud83d\\ude00"'), carol_ok))
    # --- wire format at parse (§10.3)
    out.append(env_vector("payload-float-timestamp", "issued_at is 1760000000.0: floats are forbidden even when integral.",
                          ["§10.3"], _raw_signed(json.dumps(inv).replace(f'"issued_at": {NOW}', f'"issued_at": {NOW}.0'), "alice-phone"),
                          reject("payload-float")))
    out.append(env_vector("payload-float-nested", "A float deep inside the media offer is still a wire-format violation.",
                          ["§10.3"], _raw_signed(json.dumps(inv).replace('"channels": [1, 2]', '"channels": [1.5, 2]'), "alice-phone"),
                          reject("payload-float")))
    # §10.3 (spec-gap 247): a number is an integer from −(2^53−1) to 2^53−1 written with digits only
    def num(vid, desc, text, expect=reject("payload-float")):
        raw = json.dumps(inv)
        assert raw.count('"channels": [1, 2]') == 1
        out.append(env_vector(f"payload-integer-{vid}", desc, ["§10.3"],
                              _raw_signed(raw.replace('"channels": [1, 2]', f'"channels": [{text}, 2]'), "alice-phone"), expect))
    num("above-range", "2^53 is one past the largest integer of the wire format.", "9007199254740992")
    num("below-range", "−2^53 is one past the smallest.", "-9007199254740992")
    num("two-to-the-64", "2^64, which no 64-bit integer holds.", "18446744073709551616")
    num("exponent", "1e3 is the integer 1000 written with an exponent: not the wire format's integer.", "1e3")
    num("negative-zero", "-0 is not written as the wire format writes zero.", "-0")
    num("repeated-member", "The first of two members with one name holds 1e3 and the last an integer. A text that names a "
        "member twice is not a payload (spec-gap 255), so its numbers are not looked at.", '{"n": 1e3, "n": 1}', reject("payload-not-json"))
    out.append(env_vector("payload-lone-surrogate-repeated-member", "Nor a string in the first of two members with one name, "
                          "which a parser that keeps the last never shows.", ["§10.3"],
                          raw_intro("ls-twice", '"x":"\\ud83d","x":"hi"'), reject("payload-not-json")))
    # §10.3 (spec-gap 255): an object names each member once
    def twice(vid, desc, label, member, expect=reject("payload-not-json")):
        out.append(env_vector(f"payload-{vid}", desc, ["§10.3"], raw_intro(label, member), expect))
    twice("repeated-member", "An object that names a member twice has no one meaning: a parser may keep the first, the last or "
          "both. The text is not a payload.", "rm-top", '"purpose":"hi","purpose":"ho"')
    twice("repeated-member-same-value", "Nor when both have the same value.", "rm-same", '"purpose":"hi","purpose":"hi"')
    twice("repeated-member-nested", "Nor when the object is nested, in a member nothing reads.", "rm-nested",
          '"x":[{"a":1},{"b":{"c":1,"d":2,"c":1}}]')
    twice("repeated-member-escaped-name", "Names are compared with their escapes decoded: \"purpose\" and \"\\u0070urpose\" are "
          "one name.", "rm-escaped", '"purpose":"hi","\\u0070urpose":"ho"')
    twice("member-names-that-differ-in-case", "Names are compared character by character: \"x_a\" and \"X_a\" are two names. The text "
          "parses, and the schema of an introduction refuses members it does not know.",
          "rm-case", '"x_a":1,"X_a":2', reject("schema-invalid"))
    twice("member-names-that-differ-in-normalization", "Nothing is normalized: one precomposed character and the same letter with a "
          "combining accent are two names. It parses; the schema refuses it.", "rm-nfc", '"x_\\u00e9":1,"x_e\\u0301":2', reject("schema-invalid"))
    twice("member-name-in-two-objects", "One name in two objects, one inside the other, is not a repetition. It parses; the schema refuses "
          "`x`.", "rm-two",
          '"x":{"x":{"purpose":"a"}},"purpose":"hi"', reject("schema-invalid"))
    edge = json.dumps(inv)
    assert edge.count(f'"issued_at": {NOW}') == 1
    out.append(env_vector("payload-integer-largest", "issued_at is 2^53−1, the largest integer of the wire format: the "
                          "payload parses, and the envelope is refused for its times (`expires_at` is before it: stage 8), not for its number.", ["§10.3", "§12.9"],
                          _raw_signed(edge.replace(f'"issued_at": {NOW}', '"issued_at": 9007199254740991'), "alice-phone"),
                          reject("expiry-order")))
    ap = F.KEYS["alice-phone"]
    for vid, desc, x, exp in (
            ("above-range", "A protected header member above the range: the header is held to the payload's rule.", 2 ** 53,
             reject("header-invalid")),
            ("float", "A float in the protected header.", 1.5, reject("header-invalid"))):
        out.append(env_vector(f"header-number-{vid}", desc, ["§10.3", "§10.2"], E.sign(inv, ap, ap.kid, {"x-count": x}), exp))
    prot = E.b64url_encode(E.encode_payload(E.protected_header(ap.kid)).replace(b"{", b'{"x-count":1e3,"x-count":1,', 1))
    pay = E.b64url_encode(E.encode_payload(inv))
    def raw_header(vid, desc, member, expect):
        prot = E.b64url_encode(E.encode_payload(E.protected_header(ap.kid)).replace(b"{", b"{" + member, 1))
        out.append(env_vector(vid, desc, ["§10.3", "§10.2"], {"protected": prot, "payload": pay,
                              "signature": E.b64url_encode(ap.sign(f"{prot}.{pay}".encode("ascii")))}, expect))
    raw_header("header-repeated-member", "A protected header that names a member twice is refused like a payload that does "
               "(spec-gap 255): here `kid`, the first another key's, the last the signer's.",
               b'"kid":"' + F.kid("bob-phone").encode() + b'",', reject("header-invalid"))
    raw_header("header-lone-surrogate", "A lone surrogate escape in a header member that nothing reads: the header is no "
               "text of the wire format either.", b'"x-note":"\\ud83d",', reject("header-invalid"))
    raw_header("header-surrogate-pair", "An escaped pair is one character and is accepted.", b'"x-note":"\\ud83d\\ude00",',
               accept(type="invite", signer=F.did("alice-phone"), identity=F.did("alice-phone")))
    out.append(env_vector("header-number-repeated-member", "The first of two members with one name holds 1e3 and the last an "
                          "integer: the header is refused for either.", ["§10.3", "§10.2"],
                          {"protected": prot, "payload": pay, "signature": E.b64url_encode(ap.sign(f"{prot}.{pay}".encode("ascii")))},
                          reject("header-invalid")))
    out.append(env_vector("payload-not-utf8", "Payload bytes are not valid UTF-8.", ["§10.3"],
                          E.sign_bytes(b'{"type":"invite","x":"\xff\xfe"}', F.KEYS["alice-phone"], F.kid("alice-phone")),
                          reject("payload-not-utf8")))
    out.append(env_vector("payload-not-json", "Payload is UTF-8 but not JSON.", ["§10.3"],
                          E.sign_bytes(b"this is not json", F.KEYS["alice-phone"], F.kid("alice-phone")),
                          reject("payload-not-json")))
    out.append(env_vector("payload-json-array", "Payload is a JSON array, not an object.", ["§10.3"],
                          E.sign_bytes(b'[1,2,3]', F.KEYS["alice-phone"], F.kid("alice-phone")), reject("payload-not-json")))
    out.append(env_vector("payload-missing-core-fields", "Payload object lacks id/from/timestamps.", ["§10.3"],
                          signed({"dsip": F.VERSION, "type": "invite"}, "alice-phone"), reject("payload-shape")))
    out.append(env_vector("payload-prose-ulid", "Spec-prose illustrative id 01HZINVITEABC is not a valid ULID.", ["§10.3"],
                          signed({**inv, "id": "01HZINVITEABC"}, "alice-phone"), reject("payload-shape")))

    # --- delegation binding (§7.4, check 3)
    inv_identity = {**inv, "from": ALICE}
    out.append(env_vector("delegated-device-signs-for-identity",
                          "from is alice's identity DID; kid is alice-phone; a live delegation links them.",
                          ["§7.4", "§10.2"], signed(inv_identity, "alice-phone"), accept(type="invite", signer=APH, identity=ALICE)))
    out.append(env_vector("delegated-did-web-identity",
                          "from is bob's did:web identity; kid is bob-phone; delegation signed by the did:web key-1.",
                          ["§7.4", "§7.2"], signed(session_msg("progress", "prog", inv["id"], F.BOB_WEB, APH, NOW + 1, status="ringing"), "bob-phone"),
                          accept(type="progress", signer=BPH, identity=F.BOB_WEB, effective={"status": "ringing"})))
    out.append(env_vector("signer-no-delegation", "mallory signs a message claiming from=alice; no delegation exists.",
                          ["§7.4"], signed(inv_identity, "mallory"), reject("signer-mismatch")))
    out.append(env_vector("delegation-in-header", "Delegation presented only in the protected header `delegations` array (Impl, spec-gap 8).",
                          ["§7.4"], signed(inv_identity, "alice-phone", header_extra={"delegations": [F.standard_delegations()[0]]}),
                          accept(type="invite", signer=APH, identity=ALICE), ctx=default_context(delegations=[])))
    expired_dlg = F.make_delegation(F.KEYS["alice"], ALICE, APH, issued_at=NOW - 200000, expires_at=NOW - 100)
    out.append(env_vector("delegation-expired", "The only delegation for alice-phone expired before receipt.", ["§7.4"],
                          signed(inv_identity, "alice-phone"), reject("delegation-expired"), ctx=default_context(delegations=[expired_dlg])))
    future_dlg = F.make_delegation(F.KEYS["alice"], ALICE, APH, issued_at=NOW + 100, expires_at=NOW + 100000)
    out.append(env_vector("delegation-not-yet-valid", "Delegation issued_at is in the future.", ["§7.4"],
                          signed(inv_identity, "alice-phone"), reject("delegation-expired"), ctx=default_context(delegations=[future_dlg])))
    nocap_dlg = F.make_delegation(F.KEYS["alice"], ALICE, APH, capabilities=("dsip.media.interactive",))
    out.append(env_vector("delegation-lacks-signaling", "Delegation exists but does not grant dsip.signaling.", ["§7.4"],
                          signed(inv_identity, "alice-phone"), reject("delegation-capability"), ctx=default_context(delegations=[nocap_dlg])))
    forged_dlg = F.make_delegation(F.KEYS["mallory"], ALICE, APH)  # signed by mallory, claims subject alice
    out.append(env_vector("delegation-forged-issuer", "Delegation for alice→alice-phone signed by mallory, not alice's controller.", ["§7.4"],
                          signed(inv_identity, "alice-phone"), reject("delegation-invalid"), ctx=default_context(delegations=[forged_dlg])))
    out.append(env_vector("delegation-wrong-device", "Only alice→alice-laptop delegation is known; alice-phone signs.", ["§7.4"],
                          signed(inv_identity, "alice-phone"), reject("signer-mismatch"),
                          ctx=default_context(delegations=[F.standard_delegations()[1]])))
    out.append(env_vector("delegation-chain-not-allowed", "bob-phone 'delegates' bob-laptop to act for bob; only the controller may delegate.", ["§7.4"],
                          signed({**inv, "from": BOB, "to": ALICE}, "bob-laptop"), reject("delegation-invalid"),
                          ctx=default_context(delegations=[F.make_delegation(F.KEYS["bob-phone"], BOB, BLA)])))

    # --- key rotation (§7.5): the DID document after rotation is what a verifier sees (§8.1)
    rotated_docs = {**F.did_documents(), F.BOB_WEB: F.did_web_document_rotated(F.BOB_WEB, "bob-next")}
    new_kid = f"{F.BOB_WEB}#key-2"
    prog_web = session_msg("progress", "prog", inv["id"], F.BOB_WEB, APH, NOW + 1, status="ringing")
    new_dlg = F.make_delegation(F.KEYS["bob-next"], F.BOB_WEB, BPH, signer_kid=new_kid)
    old_dlg = F.make_delegation(F.KEYS["bob"], F.BOB_WEB, BPH, signer_kid=F.web_kid(F.BOB_WEB))
    out.append(env_vector("rotated-did-web-new-key-signs",
                          "bob's did:web identity rotated key-1 → key-2 (§7.5); the identity signs directly under the new kid.",
                          ["§7.5", "§8.1", "§10.2"], signed(prog_web, "bob-next", kid=new_kid),
                          accept(type="progress", signer=F.BOB_WEB, identity=F.BOB_WEB, effective={"status": "ringing"}),
                          ctx=default_context(did_documents=rotated_docs)))
    out.append(env_vector("rotated-did-web-retired-kid-rejected",
                          "After rotation the retired fragment #key-1 names no verification method; a signature under it cannot be verified.",
                          ["§7.5", "§8.1"], signed(prog_web, "bob", kid=F.web_kid(F.BOB_WEB)), reject("kid-unresolvable"),
                          ctx=default_context(did_documents=rotated_docs)))
    out.append(env_vector("rotated-did-web-new-key-delegation",
                          "Device delegation re-issued by the rotated identity key (#key-2) admits bob-phone for the did:web identity.",
                          ["§7.5", "§7.4"], signed(prog_web, "bob-phone"),
                          accept(type="progress", signer=BPH, identity=F.BOB_WEB, effective={"status": "ringing"}),
                          ctx=default_context(did_documents=rotated_docs, delegations=[new_dlg])))
    out.append(env_vector("rotated-did-web-old-key-delegation-rejected",
                          "A delegation signed by the retired key-1 is invalid once the document no longer lists it — rotation revokes the device list (§7.5).",
                          ["§7.5", "§7.4"], signed(prog_web, "bob-phone"), reject("delegation-invalid"),
                          ctx=default_context(did_documents=rotated_docs, delegations=[old_dlg])))

    rot = {"dsip": F.VERSION, "type": "key-rotation", "id": uid("rot"), "from": F.BOB_WEB, "subject": F.BOB_WEB,
           "previous": F.web_kid(F.BOB_WEB), "next": new_kid, "next_public_key_multibase": F.multibase_pub("bob-next"),
           "reason": "scheduled", "devices": [BPH], "issued_at": NOW, "expires_at": NOW + 86400}
    out.append(env_vector("key-rotation-signed-by-previous-key",
                          "A rotation record (v0.7, §7.5) verifies under the pre-rotation document the receiver still holds: the retiring key signs it.",
                          ["§7.5", "§8.1"], signed(rot, "bob", kid=F.web_kid(F.BOB_WEB)),
                          accept(type="key-rotation", signer=F.BOB_WEB, identity=F.BOB_WEB)))

    # --- delegation revocation (§7.4, v0.8, spec-gap 57): a verification stage inside delegation checking
    web_dlg = lambda device, ia=NOW - 86400: F.make_delegation(F.KEYS["bob"], F.BOB_WEB, device, issued_at=ia,
                                                                signer_kid=F.web_kid(F.BOB_WEB))
    def revocation(device=BLA, revoked_at=NOW - 60, signer="bob", kid=None, label="rev"):
        p = {"dsip": F.VERSION, "type": "delegation-revocation", "id": uid(label, revoked_at), "from": F.BOB_WEB, "subject": F.BOB_WEB,
             "device": device, "revoked_at": revoked_at, "reason": "lost", "issued_at": revoked_at, "expires_at": revoked_at + 300}
        return signed(p, signer, kid=kid or (F.web_kid(F.BOB_WEB) if signer == "bob" else None))
    def docs_with(*revs):
        docs = F.did_documents()
        docs[F.BOB_WEB] = {**docs[F.BOB_WEB], "dsipDelegationRevocations": [f"{r['protected']}.{r['payload']}.{r['signature']}" for r in revs]}
        return docs
    prog_laptop = session_msg("progress", "prog-bla", inv["id"], F.BOB_WEB, APH, NOW + 1, status="ringing")
    ok_laptop = accept(type="progress", signer=BLA, identity=F.BOB_WEB, effective={"status": "ringing"})
    R = ["§7.4", "§8.1"]
    out.append(env_vector("delegation-revoked-in-document", "A revocation published in the subject's DID document (dsipDelegationRevocations, "
                          "authoritative) revokes the device's delegation: its envelopes no longer bind to the identity (v0.8).", R,
                          signed(prog_laptop, "bob-laptop"), reject("delegation-revoked"),
                          ctx=default_context(did_documents=docs_with(revocation()), delegations=[web_dlg(BLA)])))
    out.append(env_vector("delegation-revoked-held-by-verifier", "A validly signed revocation the verifier holds revokes too: it can only remove authority.",
                          R, signed(prog_laptop, "bob-laptop"), reject("delegation-revoked"),
                          ctx=default_context(delegations=[web_dlg(BLA)], revocations=[revocation()])))
    out.append(env_vector("delegation-not-revoked", "The same device and delegation with no revocation in sight binds.", R,
                          signed(prog_laptop, "bob-laptop"), ok_laptop, ctx=default_context(delegations=[web_dlg(BLA)])))
    out.append(env_vector("delegation-revoked-at-boundary", "A delegation issued exactly at revoked_at is revoked.", R,
                          signed(prog_laptop, "bob-laptop"), reject("delegation-revoked"),
                          ctx=default_context(delegations=[web_dlg(BLA, ia=NOW - 60)], revocations=[revocation(revoked_at=NOW - 60)])))
    out.append(env_vector("delegation-reenrolled-after-revocation", "A delegation issued after revoked_at re-enrolls the device.", R,
                          signed(prog_laptop, "bob-laptop"), ok_laptop,
                          ctx=default_context(delegations=[web_dlg(BLA, ia=NOW - 30)], revocations=[revocation(revoked_at=NOW - 60)])))
    out.append(env_vector("delegation-revocation-other-device-unaffected", "A revocation names one device; its siblings keep their delegations.", R,
                          signed(session_msg("progress", "prog-bph", inv["id"], F.BOB_WEB, APH, NOW + 1, status="ringing"), "bob-phone"),
                          accept(type="progress", signer=BPH, identity=F.BOB_WEB, effective={"status": "ringing"}),
                          ctx=default_context(delegations=[web_dlg(BPH)], revocations=[revocation(device=BLA)])))
    out.append(env_vector("delegation-revocation-not-by-subject-ignored", "A revocation signed by any key but the subject's is ignored.", R,
                          signed(prog_laptop, "bob-laptop"), ok_laptop,
                          ctx=default_context(delegations=[web_dlg(BLA)], revocations=[revocation(signer="mallory")])))
    out.append(env_vector("delegation-revocation-by-device-ignored", "Nor may a device revoke itself or a sibling with its own key.", R,
                          signed(prog_laptop, "bob-laptop"), ok_laptop,
                          ctx=default_context(delegations=[web_dlg(BLA)], revocations=[revocation(signer="bob-laptop")])))
    out.append(env_vector("hello-revoked-device-rejected", "A revoked device's hello on behalf of the identity is refused (transport.hello-rejected): "
                          "a service stops serving it at its next binding.", R + ["§13.2"],
                          signed(hello_client(frm=BLA, on_behalf_of=F.BOB_WEB), "bob-laptop"), reject("delegation-revoked", "transport.hello-rejected"),
                          ctx=default_context(did_documents=docs_with(revocation()), delegations=[web_dlg(BLA)])))
    rc = revocation()
    out.append(env_vector("delegation-revocation-held-compact", "A revocation is read in compact or object form wherever "
                          "it is: here the verifier holds the compact text.", R, signed(prog_laptop, "bob-laptop"),
                          reject("delegation-revoked"),
                          ctx=default_context(delegations=[web_dlg(BLA)],
                                              revocations=[f"{rc['protected']}.{rc['payload']}.{rc['signature']}"])))
    obj_docs = F.did_documents()
    obj_docs[F.BOB_WEB] = {**obj_docs[F.BOB_WEB], "dsipDelegationRevocations": [rc]}
    out.append(env_vector("delegation-revocation-document-object-form", "And here the document publishes the envelope "
                          "object.", R, signed(prog_laptop, "bob-laptop"), reject("delegation-revoked"),
                          ctx=default_context(did_documents=obj_docs, delegations=[web_dlg(BLA)])))
    out.append(env_vector("delegation-revocation-record-verifies", "The record itself is an envelope signed by the subject's key.", R,
                          revocation(), accept(type="delegation-revocation", signer=F.BOB_WEB, identity=F.BOB_WEB)))
    # spec-gap 56 disposition (b): the binding capability stays dsip.signaling for every envelope, so a device delegated
    # for messaging only cannot bind — messaging devices carry dsip.signaling as well.
    msg_only = F.make_delegation(F.KEYS["bob"], F.BOB_WEB, BLA, capabilities=("dsip.messaging",), signer_kid=F.web_kid(F.BOB_WEB))
    out.append(env_vector("hello-messaging-only-delegation-rejected", "Binding requires dsip.signaling for every envelope, hello included; a "
                          "delegation for dsip.messaging alone does not bind (v0.8, spec-gap 56).", ["§7.4", "§13.2"],
                          signed(hello_client(frm=BLA, on_behalf_of=F.BOB_WEB), "bob-laptop"),
                          reject("delegation-capability", "transport.hello-rejected"),
                          ctx=default_context(delegations=[msg_only])))

    # --- hello on_behalf_of (check 3)
    h = hello_client(on_behalf_of=F.BOB_WEB)
    out.append(env_vector("hello-on-behalf-of-valid", "bob-phone hello on behalf of bob's did:web identity with a valid delegation.",
                          ["§13.2", "§7.4"], signed(h, "bob-phone"), accept(type="hello", signer=BPH, identity=F.BOB_WEB)))
    out.append(env_vector("hello-on-behalf-of-no-delegation", "carol-phone claims to act for bob; no delegation → transport.hello-rejected.",
                          ["§13.2", "§7.4"], signed(hello_client(frm=F.did("carol-phone"), on_behalf_of=F.BOB_WEB), "carol-phone"),
                          reject("signer-mismatch", "transport.hello-rejected")))
    out.append(env_vector("hello-relay-did-web", "Relay hello signed by did:web:relay.example.com#key-1 resolved from its DID document.",
                          ["§13.2", "§8.1"], signed(hello_relay(h["id"]), "relay", kid=F.web_kid(F.RELAY_WEB)),
                          accept(type="hello", signer=F.RELAY_WEB, identity=F.RELAY_WEB)))
    out.append(env_vector("hello-relay-did-web-wrong-key", "Relay hello signed by mallory under the relay's kid.",
                          ["§13.2"], signed(hello_relay(h["id"]), "mallory", kid=F.web_kid(F.RELAY_WEB)), reject("signature-invalid")))

    # --- timing (§12.9, check 1)
    out.append(env_vector("expiry-before-issued", "expires_at earlier than issued_at.", ["§12.9"],
                          signed({**inv, "expires_at": NOW - 1}, "alice-phone"), reject("expiry-order")))
    out.append(env_vector("expiry-equals-issued", "expires_at equal to issued_at (must be strictly greater).", ["§12.9"],
                          signed({**inv, "expires_at": NOW}, "alice-phone"), reject("expiry-order")))
    old = invite("inv-old", at=NOW - 301, ttl=3600)
    out.append(env_vector("replay-window-too-old", "issued_at 301 s before receipt, outside the 300 s replay window.", ["§12.9"],
                          signed(old, "alice-phone"), reject("replay-window")))
    edge = invite("inv-edge", at=NOW - 300, ttl=3600)
    out.append(env_vector("replay-window-edge-accepted", "issued_at exactly 300 s before receipt is inside the window.", ["§12.9"],
                          signed(edge, "alice-phone"), accept(type="invite", signer=APH, identity=APH)))
    fut = invite("inv-future", at=NOW + 301)
    out.append(env_vector("replay-window-future", "issued_at 301 s in the future (Impl: symmetric window, spec-gap 7).", ["§12.9"],
                          signed(fut, "alice-phone"), reject("replay-window")))
    # stage 7b (§10.2, spec-gap 219): an envelope a receiver would act on is addressed to it
    BOBS = [F.BOB_WEB, BPH]
    out.append(env_vector("addressed-to-the-receiver-identity", "An invite to the identity this device acts for.", ["§10.2"],
                          signed(inv, "alice-phone"), accept(type="invite", signer=APH, identity=APH),
                          ctx=default_context(addressed_as=BOBS)))
    out.append(env_vector("addressed-to-the-receiver-device", "A message to the device itself.", ["§10.2"],
                          signed(session_msg("bye", "bye-dev", inv["id"], APH, BPH, reason="user.hangup"), "alice-phone"),
                          accept(type="bye", signer=APH, identity=APH, effective={"reason": "user.hangup", "fallback": "none"}),
                          ctx=default_context(addressed_as=BOBS)))
    out.append(env_vector("misdirected-to-another-receiver", "A valid envelope addressed to someone else is not acted on.", ["§10.2"],
                          signed(inv, "alice-phone"), reject("misdirected", "transport.misdirected"),
                          ctx=default_context(addressed_as=[F.did("carol"), F.did("carol-phone")])))
    out.append(env_vector("misdirected-a-router-passes-it-on", "A relay routing an envelope addressed elsewhere is not its receiver: "
                          "the stage does not apply (context.router).", ["§10.2", "§13.3"], signed(inv, "alice-phone"),
                          accept(type="invite", signer=APH, identity=APH), ctx=default_context(addressed_as=[F.RELAY_WEB], router=True)))
    out.append(env_vector("misdirected-before-expired", "Stage 7b precedes the expiry stages: an expired envelope for someone else is "
                          "misdirected.", ["§10.2", "§12.9"], signed(invite("inv-exp-x", at=NOW - 100, ttl=30), "alice-phone"),
                          reject("misdirected", "transport.misdirected"), ctx=default_context(addressed_as=[F.did("carol")])))
    out.append(env_vector("misdirected-after-the-signature", "Stage 5 precedes it: a forged envelope for someone else is "
                          "signature-invalid, and nothing is said about its address.", ["§10.2"], tamper_payload(signed(inv, "alice-phone")),
                          reject("signature-invalid"), ctx=default_context(addressed_as=[F.did("carol")])))
    out.append(env_vector("misdirected-before-duplicate-id", "It precedes the replay cache: an id seen before, addressed elsewhere, is "
                          "misdirected.", ["§10.2", "§12.9"], signed(inv, "alice-phone"), reject("misdirected", "transport.misdirected"),
                          ctx=default_context(addressed_as=[F.did("carol")], seen_ids=[inv["id"]])))
    expired_inv = invite("inv-exp", at=NOW - 100, ttl=30)
    out.append(env_vector("invite-expired", "Invite received after expires_at → session.expired.", ["§12.9"],
                          signed(expired_inv, "alice-phone"), reject("expired", "session.expired")))
    expired_prog = session_msg("progress", "prog-exp", inv["id"], BPH, APH, NOW - 100, status="ringing")
    out.append(env_vector("non-invite-expired", "Expired non-invite envelope: rejected without a reason token.", ["§12.9"],
                          signed(expired_prog, "bob-phone"), reject("expired")))
    # spec-gap 141 (a): expires_at is the first instant the message is no longer valid
    edge_inv = invite("inv-exp-edge", at=NOW - 30, ttl=30)
    out.append(env_vector("invite-at-expiry", "Invite received at exactly its expires_at: expired, session.expired (§12.9: valid "
                          "while now < expires_at, spec-gap 141).", ["§12.9"],
                          signed(edge_inv, "alice-phone"), reject("expired", "session.expired")))
    live_inv = invite("inv-live-edge", at=NOW - 29, ttl=30)
    out.append(env_vector("invite-one-second-before-expiry", "Invite received one second before its expires_at is accepted.",
                          ["§12.9"], signed(live_inv, "alice-phone"), accept(type="invite", signer=APH, identity=APH)))
    out.append(env_vector("duplicate-id", "id already seen within the replay window.", ["§12.9"],
                          good, reject("duplicate-id"), ctx=default_context(seen_ids=[inv["id"]])))
    backdated = {**inv, "id": uid("backdated", NOW - 3600)}
    out.append(env_vector("ulid-backdated", "ULID timestamp one hour before signed issued_at (glare-backdating guard).", ["§20.6", "§12.6"],
                          signed(backdated, "alice-phone"), reject("ulid-issued-at-mismatch")))
    tol = {**inv, "id": uid("tol", NOW - 300)}
    out.append(env_vector("ulid-within-tolerance", "ULID timestamp 300 s before issued_at is within tolerance (Impl, spec-gap 6).", ["§20.6"],
                          signed(tol, "alice-phone"), accept(type="invite", signer=APH, identity=APH)))

    # --- first contact (§19.4) sizes
    intro = {"dsip": F.VERSION, "type": "introduction", "id": uid("intro"), "from": F.did("carol-phone"), "to": F.BOB_WEB,
             "identity": {"display_name": "Carol Nguyen", "claims": []},
             "purpose": "We met at the mesh-networking meetup; following up about the antenna group buy.",
             "issued_at": NOW, "expires_at": NOW + 604800}
    out.append(env_vector("introduction-valid-7-day", "Introduction with the maximum 7-day validity.", ["§19.4"],
                          signed(intro, "carol-phone"), accept(type="introduction", signer=F.did("carol-phone"), identity=F.did("carol-phone"))))
    # --- held introductions (§19.4 validity vs §12.9 window; Impl: spec-gap 31)
    held_at = NOW - 172800  # held two days by the recipient's relay (§13.3)
    held = {**intro, "id": uid("intro-held", held_at), "issued_at": held_at, "expires_at": held_at + 604800}
    carol = F.did("carol-phone")
    out.append(env_vector("introduction-held-accepted",
                          "Introduction delivered two days after signing, inside its 7-day validity: the 300 s age bound "
                          "does not apply to introductions (Impl: spec-gap 31).", ["§19.4", "§12.9", "§13.3"],
                          signed(held, "carol-phone"), accept(type="introduction", signer=carol, identity=carol)))
    out.append(env_vector("introduction-held-replayed",
                          "A held introduction whose id was already seen is a duplicate: introduction ids are tracked "
                          "until expires_at, not for 300 s (Impl: spec-gap 31).", ["§19.4", "§12.9"],
                          signed(held, "carol-phone"), reject("duplicate-id"), ctx=default_context(seen_ids=[held["id"]])))
    stale_at = NOW - 604900
    stale = {**intro, "id": uid("intro-stale", stale_at), "issued_at": stale_at, "expires_at": stale_at + 604800}
    out.append(env_vector("introduction-held-expired",
                          "Held introduction delivered after its expires_at is rejected as expired.", ["§19.4", "§12.9"],
                          signed(stale, "carol-phone"), reject("expired")))
    edge_at = NOW - 604800
    edge_intro = {**intro, "id": uid("intro-edge", edge_at), "issued_at": edge_at, "expires_at": NOW}
    out.append(env_vector("introduction-held-at-expiry",
                          "Held introduction delivered at exactly its expires_at is expired (§12.9, spec-gap 141).",
                          ["§19.4", "§12.9"], signed(edge_intro, "carol-phone"), reject("expired")))
    fut_intro = {**intro, "id": uid("intro-future", NOW + 301), "issued_at": NOW + 301, "expires_at": NOW + 301 + 604800}
    out.append(env_vector("introduction-future-rejected",
                          "The future bound of the replay window still applies to introductions (Impl: spec-gap 31).",
                          ["§19.4", "§12.9"], signed(fut_intro, "carol-phone"), reject("replay-window")))
    over = {**intro, "id": uid("intro-over"), "expires_at": NOW + 604801}
    out.append(env_vector("introduction-validity-over-cap",
                          "Introduction validity one second over the 604,800 s cap is rejected: the cap bounds how long "
                          "its id stays replay-tracked (Impl: spec-gap 31).", ["§19.4", "§12.9"],
                          signed(over, "carol-phone"), reject("introduction-validity")))
    # --- held grants (§19.4; spec-gap 254): the same bounds as an introduction's
    def grant_env(name, desc, issued, expires, expect, refs=("§19.4", "§12.9"), **kw):
        g = {"dsip": F.VERSION, "type": "grant", "id": uid(name, issued), "session": uid("intro-of-" + name, issued),
             "from": F.did("carol-phone"), "to": F.did("bob-phone"), "scope": ["dsip.invite"],
             "valid_until": issued + 31536000, "issued_at": issued, "expires_at": expires}
        ctx = default_context(seen_ids=[g["id"]]) if kw.get("seen") else None
        out.append(env_vector(name, desc, list(refs), signed(g, "carol-phone"), expect, ctx=ctx))
    took = accept(type="grant", signer=carol, identity=carol)
    grant_env("grant-valid-7-day", "Grant with the maximum 7-day delivery validity (spec-gap 254).", NOW, NOW + 604800, took)
    grant_env("grant-held-accepted", "Grant delivered two days after signing, inside its 7-day delivery validity: the 300 s age "
              "bound does not apply to grants (spec-gap 254).", held_at, held_at + 604800, took, refs=("§19.4", "§12.9", "§13.3"))
    grant_env("grant-held-replayed", "A held grant whose id was already seen is a duplicate: grant ids are tracked until "
              "expires_at (spec-gap 254).", held_at, held_at + 604800, reject("duplicate-id"), seen=True)
    grant_env("grant-held-at-expiry", "Held grant delivered at exactly its expires_at is expired, though its valid_until is a "
              "year off: valid_until bounds the permission, not the delivery (spec-gaps 141, 254).", edge_at, NOW, reject("expired"))
    grant_env("grant-short-lived-expired", "A grant signed for 30 s is expired at 30 s: the cap is no floor (spec-gap 254).",
              NOW - 30, NOW, reject("expired"))
    grant_env("grant-future-rejected", "The future bound of the replay window still applies to grants (spec-gap 254).",
              NOW + 301, NOW + 301 + 604800, reject("replay-window"))
    grant_env("grant-validity-over-cap", "Grant delivery validity one second over the 604,800 s cap is rejected (spec-gap 254).",
              NOW, NOW + 604801, reject("grant-validity"))
    big = {**intro, "identity": {"display_name": "Carol", "claims": [{"blob": "x" * 32000}]}}
    out.append(env_vector("introduction-too-large", "Encoded introduction envelope exceeds the 32,768-byte core constant.", ["§19.4"],
                          signed(big, "carol-phone"), reject("introduction-too-large")))
    # profile-card/1.0 (spec-gap 186): a sealed introduction listing the extension, up to 45,056 bytes
    carded = lambda n: {**{k: v for k, v in intro.items() if k != "purpose"}, "id": uid(f"intro-card-{n}"),
                        "dsip": {**F.VERSION, "extensions": ["profile-card/1.0"]},
                        "sealed": {"alg": "hpke-base-xwing-sha256-aes256gcm", "enc": "N" * 1494,
                                   "ct": "c" * n}}
    out.append(env_vector("introduction-card-over-core-cap-accepted",
                          "A sealed introduction that lists profile-card/1.0 is accepted over 32,768 bytes: about 42,000 here.", ["§19.4"],
                          signed(carded(22000), "carol-phone"), accept(type="introduction", signer=F.did("carol-phone"), identity=F.did("carol-phone"))))
    out.append(env_vector("introduction-card-too-large", "Over 45,056 bytes it is refused, extension or not.", ["§19.4"],
                          signed(carded(30000), "carol-phone"), reject("introduction-too-large")))
    out.append(env_vector("introduction-sealed-unlisted-too-large", "The same sealed body without the extension is held to 32,768.", ["§19.4"],
                          signed({**carded(22000), "id": uid("intro-card-unlisted"), "dsip": F.VERSION}, "carol-phone"),
                          reject("introduction-too-large")))
    out += delegation_edge_vectors(inv)
    from .presence_vectors import envelope_vectors
    from . import presence_sealed
    out.extend(envelope_vectors())
    out.extend(presence_sealed.envelope_vectors())
    return out


def delegation_edge_vectors(inv: dict) -> list[dict]:
    """What stage 7 does with a malformed delegation, with several for one pair, and with the key records a
    credential carries in its own header (§7.4, §7.2; spec-gap 207)."""
    out = []
    R = ["§7.4"]
    a = F.KEYS["alice"]
    inv_identity = {**inv, "from": ALICE}
    env = signed(inv_identity, "alice-phone")
    ok = accept(type="invite", signer=APH, identity=ALICE)
    APH_REC, A_REC = F.key_records("alice-phone")[0], F.key_records("alice")[0]

    def custom(change, **kw):
        p = F.delegation_payload(ALICE, APH, kw.pop("issued_at", NOW - 86400), kw.pop("expires_at", NOW + 86400 * 29), **kw)
        return E.sign(change(p), a, a.kid)

    def held(vid, desc, delegations, expect, **ctx):
        out.append(env_vector(vid, desc, R, env, expect, ctx=default_context(delegations=delegations, **ctx)))

    # --- a malformed member fails the check that reads it
    held("delegation-capabilities-not-a-list", "`capabilities` is the string \"dsip.signaling\", not a list holding it: the "
         "delegation does not grant the capability.", [custom(lambda p: {**p, "capabilities": "dsip.signaling"})],
         reject("delegation-capability"))
    held("delegation-issued-at-not-an-integer", "`issued_at` is a string: the delegation is not valid at any `now`.",
         [custom(lambda p: {**p, "issued_at": str(NOW - 86400)})], reject("delegation-expired"))
    held("delegation-without-expires-at", "No `expires_at`: likewise.",
         [custom(lambda p: {k: v for k, v in p.items() if k != "expires_at"})], reject("delegation-expired"))

    held("delegation-with-float-names-nothing", "The delegation's payload holds a float beside `subject` and `device`: "
         "§10.3 refuses the payload, so it names no pair and links nothing. It is not `delegation-invalid`.",
         [custom(lambda p: {**p, "weight": 1.5})], reject("signer-mismatch"))

    held("delegation-with-integer-out-of-range-names-nothing", "The delegation's `issued_at` is 2^63−2: §10.3 refuses the "
         "payload (spec-gap 247), so it names no pair and links nothing, as with a float.",
         [custom(lambda p: {**p, "issued_at": 2 ** 63 - 2})], reject("signer-mismatch"))

    held("delegation-with-repeated-member-names-nothing", "The delegation's payload names `expires_at` twice: §10.3 refuses "
         "the payload (spec-gap 255), so it names no pair and links nothing, as with a float.",
         [E.sign_bytes(E.encode_payload(F.delegation_payload(ALICE, APH, NOW - 86400, NOW + 86400 * 29)).replace(
             b"{", b'{"expires_at":%d,' % (NOW - 1), 1), a, a.kid)], reject("signer-mismatch"))

    # --- the order of the checks on one delegation: invalid, capability, expired, revoked
    nocap_expired = F.make_delegation(a, ALICE, APH, capabilities=("dsip.media.interactive",), issued_at=NOW - 200000,
                                      expires_at=NOW - 100)
    held("delegation-capability-before-expired", "A delegation that lacks dsip.signaling and has expired: the capability "
         "is checked first.", [nocap_expired], reject("delegation-capability"))

    def revocation(revoked_at=NOW - 60, header_extra=None):
        p = {"dsip": F.VERSION, "type": "delegation-revocation", "id": uid("rev-alice", revoked_at), "from": ALICE,
             "subject": ALICE, "device": APH, "revoked_at": revoked_at, "reason": "lost", "issued_at": revoked_at,
             "expires_at": revoked_at + 300}
        return E.sign(p, a, a.kid, header_extra)
    expired = F.make_delegation(a, ALICE, APH, issued_at=NOW - 200000, expires_at=NOW - 100)
    live = F.make_delegation(a, ALICE, APH)
    nocap = F.make_delegation(a, ALICE, APH, capabilities=("dsip.media.interactive",))
    forged = F.make_delegation(F.KEYS["mallory"], ALICE, APH)
    held("delegation-expired-before-revoked", "An expired delegation that a revocation also covers: its time is checked "
         "first.", [expired], reject("delegation-expired"), revocations=[revocation()])

    # --- several delegations name the pair: one that binds wins; else the one that got furthest is reported
    in_header = lambda *d: signed(inv_identity, "alice-phone", header_extra={"delegations": list(d)})
    out.append(env_vector("delegations-forged-held-expired-presented", "The verifier holds a forged delegation for the pair "
                          "and the envelope presents an expired one: the expired one got further through the checks and "
                          "is the one reported.", R, in_header(expired), reject("delegation-expired"),
                          ctx=default_context(delegations=[forged])))
    out.append(env_vector("delegations-forged-presented-expired-held", "The other way round, the same verdict: a forged "
                          "delegation in the header cannot change what is reported.", R, in_header(forged),
                          reject("delegation-expired"), ctx=default_context(delegations=[expired])))
    out.append(env_vector("delegations-one-binds-among-failures", "An expired delegation held, a forged one and a live one "
                          "presented: one that binds is enough, wherever it sits.", R, in_header(forged, live), ok,
                          ctx=default_context(delegations=[expired])))
    held("delegations-expired-reported-over-capability", "One lacks the capability and one has expired, in that order: "
         "`delegation-expired` is the later check.", [nocap, expired], reject("delegation-expired"))
    newer_expired = F.make_delegation(a, ALICE, APH, issued_at=NOW - 30, expires_at=NOW - 10)
    held("delegations-revoked-reported-over-expired", "One was issued after the revocation and has expired, one is live and "
         "revoked, in that order: `delegation-revoked` is the last check.", [newer_expired, live],
         reject("delegation-revoked"), revocations=[revocation()])

    # --- the lifetime (2.0, spec-gap 231): 2,592,000 s at most, whatever the clock says
    CAP = 2_592_000
    at_cap = F.make_delegation(a, ALICE, APH, issued_at=NOW - 86400, expires_at=NOW - 86400 + CAP)
    over = F.make_delegation(a, ALICE, APH, issued_at=NOW - 86400, expires_at=NOW - 86400 + CAP + 1)
    held("delegation-lifetime-at-the-cap", "A delegation that lasts exactly 2,592,000 s binds.", [at_cap], ok)
    held("delegation-lifetime-over-the-cap-held", "One second more and it is no delegation, though the clock is inside "
         "its times.", [over], reject("delegation-invalid"))
    out.append(env_vector("delegation-lifetime-over-the-cap-presented", "The same delegation presented in the header.", R,
                          in_header(over), reject("delegation-invalid"), ctx=default_context(delegations=[])))
    year = F.make_delegation(a, ALICE, APH, issued_at=NOW - 86400, expires_at=NOW + 31_536_000)
    held("delegation-lifetime-a-year", "A delegation issued for a year.", [year], reject("delegation-invalid"))
    over_nocap = F.make_delegation(a, ALICE, APH, capabilities=("dsip.media.interactive",), issued_at=NOW - 86400,
                                   expires_at=NOW - 86400 + CAP + 1)
    held("delegation-lifetime-before-capability", "Too long and without dsip.signaling: the lifetime is judged first.",
         [over_nocap], reject("delegation-invalid"))
    over_expired = F.make_delegation(a, ALICE, APH, issued_at=NOW - CAP - 100, expires_at=NOW - 10)
    held("delegation-lifetime-before-expired", "Too long and already expired: it never was a delegation.", [over_expired],
         reject("delegation-invalid"))
    over_future = F.make_delegation(a, ALICE, APH, issued_at=NOW + 60, expires_at=NOW + 60 + CAP + 1)
    held("delegation-lifetime-no-clock", "Too long and not yet valid: the rule reads no clock.", [over_future],
         reject("delegation-invalid"))
    held("delegation-lifetime-one-that-binds-wins", "One too long and one within the bound, for the same pair: one that "
         "binds is enough.", [over, at_cap], ok)
    held("delegation-lifetime-expires-before-issued", "`expires_at` before `issued_at` is not this rule's: such a "
         "delegation is never live.", [custom(lambda p: {**p, "expires_at": p["issued_at"] - 1})], reject("delegation-expired"))
    held("delegation-lifetime-times-not-integers", "Nor are times that are not integers.",
         [custom(lambda p: {**p, "expires_at": str(NOW + 31_536_000)})], reject("delegation-expired"))

    # --- a credential's own `dsip_keys` serve that credential and nothing else
    K = ["§7.2", "§7.4"]
    with_keys = lambda *recs: F.make_delegation(a, ALICE, APH, header_extra={"dsip_keys": list(recs)})
    none = dict(delegations=[], key_records=[])
    out.append(env_vector("delegation-own-key-records-verify-it", "The envelope presents its signer's record; the delegation "
                          "it presents carries its subject's record in its own header, and verifies by it.", K,
                          signed(inv_identity, "alice-phone", header_extra={"delegations": [with_keys(A_REC)], "dsip_keys": [APH_REC]}),
                          ok, ctx=default_context(**none)))
    out.append(env_vector("delegation-own-key-records-serve-it-alone", "The delegation's header carries both records and "
                          "the envelope's carries none: a credential's `dsip_keys` never resolve the kid of the envelope "
                          "that presents it.", K,
                          signed(inv_identity, "alice-phone", header_extra={"delegations": [with_keys(A_REC, APH_REC)]}),
                          reject("kid-unresolvable"), ctx=default_context(**none)))
    out.append(env_vector("revocation-own-key-records-verify-it", "A held revocation that carries its subject's record in "
                          "its own header verifies by it and revokes.", K,
                          signed(inv_identity, "alice-phone", header_extra={"delegations": [with_keys(A_REC)], "dsip_keys": [APH_REC]}),
                          reject("delegation-revoked"),
                          ctx=default_context(**none, revocations=[revocation(header_extra={"dsip_keys": [A_REC]})])))
    out.append(env_vector("revocation-unresolvable-ignored", "The same revocation without the record: the delegation's own "
                          "record does not serve it, its signature cannot be checked, and a revocation that does not "
                          "verify is ignored.", K,
                          signed(inv_identity, "alice-phone", header_extra={"delegations": [with_keys(A_REC)], "dsip_keys": [APH_REC]}),
                          ok, ctx=default_context(**none, revocations=[revocation()])))

    # --- envelope members and document keys
    good = signed(inv, "alice-phone")
    for m in ("protected", "payload", "signature"):
        out.append(env_vector(f"envelope-empty-{m}", f"`{m}` is the empty string: not a base64url string of the envelope "
                              "schema, which wants at least one character.", ["§10.2"], {**good, m: ""},
                              reject("envelope-shape")))
    short = F.did_documents()
    vm = short[F.BOB_WEB]["verificationMethod"][0]
    vm["publicKeyJwk"] = {**vm["publicKeyJwk"], "pub": b64url_encode(b64url_decode(vm["publicKeyJwk"]["pub"])[:-1])}
    prog = session_msg("progress", "prog-short", inv["id"], F.BOB_WEB, APH, NOW + 1, status="ringing")
    out.append(env_vector("document-key-wrong-length", "A document's `pub` that is the base64url of 1,983 bytes: not an "
                          "ML-DSA-65-Ed25519 key, so the method is not one DSIP reads. It is not a signature failure.",
                          ["§7.2", "§10.2"], signed(prog, "bob", kid=F.web_kid(F.BOB_WEB)), reject("kid-unresolvable"),
                          ctx=default_context(did_documents=short)))
    return out


def _custom_header(payload, signer_name, header):
    k = F.KEYS[signer_name]
    prot = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    pay = b64url_encode(E.encode_payload(payload))
    sig = k.sign(f"{prot}.{pay}".encode())
    return {"protected": prot, "payload": pay, "signature": b64url_encode(sig)}


def _raw_signed(text: str, signer_name: str):
    k = F.KEYS[signer_name]
    extra = None if signer_name in F.STANDARD_RECORD_NAMES else {"dsip_keys": [k.record_b64]}
    return E.sign_bytes(text.encode("utf-8"), k, k.kid, extra)


def key_record_vectors(inv: dict) -> list[dict]:
    """Key records and `dsip_keys` (§7.2; 2.0, spec-gap 197): a did:dsip resolves by a record that hashes to it."""
    out = []
    R = ["§7.2", "§10.2"]
    none = default_context(key_records=[])
    APH_REC, A_REC = F.key_records("alice-phone")[0], F.key_records("alice")[0]
    ok = accept(type="invite", signer=APH, identity=APH)
    out.append(env_vector("key-record-presented", "The receiver holds no key record; the envelope presents its signer's in "
                          "`dsip_keys`.", R, signed(inv, "alice-phone", header_extra={"dsip_keys": [APH_REC]}), ok, ctx=none))
    out.append(env_vector("key-record-not-held", "The receiver holds no key record and the envelope presents none: the kid "
                          "is unresolvable.", R, signed(inv, "alice-phone"), reject("kid-unresolvable"), ctx=none))
    out.append(env_vector("key-record-of-another-did", "`dsip_keys` holds a record that hashes to another DID: it serves "
                          "nothing here.", R, signed(inv, "alice-phone", header_extra={"dsip_keys": [A_REC]}),
                          reject("kid-unresolvable"), ctx=none))
    out.append(env_vector("key-record-extra-ignored", "Records no verification needs are ignored, in any order.", R,
                          signed(inv, "alice-phone", header_extra={"dsip_keys": [A_REC, APH_REC] + F.key_records("mallory")}), ok,
                          ctx=none))
    raw = b64url_decode(APH_REC)
    out.append(env_vector("key-record-altered", "One octet of the presented record changed: it no longer hashes to the DID.", R,
                          signed(inv, "alice-phone", header_extra={"dsip_keys": [b64url_encode(raw[:-1] + bytes([raw[-1] ^ 1]))]}),
                          reject("kid-unresolvable"), ctx=none))
    out.append(env_vector("key-record-not-base64url", "A `dsip_keys` entry that is not a key record at all is ignored like any "
                          "record that serves nothing.", R,
                          signed(inv, "alice-phone", header_extra={"dsip_keys": ["not a record", APH_REC]}), ok, ctx=none))
    out.append(env_vector("key-records-four", "Four entries is the most a header may carry.", R,
                          signed(inv, "alice-phone", header_extra={"dsip_keys": [APH_REC] + F.key_records("alice", "bob", "carol")}),
                          ok, ctx=none))
    out.append(env_vector("key-records-five", "Five entries is a schema failure of the protected header, whatever they are.", R,
                          signed(inv, "alice-phone", header_extra={"dsip_keys": [APH_REC] + F.key_records("alice", "bob", "carol", "dave")}),
                          reject("header-invalid")))
    out.append(env_vector("key-records-not-an-array", "`dsip_keys` that is not an array of strings.", R,
                          signed(inv, "alice-phone", header_extra={"dsip_keys": APH_REC}), reject("header-invalid")))
    out.append(env_vector("key-records-null", "`dsip_keys: null` is not an array of strings: a schema failure, not an absent "
                          "member.", R, signed(inv, "alice-phone", header_extra={"dsip_keys": None}), reject("header-invalid")))
    out.append(env_vector("did-case-folded-in-resolution-only", "`from` in upper case under a lower-case kid: the two spellings "
                          "are compared as strings outside resolution, so nothing links the signer to `from` (spec-gap 207).",
                          R, signed({**inv, "from": UP(APH)}, "alice-phone"), reject("signer-mismatch")))
    stray = F.did_documents()
    vm = stray[F.BOB_WEB]["verificationMethod"][0]
    pub = vm["publicKeyJwk"]["pub"]
    vm["publicKeyJwk"] = {**vm["publicKeyJwk"], "pub": pub[:-1] + {"A": "B", "Q": "R", "g": "h", "w": "x"}[pub[-1]]}
    prog = session_msg("progress", "prog-stray", inv["id"], F.BOB_WEB, APH, NOW + 1, status="ringing")
    out.append(env_vector("document-key-stray-bits", "A document's `pub` whose last character holds bits no byte uses decodes "
                          "to the same key and is not the unpadded base64url of it: not a method DSIP reads.", R,
                          signed(prog, "bob", kid=F.web_kid(F.BOB_WEB)), reject("kid-unresolvable"),
                          ctx=default_context(did_documents=stray)))
    out.append(env_vector("delegation-in-header-for-another-device", "The only delegation presented names alice-laptop, and "
                          "alice-phone signs: a delegation that does not name the pair links nothing, valid or not.", R + ["§7.4"],
                          signed({**inv, "from": ALICE}, "alice-phone", header_extra={"delegations": [F.standard_delegations()[1]]}),
                          reject("signer-mismatch"), ctx=default_context(delegations=[])))
    out.append(env_vector("did-case-insensitive", "A did:dsip has one spelling (spec-gap 246; the name is from when this "
                          "was accepted): the kid and `from` in upper case, consistent with each other, are refused at the kid.",
                          R, signed({**inv, "from": UP(APH)}, "alice-phone", kid=UP(APH) + "#sig"), reject("kid-invalid")))
    body = APH[len("did:dsip:"):]
    for vid, desc, did in [
        ("kid-upper-case", "The kid alone in upper case.", UP(APH)),
        ("kid-one-letter-upper-case", "One letter of the kid in upper case.",
         "did:dsip:" + next(body[:i] + ch.upper() + body[i + 1:] for i, ch in enumerate(body) if ch.isalpha())),
        ("kid-51-characters", "51 characters.", "did:dsip:" + body[:-1]),
        ("kid-53-characters", "53 characters.", "did:dsip:" + body + "a"),
        ("kid-digit-outside-the-alphabet", "`0`, `1`, `8` and `9` are not in the alphabet.", "did:dsip:" + "0189" + body[4:]),
        ("kid-padded", "Padding is not part of a DID.", "did:dsip:" + body + "===="),
        ("kid-empty-extension", "An extension is not empty.", "did:dsip:" + body + ":"),
    ]:
        out.append(env_vector("did-spelling-" + vid, desc + " A did:dsip has one spelling (§7.2, spec-gap 246).", R,
                              signed(inv, "alice-phone", kid=did + "#sig"), reject("kid-invalid")))
    out.append(env_vector("did-spelling-kid-extended", "A kid whose DID is a did:dsip with a colon-separated extension is "
                          "well spelled; no record hashes to that string, so it resolves to nothing.", R,
                          signed(inv, "alice-phone", kid=APH + ":radio#sig"), reject("kid-unresolvable")))
    inv_identity = {**inv, "from": ALICE}
    dlg = F.standard_delegations()[0]
    # --- §7.4 (spec-gap 232): revocations presented in the protected header
    def arev(device=APH, revoked_at=NOW - 60, signer="alice", label="arev"):
        p = {"dsip": F.VERSION, "type": "delegation-revocation", "id": uid(label, revoked_at), "from": ALICE, "subject": ALICE,
             "device": device, "revoked_at": revoked_at, "reason": "lost", "issued_at": revoked_at, "expires_at": revoked_at + 300}
        return signed(p, signer)
    RV = ["§7.4", "§7.2"]
    with_revs = lambda *revs, **more: signed(inv_identity, "alice-phone", header_extra={"revocations": list(revs), **more})
    as_alice = accept(type="invite", signer=APH, identity=ALICE)
    out.append(env_vector("revocations-header-covers-the-signer", "The header presents a revocation by the subject that covers "
                          "the signing device's delegation, which the receiver holds: the device does not bind to the identity.",
                          RV, with_revs(arev()), reject("delegation-revoked")))
    out.append(env_vector("revocations-header-other-device", "A presented revocation of a sibling changes nothing for the "
                          "signer.", RV, with_revs(arev(device=F.did("alice-laptop"))), as_alice))
    out.append(env_vector("revocations-header-before-the-delegation", "A revocation whose revoked_at is before the delegation "
                          "was issued does not cover it.", RV, with_revs(arev(revoked_at=NOW - 86401)), as_alice))
    out.append(env_vector("revocations-header-not-by-the-subject", "A record naming the subject and signed by another "
                          "identity's key is ignored: it is not a failure, and it revokes nothing.", RV,
                          with_revs(arev(signer="mallory"), dsip_keys=F.key_records("mallory")), as_alice))
    out.append(env_vector("revocations-header-by-a-device", "Nor does one a device of the subject signed.", RV,
                          with_revs(arev(signer="alice-laptop")), as_alice))
    out.append(env_vector("revocations-header-four", "Four entries is the most a header may carry; the last one covers the "
                          "signer.", RV, with_revs(*[arev(device=F.did("alice-laptop"), label=f"r{i}") for i in range(3)], arev()),
                          reject("delegation-revoked")))
    out.append(env_vector("revocations-header-five", "Five entries is a failure of the protected header, whatever they are.", RV,
                          with_revs(*[arev(device=F.did("alice-laptop"), label=f"r{i}") for i in range(5)]), reject("header-invalid")))
    out.append(env_vector("revocations-header-not-an-array", "`revocations` that is not an array.", RV,
                          signed(inv_identity, "alice-phone", header_extra={"revocations": arev()}), reject("header-invalid")))
    out.append(env_vector("revocations-header-null-entry", "An entry that is `null` is no object.", RV,
                          with_revs(None), reject("header-invalid")))
    out.append(env_vector("revocations-header-empty-object-entry", "An object that is no envelope is ignored, not a failure.", RV,
                          with_revs({}), as_alice))
    r0 = arev()
    out.append(env_vector("revocations-header-compact-entry", "An entry is an envelope object: a compact string is a failure of "
                          "the header.", RV, with_revs(f"{r0['protected']}.{r0['payload']}.{r0['signature']}"), reject("header-invalid")))
    out.append(env_vector("revocations-header-with-presented-records", "A receiver that holds nothing verifies the revocation "
                          "with the key records the envelope presents, like the delegation beside it.", RV,
                          with_revs(arev(), delegations=[dlg], dsip_keys=[APH_REC, A_REC]), reject("delegation-revoked"),
                          ctx=default_context(delegations=[], key_records=[])))
    out.append(env_vector("revocations-header-subject-record-missing", "Without the subject's record the revocation cannot be "
                          "verified and is ignored; the delegation cannot be verified either.", RV,
                          with_revs(arev(), delegations=[dlg], dsip_keys=[APH_REC]), reject("delegation-invalid"),
                          ctx=default_context(delegations=[], key_records=[])))
    out.append(env_vector("key-records-serve-the-delegation", "A device presents its delegation, its own record and its "
                          "subject's: the subject's record verifies the delegation.", R + ["§7.4"],
                          signed(inv_identity, "alice-phone", header_extra={"delegations": [dlg], "dsip_keys": [APH_REC, A_REC]}),
                          accept(type="invite", signer=APH, identity=ALICE), ctx=default_context(delegations=[], key_records=[])))
    out.append(env_vector("delegation-subject-record-missing", "The same without the subject's record: the delegation's "
                          "signature cannot be checked.", R + ["§7.4"],
                          signed(inv_identity, "alice-phone", header_extra={"delegations": [dlg], "dsip_keys": [APH_REC]}),
                          reject("delegation-invalid"), ctx=default_context(delegations=[], key_records=[])))
    return out


DID_KEY = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"


def UP(did: str) -> str:
    return "did:dsip:" + did[len("did:dsip:"):].upper()
