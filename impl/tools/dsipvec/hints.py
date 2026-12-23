"""Reachability hints and their credential bundles (DHT Hints Profile §2, §2.1, §4; 2.0, spec-gap 205) — reference
for the `dht/` vectors and for the hints a `hint-schedule` carries (Wake Profile W§4.5).

A 2.0 hint presents nothing in its protected header. What verifies it is the credential bundle its payload names by
SHA-256: the subject's and the signing device's key records, the device's delegation, and the subject's key
agreement delegation. A bundle is bytes; here it is the JSON string a vector carries, whose UTF-8 is those bytes.

Spec: DHT Hints Profile §2.1 (the bundle and its check), §3 (where a record is put), §4 steps 1–2. Contract: impl/vectors/README.md, kind `dht`.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from . import envelope as E
from . import pq
from .crypto import b64url_decode, b64url_encode
from .verdict import Verdict
from .wire import parse_payload

BUNDLE_MAX_BYTES = 32768   # §2.1
HINT_MAX_BYTES = 8192      # §2: the encoded envelope


def bundle_name(bundle: str) -> str:
    """What a hint's `credentials` holds: the unpadded base64url of SHA-256 of the bundle's bytes."""
    return b64url_encode(hashlib.sha256(bundle.encode("utf-8")).digest())


def overlay_key(content: str) -> str:
    """The overlay key of a subject DID (§3, normalized) or of a bundle's bytes: the `sha2-256` multihash, in hex."""
    return "1220" + hashlib.sha256(content.encode("utf-8")).hexdigest()


def subject_key(did: str) -> str:
    """§3: `did:` and the method lower-cased, the method-specific id untouched."""
    scheme, method, rest = did.split(":", 2)
    return overlay_key(f"{scheme.lower()}:{method.lower()}:{rest}")


def puts(i: dict) -> dict:
    """Hints Profile §3 "Where a record is put" (2.0, spec-gap 252): what putting a hint on the overlay puts, in order:
    `key` is the key a record is stored under, `near` the key whose closest nodes store it."""
    of_subject = subject_key(i["hint"]["subject"])
    name = i["hint"].get("credentials")
    if name is None:
        return {"verdict": "accept", "puts": [{"record": "hint", "key": of_subject, "near": of_subject}]}
    of_bundle = "1220" + b64url_decode(name).hex()  # the bundle's name is the digest its key holds
    return {"verdict": "accept", "puts": [{"record": "bundle", "key": of_bundle, "near": of_bundle},
                                          {"record": "hint", "key": of_subject, "near": of_subject},
                                          {"record": "hint", "key": of_subject, "near": of_bundle}]}


def _payload_of(envelope: Any) -> dict | None:
    """The decoded payload of an envelope object, unverified, or None. Used only to find what verifies it."""
    try:
        v, p = parse_payload(b64url_decode(envelope["payload"]), core_shape=False)
        return p if v.ok else None
    except Exception:
        return None


def check_bundle(bundle: Any, subject: str, ctx: E.Context) -> tuple[Verdict, dict | None]:
    """§2.1 "Checking a bundle", in its order, refusing the whole bundle on the first failure:

    `credentials-invalid`: not a string of at most 32,768 bytes that parses as a §10.3 JSON object matching the
    `credential-bundle` schema, or its `subject` is not the hint's, or a key record in `keys` is neither the
    subject's nor that of the `delegation`'s `device`; `delegation-invalid`: `delegation` is not a DeviceDelegation
    for the bundle's subject signed by a key of that subject, or it breaks §7.4's `mls_key` rule; `key-agreement-invalid`: `key_agreement` does not
    verify as a key agreement delegation of the subject. Expiry is not checked here for either credential: a
    delegation's time is judged when a hint is verified with it."""
    from .schema import schema_errors
    from . import key_agreement as KA
    bad = Verdict.reject("credentials-invalid")
    if not isinstance(bundle, str) or len(bundle.encode("utf-8")) > BUNDLE_MAX_BYTES:
        return bad, None
    v, b = parse_payload(bundle.encode("utf-8"), core_shape=False)
    if not v.ok or schema_errors("credential-bundle", b) or b["subject"] != subject:
        return bad, None
    deleg = b.get("delegation")
    dp = _payload_of(deleg) if deleg is not None else None
    device = dp.get("device") if isinstance(dp, dict) else None
    for r in b["keys"]:
        try:
            raw = b64url_decode(r)
        except ValueError:
            return bad, None
        if pq.record_keys(subject, raw) is None and not (isinstance(device, str) and pq.record_keys(device, raw)):
            return bad, None
    with_keys = E.Context(now=ctx.now, did_documents=ctx.did_documents, revocations=ctx.revocations,
                          key_records=list(ctx.key_records) + list(b["keys"]))
    if deleg is not None:
        dv, ver = E.verify_raw(deleg, with_keys, core_shape=False)
        p = ver.payload if dv.ok else {}
        if not (dv.ok and p.get("type") == "DeviceDelegation" and p.get("subject") == subject
                and isinstance(p.get("device"), str) and ver.signer_did == subject and E.mls_key_rule_holds(p)
                and E.lifetime_rule_holds(p)):
            return Verdict.reject("delegation-invalid"), None
    if "key_agreement" in b:
        ka = b["key_agreement"]
        kp = _payload_of(ka)
        # the credential's own checks with the clock where its times cannot fail: expiry is not a bundle check
        at = kp["issued_at"] if isinstance(kp, dict) and isinstance(kp.get("issued_at"), int) else ctx.now
        vctx = {"did_documents": with_keys.did_documents, "key_records": with_keys.key_records}
        if KA.verify(ka, at, subject, vctx)[0] is None:
            return Verdict.reject("key-agreement-invalid"), None
    return Verdict.accept(), b


def verify_hint(envelope: Any, ctx: E.Context, bundles: list) -> tuple[Verdict, Any]:
    """§4 steps 1–2 as one pipeline; the first failure is the verdict.

    Envelope stages 2–3 (shape, header, `alg`, `kid`); `hint-header` when the protected header carries `delegations`
    or `dsip_keys`; stage 6 (the payload parses), moved before the signature because the payload names what the
    signature is checked with; `hint-too-large`; then, when the payload has `credentials`: `credentials-missing`
    unless it names a held bundle, and that bundle's check. Then the envelope pipeline from stage 4, with the
    bundle's key records and delegation presented and the delegation's time judged at the hint's `issued_at`."""
    v, _ = E.verify_shape_and_header(envelope)
    if not v.ok:
        return v, None
    header = json.loads(b64url_decode(envelope["protected"]).decode("utf-8"))
    if "delegations" in header or "dsip_keys" in header or "revocations" in header:
        return Verdict.reject("hint-header"), None
    v, p = parse_payload(b64url_decode(envelope["payload"]))
    if not v.ok:
        return v, None
    if len(E.frame(envelope).encode("utf-8")) > HINT_MAX_BYTES:
        return Verdict.reject("hint-too-large"), None
    records, delegations = [], []
    if "credentials" in p:
        held = next((b for b in bundles if isinstance(b, str) and bundle_name(b) == p["credentials"]), None)
        if held is None:
            return Verdict.reject("credentials-missing"), None
        v, b = check_bundle(held, p.get("subject"), ctx)
        if not v.ok:
            return v, None
        records = list(b["keys"])
        delegations = [b["delegation"]] if "delegation" in b else []
    at = p["issued_at"]
    # §4 step 2 (spec-gap 232): the revocations of every held bundle of this subject that passes its check, with the
    # records the hint itself is verified with
    revocations = []
    for other in bundles:
        v, ob = check_bundle(other, p.get("subject"), ctx)
        if v.ok and ob.get("revocations"):
            revocations += ob["revocations"]
    return E.verify(envelope, ctx, extra_records=records, extra_delegations=delegations, binding_now=at,
                    extra_revocations=revocations)


T_BUNDLE_S = 300          # §4 (spec-gap 244): how long a bundle no held hint names is kept
UNNAMED_BUNDLES_MAX = 4   # §4: per subject


def bundle_store(i: dict, ctx: dict) -> dict:
    """§4 "Which bundles a node keeps" (spec-gap 244), as a trace. A bundle a held, unexpired hint names is kept
    whatever else arrives; one no held hint names is provisional: kept T-Bundle from when it was put or last stopped
    being named, at most 4 a subject, the one longest un-named (then the one put first) making room for a new one."""
    now = ctx["now"]
    bundles: dict[tuple, int] = {}   # (subject, name) → since when it is un-named
    order: dict[tuple, int] = {}     # (subject, name) → the order it was put in
    puts = [0]
    hints: dict[str, dict] = {}      # subject → {"credentials", "expires_at"}: the one record a node holds (§8.3)
    steps = []

    def named(subject: str, name: str) -> bool:
        h = hints.get(subject)
        return h is not None and h["credentials"] == name

    def make_room(subject: str) -> None:
        loose = sorted((since, order[(s, name)], name) for (s, name), since in bundles.items()
                       if s == subject and not named(s, name))
        while len(loose) > UNNAMED_BUNDLES_MAX:
            del bundles[(subject, loose.pop(0)[2])]

    def settle() -> None:
        for subject in sorted(hints):
            if hints[subject]["expires_at"] <= now:  # §12.9: expires_at is the first instant it is invalid
                key = (subject, hints.pop(subject)["credentials"])
                if key in bundles:
                    bundles[key] = hints_end[subject]  # un-named from the hint's expiry
                    make_room(subject)
        for key in [k for k, since in bundles.items() if not named(*k) and since + T_BUNDLE_S <= now]:
            del bundles[key]

    hints_end: dict[str, int] = {}
    for st in i["steps"]:
        out = {}
        if "advance" in st:
            now += st["advance"]
        elif "put_bundle" in st:
            settle()
            b = st["put_bundle"]
            key = (b["subject"], b["name"])
            if key not in bundles:
                bundles[key] = now
                puts[0] += 1
                order[key] = puts[0]  # a bundle dropped and put again is put anew
                make_room(b["subject"])
        elif "put_hint" in st:
            settle()
            h = st["put_hint"]
            ok = (h["subject"], h["credentials"]) in bundles and h["expires_at"] > now
            out["stored"] = ok
            if ok:
                old = hints.get(h["subject"])
                hints[h["subject"]] = {"credentials": h["credentials"], "expires_at": h["expires_at"]}
                hints_end[h["subject"]] = h["expires_at"]
                if old is not None and old["credentials"] != h["credentials"]:
                    bundles[(h["subject"], old["credentials"])] = now  # it stopped being named now
                    make_room(h["subject"])
        else:
            raise ValueError(st)
        settle()
        held: dict[str, list] = {}
        for subject, name in sorted(bundles):
            held.setdefault(subject, []).append(name)
        steps.append({**out, "held": held})
    return {"verdict": "accept", "steps": steps}
