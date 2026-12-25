"""Key agreement delegation (core §7.3; spec-gaps 179, 199) — reference for the `key-agreement/` vectors, and the
check a credential bundle's `key_agreement` member gets (DHT Hints Profile §2.1).

Spec: §7.3 (the credential, its verification, which is current, the key agreement key of a DID), §7.2 (a document's
X-Wing JWK, a `did:dsip` record's `#ka`), §10.4 rule 3 and M§6.9 (the recipient key). Contract:
impl/vectors/README.md, kind `key-agreement`.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from . import envelope as E
from . import pq
from .crypto import b64url_decode, b64url_encode

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA = REPO_ROOT / "v2.0" / "dsip-schemas-v2.0" / "dsip-schemas" / "schemas" / "key-agreement-delegation.schema.json"

LIFETIME_CAP_S = 31_536_000   # §7.3: expires_at <= issued_at + one year
FUTURE_S = 300                # §7.3: issued_at at most the replay window ahead (§12.9)


@lru_cache(maxsize=None)
def _validator():
    from .schema import Validator
    return Validator(json.loads(SCHEMA.read_text()))


def verify(cred, now: int, subject: str | None = None, ctx: dict | None = None, expiry: bool = True) -> tuple[dict | None, str | None]:
    """§7.3: the delegation's payload, or the code of the first check it fails.

    In order: `credential-invalid` (stages 2–6 of the pipeline, as a delegation is verified: shape, header, kid
    resolution, signature, payload parse; no core-field check, no replay window), `schema-invalid` (the schema, whose
    pattern admits exactly the unpadded base64url of 1,216 bytes as `key`),
    `not-subject-signed` (the signing kid's DID is not `subject`: a device's signature does not count),
    `subject-mismatch` (another subject than the one asked for), `validity-invalid` (not issued_at < expires_at <=
    issued_at + cap), `not-yet-valid` (issued_at > now + 300), `expired` (now >= expires_at; not asked without `expiry`)."""
    context = E.Context.from_vector({**(ctx or {}), "now": now}) if ctx else E.Context(now=now)
    v, ver = E.verify_raw(cred, context, core_shape=False)
    if not v.ok:
        return None, "credential-invalid"
    p = ver.payload
    if any(True for _ in _validator().iter_errors(p)):
        return None, "schema-invalid"
    if ver.signer_did != p["subject"]:
        return None, "not-subject-signed"
    if subject is not None and p["subject"] != subject:
        return None, "subject-mismatch"
    if not (p["issued_at"] < p["expires_at"] <= p["issued_at"] + LIFETIME_CAP_S):
        return None, "validity-invalid"
    if p["issued_at"] > now + FUTURE_S:
        return None, "not-yet-valid"
    if expiry and now >= p["expires_at"]:
        return None, "expired"
    return p, None


def current(delegations: list, subject: str, now: int, ctx: dict | None = None) -> dict | None:
    """§7.3: of the delegations that verify for `subject`, expiry aside (spec-gap 236: a sender never goes back), the
    one with the greatest `issued_at`, ties to the smaller `key` (compared as strings)."""
    good = [p for p in (verify(d, now, subject, ctx, expiry=False)[0] for d in delegations) if p is not None]
    if not good:
        return None
    return min(good, key=lambda p: (-p["issued_at"], p["key"]))


def recipient_key(did: str, document_key, delegations: list, now: int, ctx: dict | None = None) -> dict:
    """§7.3, §10.4 rule 3: the key agreement key of `did`, in this order: its document's X-Wing `keyAgreement` JWK
    (a JWK of another type or `alg` is ignored, §7.2); else its current delegation's; else, for a `did:dsip`, the
    `#ka` key of its key record, when the verifier holds one. `{source, key?}`, `key` as unpadded base64url."""
    doc = E.jwk_public(document_key, "X-Wing", pq.KA_PUB_LEN)
    if doc is not None:
        return {"source": "document", "key": b64url_encode(doc)}
    cur = current(delegations, did, now, ctx)
    if cur is not None:
        return {"source": "delegation", "key": cur["key"]}
    if isinstance(did, str) and did.startswith(pq.DID_DSIP):
        keys = E.record_for(did, E.Context.from_vector({**(ctx or {}), "now": now}))
        if keys is not None:
            return {"source": "record", "key": b64url_encode(keys[1])}
    return {"source": "none"}


def bodies(i: dict) -> str:
    """§10.4 "Who seals", "A key that was not found" (2.0, spec-gap 257): what becomes of the sealable fields of a message to
    `to`. What the lookup answered is not read: no answer to it says that there is no key."""
    if i["source"] != "none":
        return "sealed"
    if not i["to"].startswith(pq.DID_DSIP) and i.get("document_obtained") is True:
        return "clear"   # its document names no key: there is none
    return "clear" if i["attempt"] in i.get("clear_chosen", []) else "not-sent"


D_DELEGATION_S = 2_592_000   # §7.4


def _later(a: dict, b: dict) -> dict:
    """Two maps of device to `revoked_at` as one, the later time for a device in both."""
    return {d: max(a.get(d, -1), b.get(d, -1)) for d in {**a, **b}}


def own_key(held: dict | None, offered: dict, subject: str, now: int, ctx: dict | None = None) -> dict:
    """M§12.4 (spec-gap 251): a device of `subject` that holds `held` takes the `key-agreement-key` object `offered`.
    `{key, delegation, withheld?}`, and `unaccounted?` in `held`: what the device has then. `held` is not verified
    again; which of two keys is current is decided by their delegations' `issued_at` and `key`."""
    p, code = verify(offered["delegation"], now, subject, ctx, expiry=False)
    if p is None:
        return {"verdict": "reject", "code": code}
    if p["key"] != b64url_encode(pq.xwing_public(b64url_decode(offered["key"]))):
        return {"verdict": "reject", "code": "key-mismatch"}
    theirs = offered.get("withheld", {})
    if held is None:
        return {"verdict": "accept", "current": offered["key"], "issued_at": p["issued_at"], "older": [], "withheld": theirs, "unaccounted": {}}
    h, ours, owed = json.loads(b64url_decode(held["delegation"]["payload"])), held.get("withheld", {}), held.get("unaccounted", {})
    if h["key"] == p["key"]:
        cur, older, withheld, at = held, [], _later(ours, theirs), max(h["issued_at"], p["issued_at"])
    elif (-p["issued_at"], p["key"]) < (-h["issued_at"], h["key"]):
        cur, older, withheld, owed, at = offered, [held["key"]], theirs, _later(owed, ours), p["issued_at"]
    else:
        cur, older, withheld, owed, at = held, [offered["key"]], ours, _later(owed, theirs), h["issued_at"]
    owed = {d: t for d, t in owed.items() if t + D_DELEGATION_S > now and withheld.get(d, -1) < t}
    return {"verdict": "accept", "current": cur["key"], "issued_at": at, "older": older, "withheld": withheld, "unaccounted": owed}


def own_key_send(withheld: dict, leaves: list) -> dict:
    """M§12.4 (spec-gap 251): not while an excluded device has a leaf under a delegation its revocation covers."""
    return {"verdict": "accept",
            "send": not any(l["device"] in withheld and l["delegated_at"] <= withheld[l["device"]] for l in leaves)}


def run(v: dict) -> dict:
    i, ctx = v["input"], v["context"]
    now = ctx["now"]
    if i["check"] == "delegation":
        p, code = verify(i["delegation"], now, i.get("subject"), ctx)
        if p is None:
            return {"verdict": "reject", "code": code}
        return {"verdict": "accept", "subject": p["subject"], "key": p["key"], "expires_at": p["expires_at"]}
    if i["check"] == "recipient-key":
        return {"verdict": "accept", **recipient_key(i["did"], i.get("document_key_agreement"), i.get("delegations", []), now, ctx)}
    if i["check"] == "bodies":
        return {"verdict": "accept", "bodies": bodies(i)}
    if i["check"] == "after-revocation":
        # §7.3 (spec-gap 236): what revoking a device obliges; an unregistered reason is "any other"
        return {"verdict": "accept", "new_key": "must" if i["reason"] in ("lost", "compromised") else "should"}
    if i["check"] == "own-key":
        return own_key(i.get("held"), i["offered"], i["identity"], now, ctx)
    if i["check"] == "own-key-send":
        return own_key_send(i["withheld"], i["leaves"])
    raise ValueError(f"unknown key-agreement check {i['check']}")
