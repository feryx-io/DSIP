"""DSIP-JOSE envelope: construct, sign, and the verification pipeline (spec §10.2, §7.4, §12.9, §20.6).

Pipeline stages 1–11 of vectors/README.md. The payload is carried as bytes
through signature verification and only then decoded — never re-serialized.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any

from .crypto import KeyPair, b64url_decode, b64url_encode
from . import pq
from .verdict import Verdict
from .wire import parse_payload, DID_RE, loads_as_written
from . import ulid as ulid_mod

REPLAY_WINDOW_S = 300          # §12.9
ULID_TOLERANCE_S = 300         # §20.6, Impl: tolerance = replay window (spec-gap 6)
GRANT_MAX_VALIDITY_S = 604800  # §19.4 (2.0, spec-gap 254)
INTRODUCTION_MAX_VALIDITY_S = 604800  # §19.4; Impl: enforced at stage 9 (spec-gap 31)
HINT_MAX_VALIDITY_S = 3600  # §12.9, DHT profile §2 (v0.8, spec-gap 96)
PRESENCE_MAX_VALIDITY_S = 3600  # §12.9, Presence Profile P§3 (v0.17, spec-gap 134)
RESTING_MAX_VALIDITY_S = 86400  # §12.9, P§13 (2.0, spec-gap 275)
WS_MAX_ENVELOPE_BYTES = 524288  # §13.2, ws/2.0 (spec-gap 200)
ALG = pq.ALG  # §10.2, the one algorithm
MAX_DSIP_KEYS = 4  # §7.2
MAX_HEADER_REVOCATIONS = 4  # §7.4 (spec-gap 232)
SIGNALING_CAPABILITY = "dsip.signaling"


# ---------------------------------------------------------------- construction

def protected_header(kid: str, alg: str = ALG, **extra) -> dict:
    h = {"alg": alg, "kid": kid, "typ": "dsip+json"}
    h.update(extra)
    return h


def encode_payload(payload: dict) -> bytes:
    """Compact UTF-8 JSON. Field order is whatever the dict holds; the signature covers these bytes."""
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_bytes(payload_bytes: bytes, signer: KeyPair, kid: str, header_extra: dict | None = None,
               alg: str = ALG) -> dict:
    header = protected_header(kid, alg, **(header_extra or {}))
    prot = b64url_encode(encode_payload(header))
    pay = b64url_encode(payload_bytes)
    sig = signer.sign(f"{prot}.{pay}".encode("ascii"))
    return {"protected": prot, "payload": pay, "signature": b64url_encode(sig)}


def sign(payload: dict, signer: KeyPair, kid: str, header_extra: dict | None = None, alg: str = ALG) -> dict:
    return sign_bytes(encode_payload(payload), signer, kid, header_extra, alg)


def frame(envelope: dict) -> str:
    """The ws/2.0 text frame for an envelope (§13.2 framing)."""
    return json.dumps(envelope, separators=(",", ":"))


# ---------------------------------------------------------------- resolution (§8.1)

@dataclass
class Context:
    now: int
    did_documents: dict[str, dict] = field(default_factory=dict)
    delegations: list[dict] = field(default_factory=list)
    seen_ids: set[str] = field(default_factory=set)
    supported: dict[str, Any] = field(default_factory=lambda: {"core": "2.0", "profiles": [], "extensions": []})
    revocations: list = field(default_factory=list)
    key_records: list = field(default_factory=list)
    addressed_as: list | None = None   # the DIDs this receiver acts on envelopes for (stage 7b); None: not stated
    router: bool = False               # the receiver routes what is not addressed to it (stage 7b does not apply)

    @staticmethod
    def from_vector(ctx: dict) -> "Context":
        return Context(
            now=ctx.get("now", 0),
            did_documents=ctx.get("did_documents", {}) or {},
            delegations=list(ctx.get("delegations", []) or []),
            seen_ids=set(ctx.get("seen_ids", []) or []),
            supported=ctx.get("supported") or {"core": "2.0", "profiles": ["interactive-media/1.0"], "extensions": []},
            revocations=list(ctx.get("revocations", []) or []),
            key_records=list(ctx.get("key_records", []) or []),
            addressed_as=ctx.get("addressed_as"),
            router=bool(ctx.get("router")),
        )


def split_kid(kid: str) -> tuple[str, str] | None:
    if not isinstance(kid, str) or "#" not in kid:
        return None
    did, frag = kid.split("#", 1)
    if not DID_RE.match(did) or frag == "" or not did_spelling_holds(did):
        return None
    return did, frag


DID_DSIP_RE = re.compile(r"did:dsip:[a-z2-7]{52}(:[A-Za-z0-9.%_-]+)*\Z")


def did_spelling_holds(did: str) -> bool:
    """§7.2 (spec-gap 246): a `did:dsip` has one spelling; other methods are not judged here."""
    return not did.startswith("did:dsip:") or DID_DSIP_RE.match(did) is not None


def jwk_public(jwk: Any, alg: str, length: int) -> bytes | None:
    """The key of an AKP JWK DSIP reads (§7.2, spec-gap 198), or None for any other type, `alg` or length."""
    if not isinstance(jwk, dict) or jwk.get("kty") != "AKP" or jwk.get("alg") != alg or not isinstance(jwk.get("pub"), str):
        return None
    try:
        raw = b64url_decode(jwk["pub"])
    except ValueError:
        return None
    # "the unpadded base64url of" the key (§7.2): one spelling, so a last character holding stray bits is not it
    return raw if len(raw) == length and b64url_encode(raw) == jwk["pub"] else None


def record_for(did: str, ctx: Context, presented: list | None = None) -> tuple[bytes, bytes] | None:
    """`(sig_pub, ka_pub)` of a `did:dsip`, from a key record the verifier holds (`context.key_records`) or was
    presented (`dsip_keys`): whatever carried it, a record counts when it hashes to the DID (§7.2)."""
    for r in list(presented or []) + list(ctx.key_records):
        if not isinstance(r, str):
            continue
        try:
            raw = b64url_decode(r)
        except ValueError:
            continue
        keys = pq.record_keys(did, raw)
        if keys is not None:
            return keys
    return None


def resolve_kid(kid: str, ctx: Context, presented: list | None = None) -> bytes | None:
    """DID URL → composite public key, or None. Authority: the DID document, or for `did:dsip` its key record
    (§7.2, §8.1). `did:key` is not a 2.0 method: its `kid` is unresolvable."""
    parts = split_kid(kid)
    if parts is None:
        return None
    did, frag = parts
    if did.startswith(pq.DID_DSIP):
        if frag != "sig":     # §7.2: #sig is the signing key; #ka signs nothing and no other fragment resolves
            return None
        keys = record_for(did, ctx, presented)
        return keys[0] if keys else None
    if did.startswith("did:key:"):
        return None
    doc = ctx.did_documents.get(did)
    if not isinstance(doc, dict):
        return None
    for vm in doc.get("verificationMethod", []) or []:
        if not isinstance(vm, dict):
            continue
        vid = vm.get("id")
        if vid == kid or vid == f"#{frag}":
            if vm.get("controller") not in (None, did):
                return None
            if vm.get("type") != "JsonWebKey":
                return None
            return jwk_public(vm.get("publicKeyJwk"), pq.ALG, pq.SIG_PUB_LEN)
    return None


# ---------------------------------------------------------------- raw verify (stages 2–6)

def verify_shape_and_header(envelope: Any) -> tuple[Verdict, tuple | None]:
    """Stages 2–3: `envelope-shape`, `header-invalid`, `alg-unsupported`, `kid-invalid`. On accept, the decoded
    header, the payload bytes and the signature bytes."""
    if not isinstance(envelope, dict) or set(envelope.keys()) != {"protected", "payload", "signature"}:
        return Verdict.reject("envelope-shape"), None
    try:
        prot_b, pay_b, sig_b = (b64url_decode(envelope[k]) if isinstance(envelope[k], str) else None
                                for k in ("protected", "payload", "signature"))
    except ValueError:
        return Verdict.reject("envelope-shape"), None
    if prot_b is None or pay_b is None or sig_b is None:
        return Verdict.reject("envelope-shape"), None
    try:
        header, bad_number, bad_text = loads_as_written(prot_b.decode("utf-8"))
    except (ValueError, RecursionError):
        return Verdict.reject("header-invalid"), None
    if bad_number or bad_text:  # §10.3 (spec-gaps 247, 255): a header is held to the payload's rules
        return Verdict.reject("header-invalid"), None
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str) or not isinstance(header.get("kid"), str):
        return Verdict.reject("header-invalid"), None
    keys = header.get("dsip_keys")
    if "dsip_keys" in header and (not isinstance(keys, list) or len(keys) > MAX_DSIP_KEYS
                                  or not all(isinstance(k, str) for k in keys)):
        # §7.2: more than 4 entries is a schema failure; Impl: so is a dsip_keys that is not an array of strings
        return Verdict.reject("header-invalid"), None
    revs = header.get("revocations")
    if "revocations" in header and (not isinstance(revs, list) or len(revs) > MAX_HEADER_REVOCATIONS
                                    or not all(isinstance(r, dict) for r in revs)):
        return Verdict.reject("header-invalid"), None  # §7.4 (spec-gap 232)
    if header["alg"] != ALG:
        # §10.2: ML-DSA-65-Ed25519 is the one algorithm; everything else MUST be rejected.
        return Verdict.reject("alg-unsupported"), None
    if split_kid(header["kid"]) is None:
        return Verdict.reject("kid-invalid"), None
    return Verdict.accept(), (header, pay_b, sig_b)


@dataclass
class Verified:
    header: dict
    payload: dict
    payload_bytes: bytes
    signer_did: str
    kid: str


def verify_raw(envelope: Any, ctx: Context, core_shape: bool = True,
               extra_records: list | None = None) -> tuple[Verdict, Verified | None]:
    """Stages 2–6: shape, header, kid resolution, signature, payload parse. No binding, no timing.

    `core_shape=False` skips the DSIP core-field check (used for delegation credentials,
    whose payload is a DeviceDelegation object, not a message)."""
    v, parsed = verify_shape_and_header(envelope)
    if not v.ok:
        return v, None
    header, pay_b, sig_b = parsed
    keys = header.get("dsip_keys")
    parts = split_kid(header["kid"])
    pub = resolve_kid(header["kid"], ctx, (extra_records or []) + (keys or []))
    if pub is None:
        return Verdict.reject("kid-unresolvable"), None
    signing_input = f"{envelope['protected']}.{envelope['payload']}".encode("ascii")
    if not pq.verify(pub, signing_input, sig_b):
        return Verdict.reject("signature-invalid"), None
    v, payload = parse_payload(pay_b, core_shape=core_shape)
    if not v.ok:
        return v, None
    return Verdict.accept(), Verified(header, payload, pay_b, parts[0], header["kid"])


# ---------------------------------------------------------------- delegation (§7.4)

def verify_delegation(deleg: Any, subject: str, device: str, ctx: Context,
                      capability: str = SIGNALING_CAPABILITY) -> Verdict:
    """A delegation envelope is valid for (subject, device) when it is signed directly by a key
    of `subject`, names exactly that subject/device, carries `capability` (dsip.signaling for
    envelopes; dsip.messaging for MLS leaves, Messaging Profile M§6.2), and is live at now."""
    v, ver = verify_raw(deleg, ctx, core_shape=False)
    if not v.ok:
        return Verdict.reject("delegation-invalid", detail=v.code)
    p = ver.payload
    if (p.get("type") != "DeviceDelegation" or p.get("subject") != subject or p.get("device") != device
            or ver.signer_did != subject):
        return Verdict.reject("delegation-invalid")
    # §7.4 (2.0, spec-gap 203): `mls_key` is the unpadded base64url of 1,312 bytes on a delegation that carries
    # dsip.messaging and absent from any other; one that breaks the rule is no delegation, whatever it is used for
    if not mls_key_rule_holds(p):
        return Verdict.reject("delegation-invalid")
    if not lifetime_rule_holds(p):
        return Verdict.reject("delegation-invalid")  # §7.4 (2.0, spec-gap 231): no clock is involved
    caps = p.get("capabilities")
    if not isinstance(caps, list) or capability not in caps:
        return Verdict.reject("delegation-capability")
    ia, ea = p.get("issued_at"), p.get("expires_at")
    if not (isinstance(ia, int) and isinstance(ea, int)) or not (ia <= ctx.now < ea):
        return Verdict.reject("delegation-expired")
    if any(revokes(r, subject, device, ia, ctx) for r in revocations_for(subject, ctx)):
        return Verdict.reject("delegation-revoked")  # spec-gap 57 (v0.8 draft)
    return Verdict.accept()


D_DELEGATION_S = 2_592_000  # §7.4 (2.0, spec-gap 231): a delegation lasts 30 days at most


def lifetime_rule_holds(p: dict) -> bool:
    """§7.4: `expires_at` is at most `issued_at` + D-Delegation. Times that are not integers are not this rule's."""
    ia, ea = p.get("issued_at"), p.get("expires_at")
    if not (isinstance(ia, int) and isinstance(ea, int)) or isinstance(ia, bool) or isinstance(ea, bool):
        return True
    return ea <= ia + D_DELEGATION_S


MLS_KEY_RE = re.compile(r"[A-Za-z0-9_-]{1749}[AQgw]\Z")


def mls_key_rule_holds(p: dict) -> bool:
    """§7.4: the `mls_key` half of the `device-delegation` schema. The rest of that schema (the members a delegation
    needs) is already what the checks around this one read."""
    caps = p.get("capabilities")
    messaging = isinstance(caps, list) and "dsip.messaging" in caps
    if "mls_key" not in p:
        return not messaging
    return messaging and isinstance(p["mls_key"], str) and MLS_KEY_RE.match(p["mls_key"]) is not None


REVOCATIONS_DOC_FIELD = "dsipDelegationRevocations"


def _as_envelope(r):
    if isinstance(r, str):
        parts = r.split(".")
        return {"protected": parts[0], "payload": parts[1], "signature": parts[2]} if len(parts) == 3 else None
    return r if isinstance(r, dict) else None


def revocations_for(subject: str, ctx: Context) -> list:
    """Every revocation a verifier can see for `subject`: those it holds, and those the subject's DID document
    publishes (authoritative, §8.1). A validly signed revocation only removes authority, so any source counts."""
    doc = ctx.did_documents.get(subject)
    published = doc.get(REVOCATIONS_DOC_FIELD, []) if isinstance(doc, dict) else []
    return [e for e in map(_as_envelope, list(ctx.revocations) + list(published or [])) if e is not None]


def revokes(rev: dict, subject: str, device: str, delegation_issued_at: int, ctx: Context) -> bool:
    """spec-gap 57: a `delegation-revocation` signed directly by a key of `subject` revokes every delegation of
    `device` for `subject` issued at or before its `revoked_at`. The record is a credential: no delivery window."""
    v, ver = verify_raw(rev, ctx, core_shape=False)
    if not v.ok:
        return False
    p = ver.payload
    return (p.get("type") == "delegation-revocation" and p.get("subject") == subject and p.get("from") == subject
            and ver.signer_did == subject and p.get("device") == device and isinstance(p.get("revoked_at"), int)
            and delegation_issued_at <= p["revoked_at"])


def check_binding(subject: str, device: str, presented: list, ctx: Context,
                  capability: str = SIGNALING_CAPABILITY) -> Verdict:
    """Is `device` authorized to act for `subject`? Direct when equal; else via a presented delegation."""
    if subject == device:
        return Verdict.accept()
    candidates = [d for d in presented if isinstance(d, dict) and _names(d) == (subject, device)]
    if not candidates:
        return Verdict.reject("signer-mismatch")
    # Impl (spec-gap 207): one that binds wins wherever it sits; when none does, the verdict is that of the candidate
    # that got furthest through §7.4's checks, so neither the order of a store nor a forged candidate decides it
    furthest = None
    for d in candidates:
        v = verify_delegation(d, subject, device, ctx, capability=capability)
        if v.ok:
            return v
        if furthest is None or DELEGATION_FAILURE_ORDER.index(v.code) > DELEGATION_FAILURE_ORDER.index(furthest.code):
            furthest = v
    return furthest


# §7.4's checks in the order verify_delegation makes them: a later failure means more of the delegation held
DELEGATION_FAILURE_ORDER = ("delegation-invalid", "delegation-capability", "delegation-expired", "delegation-revoked")


def _names(deleg: dict) -> tuple | None:
    """The pair a delegation names, read by the one payload parse there is (§10.3): a payload that parse refuses (a
    float, a lone surrogate, not an object) names nothing, so the delegation links nothing (spec-gap 207)."""
    try:
        v, p = parse_payload(b64url_decode(deleg["payload"]), core_shape=False)
        return (p.get("subject"), p.get("device")) if v.ok else None
    except Exception:
        return None


# ---------------------------------------------------------------- full pipeline (stages 1–11)

def verify(envelope: Any, ctx: Context, frame_text: str | None = None, *, extra_records: list | None = None,
           extra_delegations: list | None = None, binding_now: int | None = None,
           extra_revocations: list | None = None) -> tuple[Verdict, Verified | None]:
    """Stages 1–11. On accept, extra carries type/signer/identity.

    `extra_records` and `extra_delegations` are credentials presented beside the envelope and not in its header: a
    reachability hint's credential bundle (DHT Hints Profile §4). `binding_now` is the clock a delegation's time is
    judged at when it is not the receiver's: a hint's own `issued_at`."""
    if frame_text is not None and len(frame_text.encode("utf-8")) > WS_MAX_ENVELOPE_BYTES:
        return Verdict.reject("frame-too-large", "transport.envelope-too-large"), None
    if frame_text is not None:  # §10.2 (spec-gap 255): the envelope is read from the frame, each member named once
        try:
            envelope, bad_number, bad_text = loads_as_written(frame_text)
        except (ValueError, RecursionError):
            return Verdict.reject("envelope-shape"), None
        if bad_number or bad_text:
            return Verdict.reject("envelope-shape"), None
    if extra_records:
        ctx = replace(ctx, key_records=list(ctx.key_records) + list(extra_records))
    v, ver = verify_raw(envelope, ctx)
    if not v.ok:
        return v, None
    p = ver.payload
    msg_type = p["type"]
    hello_reason = "transport.hello-rejected" if msg_type == "hello" else None

    # §7.2: the key records this envelope presents also serve the delegations checked for it
    presented_keys = [k for k in (ver.header.get("dsip_keys") or [])]
    if presented_keys:
        ctx = replace(ctx, key_records=list(ctx.key_records) + presented_keys)
    # §7.4 (spec-gap 232): revocations presented in the header or beside the envelope count like any held; one that
    # does not verify as its subject's revokes nothing
    shown = list(ver.header.get("revocations") or []) + list(extra_revocations or [])
    if shown:
        ctx = replace(ctx, revocations=list(ctx.revocations) + shown)
    # Stage 7: bind kid → from (→ on_behalf_of on hello)
    presented = (list(ctx.delegations) + [d for d in (ver.header.get("delegations") or []) if isinstance(d, dict)]
                 + list(extra_delegations or []))
    bctx = ctx if binding_now is None else replace(ctx, now=binding_now)
    b = check_binding(p["from"], ver.signer_did, presented, bctx)
    if not b.ok:
        return Verdict.reject(b.code, hello_reason, b.detail), None
    identity = p["from"]
    if msg_type == "hello" and isinstance(p.get("on_behalf_of"), str):
        b = check_binding(p["on_behalf_of"], p["from"], presented, bctx)
        if not b.ok:
            return Verdict.reject(b.code, hello_reason, b.detail), None
        identity = p["on_behalf_of"]

    # Stage 7b (spec-gap 219): an envelope the receiver would act on is addressed to it. A router passes on what is
    # addressed elsewhere; a `to` that is not a string is left for the schema (stage 13).
    if ctx.addressed_as is not None and not ctx.router and isinstance(p.get("to"), str) and p["to"] not in ctx.addressed_as:
        return Verdict.reject("misdirected", hello_reason or "transport.misdirected"), None

    # Stage 8–9: expiry ordering, replay window, expiry
    ia, ea = p["issued_at"], p["expires_at"]
    if ea <= ia:
        return Verdict.reject("expiry-order"), None
    if msg_type == "introduction":
        # §19.4: introductions are store-and-forward by design, valid up to 604,800 s. Impl (spec-gap 31):
        # the cap is enforced here, the 300 s age bound is replaced by expires_at (checked next), the
        # future bound stays, and receivers track the id until expires_at.
        if ea - ia > INTRODUCTION_MAX_VALIDITY_S:
            return Verdict.reject("introduction-validity"), None
        if ia > ctx.now + REPLAY_WINDOW_S:
            return Verdict.reject("replay-window"), None
    elif msg_type == "grant":
        # §12.9, §19.4 (2.0, spec-gap 254): a grant is held for a grantee who is offline, so its age is bounded as an
        # introduction's is; its id is deduplicated until expires_at.
        if ea - ia > GRANT_MAX_VALIDITY_S:
            return Verdict.reject("grant-validity"), None
        if ia > ctx.now + REPLAY_WINDOW_S:
            return Verdict.reject("replay-window"), None
    elif msg_type == "reachability-hint":
        # §12.9 (v0.8, spec-gap 96): hints live in the DHT for their whole lifetime, so the age bound
        # is expires_at (checked next) under a 3,600 s cap; the future bound stays. No id dedup: §8.3
        # decides a re-observed hint.
        if ea - ia > HINT_MAX_VALIDITY_S:
            return Verdict.reject("hint-validity"), None
        seq = p.get("seq")
        if isinstance(seq, int) and not isinstance(seq, bool) and seq != ia:
            return Verdict.reject("hint-seq"), None  # Hints §2 (spec-gap 233): a hint's seq is its issued_at
        if ia > ctx.now + REPLAY_WINDOW_S:
            return Verdict.reject("replay-window"), None
    elif msg_type == "presence":
        # §12.9 (v0.17, spec-gap 134): the authority keeps a record and forwards it in notify bodies for its whole
        # lifetime (P§3), so as for a hint its age is bounded by expires_at under a cap, 3,600 s or a resting
        # record's 86,400 s (P§13); the future bound stays.
        if ea - ia > (RESTING_MAX_VALIDITY_S if p.get("resting") is True else PRESENCE_MAX_VALIDITY_S):
            return Verdict.reject("presence-validity"), None
        if ia > ctx.now + REPLAY_WINDOW_S:
            return Verdict.reject("replay-window"), None
    elif ia < ctx.now - REPLAY_WINDOW_S or ia > ctx.now + REPLAY_WINDOW_S:
        return Verdict.reject("replay-window"), None
    # §12.9 (spec-gap 141): expires_at is the first instant the message is no longer valid
    if ea <= ctx.now:
        return Verdict.reject("expired", "session.expired" if msg_type == "invite" else None), None
    # Stage 10: dedup. Not for a record kept and forwarded for its lifetime (§12.9, spec-gap 141): §8.3 decides a
    # re-observed hint, `seq` a re-observed presence record (P§3)
    if msg_type not in ("reachability-hint", "presence") and p["id"] in ctx.seen_ids:
        return Verdict.reject("duplicate-id"), None
    # Stage 11: ULID timestamp vs issued_at (§20.6)
    if abs(ulid_mod.timestamp_ms(p["id"]) // 1000 - ia) > ULID_TOLERANCE_S:
        return Verdict.reject("ulid-issued-at-mismatch"), None
    return Verdict.accept(type=msg_type, signer=ver.signer_did, identity=identity), ver
