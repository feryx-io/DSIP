"""Wake Profile (draft, `wake/0.1`) — reference for the `wake/` vectors.

Spec: W§3 (enrolment at the gateway), W§4 (the registration, `wake-register`, when a registration ends), W§5 (when a
waker wakes, the `wake`, the gateway's checks and what it forwards), W§6 (the sealed hint), W§4.5 (the hint
schedule: a waker's checks and what it publishes when). Contract:
impl/vectors/README.md, kind `wake`.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from . import envelope as E
from .crypto import b64url_decode

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIR = REPO_ROOT / "v2.0" / "dsip-wake-schemas-draft" / "schemas"

W_REGISTRATION_S = 2_592_000  # W§7
W_COALESCE_S = 60             # W§7
W_CALL_ENDED_S = 60           # W§7
FUTURE_S = 300                # W§4.2 step 3: issued_at at most the replay window ahead (§12.9)
HINT_ALG = "hpke-base-xwing-sha256-aes256gcm"  # W§6, M§6.9's suite
HINT_INFO = b"dsip wake hint v1"
HINT_BYTES = 256
CALL_KINDS = ("call", "call-ended")


@lru_cache(maxsize=None)
def _validator(name: str):
    from .schema import Validator
    return Validator(json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text()))


def schema_ok(name: str, value) -> bool:
    return not any(True for _ in _validator(name).iter_errors(value))


def reject(code: str, reason: str | None = None) -> dict:
    out = {"verdict": "reject", "code": code}
    if reason:
        out["reason"] = reason
    return out


def refuse(token: str) -> dict:
    """A W§8 refusal: the code is the token's condition."""
    return reject(token.split(".", 1)[1], token)


def verify_registration(reg, now: int) -> dict | None:
    """W§4.2 step 1: the credential's signature by a key of `key`, its payload's schema. No replay window (W§4.1)."""
    v, ver = E.verify_raw(reg, E.Context(now=now), core_shape=False)
    if not v.ok:
        return None
    p = ver.payload
    if not schema_ok("wake-registration", p) or ver.signer_did != p["key"]:
        return None
    return p


def enrol(i: dict, ctx: dict) -> dict:
    """W§3: the gateway's reading of a verified `wake-enrol`."""
    p = i["enrol"]
    if not schema_ok("wake-enrol", p):
        return reject("schema-invalid")
    if {"provider": p["provider"], "app": p["app"]} not in ctx["apps"]:
        return refuse("wake.unsupported-app")
    out = {"key": p["from"], "provider": p["provider"], "app": p["app"], "token": p["token"]}
    if p["provider"] == "apns":
        out["environment"] = p.get("environment", "production")
    return {"verdict": "accept", "enrolment": out}


def register(i: dict, ctx: dict) -> dict:
    """W§4.2: the waker's checks on a verified `wake-register`, in order."""
    p, now = i["register"], ctx["now"]
    if not schema_ok("wake-register", p):
        return reject("schema-invalid")
    if p.get("remove") is True:
        return {"verdict": "accept", "removed": True}
    r = verify_registration(p["registration"], now)
    if r is None:
        return refuse("wake.registration-invalid")
    if r["waker"] != ctx["waker"]:
        return refuse("wake.waker-mismatch")
    if not (r["issued_at"] < r["expires_at"] <= r["issued_at"] + W_REGISTRATION_S) or r["expires_at"] <= now \
            or r["issued_at"] > now + FUTURE_S:
        return refuse("wake.registration-invalid")
    if "gateways" in ctx and r["gateway"] not in ctx["gateways"]:
        return refuse("wake.gateway-unknown")
    out = {"device": i["device"], "key": r["key"], "gateway": r["gateway"], "handle": r["handle"],
           "expires_at": r["expires_at"]}
    if "kinds" in p:
        out["kinds"] = sorted(set(p["kinds"]))
    if "seal_key" in p:
        out["seal_key"] = p["seal_key"]
    if "callers" in p:
        out["callers"] = p["callers"]  # W§4.2 (spec-gap 242): kept as sent, known or not
    return {"verdict": "accept", "registration": out}


def gateway_wake(i: dict, ctx: dict) -> dict:
    """W§5.3: the gateway's checks on a verified `wake`, and the push it forwards."""
    p, now = i["wake"], ctx["now"]
    if not schema_ok("wake", p):
        return reject("schema-invalid")
    r = verify_registration(p["registration"], now)
    h = ctx["handles"].get(r["handle"]) if r is not None else None
    if (h is None or r["key"] != h["key"] or r["waker"] != i["signer"] or r["gateway"] != ctx["gateway"]
            or r["expires_at"] <= now
            # W§5.3 step 1 (spec-gap 243): the bound a waker checks is the gateway's too
            or not (r["issued_at"] < r["expires_at"] <= r["issued_at"] + W_REGISTRATION_S)
            or r["issued_at"] > now + FUTURE_S):
        return refuse("wake.not-authorized")
    if any(x["handle"] == r["handle"] and x.get("waker") in (None, i["signer"]) and x["until"] > now
           for x in ctx.get("revoked") or []):
        return refuse("wake.registration-ended")  # W§5.3 `wake-revoke` (spec-gap 243)
    if p["deliver_by"] <= now:
        return refuse("wake.expired")
    data = {"kind": p["kind"], "waker": i["signer"]}
    for k in ("session", "sealed"):
        if k in p:
            data[k] = p[k]
    fwd = {"provider": h["provider"], "app": h["app"], "token": h["token"],
           "class": "call" if p["kind"] in CALL_KINDS else "message",  # W§8.2: an unknown kind is `message`
           "deliver_by": p["deliver_by"], "data": {"dsip-wake": data}}
    if h["provider"] == "apns":
        fwd["environment"] = h.get("environment", "production")
    return {"verdict": "accept", "forward": fwd}


def gateway_revoke(i: dict, ctx: dict) -> dict:
    """W§5.3 (spec-gap 243): the gateway's reading of a verified `wake-revoke`."""
    p = i["revoke"]
    if not schema_ok("wake-revoke", p):
        return reject("schema-invalid")
    h = ctx["handles"].get(p["handle"])
    if h is None or h["key"] != p["from"]:
        return refuse("wake.not-authorized")
    return {"verdict": "accept", "revocation": {"handle": p["handle"], "waker": p.get("waker"),
                                                 "until": ctx["now"] + W_REGISTRATION_S + 300}}  # issued at most 300 s ahead


def open_hint(i: dict) -> dict:
    """W§6: the device opens a `call` wake's sealed hint."""
    from .messaging import hpke_open
    s = i["sealed"]
    if s["alg"] != HINT_ALG:
        return reject("sealed-alg-unsupported")
    try:
        enc, ct = b64url_decode(s["enc"]), b64url_decode(s["ct"])
    except ValueError:
        return reject("sealed-open-failed")
    pt = hpke_open(enc, bytes.fromhex(i["secret_hex"]), HINT_INFO, i["session"].encode("utf-8"), ct)
    if pt is None:
        return reject("sealed-open-failed")
    bad = reject("sealed-plaintext-invalid")
    if len(pt) != HINT_BYTES:
        return bad
    from .wire import _IntOnly, FloatFound
    try:
        hint = json.loads(pt.rstrip(b" ").decode("utf-8"), cls=_IntOnly)
    except (UnicodeDecodeError, ValueError, FloatFound, RecursionError):
        return bad
    if not schema_ok("wake-hint", hint):
        return bad
    return {"verdict": "accept", "hint": hint}


W_SCHEDULE_S = 604_800        # W§7
SCHEDULE_MAX = 256            # W§4.5


def scheduled_hint(env, ctx: dict, bundles: list) -> dict | None:
    """W§4.5 check 1: a scheduled hint verifies as the Hints Profile §4 steps 1–2 require, with the clock at its own
    `issued_at`, against the bundles the waker holds for the device and the one the message carries (README, check
    `schedule`). Returns its payload."""
    from .wire import _IntOnly, FloatFound
    from . import hints as HINTS
    try:
        p = json.loads(b64url_decode(env["payload"]).decode("utf-8"), cls=_IntOnly)
    except (KeyError, TypeError, AttributeError, UnicodeDecodeError, ValueError, FloatFound, RecursionError):
        return None
    at = p.get("issued_at") if isinstance(p, dict) else None
    if not isinstance(at, int) or isinstance(at, bool):
        return None
    c = {**ctx, "now": at, "seen_ids": [], "existing": None}
    verdict, ver = HINTS.verify_hint(env, E.Context.from_vector(c), bundles)
    if not verdict.ok:
        return None
    from .harness import run_dht_tail
    if run_dht_tail({"context": c, "input": {"envelope": env}}, verdict, ver).get("verdict") != "accept":
        return None
    return ver.payload


def schedule(i: dict, ctx: dict) -> dict:
    """W§4.5: the waker's checks on a verified `hint-schedule`, in order. A bundle the message carries in
    `credentials` (2.0, spec-gap 205) is checked first, as the Hints Profile §2.1 requires, for the identity the
    device is bound for; a hint that names a bundle neither held (`context.bundles`) nor carried does not verify."""
    from . import hints as HINTS
    p, now = i["schedule"], ctx["now"]
    if not schema_ok("hint-schedule", p):
        return reject("schema-invalid")
    bundles = list(ctx.get("bundles") or [])
    if "credentials" in p:
        if not HINTS.check_bundle(p["credentials"], ctx["identity"], E.Context.from_vector(ctx))[0].ok:
            return refuse("wake.schedule-invalid")
        bundles.append(p["credentials"])
    entries, last = [], None
    for env in p["hints"]:
        h = scheduled_hint(env, ctx, bundles)
        if h is None or h["subject"] != ctx["identity"]:
            return refuse("wake.schedule-invalid")
        if last is not None and not (h["seq"] > last["seq"] and h["issued_at"] > last["issued_at"]):
            return refuse("wake.schedule-invalid")
        last = h
        entries.append({"seq": h["seq"], "issued_at": h["issued_at"], "expires_at": h["expires_at"]})
    replace = p.get("replace") is True
    if any(e["issued_at"] > now + W_SCHEDULE_S for e in entries) \
            or len(entries) + (0 if replace else ctx.get("held", 0)) > SCHEDULE_MAX:
        return refuse("wake.schedule-too-long")
    out = {"device": i["device"], "replace": replace, "entries": entries}
    if "credentials" in p:
        out["credentials"] = HINTS.bundle_name(p["credentials"])   # the bundle the waker now keeps with the schedule
    return {"verdict": "accept", "schedule": out}


class Schedules:
    """A waker's scheduled hints (W§4.5): held per device by `seq`, each published when its `issued_at` has come."""

    def __init__(self):
        self.held: dict[str, dict[int, dict]] = {}

    def step(self, ev: dict) -> list:
        at = ev["at"]
        if "schedule" in ev:
            x = ev["schedule"]
            if x.get("replace") is True:
                self.held.pop(x["device"], None)
            for e in x["entries"]:
                self.held.setdefault(x["device"], {})[e["seq"]] = {"seq": e["seq"], "issued_at": e["issued_at"],
                                                                   "expires_at": e["expires_at"]}
        elif "revoke" in ev:
            self.held.pop(ev["revoke"], None)
        elif "forget" in ev:
            self.held.pop(ev["forget"], None)
        elif "tick" in ev:
            pass
        else:
            raise ValueError(ev)
        out = []
        for d in sorted(self.held):
            due = sorted(s for s, e in self.held[d].items() if e["issued_at"] <= at)
            if not due:
                continue
            top = self.held[d][due[-1]]
            if top["expires_at"] > at:
                out.append({"publish": {"device": d, "seq": top["seq"]}})
            for s in due:
                del self.held[d][s]
            if not self.held[d]:
                del self.held[d]
        return out

    def counts(self) -> dict:
        return {d: len(self.held[d]) for d in sorted(self.held)}


class Waker:
    """A relay's or a mailbox's wake state (W§4.3, W§5.1): registrations, bindings, what it holds, and the wakes it
    sends. Every event carries `at`; what has expired by then is settled first: held invites, then registrations."""

    def __init__(self, ctx: dict):
        self.component = ctx["component"]
        self.regs: dict[str, dict] = {}
        self.bound: set[str] = set()
        self.held: dict[str, dict] = {}       # session → {expires_at, devices (held for, unbound), woken}
        self.last_message: dict[str, int] = {}

    def _live(self, d: str, at: int) -> bool:
        return d in self.regs and self.regs[d]["expires_at"] > at

    def _wants(self, d: str, kind: str) -> bool:
        k = self.regs[d].get("kinds")
        return k is None or kind in k

    def _granted_only(self, d: str) -> bool:
        """W§4.2 (spec-gap 242): `callers` absent is `any`; a token the waker does not know is read as `granted`."""
        return self.regs[d].get("callers", "any") != "any"

    def _end(self, d: str, cause: str) -> list:
        if d not in self.regs:
            return []
        del self.regs[d]
        return [{"ended": {"device": d, "cause": cause}}]

    def _call_ended(self, sid: str, when: int) -> list:
        """W§5.1: the held invite `sid` stopped being held at `when` (its drop, or its expiry)."""
        h = self.held.pop(sid)
        return [{"wake": {"device": d, "kind": "call-ended", "session": sid, "deliver_by": when + W_CALL_ENDED_S}}
                for d in sorted(h["woken"] & h["devices"]) if self._live(d, when) and self._wants(d, "call-ended")]

    def step(self, ev: dict) -> list:
        at = ev["at"]
        out = []
        for sid in sorted(self.held):
            if self.held[sid]["expires_at"] <= at:
                out += self._call_ended(sid, self.held[sid]["expires_at"])
        for d in sorted(self.regs):
            if self.regs[d]["expires_at"] <= at:
                out += self._end(d, "expired")
        if "register" in ev:
            r = ev["register"]
            self.regs[r["device"]] = {"identity": r["identity"], "expires_at": r["expires_at"],
                                      **({"kinds": list(r["kinds"])} if "kinds" in r else {}),
                                      **({"callers": r["callers"]} if "callers" in r else {})}
        elif "remove" in ev:
            out += self._end(ev["remove"], "removed")
        elif "revoke" in ev:
            out += self._end(ev["revoke"], "revoked")
        elif "forget" in ev:
            out += self._end(ev["forget"], "forgotten")
        elif "bind" in ev:
            d = ev["bind"]
            self.bound.add(d)
            for h in self.held.values():  # §13.3: flushed on the binding; no longer held for it
                h["devices"].discard(d)
                h["woken"].discard(d)
            self.last_message.pop(d, None)
        elif "unbind" in ev:
            self.bound.discard(ev["unbind"])
        elif "hold" in ev:
            assert self.component == "relay", ev
            x = ev["hold"]
            if x["expires_at"] > at:
                h = self.held.setdefault(x["session"], {"expires_at": x["expires_at"], "devices": set(), "woken": set(),
                                                        "admitted": x.get("admitted") is True})
                for d in sorted(set(x["devices"])):
                    if d in self.bound:
                        continue
                    h["devices"].add(d)
                    if (d not in h["woken"] and self._live(d, at) and self._wants(d, "call")
                            and (h["admitted"] or not self._granted_only(d))):  # W§5.1 "Whose call" (spec-gap 242)
                        h["woken"].add(d)
                        out.append({"wake": {"device": d, "kind": "call", "session": x["session"],
                                             "deliver_by": x["expires_at"]}})
        elif "drop" in ev:
            assert self.component == "relay", ev
            if ev["drop"] in self.held:
                out += self._call_ended(ev["drop"], at)
        elif "store" in ev:
            assert self.component == "mailbox", ev
            x = ev["store"]
            if x.get("class") != "ephemeral":
                for d in sorted(self.regs):
                    if (self.regs[d]["identity"] != x["identity"] or d in self.bound or not self._live(d, at)
                            or not self._wants(d, "message")):
                        continue
                    if self._granted_only(d) and (x["class"] == "introduction"
                                                  or (x["class"] == "grant" and x.get("solicited") is not True)):
                        continue  # W§5.1 "Whose call" (spec-gap 242)
                    if d in self.last_message and at - self.last_message[d] < W_COALESCE_S:
                        continue
                    self.last_message[d] = at
                    out.append({"wake": {"device": d, "kind": "message", "deliver_by": at + W_COALESCE_S}})
        elif "answer" in ev:
            a = ev["answer"]
            if a["reason"].startswith("wake."):  # W§4.3, W§8.1: every wake.* answer, known or not, ends it
                out += self._end(a["device"], "gateway")
        elif "tick" in ev:
            pass
        else:
            raise ValueError(ev)
        return out


def caller_admitted(i: dict, ctx: dict):
    """W§5.1 "Whose call" (spec-gap 242): does the grant an invite presents admit its caller at this relay."""
    inv, g = i["invite"], i.get("grant")
    ok = (isinstance(g, dict) and g.get("verified") is True and g["identity"] == inv["to_identity"]
          and g["to"] == inv["from_identity"] and "dsip.invite" in g["scope"] and g["valid_until"] > ctx["now"]
          and g["id"] not in (ctx.get("revoked") or []))
    return {"verdict": "accept", "admitted": ok}


def run(v: dict):
    i, ctx = v["input"], v.get("context") or {}
    check = i.get("check")
    if check == "schema":
        return {"verdict": "accept"} if schema_ok(i["schema"], i["value"]) else reject("schema-invalid")
    if check == "enrol":
        return enrol(i, ctx)
    if check == "register":
        return register(i, ctx)
    if check == "gateway":
        return gateway_wake(i, ctx)
    if check == "open-hint":
        return open_hint(i)
    if check == "schedule":
        return schedule(i, ctx)
    if check == "gateway-revoke":
        return gateway_revoke(v["input"], v.get("context") or {})
    if check == "caller-admitted":
        return caller_admitted(v["input"], v.get("context") or {})
    if check == "schedule-trace":
        s = Schedules()
        return [{"emit": s.step(st["event"]), "held": s.counts()} for st in i["steps"]]
    w = Waker(ctx)
    return [{"emit": w.step(st["event"]), "registrations": sorted(w.regs)} for st in i["steps"]]
