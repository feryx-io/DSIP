"""Messaging Profile 1.0 reference semantics (v0.8 draft, cited M§n).

Spec: `v1.0/dsip-messaging-profile-v1.0.md`. Written before any Rust implementation; the
`messaging/` vectors pin this module's choices and `dsip-messaging` mirrors it.

Checks (`input.check`):
- `payload`  JSON Schema shape of a profile message or object (M§5, M§8).
- `message`  schema + stateless semantic rules for a profile message payload (M§5).
- `object`   schema + stateless rules for a decrypted content object (M§8, M§10, M§11, M§12).
- `hub-trace`, `mailbox-trace`  scripted state traces of the hub (M§6.5–M§6.8, M§7.3, M§9.3,
  M§11.2) and the mailbox (M§4.4, M§5.4–M§5.7, M§6.6, M§12.2, M§14.2).
- `resume-trace`  what a device holds durably across a restart: ack cursor and seq positions (M§5.4,
  M§8.5, spec-gap 44).

MLS itself is abstracted: traces carry what a hub or mailbox can observe (epoch, commit adds and
removes, validity, digests), exactly as relay traces abstract signatures.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator

from . import ulid as U

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIR = REPO_ROOT / "v2.0" / "dsip-messaging-schemas-draft" / "schemas"

MAX_MLS_BYTES = 131072         # M§5.1 (2.0, spec-gap 200)
MAX_LIFETIME_S = 60            # M§5.1: delivery envelopes, not records
EPHEMERAL_LIFETIME_S = 10      # M§11.2
ULID_TOLERANCE_S = 300         # M§8.1 (§20.6 applied to content)
REACTION_MAX_BYTES = 32        # M§8.2
KEY_PACKAGES_PER_DEVICE = 100  # M§5.5 RECOMMENDED bound
ORIGIN_SKEW_S = 300            # M§14.2 (spec-gap 118): origin issued_at no later than the hub deposit's + 300 s …
                               # … and no older than pending_group_ttl before it (the hub re-signs each retry; a welcome
                               # re-sent after an outage carries the same origin)
HANDOVER_WAIT_S = 300          # M§7.4 (spec-gap 71): how long a mailbox holds a new hub off for the old hub's last items

MESSAGE_SCHEMAS = ["deposit", "accepted", "sync", "items", "key-packages", "key-package-fetch", "blob-put",
                   "mailbox-config", "welcome-origin"]
OBJECT_SCHEMAS = ["content", "receipt", "activity", "archive-key", "key-agreement-key", "delegation-renewal", "call-event", "archive-record", "recording-acceptance",
                  "call-record", "profile-card", "group-record"]
MESSAGING_PROFILE = "messaging/2.0"
# objects that are state, applied once by id and never a timeline entry (spec-gaps 63, 64, 68; a card, spec-gap 193)
STATE_OBJECTS = ("receipt", "call-event", "profile-card", "group-record")

# Registries (M§17). Membership is checked here; the schemas only check token shape.
DEPOSIT_CLASSES = {"handshake", "application", "welcome", "group-info", "ephemeral", "archive", "introduction", "grant"}
FIRST_CONTACT_CLASSES = ("introduction", "grant")  # M§14.1 (spec-gap 54): carry a signed core envelope, no group
CONTENT_KINDS = {"text", "audio", "video", "image", "file", "contact", "location",
                 "device-event", "alarm-ack"}  # v0.9: the Device Events Profile's objects (E§5)
CONTENT_PURPOSES = {"message", "voice-message", "video-message", "voicemail", "attachment", "reaction",
                    "callback-request"}
RECEIPT_KINDS = {"delivered", "read", "played"}
ACTIVITIES = {"typing", "recording-audio", "recording-video", "uploading"}
MAILBOX_MODES = {"sync", "queue"}
CONVERSATION_KINDS = {"personal", "direct", "group"}
MESSAGE_GRANT_SCOPES = {"dsip.message", "dsip.invite"}  # M§14.2 condition 2

# M§5.2 class table: required and permitted class-specific fields.
_DEPOSIT_BASE = {"dsip", "type", "id", "from", "to", "issued_at", "expires_at", "group", "class", "recipient"}
DEPOSIT_REQUIRED = {
    "handshake": {"mls"},
    "application": {"mls"},
    "welcome": {"mls", "hub"},
    "group-info": {"mls"},
    "ephemeral": {"sealed"},
    "archive": {"archive", "akid", "ref_group", "ref_seq"},
    "introduction": {"envelope"},
    "grant": {"envelope"},
}
DEPOSIT_ALLOWED = {
    "handshake": {"mls", "seq", "welcome", "group_info", "ratchet_tree_blob", "grants", "origin"},
    "application": {"mls", "seq", "blobs"},
    # `seq`: the adding commit's, so the new member knows where it starts counting the group (spec-gap 83)
    "welcome": {"mls", "hub", "grants", "origin", "successor_of", "ratchet_tree_blob", "seq"},
    "group-info": {"mls", "ratchet_tree_blob", "handover_seq"},
    "ephemeral": {"sealed"},
    "archive": {"archive", "akid", "ref_group", "ref_seq"},
    "introduction": {"envelope"},
    "grant": {"envelope"},
}
INTRODUCTION_MAX_BYTES = 32768   # §19.4 (2.0, spec-gap 200)
INTRODUCTION_CARD_MAX_BYTES = 45056  # §19.4, profile-card/1.0 (spec-gap 186)
PROFILE_CARD_EXT = "profile-card/1.0"
SIZED_FIELDS = ("mls", "welcome", "group_info", "sealed", "archive")
MAX_DEPOSIT_BYTES = 294912     # M§5.1 (spec-gap 227): the bulk values of one deposit, as they stand in its payload
BULK_FIELDS = SIZED_FIELDS + ("origin", "envelope")


def deposit_bulk(p: dict) -> int:
    """M§5.1 (spec-gap 227): the lengths of a deposit's bulk values as text, `grants` entry by entry."""
    n = lambda v: len(v.encode("utf-8"))  # bytes of UTF-8: the same count wherever it is made
    return (sum(n(p[f]) for f in BULK_FIELDS if isinstance(p.get(f), str))
            + sum(n(g) for g in p.get("grants", []) if isinstance(g, str)))


def accept(**extra) -> dict:
    out = {"verdict": "accept"}
    out.update(extra)
    return out


def reject(code: str, reason: str | None = None) -> dict:
    out = {"verdict": "reject", "code": code}
    if reason:
        out["reason"] = reason
    return out


@lru_cache(maxsize=None)
def validator(name: str) -> Draft202012Validator:
    from .schema import Validator
    return Validator(json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text()))


def has_float(v) -> bool:
    """§10.3 (spec-gap 247): a number that is not an integer of the wire format, anywhere in `v`."""
    from .wire import _has_float
    return _has_float(v)


def decoded_len(b64: str) -> int:
    """Decoded length of unpadded base64url, from its length alone (alphabet is a schema check)."""
    return len(b64) * 3 // 4


def schema_ok(name: str, value) -> bool:
    return not any(True for _ in validator(name).iter_errors(value))


# ---------------------------------------------------------------- messages (M§5)

def check_message(p: dict) -> dict:
    t = p.get("type") if isinstance(p, dict) else None
    if t not in MESSAGE_SCHEMAS:
        return reject("unknown-type")
    if not schema_ok(t, p):
        return reject("schema-invalid")
    if p["expires_at"] - p["issued_at"] > MAX_LIFETIME_S:  # M§5.1
        return reject("lifetime-exceeded")
    if t == "deposit":
        return check_deposit(p)
    if t == "mailbox-config" and "mode" in p and p["mode"] not in MAILBOX_MODES:  # M§4.4, M§16
        return reject("mailbox-mode-unsupported", "mailbox.unsupported-mode")
    if t == "key-packages" and not p.get("key_packages") and "last_resort" not in p:  # M§5.5
        return reject("key-packages-empty")
    return accept()


def introduction_cap(payload) -> int:
    """§19.4 (profile-card/1.0; spec-gaps 186, 200): 45,056 for an introduction that carries `sealed` and lists the
    extension, 32,768 for every other."""
    d = payload.get("dsip") if isinstance(payload, dict) else None
    exts = d.get("extensions") if isinstance(d, dict) else None
    if "sealed" in payload and isinstance(exts, list) and PROFILE_CARD_EXT in exts:
        return INTRODUCTION_CARD_MAX_BYTES
    return INTRODUCTION_MAX_BYTES


def introduction_cap_compact(envelope: str) -> int:
    """The cap of a carried compact envelope: its payload is read for `sealed` and the extension; one that cannot be
    read as a JSON object stays at 32,768."""
    parts = envelope.split(".")
    if len(parts) != 3 or not re.fullmatch(r"[A-Za-z0-9_-]+", parts[1]) or len(parts[1]) % 4 == 1:
        return INTRODUCTION_MAX_BYTES
    from .crypto import b64url_decode
    try:
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except ValueError:
        return INTRODUCTION_MAX_BYTES
    return introduction_cap(payload) if isinstance(payload, dict) else INTRODUCTION_MAX_BYTES


def check_deposit(p: dict) -> dict:
    cls = p["class"]
    if cls not in DEPOSIT_CLASSES:  # M§5.2: class is structural, unknown is refused
        return reject("deposit-class-unsupported", "mailbox.unsupported-class")
    if cls == "ephemeral" and p["expires_at"] - p["issued_at"] > EPHEMERAL_LIFETIME_S:  # M§11.2
        return reject("lifetime-exceeded")
    present = set(p) - _DEPOSIT_BASE
    if not DEPOSIT_REQUIRED[cls] <= set(p) or not present <= DEPOSIT_ALLOWED[cls]:
        return reject("deposit-fields")
    if (cls in FIRST_CONTACT_CLASSES) != ("group" not in p) or (cls in FIRST_CONTACT_CLASSES and "recipient" not in p):
        return reject("deposit-fields")  # spec-gap 54: first-contact deposits name a recipient and no group
    if cls == "introduction" and len(p["envelope"]) > introduction_cap_compact(p["envelope"]):  # §19.4 on the compact envelope
        return reject("introduction-too-large", "transport.envelope-too-large")
    for f in SIZED_FIELDS:  # M§5.1
        if f in p and decoded_len(p[f]) > MAX_MLS_BYTES:
            return reject("object-too-large", "mailbox.object-too-large")
    if deposit_bulk(p) > MAX_DEPOSIT_BYTES:  # spec-gap 227: what fits here fits at every hop
        return reject("deposit-too-large", "mailbox.object-too-large")
    return accept()


# ---------------------------------------------------------------- objects (M§8, M§10–M§13)

def check_object(o: dict, ctx: dict) -> dict:
    if has_float(o):  # §10.3 applies to MLS plaintext too (M§8.1)
        return reject("payload-float")
    name = o.get("object") if isinstance(o, dict) else None
    foreign = ctx.get("conversation_kind") == "personal" and "self" in ctx and ctx.get("leaf_identity") != ctx["self"]
    if name not in OBJECT_SCHEMAS:
        if foreign:  # M§7.1 (spec-gap 225): of the sender, whatever the object
            return reject("personal-foreign-sender")
        return accept(effective={"render": "ignore"})  # M§8.1: unknown object ignored
    if not schema_ok(name, o):
        return reject("schema-invalid")
    if foreign:
        return reject("personal-foreign-sender")  # M§7.1 (spec-gap 225): nothing in a personal group is another's
    if name in ("content", "receipt", "activity", "profile-card"):
        if o["sender"] != ctx.get("leaf_identity"):  # M§8.1: sender = MLS leaf identity
            return reject("sender-mismatch")
        # spec-gap 52: an undisclosed read watermark travels in the personal group (M§10.5) and names the
        # conversation it describes, not the personal group's own
        private_read = name == "receipt" and o.get("kind") == "read" and ctx.get("conversation_kind") == "personal"
        if o["conversation"] != ctx.get("conversation") and not private_read:
            return reject("conversation-mismatch")
    if name in ("content", "receipt", "profile-card"):
        if abs(U.timestamp_ms(o["id"]) // 1000 - o["sent_at"]) > ULID_TOLERANCE_S:
            return reject("ulid-sent-at-mismatch")
    if name in ("archive-key", "key-agreement-key", "delegation-renewal", "call-event", "recording-acceptance", "group-record") and ctx.get("conversation_kind") != "personal":  # M§12.1, M§13.3, C§5
        return reject("personal-group-only")
    if name == "call-record":
        return check_call_record(o, ctx)
    if name == "profile-card":
        return check_profile_card_object(o, ctx)
    if name == "content":
        return check_content(o, ctx)
    if name == "receipt":
        if o["kind"] not in RECEIPT_KINDS:
            return accept(effective={"render": "ignore"})
        if o["kind"] == "read":
            ok = "through" in o and "targets" not in o
        else:
            ok = "targets" in o and "through" not in o
        return accept(effective={"receipt": o["kind"]}) if ok else reject("receipt-shape")
    if name == "activity":
        return accept(effective={"activity": o["activity"] if o["activity"] in ACTIVITIES else "active"})
    return accept()


def check_profile_card_object(o: dict, ctx: dict) -> dict:
    """M§8.6 (spec-gap 193): the sender's card as it is now, in the direct conversation with it."""
    if ctx.get("conversation_kind") != "direct":  # a card goes to one party, by the choice made for its grant
        return reject("direct-conversation-only")
    # taken only from an identity whose live grant the receiver holds, and kept as that grant's card (§19.4)
    card = take_card(o["profile"]) if ctx.get("grant_from_sender") is True else None
    if card is None:
        return accept(effective={"render": "ignore"})
    return accept(effective={"render": "ignore", "store": "profile-card", "card": card})


def check_call_record(o: dict, ctx: dict) -> dict:
    """Recording Profile C§9 (v0.13, spec-gap 121): a leg's record at the record-keeper."""
    if o["device"] != ctx.get("leaf_device"):  # the sender leaf's own device
        return reject("sender-mismatch")
    if ctx.get("conversation_kind") != "direct":  # the record-keeper's direct conversation only
        return reject("recorder-conversation-only")
    answered = o["outcome"] == "answered"
    times = [o["invited_at"]] + ([o["answered_at"]] if "answered_at" in o else []) + [o["ended_at"]]
    if ("answered_at" in o) != answered or times != sorted(times):
        return reject("call-record-invalid")
    return accept(effective={"render": "ignore", "store": "call-record"})


_KIND_BODY = {
    "text": ("text",),
    "audio": ("blob", "duration_ms"),
    "video": ("blob", "duration_ms"),
    "image": ("blob",),
    "file": ("blob", "name"),
    "contact": ("did",),
    "location": ("lat_e7", "lon_e7"),
    "device-event": ("event",),         # E§5
    "alarm-ack": ("alarm", "state"),    # E§5
}


def _str(v, nonempty=False) -> bool:
    return isinstance(v, str) and (bool(v) or not nonempty)


def _opt_str(o: dict, f: str) -> bool:
    return f not in o or isinstance(o[f], str)


def _device_event_body(e) -> bool:
    """E§5 Bodies (spec-gap 166): required members and types only; unknown members and tokens are not checked."""
    if not isinstance(e, dict):
        return False
    if "heartbeat" in e:
        h = e["heartbeat"]
        if not (isinstance(h, dict) and type(h.get("interval_s")) is int and h["interval_s"] >= 1):
            return False
    if "source" in e or "heartbeat" not in e:
        src = e.get("source")
        if not (isinstance(src, dict) and _str(src.get("address"), True) and _str(src.get("basis"))):
            return False
    if "alarm" in e:
        a = e["alarm"]
        if not (isinstance(a, dict) and _str(a.get("resource")) and _str(a.get("type"), True)
                and (a.get("severity", 0) is None or _str(a.get("severity"))) and type(a.get("cleared")) is bool
                and _opt_str(a, "qualifier") and _opt_str(a, "text")):
            return False
    return all(f not in e or isinstance(e[f], dict) for f in ("raw", "syslog_gap"))


def _alarm_ack_body(o: dict) -> bool:
    a = o["alarm"]
    return (isinstance(a, dict) and _str(a.get("resource")) and _str(a.get("type"), True) and _opt_str(a, "qualifier")
            and _str(o["state"]))


def check_content(o: dict, ctx: dict) -> dict:
    kind, purpose = o["kind"], o["purpose"]
    if kind in CONTENT_KINDS:
        if not all(f in o for f in _KIND_BODY[kind]):
            return reject("content-body")
        if kind == "device-event" and not _device_event_body(o["event"]) or kind == "alarm-ack" and not _alarm_ack_body(o):
            return reject("content-body")
        # spec-gap 165: only a gateway, delegated with dsip.events, raises alarms (E§2)
        if kind == "device-event" and "dsip.events" not in (ctx.get("leaf_capabilities") or []):
            return reject("delegation-capability")
        eff_kind = kind
    else:  # M§8.2 fallback
        eff_kind = "file" if "blob" in o else "unsupported"
    if purpose == "reaction":
        if kind != "text" or not o.get("reply_to") or len(o.get("text", "").encode("utf-8")) > REACTION_MAX_BYTES:
            return reject("reaction-invalid")
    if purpose == "voicemail" and (kind not in ("audio", "video") or "session" not in o):  # M§13.2
        return reject("content-body")
    eff_purpose = purpose if purpose in CONTENT_PURPOSES else "message"
    return accept(effective={"kind": eff_kind, "purpose": eff_purpose})


def check_conversation_update(before: dict, after: dict) -> dict:
    """M§6.3, M§7.4 (spec-gap 60): a GroupContextExtensions commit may change only the hub; `moves_to` names a new hub DID."""
    if not schema_ok("dsip-conversation", before) or not schema_ok("dsip-conversation", after):
        return reject("schema-invalid")
    if any(before.get(k) != after.get(k) for k in ("conversation", "kind", "successor_of")):
        return reject("conversation-immutable")
    moved = before["hub"]["did"] != after["hub"]["did"]
    return accept(effective={"moves_to": after["hub"]["did"] if moved else None, "hub": after["hub"]})


def check_conversation_ext(ext: dict) -> dict:
    if not schema_ok("dsip-conversation", ext):
        return reject("schema-invalid")
    return accept(effective={"kind": ext["kind"] if ext["kind"] in CONVERSATION_KINDS else "group"})


# ---------------------------------------------------------------- hub (M§6.5–M§6.8, M§7.3)

def leave_proposals(inp: dict) -> dict:
    """M§7.3 "Leaving" (spec-gap 125): a member's device and an identity's pending Remove proposals."""
    if inp["others"] > 0:
        return {"action": "ignore", "reason": "not-a-leave"}
    who = inp["proposer"]["identity"]
    leaves = {r["device"] for r in inp["roster"] if r["identity"] == who}
    removed = set()
    for r in inp["removes"]:
        if r["identity"] != who or r["device"] not in leaves:
            return {"action": "ignore", "reason": "not-own-leaves"}
        removed.add(r["device"])
    if removed != leaves:
        return {"action": "wait"}
    if who == inp["me"]:
        return {"action": "left"}
    return {"action": "commit"}


def check_roster_change(inp: dict) -> dict:
    """M§7.3 (spec-gap 126): the roster rules a member checks on a commit, the hub's being defense in depth.

    Another member identity's devices are added only by that identity; another identity's leaves are removed all
    together, or each because its delegation no longer verifies (M§6.2). The committer's own identity is free.
    """
    me = inp["committer"]
    members = {r["identity"] for r in inp["roster"]}
    if any(a["identity"] in members and a["identity"] != me for a in inp["adds"]):
        return reject("roster-adds-other-devices")
    by_ident: dict[str, list] = {}
    for r in inp["removes"]:
        by_ident.setdefault(r["identity"], []).append(r)
    for who, rs in by_ident.items():
        if who == me:
            continue
        leaves = {r["device"] for r in inp["roster"] if r["identity"] == who}
        whole = leaves <= {r["device"] for r in rs}
        lapsed = all(r.get("delegation_valid", True) is False for r in rs)
        if not (whole or lapsed):
            return reject("roster-removes-part-of-identity")
    return accept()


def check_successor_introduction(inp: dict) -> dict:
    """M§7.5 (spec-gap 226): whether a device answers an introduction that names a predecessor group with a grant of
    its own accord. A mailbox knows no roster; the device does. Anything refused here is an ordinary request."""
    who = inp["identity"]
    if who in inp.get("blocked", []):
        return reject("successor-blocked")
    g = inp.get("group")
    if g is None:
        return reject("successor-unknown-group")
    if who not in g["roster"]:
        return reject("successor-not-a-member")
    if who in inp.get("vouched", []):
        return reject("successor-already-vouched")
    return accept()


def check_standalone_proposal(inp: dict) -> dict:
    """M§6.5, M§7.3 (spec-gap 224): the one proposal that travels on its own is a leave — a Remove of a leaf of the
    proposer's own identity. Every other change is a commit carrying its proposals."""
    t = inp.get("target") or {}
    if inp.get("type") != "remove" or t.get("identity") != inp["proposer"]["identity"]:
        return reject("proposal-not-a-leave")
    return accept()


def check_personal_group(inp: dict) -> dict:
    """M§7.1 (spec-gap 225): what makes a group an identity's personal group, asked of a Welcome, of a GroupInfo and
    of every commit in one. `kind` is what the group says of itself; the test is its leaves."""
    if inp["kind"] != "personal":
        return accept()
    me = inp["identity"]
    if any(l["identity"] != me for l in inp.get("leaves", [])) or any(a["identity"] != me for a in inp.get("adds", [])):
        return reject("personal-foreign-leaf")
    held = inp.get("held")
    if inp.get("via") in ("welcome", "group-info") and held is not None and inp["group"] != held and inp.get("successor_of") != held:
        return reject("personal-second-group")
    return accept()


def check_direct_group(inp: dict) -> dict:
    """M§7.2 (spec-gap 263): a group that says `direct` holds the leaves of two identities at most: of a Welcome or a
    GroupInfo as it stands, of a commit as it leaves the group."""
    if inp["kind"] != "direct":
        return accept()
    gone = {(r["identity"], r["device"]) for r in inp.get("removes", [])}
    stay = [l for l in inp.get("leaves", []) if (l["identity"], l["device"]) not in gone]
    if len({l["identity"] for l in stay + list(inp.get("adds", []))}) > 2:
        return reject("direct-third-identity")
    return accept()


COMMIT_PROPOSALS = ("add", "remove", "update", "group-context-extensions", "external-init")


def check_commit_form(inp: dict) -> dict:
    """M§6.5 rule 2 (spec-gap 261): the proposals a commit may carry, and what one may do to the group's context."""
    proposals = inp.get("proposals", [])
    for p in proposals:
        if p["type"] not in COMMIT_PROPOSALS or (p["type"] == "external-init" and inp.get("external") is not True):
            return reject("commit-proposal-type")
    for p in proposals:
        if p["type"] == "group-context-extensions" and any(x != "dsip-conversation" for x in p.get("changes", [])):
            return reject("commit-context-extension")
    return accept()


def check_welcome_leaves(inp: dict) -> dict:
    """M§6.2 (spec-gap 265): the leaves of the group a Welcome is to; `delegation` is `leaf-delegation`'s answer."""
    if any(l["delegation"] not in ("valid", "lapsed", "unresolved") for l in inp["leaves"]):
        return reject("welcome-unauthenticated-leaf")
    if any(l["delegation"] == "unresolved" for l in inp["leaves"]):
        return reject("welcome-leaf-unresolved")  # spec-gap 269: kept until the document is had
    return accept()


def group_records(inp: dict) -> dict:
    """M§6.8 (spec-gap 264): the record of a group that counts: the highest epoch among those whose sending device has a
    leaf in the personal group now."""
    there = [r for r in inp["records"] if r["device"] in inp["leaves"]]
    best = max(there, key=lambda r: r["epoch"], default=None)
    return {"record": None if best is None else {"device": best["device"], "epoch": best["epoch"]}}


def check_item_form(inp: dict) -> dict:
    """M§6.4 (spec-gap 223): a class and what it holds. `wire` is the MLS wire format of the item's `mls`; `content`
    is what it holds — `proposal`, `commit` or `application` — which a hub can read only of a PublicMessage."""
    cls, wire, content = inp["class"], inp["wire"], inp.get("content")
    if cls == "handshake":
        if wire != "public":
            return reject("item-wire-form")
        return accept() if content in ("proposal", "commit") else reject("item-content")
    if cls == "application":
        if wire != "private":
            return reject("item-wire-form")
        if inp.get("at") == "hub":
            return accept()  # a hub cannot open it; the members can
        return accept() if content == "application" else reject("item-content")
    return accept()


def epoch_sender(inp: dict) -> dict:
    """M§6.5 rule 3 (spec-gap 223): whose an application message is. Its sender is the leaf at the sender's index in
    the tree of the message's own epoch, never in a later one; a message of the epoch before counts only while that
    leaf's device still has a leaf."""
    e, me, idx = inp["epoch"], inp["message_epoch"], inp["sender_index"]
    if me == e:
        tree = inp["leaves"]
    elif me == e - 1:
        tree = inp.get("previous_leaves")
        if tree is None:
            return reject("epoch-sender-tree-not-held")
    else:
        return reject("stale-epoch")
    leaf = tree[idx] if isinstance(idx, int) and not isinstance(idx, bool) and 0 <= idx < len(tree) else None
    if leaf is None:
        return reject("epoch-sender-no-leaf")
    if me != e and not any(l and l["device"] == leaf["device"] and l["identity"] == leaf["identity"] for l in inp["leaves"]):
        return reject("epoch-sender-removed")
    return accept(identity=leaf["identity"], device=leaf["device"])


LAPSED_LEAF_REMOVAL_S = 604800  # M§6.2 (spec-gap 222): an expired leaf is proposed for removal after 7 days


def check_commit_leaves(inp: dict) -> dict:
    """M§6.2, M§7.3 (spec-gap 222): the leaves a member commit brings and the leaf it is sent from.

    A leaf's `delegation` is `valid`, `lapsed` (signed by its subject for this device and key, no longer live) or
    `invalid`. A member has no clock every other member shares, so it refuses only what does not depend on one: an
    `invalid` leaf, and a leaf that replaces another device or another identity's. The hub (`at: "hub"`), whose
    clock is the one that orders, also refuses a leaf that is not live, and a commit sent from a leaf that is not,
    unless that commit does nothing but renew it.
    """
    hub = inp.get("at") == "hub"
    ok = (lambda d: d in ("valid", "unresolved")) if hub else (lambda d: d in ("valid", "lapsed", "unresolved"))
    sender = inp["sender"]
    if any(not ok(a["delegation"]) for a in inp.get("adds", [])):
        return reject("commit-add-unauthenticated")
    new = ([{"before": sender, "after": inp["path"]}] if inp.get("path") else []) + list(inp.get("updates", []))
    if any((u["after"]["identity"], u["after"]["device"]) != (u["before"]["identity"], u["before"]["device"]) for u in new):
        return reject("commit-leaf-replaced")
    if any(not ok(u["after"]["delegation"]) for u in new):
        return reject("commit-leaf-unauthenticated")
    if sender["delegation"] not in ("valid", "lapsed", "unresolved"):
        return reject("commit-sender-unauthenticated")  # at the hub and at a member alike: no clock is involved
    if hub and sender["delegation"] == "lapsed":
        renewal = bool(inp.get("path")) and not inp.get("adds") and not inp.get("removes") and not inp.get("updates")
        if not renewal:
            return reject("commit-sender-lapsed")
    if "unresolved" in [sender["delegation"], *(a["delegation"] for a in inp.get("adds", [])), *(u["after"]["delegation"] for u in new)]:
        return reject("commit-leaf-unresolved")  # spec-gap 269: refused by nobody, and judged by nobody yet
    return accept()


DOCUMENT_WAIT_S = 86400


def document_wait(inp: dict) -> dict:
    """M§6.2 (spec-gap 269): what becomes of the items kept for a DID document that is not held."""
    if inp.get("resolved") is True:
        return {"then": "process"}
    return {"then": "wait" if inp["now"] - inp["since"] < inp.get("max_wait_s", DOCUMENT_WAIT_S) else "judge"}


def lapsed_leaf(inp: dict) -> dict:
    """M§6.2 (spec-gap 222): whether a member's device proposes the removal of a leaf that is no longer live."""
    if inp["state"] == "revoked":
        return {"propose": True}
    if inp["state"] == "expired":
        return {"propose": inp.get("expired_for_s", 0) >= LAPSED_LEAF_REMOVAL_S}
    if inp["state"] == "rotated":  # spec-gap 228: under a key its subject retired
        if inp.get("reason") in ("compromised", "lost"):
            return {"propose": True}
        return {"propose": inp.get("rotated_for_s", 0) >= LAPSED_LEAF_REMOVAL_S}
    return {"propose": False}


def leaf_delegation(inp: dict) -> dict:
    """M§6.2 (spec-gap 228): how a leaf's delegation stands, as `commit-leaves` and `external-join-from` take it.

    `signed_by` says which of the subject's keys the signature verifies under: the one its document names now
    (`current`), one this device verified as the subject's earlier and kept (`retired`), or neither.
    """
    if inp.get("binds") is not True:
        return {"delegation": "invalid"}
    if inp.get("signed_by") == "unresolved":
        return {"delegation": "unresolved"}  # spec-gap 269: the subject's document is not held
    if inp.get("signed_by") not in ("current", "retired"):
        return {"delegation": "invalid"}
    if inp["signed_by"] == "retired":
        return {"delegation": "lapsed"}
    if inp.get("expired") is True or inp.get("revoked") is True:
        return {"delegation": "lapsed"}
    return {"delegation": "valid"}


def check_external_join(inp: dict) -> dict:
    """M§6.8 (spec-gap 62): what an external commit may do, checked alike by the hub and by every member.

    The joiner is the identity and device of the commit's own (path) leaf. It must already be a member identity, or
    the group is its own personal group; the commit adds nothing but the joiner's device; it removes only leaves of
    the joiner's identity (the stale leaves it replaces).
    """
    j = inp["joiner"]
    if [(a["identity"], a["device"]) for a in inp.get("adds", [])] != [(j["identity"], j["device"])]:
        return reject("external-join-adds")
    if not (j["identity"] in inp["roster"] or (inp.get("kind") == "personal" and j["identity"] == inp.get("owner"))):
        return reject("external-join-not-member")
    if any(r["identity"] != j["identity"] for r in inp.get("removes", [])):
        return reject("external-join-removes-other")
    return accept()


def check_external_join_from(inp: dict) -> dict:
    """M§6.8 (spec-gap 220): the GroupInfo a device may join from by external commit, checked before it builds one.

    The reference is what the device already knows of the group: the state it holds (`held`) or the `group-record`
    a sibling wrote to the personal group (`record`), whichever is at the higher epoch (`held` on a tie). A personal
    group needs none: its test is that every leaf is the device's own identity. The GroupInfo must be the same
    group, conversation, kind and hub, at no lower an epoch; every leaf's delegation was signed by its subject
    (`valid` or `lapsed`, never `invalid`); and its signer is a leaf of an identity the reference's roster names.
    Accepted, it tells the identities that came and went since the reference (rendered, M§7.3) and the hub whose
    `accepted` completes the join.
    """
    gi, me = inp["group_info"], inp["identity"]
    refs = [r for r in (inp.get("held"), inp.get("record")) if r]
    ref = max(refs, key=lambda r: r["epoch"]) if refs else None  # max keeps the first on a tie: held
    leaves = gi["leaves"]
    if ref is None and gi["kind"] != "personal":
        return reject("external-join-from-unknown-group")
    if ref is not None:
        if gi["group"] != ref["group"]:
            return reject("external-join-from-other-group")
        if gi["conversation"] != ref["conversation"] or gi["kind"] != ref["kind"]:
            return reject("external-join-from-other-conversation")
        if gi["hub"] != ref["hub"]:
            return reject("external-join-from-other-hub")
        if gi["epoch"] < ref["epoch"]:
            return reject("external-join-from-older-epoch")
    if any(l["delegation"] not in ("valid", "lapsed", "unresolved") for l in leaves):
        return reject("external-join-from-unauthenticated-leaf")
    if gi["kind"] == "personal" and any(l["identity"] != me for l in leaves):
        return reject("external-join-from-not-personal")
    known = set(ref["roster"]) if ref is not None else {me}
    if not any(l["device"] == gi["signer"] and l["identity"] in known for l in leaves):
        return reject("external-join-from-unknown-signer")
    if any(l["delegation"] == "unresolved" for l in leaves):
        return reject("external-join-from-unresolved-leaf")  # spec-gap 269: not from this one yet
    now = list(dict.fromkeys(l["identity"] for l in leaves))
    before = ref["roster"] if ref is not None else [me]
    return accept(hub=gi["hub"], added=[i for i in now if i not in before], removed=[i for i in before if i not in now])


class Hub:
    def __init__(self, ctx: dict):
        self.now = ctx["now"]
        self.kind = ctx.get("kind", "direct")
        self.owner = ctx.get("owner")
        self.group = ctx.get("group")
        self.epoch = ctx["epoch"]
        self.next_seq = ctx.get("next_seq", 1)
        self.roster = {i: set(d) for i, d in ctx["roster"].items()}
        # spec-gap 223: the leaves of the epoch before, for as long as its application messages are taken
        self.previous = {i: set(d) for i, d in ctx["previous_roster"].items()} if "previous_roster" in ctx else None
        self.digests: dict[str, int] = {}
        self.seq_class: dict[int, str] = {}
        self.pending: dict[str, list[int]] = {}
        self.group_info = False
        self.moved_to: str | None = None
        self.welcomes: dict[str, list[int]] = {}
        # Identities a commit brought in whose welcome is not yet acknowledged: their mailbox has no registration for
        # the group and would refuse a sequenced item (M§6.6), so their queue is held (spec-gap 66). A member that
        # gained a device is not among them (spec-gap 87).
        self.unregistered: set[str] = set()
        # spec-gap 119: per identity, when its queues last went from empty to not or saw a head acknowledged
        self.retention = ctx.get("mls_retention_s", MLS_RETENTION_S)
        self.waiting: dict[str, int] = {}

    def _queued(self, ident: str) -> bool:
        return bool(self.pending.get(ident)) or bool(self.welcomes.get(ident))

    def _start_clock(self, ident: str) -> None:
        if ident not in self.waiting:
            self.waiting[ident] = self.now

    def step(self, ev: dict) -> list:
        if "advance" in ev:
            self.now += ev["advance"]
            # spec-gap 119: a member that acknowledged nothing for mls_retention_s has its queues dropped
            out = []
            for i in sorted(i for i, t in self.waiting.items() if self.now - t >= self.retention):
                out.append({"dropped": {"identity": i, "pending": list(self.pending.pop(i, [])),
                                        "welcomes": list(self.welcomes.pop(i, []))}})
                self.unregistered.discard(i)
                del self.waiting[i]
            return out
        if "ack" in ev:
            return self._ack(ev["ack"]["identity"], ev["ack"]["seq"], ev["ack"].get("class", ""))
        if "refused" in ev:
            # spec-gap 227: a member's mailbox that answers a fan-out `mailbox.object-too-large` will answer every retry
            # so. The item is dropped for that member and its queue moves; any other refusal is retried (rule 5)
            r = ev["refused"]
            cls = r.get("class", "")
            q = self.welcomes.get(r["identity"], []) if cls == "welcome" else self.pending.get(r["identity"], [])
            if r["reason"] != "mailbox.object-too-large" or not q or q[0] != r["seq"]:
                return []
            return [{"skipped": {"identity": r["identity"], "seq": r["seq"], "class": cls or self.seq_class[r["seq"]]}}] \
                + self._ack(r["identity"], r["seq"], cls)
        if "restart" in ev:
            return self.restart()
        return self._deposit(ev["deposit"])

    @staticmethod
    def _error(d, reason):
        return [{"error": {"to": d["device"], "in_reply_to": d["id"], "reason": reason}}]

    def _deposit(self, d: dict) -> list:
        cls, ident = d["class"], d["identity"]
        if self.moved_to is not None and cls == "group-info" and "handover_seq" in d:
            return self._returned(d)
        if self.moved_to is not None:
            # M§7.4: after ordering the commit that moved the group, the old hub refuses further deposits for it
            return self._error(d, "mailbox.unknown-group")
        if cls not in ("handshake", "application", "ephemeral", "group-info"):
            return self._error(d, "mailbox.unsupported-class")
        if cls == "group-info":
            # M§6.5 rule 6 / M§6.8: the hub keeps the latest GroupInfo so a returning device can
            # external-join, and forwards it to the members' mailboxes. Never sequenced.
            if d["device"] not in self.roster.get(ident, ()):  # membership is of the device (spec-gap 223)
                return self._error(d, "policy.blocked")
            # spec-gap 221: the GroupInfo describes the group as this hub has it. `view` is what the daemon read of it:
            # its group id, its epoch, and its leaves (standing for the tree hash and the confirmed transcript hash).
            view = d.get("view") or {}
            if view.get("group", self.group) != self.group:
                return self._error(d, "mailbox.unknown-group")
            if view.get("epoch") != self.epoch:
                return self._error(d, "mailbox.stale-epoch")
            if {i: sorted(v) for i, v in (view.get("roster") or {}).items()} != {i: sorted(v) for i, v in self.roster.items()}:
                return self._error(d, "policy.blocked")
            self.group_info = True
            return [{"accepted": {"to": d["device"], "in_reply_to": d["id"]}}] + [
                {"fanout": {"to": i, "class": "group-info"}} for i in sorted(self.roster)
            ]
        if cls == "ephemeral":  # M§11.2: never sequenced or stored; dropped once expired (from expires_at, spec-gap 141)
            if d["expires_at"] <= self.now:
                return []
            if d["device"] not in self.roster.get(ident, ()):
                return self._error(d, "policy.blocked")
            return [{"forward": {"to": i, "class": "ephemeral"}} for i in sorted(self.roster) if i != ident]
        if d["digest"] in self.digests:  # M§9.3
            return [{"accepted": {"to": d["device"], "in_reply_to": d["id"], "seq": self.digests[d["digest"]],
                                  "duplicate": True}}]
        commit = d.get("commit")
        external = bool(commit and commit.get("external"))
        if external:  # M§6.8 (spec-gap 62)
            v = check_external_join({"kind": self.kind, "owner": self.owner, "roster": sorted(self.roster),
                                     "joiner": {"identity": ident, "device": d["device"]},
                                     "adds": commit.get("adds", []), "removes": commit.get("removes", [])})
            if v["verdict"] != "accept":
                return self._error(d, "policy.blocked")
        elif d["device"] not in self.roster.get(ident, ()):  # M§6.5 rule 1; by device (spec-gap 223)
            return self._error(d, "policy.blocked")
        e = d["epoch"]
        if cls == "application":
            if e not in (self.epoch, self.epoch - 1):  # M§6.5 rule 3
                return self._error(d, "mailbox.stale-epoch")
            # spec-gap 223: from a device that had a leaf in the epoch the message is of (that it has one now is rule 1)
            if e == self.epoch - 1 and self.previous is not None and d["device"] not in self.previous.get(ident, ()):
                return self._error(d, "policy.blocked")
            return self._sequence(d, sorted(self.roster))
        # handshake
        if e != self.epoch:  # M§6.5 rule 2
            return self._error(d, "mailbox.commit-conflict" if (commit and e == self.epoch - 1) else "mailbox.stale-epoch")
        if not commit:  # standalone proposal: sequenced, no epoch change
            p = d.get("proposal")  # spec-gap 224: only a leave; absent, the trace's proposal is one
            if p is not None and check_standalone_proposal({"proposer": {"identity": ident, "device": d["device"]},
                                                            **p})["verdict"] != "accept":
                return self._error(d, "policy.blocked")
            return self._sequence(d, sorted(self.roster))
        if not commit.get("valid", True):
            return self._error(d, "policy.blocked")
        if self.kind == "personal" and self.owner is not None and any(a["identity"] != self.owner for a in commit.get("adds", [])):
            return self._error(d, "policy.blocked")  # M§7.1 (spec-gap 225): a personal group holds its owner's devices
        roster = [{"identity": i, "device": dev} for i, devs in self.roster.items() for dev in devs]
        if check_commit_form({"external": external, "proposals": commit.get("proposals", [])})["verdict"] != "accept":
            return self._error(d, "policy.blocked")  # M§6.5 rule 2 (spec-gap 261)
        if check_direct_group({"kind": self.kind, "leaves": roster, "adds": commit.get("adds", []),
                               "removes": commit.get("removes", [])})["verdict"] != "accept":
            return self._error(d, "policy.blocked")  # M§7.2 (spec-gap 263): two identities and no third
        if check_roster_change({"committer": ident, "roster": roster, "adds": commit.get("adds", []),
                                "removes": commit.get("removes", [])})["verdict"] != "accept":
            return self._error(d, "policy.blocked")  # M§7.3: the rule every member checks too (spec-gap 126)
        carried = "group_info" in commit
        if carried:
            # spec-gap 221: a GroupInfo carried on a commit is of the group as the commit leaves it, or the commit is
            # refused; nothing has changed yet
            after = {i: set(devs) for i, devs in self.roster.items()}
            for r in commit.get("removes", []):
                after.get(r["identity"], set()).discard(r["device"])
            for a in commit.get("adds", []):
                after.setdefault(a["identity"], set()).add(a["device"])
            after = {i: sorted(v) for i, v in after.items() if v}
            gi = commit["group_info"] or {}
            if (gi.get("group", self.group) != self.group or gi.get("epoch") != self.epoch + 1
                    or {i: sorted(v) for i, v in (gi.get("roster") or {}).items()} != after
                    or d["device"] not in after.get(ident, [])):
                return self._error(d, "policy.blocked")
        targets = sorted(self.roster)
        out = self._sequence(d, targets)
        before = {i: set(devs) for i, devs in self.roster.items()}
        self.previous = before
        for r in commit.get("removes", []):
            devs = self.roster.get(r["identity"])
            if devs is not None:
                devs.discard(r["device"])
                if not devs:
                    del self.roster[r["identity"]]
        for a in commit.get("adds", []):
            self.roster.setdefault(a["identity"], set()).add(a["device"])
        self.epoch += 1
        if commit.get("moves_to"):  # M§7.4: ordered and fanned out here; everything after goes to the new hub
            self.moved_to = commit["moves_to"]
        if not external:  # an external joiner joined by its own commit; welcomes go only to identities others added
            # spec-gap 50: to every identity that gained a device, including a member adding its own new device; and
            # (spec-gap 267) one whose leaf the same commit removed: the Adds decide, not who is new to the roster
            gained = {a["identity"] for a in commit.get("adds", [])}
            # spec-gap 87: only an identity the commit brought in has no registration to receive sequenced items with
            self.unregistered |= gained - set(before)
            seq = self.digests[d["digest"]]
            for i in sorted(gained):
                # spec-gap 66: a welcome is queued and retried like any other fan-out, so an identity whose mailbox is
                # down when it is added still learns of the group. Its own queue: a member adding its own device needs
                # both the commit (its other devices) and the welcome (the new one) for the same seq.
                self._start_clock(i)
                q = self.welcomes.setdefault(i, [])
                q.append(seq)
                if len(q) == 1:
                    out.append({"fanout": {"to": i, "seq": seq, "class": "welcome"}})
        if carried:  # kept as the group's latest and handed on, as a deposited one is: to the group as it now is
            self.group_info = True
            out += [{"fanout": {"to": i, "class": "group-info"}} for i in sorted(self.roster)]
        return out

    def restart(self) -> list:
        """spec-gap 59: a hub restart keeps epoch, roster, sequence, digests and fan-out queues, and re-sends the head of
        every unacknowledged queue (M§6.5 rule 5: retry before later items)."""
        state = json.loads(json.dumps({
            "now": self.now, "kind": self.kind, "owner": self.owner, "epoch": self.epoch, "next_seq": self.next_seq,
            "roster": {i: sorted(d) for i, d in self.roster.items()}, "digests": self.digests,
            "seq_class": {str(k): v for k, v in self.seq_class.items()}, "pending": self.pending, "group_info": self.group_info,
            "moved_to": self.moved_to, "welcomes": self.welcomes, "unregistered": sorted(self.unregistered),
            "retention": self.retention, "waiting": self.waiting}))
        for k in ("now", "kind", "owner", "epoch", "next_seq", "digests", "pending", "group_info", "moved_to", "welcomes",
                  "retention", "waiting"):
            setattr(self, k, state[k])
        self.roster = {i: set(d) for i, d in state["roster"].items()}
        self.seq_class = {int(k): v for k, v in state["seq_class"].items()}
        self.unregistered = set(state["unregistered"])
        heads = [{"fanout": {"to": i, "seq": q[0], "class": self.seq_class[q[0]]}}
                 for i, q in sorted(self.pending.items()) if q and i not in self.unregistered]
        return heads + [{"fanout": {"to": i, "seq": q[0], "class": "welcome"}} for i, q in sorted(self.welcomes.items()) if q]

    def _returned(self, d: dict) -> list:
        """spec-gap 128: the group comes back to this hub, which it left. `view` is the epoch and roster of the GroupInfo
        the daemon read (it names this hub); numbering goes on from `handover_seq` + 1, never reusing a seq this hub gave
        (M§12.2), and what was ordered before the group left keeps draining."""
        view = d.get("view") or {}
        if view.get("group", self.group) != self.group:  # spec-gap 221: the GroupInfo is of the group the deposit names
            return self._error(d, "mailbox.unknown-group")
        self.previous = None  # spec-gap 223: the hub did not see the epoch before the one it is handed
        roster = {i: set(devs) for i, devs in (view.get("roster") or {}).items()}
        if d["device"] not in roster.get(d["identity"], ()):  # of the device, as everywhere (spec-gap 223)
            return self._error(d, "policy.blocked")
        if d["handover_seq"] < self.next_seq:
            return self._error(d, "policy.blocked")
        self.moved_to = None
        self.epoch = view["epoch"]
        self.roster = roster
        self.next_seq = d["handover_seq"] + 1
        self.group_info = True
        return [{"accepted": {"to": d["device"], "in_reply_to": d["id"]}}] + [
            {"fanout": {"to": i, "class": "group-info"}} for i in sorted(self.roster)
        ]

    def _sequence(self, d: dict, targets: list) -> list:
        seq = self.next_seq
        self.next_seq += 1
        self.digests[d["digest"]] = seq
        self.seq_class[seq] = d["class"]
        out = [{"accepted": {"to": d["device"], "in_reply_to": d["id"], "seq": seq}}]
        for i in targets:  # M§6.5 rule 5: per-mailbox seq order, retry before later items
            self._start_clock(i)
            q = self.pending.setdefault(i, [])
            q.append(seq)
            # spec-gap 66: nothing goes to a mailbox the commit brought in before it acknowledges its welcome — until then
            # it has no registration for the group and would refuse the item (M§6.6); a member that gained a device is
            # registered and gets the commit at once (spec-gap 87)
            if len(q) == 1 and i not in self.unregistered:
                out.append({"fanout": {"to": i, "seq": seq, "class": d["class"]}})
        return out

    def _ack(self, ident: str, seq: int, cls: str = "") -> list:
        q = self.welcomes.get(ident, []) if cls == "welcome" else self.pending.get(ident, [])
        if not q or q[0] != seq:
            return []
        q.pop(0)
        # spec-gap 119: progress restarts the clock; nothing left queued stops it
        if self._queued(ident):
            self.waiting[ident] = self.now
        else:
            self.waiting.pop(ident, None)
        if q and (cls == "welcome" or ident not in self.unregistered):
            # the hold behind an unacknowledged welcome applies here too: the queue moves, nothing is sent (spec-gap 87)
            return [{"fanout": {"to": ident, "seq": q[0], "class": cls or self.seq_class[q[0]]}}]
        if cls == "welcome" and ident in self.unregistered:
            # the group is registered now: whatever waited behind the welcome goes (a member that gained a device
            # waited for nothing: its head went out with the commit, spec-gap 87)
            self.unregistered.discard(ident)
            waiting = self.pending.get(ident, [])
            if waiting:
                return [{"fanout": {"to": ident, "seq": waiting[0], "class": self.seq_class[waiting[0]]}}]
        return []

    def snapshot(self) -> dict:
        return {"epoch": self.epoch, "next_seq": self.next_seq,
                "roster": {i: sorted(d) for i, d in sorted(self.roster.items())},
                "pending": {i: list(q) for i, q in sorted(self.pending.items()) if q},
                "group_info": self.group_info, "moved_to": self.moved_to,
                "welcomes": {i: list(q) for i, q in sorted(self.welcomes.items()) if q}}


# ---------------------------------------------------------------- mailbox (M§4.4, M§5, M§6.6, M§12.2, M§14.2)

def cursor(n: int) -> str:
    return f"c:{n:016x}"


def cursor_num(c) -> int | None:
    """The number of a cursor in the form `cursor` gives one; the first issued is 1. Any other string was never issued
    (M§5.4, spec-gap 253): cursors are opaque, so another spelling of one is not that one."""
    try:
        n = int(c[2:], 16)
    except (TypeError, ValueError):
        return None
    return n if n > 0 and c == cursor(n) else None


class Mailbox:
    def __init__(self, ctx: dict):
        self.now = ctx["now"]
        self.owner = ctx["owner"]
        self.serves = set(ctx.get("serves", [self.owner]))
        self.devices = sorted(ctx["devices"])
        self.mode = ctx.get("mode", "sync")
        self.admit = ctx.get("admit", "grant")
        self.pending_ttl = ctx.get("pending_group_ttl", 604800)
        self.pending_max = ctx.get("pending_group_max_items", 500)
        # M§4.3 quota_bytes (spec-gap 99): None = unlimited; items carry the `size` their deposit declared
        self.quota = ctx.get("quota_bytes")
        self.handover_wait = ctx.get("handover_wait", HANDOVER_WAIT_S)
        self.groups = {g: {"hub": r["hub"], "state": r["state"], "since": self.now, "items": 0}
                       for g, r in ctx.get("groups", {}).items()}
        # M§5.5 (spec-gap 260): the end of each KeyPackage, None for one that has none; the one-time ones oldest first
        self.kp = {dv: {"one_time": [None] * k.get("one_time", 0), "last_resort": [None] if k.get("last_resort") else []}
                   for dv, k in ctx.get("key_packages", {}).items()}
        self.revoked: set[str] = set()
        self.items: list[dict] = []
        self.counter = 0
        self.acks: dict[str, int] = {}
        self.bound: set[str] = set()
        self.archived: dict[tuple, str] = {}
        self.intro_limit = ctx.get("intro_limit", 5)
        self.intro_window = ctx.get("intro_window", 3600)
        self.inbox_cap = ctx.get("inbox_cap", 16)
        self.intro_log: dict[str, list] = {}
        self.introductions_sent: list = []  # mailbox-config introductions_sent (spec-gap 81), durable
        self.introductions: dict = {}  # mailbox-config introductions (spec-gap 239): id → the identity introduced to
        self.grants_held: dict = {}  # mailbox-config grants_held (spec-gap 241): grant id → the identity that issued it
        self.link_until: dict = dict(ctx.get("delegation_until", {}))  # device → its delegation's end (M§4.3, spec-gap 234)

    # --- helpers
    @staticmethod
    def _error(to, eid, reason):
        return [{"error": {"to": to, "in_reply_to": eid, "reason": reason}}]

    def _grant_ok(self, grant, grantee: str, target: str) -> bool:
        return (isinstance(grant, dict) and grant.get("from") == target and grant.get("to") == grantee
                and bool(MESSAGE_GRANT_SCOPES & set(grant.get("scope", [])))
                and grant.get("valid_until", 0) > self.now and grant.get("id") not in self.revoked)

    def _used(self) -> int:
        return sum(it.get("size", 0) for it in self.items)

    def _over_quota(self, e: dict) -> bool:
        """spec-gap 99: would storing this deposit's `size` take the owner past quota_bytes?"""
        return self.quota is not None and self._used() + e.get("size", 0) > self.quota

    def _store(self, cls: str, group: str, **extra) -> tuple[str, list]:
        if cls == "group-info":  # M§5.2: latest per group only
            self.items = [it for it in self.items if not (it["group"] == group and it["class"] == "group-info")]
        self.counter += 1
        c = cursor(self.counter)
        self.items.append({"cursor": c, "n": self.counter, "class": cls, "group": group, **extra})
        return c, [{"push": {"to": dv, "cursor": c}} for dv in sorted(self.bound) if dv != extra.get("depositor")]

    # --- events
    OWNER_OPS = ("sync", "config", "archive", "kp_upload", "forward", "forward_failed")

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        if name in self.OWNER_OPS and self.link_until.get(e["device"], self.now + 1) <= self.now:
            # M§4.3 (spec-gap 234): access lasts as long as the delegation the device bound with
            return self._error(e["device"], e["id"], "policy.blocked")
        return getattr(self, "_" + name.replace("-", "_"))(e)

    def _delegation(self, e: dict) -> list:
        """The device bound again with a delegation that verified, lasting to `until`."""
        self.link_until[e["device"]] = e["until"]
        return []

    def _first_contact(self, e: dict) -> list:
        """M§14.1 (spec-gap 54): an introduction or grant deposited for an identity, under §19.4's relay rules."""
        keys = ["sender:" + e["sender_identity"], "inbox:" + e["recipient"]]
        expected = self.introductions.get(e.get("session")) if e["kind"] == "grant" else None
        contacts = False  # M§4.4 (spec-gap 241): a follower or a repeat, which the quota bounds in the inbox's place
        if expected is not None:
            # M§5.7 (spec-gap 239): the answer to an introduction is the introduced identity's; another's is
            # unsolicited and leaves the entry for the real one
            if expected == e["sender_identity"]:
                del self.introductions[e["session"]]
                if e["session"] in self.introductions_sent:
                    self.introductions_sent.remove(e["session"])
                self.grants_held[e["id"]] = e["sender_identity"]  # spec-gap 241: the owner holds it from here
                keys = []
        elif e["kind"] == "grant" and e.get("session") in self.introductions_sent:
            # M§14.1 (spec-gap 81): a grant answering an introduction the owner sent is the reply it asked for — not
            # metered, and the entry is consumed: one introduction, one answer. Any other grant is an unsolicited write
            # into the mailbox and takes the introduction budget below.
            self.introductions_sent.remove(e["session"])
            keys = []
        elif e["kind"] == "grant" and self.grants_held.get(e.get("session")) == e["sender_identity"]:
            # M§5.7 (spec-gap 241): a grant that follows a grant the owner holds, from the identity that issued it,
            # is an existing contact's; it takes the entry's place, so its own follower is solicited in turn
            if e["recipient"] in self.serves and self._over_quota(e):
                return self._error(e["from"], e["id"], "mailbox.quota-exceeded")  # the entry stays for the retry
            contacts = True
            del self.grants_held[e["session"]]
            self.grants_held[e["id"]] = e["sender_identity"]
            keys = []
        if keys and e["kind"] == "grant" and self.grants_held.get(e["id"]) == e["sender_identity"]:
            # M§5.7 (spec-gap 241): the same grant deposited again, whatever its `session` names by now
            if e["recipient"] in self.serves and self._over_quota(e):
                return self._error(e["from"], e["id"], "mailbox.quota-exceeded")
            contacts, keys = True, []
        # §19.4 (spec-gap 240): an introduction bearing a valid contact token is outside the limit and the bounds
        counted = bool(keys) and not (e["kind"] == "introduction" and e.get("token") is True)

        def window(k: str) -> list:
            self.intro_log[k] = [t for t in self.intro_log.get(k, []) if t > self.now - self.intro_window]
            return self.intro_log[k]
        if counted:  # §19.4: the sender's own limit is the only one answered
            log = window("sender:" + e["sender_identity"])
            if len(log) >= self.intro_limit:
                return [{"error": {"to": e["from"], "in_reply_to": e["id"], "reason": "policy.rate-limited",
                                   "retry_after": log[0] + self.intro_window - self.now}}]
            log.append(self.now)
        accepted = [{"accepted": {"to": e["from"], "in_reply_to": e["id"]}}]
        if e["recipient"] not in self.serves:
            return accepted  # §19.4 anti-enumeration: accepted and dropped, indistinguishable from delivery
        if counted:
            # §19.4 (spec-gap 240): the inbox bounds what is held and never answers. At its rate or its hold bound
            # the oldest counted item held gives way to the new one.
            log = window("inbox:" + e["recipient"])
            held = [it for it in self.items if it.get("counted") == e["recipient"]]  # the inbox is the recipient's
            if held and (len(log) >= self.intro_limit or len(held) >= self.inbox_cap):
                self.items.remove(held[0])
            elif len(held) >= self.inbox_cap:
                return accepted  # a bound of 0 holds nothing
            log.append(self.now)
        c, pushes = self._store(e["kind"], "", expires_at=e["expires_at"], **({"counted": e["recipient"]} if counted else {}),
                                **({"size": e.get("size", 0)} if contacts else {}))
        return [{"accepted": {"to": e["from"], "in_reply_to": e["id"], "cursor": c}}] + pushes

    def _advance(self, n: int) -> list:
        self.now += n
        out = []
        for d in sorted(d for d in self.bound if self.link_until.get(d, self.now + 1) <= self.now):
            self.bound.discard(d)  # M§4.3 (spec-gap 234): the binding ends with the delegation; registration and KeyPackages stay
            out.append({"close": {"device": d, "reason": "delegation-expired"}})
        # §19.4: a held introduction or grant is kept only until its envelope expires (at expires_at, spec-gap 141)
        self.items = [it for it in self.items if it.get("expires_at") is None or it["expires_at"] > self.now]
        for g in [g for g, r in self.groups.items() if r["state"] == "pending" and r["since"] + self.pending_ttl < self.now]:
            del self.groups[g]  # M§6.6: unconfirmed pending group dropped with its items
            self.items = [it for it in self.items if not (it["group"] == g and it["class"] != "archive")]
        return out

    def _welcome(self, e: dict) -> list:
        if e["recipient"] not in self.serves:
            return self._error(e["from"], e["id"], "transport.unknown-recipient")
        adder = e.get("adder_identity")
        if e.get("via_hub"):
            # M§14.2 (spec-gap 46): a hub-forwarded welcome proves its adder only by `origin`, the adder
            # device's signed deposit for this group; the hub connection proves nothing. Its age (spec-gap 118): not
            # from the future beyond 300 s of skew, and not older than the pending-group retention — the hub re-signs
            # every retry, so a welcome delivered after an outage carries an origin as old as the outage.
            o = e.get("origin")
            if o is None or o["group"] != e["group"]:
                return self._error(e["from"], e["id"], "policy.blocked")
            age = e["issued_at"] - o["issued_at"]
            if age < -ORIGIN_SKEW_S or age > self.pending_ttl:
                return self._error(e["from"], e["id"], "policy.blocked")
            adder = o["identity"]
        # spec-gap 226: `successor_of` authorizes nothing here; a successor's creator presents a grant like anyone
        ok = self.admit == "open" or adder == self.owner or self._grant_ok(e.get("grant"), adder, e["recipient"])
        if not ok:  # M§14.2
            return self._error(e["from"], e["id"], "policy.first-contact-required")
        if e.get("digest") is not None:
            # spec-gap 66: the hub retries a welcome it saw no acknowledgement for. A redelivery is the same MLS bytes
            # (M§9.3), not merely another welcome for the group: adding a sibling device sends a new one (M§6.7).
            # Among the welcomes still held for that group: one dropped with an expired pending registration is held no
            # more, and the same bytes for another group are not this group's welcome (spec-gap 94).
            for it in self.items:
                if it["class"] == "welcome" and it["group"] == e["group"] and it.get("digest") == e["digest"]:
                    return [{"accepted": {"to": e["from"], "in_reply_to": e["id"], "cursor": it["cursor"], "duplicate": True}}]
        if self._over_quota(e):
            return self._error(e["from"], e["id"], "mailbox.quota-exceeded")
        if e["group"] not in self.groups:
            self.groups[e["group"]] = {"hub": e["hub"], "state": "pending", "since": self.now, "items": 0}
        c, pushes = self._store("welcome", e["group"], digest=e.get("digest"), size=e.get("size", 0))
        return [{"accepted": {"to": e["from"], "in_reply_to": e["id"], "cursor": c}}] + pushes

    def _hub_deposit(self, e: dict) -> list:
        if e["recipient"] not in self.serves:
            return self._error(e["from"], e["id"], "transport.unknown-recipient")
        reg = self.groups.get(e["group"])
        prev = reg.get("previous") if reg else None
        late = False  # an item of the previous hub arriving after the wait for it expired (spec-gap 71)
        out = []
        if reg is not None and prev is not None and e["from"] == prev["hub"] and reg["hub"] != e["from"]:
            # spec-gap 60: the previous hub still delivers what it ordered, through the commit that moved the group
            if e.get("seq") is None or e["seq"] > prev["through"]:
                return self._error(e["from"], e["id"], "mailbox.unknown-group")
            if prev.get("released") is not None and e["seq"] > prev["released"] and e["seq"] not in prev["late"]:
                # spec-gap 71: after the wait, what the previous hub still delivers at or below handover_seq is stored
                # (the owner's devices fill their gap with it); what was stored before is a redelivery as usual
                late = True
        elif reg is None or reg["hub"] != e["from"]:  # M§6.6
            return self._error(e["from"], e["id"], "mailbox.unknown-group")
        elif prev is not None:
            if reg.get("high_seq", 0) < prev["through"] and prev.get("released") is None:
                if self.now - prev["since"] < self.handover_wait:
                    # spec-gap 60: not before the previous hub's items through the move are stored (the new hub retries)
                    return self._error(e["from"], e["id"], "mailbox.unknown-group")
                # spec-gap 71: the previous hub did not finish within handover_wait of the owner naming the new one;
                # the new hub is admitted and the missing seqs are left to the owner's devices (M§6.5 gap handling)
                prev["released"], prev["late"] = reg.get("high_seq", 0), []
                out.append({"handover_expired": {"group": e["group"], "hub": prev["hub"],
                                                 "missing": list(range(prev["released"] + 1, prev["through"] + 1))}})
            if e.get("seq") is not None and e["seq"] <= prev["through"]:
                # spec-gap 60: the new hub continues the numbering — and the expiry just noticed is still announced
                # (spec-gap 88)
                return out + self._error(e["from"], e["id"], "policy.blocked")
        if e["class"] == "ephemeral":  # M§11.2: pushed to bound devices, never stored, never acknowledged
            if e.get("expires_at") is not None and e["expires_at"] <= self.now:
                return out  # M§11.2: dropped at expires_at (spec-gap 49: the originating deposit's)
            return out + [{"push": {"to": dv, "class": "ephemeral"}} for dv in sorted(self.bound)]
        seq = e.get("seq")
        if seq is not None and seq <= reg.get("high_seq", 0) and not late:
            # spec-gap 59: a hub retries an unacknowledged fan-out (M§6.5 rule 5) and delivers in seq order, so a seq at
            # or below the highest stored for the group is a redelivery: acknowledged, duplicate, not stored or pushed
            # again (with the original cursor while the item is still retained)
            acc = {"to": e["from"], "in_reply_to": e["id"], "duplicate": True}
            # by group and seq, across a registration the owner left and made again; an archive record shares the seq
            # space (its ref_seq) and is never the item (spec-gap 92)
            c = next((it["cursor"] for it in self.items
                      if it["group"] == e["group"] and it.get("seq") == seq and it["class"] != "archive"), None)
            if c is not None:
                acc["cursor"] = c
            return [{"accepted": acc}]
        if reg["state"] == "pending" and reg["items"] >= self.pending_max:
            return self._error(e["from"], e["id"], "mailbox.quota-exceeded")
        if self._over_quota(e):
            return out + self._error(e["from"], e["id"], "mailbox.quota-exceeded")
        reg["items"] += 1
        if late:
            prev["late"].append(seq)
        elif seq is not None:
            reg["high_seq"] = seq
        c, pushes = self._store(e["class"], e["group"], seq=seq, size=e.get("size", 0))
        return out + [{"accepted": {"to": e["from"], "in_reply_to": e["id"], "cursor": c}}] + pushes

    def _forward_failed(self, e: dict) -> list:
        # M§9.4 (spec-gap 72): a forwarded deposit the mailbox could not hand to the hub (connection refused or lost)
        # is answered mailbox.hub-unreachable so the device keeps it pending and retries with the §13.2 backoff
        return self._error(e["device"], e["id"], "mailbox.hub-unreachable")

    def _forward(self, e: dict) -> list:
        # M§5.2, M§6.6 (spec-gap 45): an owner device's deposit addressed to another service is forwarded
        # unchanged, only to the hub registered for its group; the mailbox stores nothing
        if e["identity"] != self.owner:
            return self._error(e["device"], e["id"], "policy.blocked")
        reg = self.groups.get(e["group"])
        if reg is None or reg["hub"] != e["to"]:
            return self._error(e["device"], e["id"], "mailbox.unknown-group")
        return [{"forward": {"to": e["to"], "id": e["id"]}}]

    def _sync(self, e: dict) -> list:
        dev = e["device"]
        since = e.get("since")
        n_since = 0
        if since is not None:
            n_since = cursor_num(since)
            if n_since is None or n_since > self.counter:
                return self._error(dev, e["id"], "mailbox.cursor-invalid")
        if "ack_through" in e:
            n_ack = cursor_num(e["ack_through"])
            if n_ack is None or n_ack > self.counter:
                return self._error(dev, e["id"], "mailbox.cursor-invalid")
            self.acks[dev] = max(self.acks.get(dev, 0), n_ack)
            if self.mode == "queue":  # M§4.4: deleted once every registered device has acknowledged
                floor = min(self.acks.get(dv, 0) for dv in self.devices)
                self.items = [it for it in self.items if it["n"] > floor]
        if e.get("live"):
            self.bound.add(dev)
        limit = e.get("limit", 200)
        avail = [it for it in self.items if it["n"] > n_since]
        page = avail[:limit]
        nxt = page[-1]["cursor"] if len(avail) > limit else None
        return [{"items": {"to": dev, "in_reply_to": e["id"], "cursors": [it["cursor"] for it in page], "next": nxt}}]

    def _unbind(self, e: dict) -> list:
        self.bound.discard(e["device"])
        return []

    def _config(self, e: dict) -> list:
        dev = e["device"]
        if "mode" in e and e["mode"] not in MAILBOX_MODES:
            return self._error(dev, e["id"], "mailbox.unsupported-mode")
        if "mode" in e:
            self.mode = e["mode"]
        if "admit" in e:
            self.admit = e["admit"]
        for g in e.get("groups", []):
            if g["state"] == "left":
                self.groups.pop(g["group"], None)
            elif g["group"] in self.groups:
                reg = self.groups[g["group"]]
                reg["state"] = "joined"
                if "hub" in g and g["hub"] != reg["hub"]:
                    # M§7.4 (spec-gap 60): an owner device that processed the commit moving the group names the new hub
                    # and the seq of that commit; the old hub's items through it are still admitted
                    reg["previous"] = {"hub": reg["hub"], "through": g.get("handover_seq", reg.get("high_seq", 0)),
                                       "since": self.now}  # spec-gap 71: the wait for the old hub starts here
                    reg["hub"] = g["hub"]
            elif "hub" in g:
                self.groups[g["group"]] = {"hub": g["hub"], "state": "joined", "since": self.now, "items": 0}
        self.revoked |= set(e.get("revoked_grants", []))
        dropped = set(e.get("dropped_contacts", []))  # M§5.7 (spec-gap 241): removed before this message's lists are added
        self.grants_held = {g: frm for g, frm in self.grants_held.items() if frm not in dropped}
        gone = {i for i, to in self.introductions.items() if to in dropped}
        self.introductions = {i: to for i, to in self.introductions.items() if i not in gone}
        self.introductions_sent = [i for i in self.introductions_sent if i not in gone]
        self.introductions_sent += [i for i in e.get("introductions_sent", []) if i not in self.introductions_sent]
        self.introductions.update({i["id"]: i["to"] for i in e.get("introductions", [])})
        self.grants_held.update({g["id"]: g["from"] for g in e.get("grants_held", [])})
        out = [{"accepted": {"to": dev, "in_reply_to": e["id"]}}]
        for d in e.get("revoked_devices", []):
            # spec-gap 57: a revoked device loses its binding now, its registration and its KeyPackages
            if d in self.bound:
                self.bound.discard(d)
                out.append({"close": {"device": d, "reason": "delegation-revoked"}})
            self.devices = [x for x in self.devices if x != d]
            self.kp.pop(d, None)
        return out

    def _archive(self, e: dict) -> list:
        dev = e["device"]
        if self.mode == "queue":  # M§12.2
            return self._error(dev, e["id"], "mailbox.unsupported-class")
        key = (e["ref_group"], e["ref_seq"])
        if key in self.archived:
            return [{"accepted": {"to": dev, "in_reply_to": e["id"], "cursor": self.archived[key], "duplicate": True}}]
        if self._over_quota(e):
            return self._error(dev, e["id"], "mailbox.quota-exceeded")
        c, pushes = self._store("archive", e["ref_group"], depositor=dev, size=e.get("size", 0))
        self.archived[key] = c
        return [{"accepted": {"to": dev, "in_reply_to": e["id"], "cursor": c}}] + pushes

    def _kp_live(self, dev: str) -> dict:
        """M§5.5 (spec-gap 260): what a device has here that has not ended (§12.9: the end is the first instant it has)."""
        return {what: [u for u in ends if u is None or u > self.now]
                for what, ends in self.kp.get(dev, {"one_time": [], "last_resort": []}).items()}

    def _kp_upload(self, e: dict) -> list:
        dev = e["device"]
        if dev not in self.devices:
            return self._error(dev, e["id"], "policy.blocked")
        until = e.get("until")
        if until is not None and until <= self.now:  # M§5.5 (spec-gap 260): ended already
            return self._error(dev, e["id"], "policy.blocked")
        k = self._kp_live(dev)
        k["one_time"] = (k["one_time"] + [until] * e.get("count", 0))[-KEY_PACKAGES_PER_DEVICE:]  # the oldest give way
        if e.get("last_resort"):
            k["last_resort"] = [until]
        self.kp[dev] = k
        return [{"accepted": {"to": dev, "in_reply_to": e["id"]}}]

    def _kp_fetch(self, e: dict) -> list:
        if e["target"] not in self.serves:
            return self._error(e["from"], e["id"], "transport.unknown-recipient")
        who = e["from_identity"]
        # M§7.5 (spec-gap 226, replacing spec-gap 61's exemption): `successor_of` authorizes nothing at a mailbox
        if not (self.admit == "open" or who == e["target"] or self._grant_ok(e.get("grant"), who, e["target"])):
            return self._error(e["from"], e["id"], "policy.first-contact-required")
        served = {}
        for dv in self.devices:  # M§5.5: one per device, single use, then last resort
            k = self._kp_live(dv)
            if dv in self.kp:
                self.kp[dv] = k
            if k["one_time"]:
                k["one_time"].pop(0)
                served[dv] = "one-time"
            elif k["last_resort"]:
                served[dv] = "last-resort"
        if not served:
            return self._error(e["from"], e["id"], "mailbox.no-key-packages")
        return [{"key_packages": {"to": e["from"], "in_reply_to": e["id"], "devices": served}}]

    def _restart(self, _e) -> list:
        """spec-gap 59: a mailbox restart keeps everything durable and loses its live bindings (connections)."""
        state = json.loads(json.dumps({
            "now": self.now, "owner": self.owner, "serves": sorted(self.serves), "devices": self.devices, "mode": self.mode,
            "admit": self.admit, "pending_ttl": self.pending_ttl, "pending_max": self.pending_max, "groups": self.groups,
            "handover_wait": self.handover_wait,
            "kp": self.kp, "revoked": sorted(self.revoked), "items": self.items, "counter": self.counter, "acks": self.acks,
            "archived": [[g, s, c] for (g, s), c in self.archived.items()], "intro_limit": self.intro_limit,
            "intro_window": self.intro_window, "inbox_cap": self.inbox_cap, "intro_log": self.intro_log,
            "introductions_sent": self.introductions_sent, "introductions": self.introductions, "grants_held": self.grants_held,
            "link_until": self.link_until,
            "quota": self.quota}))
        for k in ("now", "owner", "devices", "mode", "admit", "pending_ttl", "pending_max", "handover_wait", "groups", "kp",
                  "items", "counter", "acks", "intro_limit", "intro_window", "inbox_cap", "intro_log", "introductions_sent",
                  "introductions", "grants_held", "link_until", "quota"):
            setattr(self, k, state[k])
        self.serves, self.revoked = set(state["serves"]), set(state["revoked"])
        self.archived = {(g, s): c for g, s, c in state["archived"]}
        self.bound = set()  # volatile: a device re-binds with sync live
        return []

    def snapshot(self) -> dict:
        return {"items": [it["cursor"] for it in self.items],
                "groups": {g: r["state"] for g, r in sorted(self.groups.items())},
                "key_packages": {dv: {"one_time": len(k["one_time"]), "last_resort": bool(k["last_resort"])}
                                 for dv, k in ((dv, self._kp_live(dv)) for dv in sorted(self.kp))},
                **({"used_bytes": self._used()} if self.quota is not None else {})}


# ---------------------------------------------------------------- tranche 2: client rules (M§6.5, M§7.2, M§7.5, M§10, M§11, M§13.2)

VOICEMAIL_REJECT_REASONS = {"user.no-answer", "user.declined", "endpoint.busy", "endpoint.unavailable"}  # M§13.2
MEDIA_KINDS = ("audio", "video")
DELIVERED_MAX_GROUP = 32      # M§10.2: no delivered receipts in larger groups
RECEIPT_MAX_TARGETS = 256     # M§10.2
READ_MIN_INTERVAL_S = 5       # M§10.3
ACTIVITY_REFRESH_S = 5        # M§11.2
GAP_TIMEOUT_S = 300           # M§6.5
HUB_TIMEOUT_S = 86400         # M§9.4 RECOMMENDED: a hub unreachable this long triggers a successor group (M§7.5)
RETRY_INITIAL_S = 1           # §13.2 backoff: initial 1 s, factor 2, max 60 s (the ceiling; hosts add full jitter)
RETRY_MAX_S = 60


def call_event_decision(inp: dict) -> dict:
    """M§13.3 (spec-gap 63): whether a callee device sends a `call-event` for a leg that ended, and with what outcome.

    A leg that never alerted, or was answered on this device, sends nothing; nor does one cancelled with
    `session.answered-elsewhere` (§12.7). A leg this device rejected on the user's decision is `declined`; any other
    alerted, unanswered leg is `missed`.
    """
    if not inp.get("alerted") or inp.get("answered_here"):
        return {"send": False}
    reason = inp.get("reason", "")
    if reason == "session.answered-elsewhere":
        return {"send": False}
    if inp.get("ended_by") == "local" and reason == "user.declined":
        return {"send": True, "outcome": "declined"}
    return {"send": True, "outcome": "missed"}


def peer_timeline(inp: dict) -> dict:
    """M§13.3 (spec-gap 63): one timeline per peer identity from its conversation's content (in seq order) and the
    personal group's call events for that peer (in seq order).

    Call events collapse by `session` (every alerted device of the identity may send one; the first by seq is kept).
    A call is placed before the first content item whose `at` is later than the call's, content never moving relative
    to other content (M§8.5: time does not reorder history).
    """
    calls, seen, collapsed = [], set(), []
    for cev in inp.get("calls", []):
        if cev["session"] in seen:
            collapsed.append(cev["session"])
            continue
        seen.add(cev["session"])
        calls.append(cev)
    calls.sort(key=lambda cev: cev["at"])  # stable: equal times keep seq order
    out, k = [], 0
    for item in inp.get("content", []):
        while k < len(calls) and calls[k]["at"] < item["at"]:
            out.append("call:" + calls[k]["session"])
            k += 1
        out.append("content:" + item["id"])
    out += ["call:" + cev["session"] for cev in calls[k:]]
    return {"timeline": out, "collapsed": collapsed}


def voicemail_offer(inp: dict) -> dict:
    """M§13.2: may the caller's client offer to record a voicemail after this attempt outcome, and of which kind:
    `video` only when the attempt offered video (`call_video`) and the callee's entry `accepts` `video` (spec-gap 184).
    The callee's `greeting` is shown with an offer and only then (M§13.4, spec-gap 276)."""
    from .registry import REASONS
    vm = inp.get("voicemail")
    if not isinstance(vm, dict) or not inp.get("can_send"):
        return {"offer": False}
    out = inp.get("outcome", {})
    t, reason = out.get("type"), out.get("reason", "")
    if t == "reject":
        ok = reason in VOICEMAIL_REJECT_REASONS or (reason not in REASONS and reason.split(".")[0] == "endpoint")
    else:
        # spec-gap 276: or the caller gave up on a call that had rung, to leave a message instead
        ok = t == "cancel" and (reason == "session.timeout" or (reason == "user.cancelled" and out.get("rang") is True))
    if not ok:
        return {"offer": False}
    video = inp.get("call_video") is True and "video" in (inp.get("accepts") or [])
    res = {"offer": True, "kind": "video" if video else "audio"}
    if "max_duration_s" in vm:
        res["max_duration_s"] = vm["max_duration_s"]
    if inp.get("greeting"):
        res["greeting"] = inp["greeting"]
    return res


def select_direct(candidates: list) -> dict:
    """M§7.2: converge on the lowest conversation ULID, after the §20.6 consistency check."""
    kept, discarded = [], []
    for c in candidates:
        conv = c["conversation"]
        if not U.is_valid(conv) or abs(U.timestamp_ms(conv) // 1000 - c["issued_at"]) > ULID_TOLERANCE_S:
            discarded.append(conv)
        else:
            kept.append(conv)
    return {"winner": min(kept) if kept else None, "discarded": discarded}


def check_successor(inp: dict) -> dict:
    """M§7.5: a successor is accepted only from a predecessor member re-adding predecessor members."""
    pred = set(inp["predecessor_roster"])
    if inp["creator"] in pred and set(inp["roster"]) <= pred:
        return accept()
    return reject("successor-invalid")


def select_successor(candidates: list) -> dict:
    """M§7.5: lowest group_id wins, compared as the decoded ULID, not as base64url text."""
    from .crypto import b64url_decode
    kept, discarded = [], []
    for g in candidates:
        try:
            u = b64url_decode(g).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            u = None
        if u is not None and U.is_valid(u):
            kept.append((u, g))
        else:
            discarded.append(g)
    return {"winner": min(kept)[1] if kept else None, "discarded": discarded}


class SuccessorTracker:
    """A device converging on one successor per dead group (M§7.5; spec-gap 61).

    `groups` are the groups the device is (or was) a member of, with their last known roster by identity. A successor
    welcome for an unknown group, or failing `check_successor`, is a new conversation under first contact. Valid
    successors of one predecessor are candidates: the device keeps only the lowest `group_id` (decoded ULID),
    declining any other and leaving one it had kept when a lower one appears. A request to create a successor when
    one exists uses it instead.
    """

    def __init__(self, ctx: dict):
        self.groups = {g: sorted(r) for g, r in ctx.get("groups", {}).items()}
        self.candidates: dict[str, list[str]] = {}
        self.winner: dict[str, str] = {}

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        return getattr(self, "_" + name)(e)

    def _create(self, e: dict) -> list:
        pred = e["predecessor"]
        if pred in self.winner:
            return [{"use": self.winner[pred]}]
        if pred not in self.groups:
            return [{"refuse": "not-a-member"}]
        return [{"create": {"successor_of": pred, "roster": self.groups[pred]}}]

    def _created(self, e: dict) -> list:
        return self._candidate(e["group"], e["successor_of"], self.groups.get(e["successor_of"], []), mine=True)

    def _welcome(self, e: dict) -> list:
        pred = e["successor_of"]
        if pred not in self.groups or check_successor(
                {"predecessor_roster": self.groups[pred], "creator": e["creator"], "roster": e["roster"]})["verdict"] != "accept":
            return [{"first_contact": e["group"]}]
        return self._candidate(e["group"], pred, e["roster"], mine=False)

    def _candidate(self, group: str, pred: str, roster: list, mine: bool) -> list:
        cands = self.candidates.setdefault(pred, [])
        if group not in cands:
            cands.append(group)
        best = select_successor(cands)["winner"]
        prev = self.winner.get(pred)
        if best != group:
            return [{"leave" if mine else "decline": group}]
        self.winner[pred] = group
        self.groups[group] = sorted(roster)  # a successor can itself be succeeded
        out = [] if mine else [{"join": group}]
        if prev is not None and prev != group:
            out.append({"leave": prev})
        return out

    def snapshot(self) -> dict:
        return {p: {"successor": self.winner.get(p), "candidates": sorted(c)} for p, c in sorted(self.candidates.items())}


class Client:
    """One device's view of one conversation: receipt collapse, watermarks, and what it sends (M§10, M§11)."""

    def __init__(self, ctx: dict):
        self.now = ctx["now"]
        self.me = ctx["me"]
        self.policy = ctx.get("policy", {})
        self.members = ctx.get("member_identities", 2)
        self.content: dict[str, dict] = {}      # id -> {sender, seq, kind}
        self.timeline: list[str] = []
        self.delivered: dict[str, dict] = {}
        self.played: dict[str, dict] = {}
        self.read_seq: dict[str, int] = {}
        self.read_through: dict[str, str] = {}
        self.sent_delivered: set[str] = set()
        self.sent_played: set[str] = set()
        self.last_read_sent: int | None = None
        self.pending_read = False
        self.last_activity: dict[str, int] = {}
        self.shown: dict[str, dict[str, int]] = {}  # sender -> activity -> expires_at

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        return getattr(self, "_" + name)(e)

    def _sync(self, e: dict) -> list:
        fresh, archive = [], []
        for it in e["items"]:
            o, seq = it["object"], it["seq"]
            if o["object"] == "content":
                if o["id"] in self.content:  # M§8.5: duplicates collapse silently
                    continue
                self.content[o["id"]] = {"sender": o["sender"], "seq": seq, "kind": o["kind"]}
                self.timeline.append(o["id"])
                fresh.append(o["id"])
            elif o["object"] == "receipt":
                if self._receipt(o):
                    # M§12.2 (spec-gap 64): a receipt that changes rendering is archived like content
                    archive.append({"archive": {"seq": seq}})
        out = archive
        if self.policy.get("delivered") and self.members <= DELIVERED_MAX_GROUP:
            # M§10.2: the whole batch is processed first, so a sibling's receipt in it suppresses ours
            targets = [i for i in fresh if self.content[i]["sender"] != self.me
                       and self.me not in self.delivered.get(i, {}) and i not in self.sent_delivered]
            for k in range(0, len(targets), RECEIPT_MAX_TARGETS):
                chunk = targets[k:k + RECEIPT_MAX_TARGETS]
                out.append({"send": {"to": "conversation", "receipt": "delivered", "targets": chunk}})
            self.sent_delivered |= set(targets)
        return out

    def _restore(self, e: dict) -> list:
        """spec-gap 64: content and receipts opened from archive update the rendering state and send nothing — no
        delivered receipt for history, and no second archive of what already is archived."""
        for it in e["items"]:
            o, seq = it["object"], it["seq"]
            if o["object"] == "content" and o["id"] not in self.content:
                self.content[o["id"]] = {"sender": o["sender"], "seq": seq, "kind": o["kind"]}
                self.timeline.append(o["id"])
            elif o["object"] == "receipt":
                self._receipt(o)
        return []

    def _receipt(self, o: dict) -> bool:
        """Apply a receipt; True when it changed what is rendered."""
        kind, who = o["kind"], o["sender"]
        changed = False
        if kind in ("delivered", "played"):
            book = self.delivered if kind == "delivered" else self.played
            for t in o.get("targets", []):
                c = self.content.get(t)
                if c is None or c["sender"] == who:  # the content's own identity does not receipt itself
                    continue
                if kind == "played" and c["kind"] not in MEDIA_KINDS:
                    continue
                if who not in book.get(t, {}):
                    book.setdefault(t, {})[who] = o["sent_at"]  # first by seq wins
                    changed = True
        elif kind == "read":
            c = self.content.get(o.get("through"))
            if c is not None and c["seq"] > self.read_seq.get(who, 0):  # M§10.3: monotone
                self.read_seq[who], self.read_through[who] = c["seq"], o["through"]
                changed = True
        return changed

    def _read_send(self) -> list:
        self.last_read_sent, self.pending_read = self.now, False
        to = "conversation" if self.policy.get("read") else "personal"  # M§10.5
        return [{"send": {"to": to, "receipt": "read", "through": self.read_through[self.me]}}]

    def _read(self, e: dict) -> list:
        c = self.content.get(e["through"])
        if c is None or c["seq"] <= self.read_seq.get(self.me, 0):
            return []
        self.read_seq[self.me], self.read_through[self.me] = c["seq"], e["through"]
        if self.last_read_sent is not None and self.now - self.last_read_sent < READ_MIN_INTERVAL_S:
            self.pending_read = True
            return []
        return self._read_send()

    def _activity_in(self, e: dict) -> list:
        # M§11.2: shown until the last refresh's expires_at (spec-gap 49), cleared at once by stopped
        acts = self.shown.setdefault(e["sender"], {})
        if e["state"] == "stopped":
            acts.pop(e["activity"], None)
        elif e["expires_at"] > self.now:
            acts[e["activity"]] = e["expires_at"]
        if not acts:
            del self.shown[e["sender"]]
        return []

    def _advance(self, n: int) -> list:
        self.now += n
        for who in list(self.shown):
            self.shown[who] = {a: t for a, t in self.shown[who].items() if t > self.now}
            if not self.shown[who]:
                del self.shown[who]
        if self.pending_read and self.now - self.last_read_sent >= READ_MIN_INTERVAL_S:
            return self._read_send()
        return []

    def _play(self, e: dict) -> list:
        i = e["id"]
        c = self.content.get(i)
        if (c is None or c["kind"] not in MEDIA_KINDS or not self.policy.get("played")
                or self.me in self.played.get(i, {}) or i in self.sent_played):
            return []
        self.sent_played.add(i)
        return [{"send": {"to": "conversation", "receipt": "played", "targets": [i]}}]

    def _activity(self, e: dict) -> list:
        if not self.policy.get("activity"):  # M§11.2: same opt-in as read receipts
            return []
        a, state = e["activity"], e["state"]
        if state == "active":
            last = self.last_activity.get(a)
            if last is not None and self.now - last < ACTIVITY_REFRESH_S:
                return []
            self.last_activity[a] = self.now
        else:
            self.last_activity.pop(a, None)
        return [{"send": {"to": "conversation", "activity": a, "state": state}}]

    def snapshot(self) -> dict:
        return {"timeline": list(self.timeline),
                "delivered": {i: dict(m) for i, m in sorted(self.delivered.items()) if m},
                "played": {i: dict(m) for i, m in sorted(self.played.items()) if m},
                "read_through": dict(sorted(self.read_through.items())),
                "activity": {w: dict(sorted(a.items())) for w, a in sorted(self.shown.items())}}


class HubOutage:
    """A device's outbox for one group while its hub cannot be reached (M§9.4; spec-gap 72).

    A deposit is forwarded at once while the hub is up and queued behind the pending ones while it is down. The hub is
    down from the first `mailbox.hub-unreachable` (or no answer at all) until an `accepted`: pending items are
    re-deposited as the same bytes (M§9.3), the head first, with the §13.2 backoff (1 s, doubling, 60 s ceiling); an
    `accepted` flushes the rest in order and resets the backoff. Down for `hub_timeout` (24 h RECOMMENDED), the device
    creates the successor group (M§7.5) and hands it the pending items to re-encrypt; the dead group's outbox is then
    abandoned. Nothing is ever deposited into members' mailboxes directly. Any other refusal is not an outage: the item
    leaves the outbox and the refusal is the caller's (M§6.5 handles a commit's).

    The hand-over to the successor can fail: once abandoned, `handover_failed` is answered with the §13.2 backoff started
    afresh, and the `advance` that reaches it emits one `{"handover": "retry"}`; in any other state it is nothing.
    """

    def __init__(self, ctx: dict):
        self.now = ctx["now"]
        self.hub_timeout = ctx.get("hub_timeout", HUB_TIMEOUT_S)
        # a host restoring its outbox passes `pending` and `down_since`; the first retry is then due at once
        self.pending: list[str] = list(ctx.get("pending", []))
        self.down_since: int | None = ctx.get("down_since")
        self.attempt = 0
        self.retry_at: int | None = self.now if self.down_since is not None else None
        self.state = "down" if self.down_since is not None else "up"
        self.handover_attempt = 0
        self.handover_at: int | None = None

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        return getattr(self, "_" + name)(e)

    def _deposit(self, e: dict) -> list:
        if self.state == "abandoned":
            return [{"refuse": "group-abandoned"}]
        self.pending.append(e["id"])
        return [{"forward": e["id"]}] if self.state == "up" else [{"queued": e["id"]}]

    def _unreachable(self, item_id: str) -> list:
        if item_id not in self.pending:
            return []
        if self.down_since is None:
            self.down_since = self.now
            self.state = "down"
        self.attempt += 1
        delay = min(RETRY_INITIAL_S * 2 ** (self.attempt - 1), RETRY_MAX_S)
        self.retry_at = self.now + delay
        return [{"retry_in": delay}]

    def _no_answer(self, e: dict) -> list:
        return self._unreachable(e["id"])

    def _answer(self, e: dict) -> list:
        reason = e.get("reason")
        if reason in ("mailbox.hub-unreachable", "mailbox.quota-exceeded"):  # spec-gap 99: a hub that cannot store
            return self._unreachable(e["id"])
        if e["id"] not in self.pending:
            return []
        self.pending.remove(e["id"])
        if reason is not None:
            return [{"refused": {"id": e["id"], "reason": reason}}]
        out = [{"sent": e["id"]}]
        if self.state == "down":
            self.state, self.down_since, self.attempt, self.retry_at = "up", None, 0, None
            out += [{"forward": p} for p in self.pending]  # the hub is back: flush in order
        return out

    def _handover_failed(self, _e: dict) -> list:
        if self.state != "abandoned":
            return []
        self.handover_attempt += 1
        delay = min(RETRY_INITIAL_S * 2 ** (self.handover_attempt - 1), RETRY_MAX_S)
        self.handover_at = self.now + delay
        return [{"handover_retry_in": delay}]

    def _advance(self, n: int) -> list:
        self.now += n
        if self.state == "abandoned" and self.handover_at is not None and self.now >= self.handover_at:
            self.handover_at = None  # the next failure schedules the next attempt
            return [{"handover": "retry"}]
        if self.state != "down":
            return []
        if self.now - self.down_since >= self.hub_timeout:
            # M§9.4: the successor-group trigger of M§7.5; the pending items are re-encrypted for the successor
            out = [{"successor": {"pending": list(self.pending)}}]
            self.pending, self.state, self.retry_at = [], "abandoned", None
            return out
        if self.pending and self.retry_at is not None and self.now >= self.retry_at:
            self.retry_at = None  # the answer schedules the next attempt
            return [{"forward": self.pending[0]}]
        return []

    def snapshot(self) -> dict:
        return {"state": self.state, "pending": list(self.pending), "attempt": self.attempt,
                "down_for": None if self.down_since is None else self.now - self.down_since,
                "handover_attempt": self.handover_attempt}


MLS_RETENTION_S = 2592000      # M§4.4 RECOMMENDED: 30 days; a registered device completed a verified hello within it
ARRIVAL_WAIT_S = 300          # M§7.4 (spec-gap 129): how long a member waits for the hub a group moved to, as handover_wait


class MoveArrival:
    """A member reaching the hub a group moved to before the committer's group-info has set it up (M§7.4; spec-gap 129).

    `moved` names the new hub (the device processed the moving commit, or its own move was accepted). Until that hub
    accepts a deposit, its `mailbox.unknown-group` is not final: the same deposit is retried with the §13.2 backoff
    (1 s, doubling, 60 s ceiling), for at most `arrival_wait` from the move. The first such refusal at or past the bound
    emits `expired`, once. Every other answer, and any answer from another hub, emits nothing: the caller handles it as
    usual (M§7.4 sync, M§9.4 outage, M§6.5). A later `moved` starts afresh.
    """

    def __init__(self, ctx: dict):
        self.now = ctx["now"]
        self.wait = ctx.get("arrival_wait", ARRIVAL_WAIT_S)
        self.state, self.hub, self.since, self.attempt = "none", None, None, 0

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        return getattr(self, "_" + name)(e)

    def _moved(self, e: dict) -> list:
        self.state, self.hub, self.since, self.attempt = "arriving", e["hub"], self.now, 0
        return []

    def _answer(self, e: dict) -> list:
        if self.state != "arriving" or e["hub"] != self.hub:
            return []
        reason = e.get("reason")
        if reason is None:
            self.state = "hosted"
            return []
        if reason != "mailbox.unknown-group":
            return []
        if self.now - self.since >= self.wait:
            self.state = "expired"
            return [{"expired": {}}]
        self.attempt += 1
        return [{"retry_in": min(RETRY_INITIAL_S * 2 ** (self.attempt - 1), RETRY_MAX_S)}]

    def _advance(self, n: int) -> list:
        self.now += n
        return []

    def snapshot(self) -> dict:
        return {"state": self.state, "hub": self.hub, "attempt": self.attempt,
                "waited": None if self.since is None else self.now - self.since}


T_RELEASE_S = 604_800  # M§4.1 (spec-gap 237): how long a release waits


class Enrolment:
    """Whom a mailbox serves, and when an enrolment ends (M§4.1; spec-gaps 115, 130).

    Configured identities are always served and never count against the bound. Any other identity enrols with its
    first owner operation while fewer than `serve_any` are enrolled; past the bound its owner operations are refused
    `mailbox.not-served`. An enrolment ends by `mailbox-config` `release: true` (a configured identity is refused
    `mailbox.not-enrolled`), by its operator (spec-gap 164) or, when the operator chose idle expiry, once no device of
    the identity has completed a verified `hello` within `mls_retention_s` (M§4.4: it has no registered device).
    `released` tells the host to delete everything it holds for the identity and close its bindings.

    With `admission` in the context the mailbox enrols only by admission code (spec-gap 185): past the bound check, an
    owner operation without `admission` is refused `mailbox.admission-required`, one whose code was not issued, has no
    use left or is expired (now at or after its `expires_at`) `mailbox.admission-refused`; a valid one enrols and spends
    a use. A served identity's code, and a release's, are not looked at.
    """

    def __init__(self, ctx: dict):
        self.now = ctx["now"]
        self.configured = set(ctx.get("configured", []))
        self.serve_any = ctx.get("serve_any", 0)
        self.expire_idle = ctx.get("expire_idle", False)
        self.retention = ctx.get("mls_retention_s", MLS_RETENTION_S)
        self.enrolled: dict[str, int] = {}  # identity → last verified hello, in enrolment order
        self.ending: dict[str, int] = {}  # identity → when its release takes effect (M§4.1, spec-gap 237)
        # code → {uses, expires_at?}: present only where the mailbox admits by code (spec-gap 185)
        self.codes = None if "admission" not in ctx else {
            c["code"]: {"uses": c.get("uses", 1), "expires_at": c.get("expires_at")} for c in ctx["admission"]}

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        return getattr(self, "_" + name)(e)

    @staticmethod
    def _error(e: dict, reason: str) -> list:
        return [{"error": {"to": e["device"], "in_reply_to": e["id"], "reason": reason}}]

    def _owner_op(self, e: dict) -> list:
        who = e["identity"]
        if who in self.configured or who in self.enrolled:
            return []
        if len(self.enrolled) >= self.serve_any:
            return self._error(e, "mailbox.not-served")  # M§4.1 (spec-gap 130): the bound first; no code is looked at
        if self.codes is not None:  # M§4.1 (spec-gap 185)
            code = e.get("admission")
            if code is None:
                return self._error(e, "mailbox.admission-required")
            c = self.codes.get(code)
            if c is None or c["uses"] == 0 or (c["expires_at"] is not None and self.now >= c["expires_at"]):
                return self._error(e, "mailbox.admission-refused")
            c["uses"] -= 1
        self.enrolled[who] = self.now  # enrolment happens on a verified binding: it counts as a hello
        return [{"enrolled": {"identity": who}}]

    def _release(self, e: dict) -> list:
        who = e["identity"]
        if who in self.configured:
            return self._error(e, "mailbox.not-enrolled")  # its operator ends it
        if who not in self.enrolled:
            return self._error(e, "mailbox.not-served")  # a release never enrols
        # M§4.1 (spec-gap 237): a release takes effect T-Release after the first one asked; until then the identity
        # is served as before, and any of its devices can cancel it
        self.ending.setdefault(who, self.now + T_RELEASE_S)
        return [{"accepted": {"to": e["device"], "in_reply_to": e["id"]}}]

    def _release_cancel(self, e: dict) -> list:
        """`mailbox-config` `release: false` (spec-gap 237): cancels a release not yet in effect; otherwise it is an
        owner operation like any other."""
        who = e["identity"]
        if who not in self.ending:
            return self._owner_op(e)
        del self.ending[who]
        return [{"accepted": {"to": e["device"], "in_reply_to": e["id"]}}, {"release_cancelled": {"identity": who}}]

    def _operator_release(self, e: dict) -> list:
        # spec-gap 164: as a release, with nothing sent; a configured identity leaves by the configuration
        who = e["identity"]
        if who not in self.enrolled:
            return []
        del self.enrolled[who]
        self.ending.pop(who, None)
        return [{"released": {"identity": who, "cause": "operator"}}]

    def _hello(self, e: dict) -> list:
        if e["identity"] in self.enrolled:
            self.enrolled[e["identity"]] = self.now
        return []

    def _advance(self, n: int) -> list:
        self.now += n
        # M§4.1 (spec-gap 237): releases whose wait is over, in enrolment order, before the idle ones
        due = [who for who in self.enrolled if self.ending.get(who, self.now + 1) <= self.now]
        for who in due:
            del self.enrolled[who]
            del self.ending[who]
        out = [{"released": {"identity": who, "cause": "owner"}} for who in due]
        if not self.expire_idle:
            return out
        # M§4.4: registered while its last hello is within mls_retention_s; at exactly the bound it still is
        idle = [who for who, seen in self.enrolled.items() if self.now - seen > self.retention]
        for who in idle:
            del self.enrolled[who]
            self.ending.pop(who, None)
        return out + [{"released": {"identity": who, "cause": "idle"}} for who in idle]

    def snapshot(self) -> dict:
        snap = {"enrolled": list(self.enrolled), "free": self.serve_any - len(self.enrolled)}
        if self.ending:
            snap["ending"] = {who: self.ending[who] for who in self.enrolled if who in self.ending}
        if self.codes is not None:
            snap["codes"] = {code: c["uses"] for code, c in self.codes.items()}
        return snap


class GapTracker:
    """M§6.5: a device holds handshake items (and anything after them) across a seq gap; rejoin on timeout."""

    def __init__(self, ctx: dict):
        self.now = ctx["now"]
        self.contiguous = ctx.get("contiguous", 0)
        self.timeout = ctx.get("gap_timeout", GAP_TIMEOUT_S)  # M§6.5 RECOMMENDED 300 s; a device may use less
        self.seen: set[int] = set()
        self.held: list[int] = []
        self.gap_since: int | None = None

    def step(self, ev: dict) -> list:
        if "advance" in ev:
            self.now += ev["advance"]
            if self.held and self.now - self.gap_since >= self.timeout:
                out = [{"rejoin": {"held": list(self.held)}}]
                self.contiguous = max(self.held + list(self.seen))
                self.seen.clear()
                self.held, self.gap_since = [], None
                return out
            return []
        if "unprocessable" in ev:  # M§6.5 (spec-gap 261): the commit at this seq, next in order, failed in MLS
            out = [{"rejoin": {"held": list(self.held)}}]
            self.contiguous = max([self.contiguous, ev["unprocessable"], *self.held, *self.seen])
            self.seen.clear()
            self.held, self.gap_since = [], None
            return out
        it = ev["item"]
        seq, cls = it["seq"], it["class"]
        if seq <= self.contiguous or seq in self.seen:
            return [{"duplicate": seq}]
        self.seen.add(seq)
        out = []
        blocked = cls == "handshake" and seq > self.contiguous + 1
        if blocked or (self.held and seq > self.held[0]):
            self.held = sorted(self.held + [seq])
            if self.gap_since is None:
                self.gap_since = self.now
            out.append({"hold": seq})
        else:
            out.append({"process": seq})
        while self.contiguous + 1 in self.seen:
            self.contiguous += 1
            self.seen.discard(self.contiguous)
        while self.held and self.held[0] <= self.contiguous:
            out.append({"process": self.held.pop(0)})
        if not self.held:
            self.gap_since = None
        return out

    def snapshot(self) -> dict:
        return {"contiguous": self.contiguous, "held": list(self.held)}


class History:
    """One device's conversation history from MLS items and archive records (M§12.2, M§12.3, M§8.5; spec-gap 51).

    Archive records under an archive key the device does not hold yet are held (a new device syncs from null and
    meets records before the personal-group welcome that brings the key) and released when the key arrives. MLS
    items from epochs before the device joined the group are skipped: their history comes from archive. Archive
    and MLS copies of one object collapse by its key; the timeline is in (group, seq) order whatever the arrival
    order. A device archives what it shows from MLS, including its own sent content, under the current key: the
    one with the greatest `created_at`, ties broken by `akid`.
    """

    def __init__(self, ctx: dict):
        self.keys = {k["akid"]: k["created_at"] for k in ctx.get("keys", [])}
        self.joined = dict(ctx.get("joined", {}))
        self.held: list[dict] = []
        self.shown: dict[str, tuple] = {}
        self.applied: set[str] = set()

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        return getattr(self, "_" + name)(e)

    def _current(self):
        return max(self.keys.items(), key=lambda kv: (kv[1], kv[0]))[0] if self.keys else None

    def _show(self, e: dict) -> dict:
        if e["id"] in self.shown:
            return {"duplicate": e["id"]}
        self.shown[e["id"]] = (e["group"], e["seq"])
        return {"show": e["id"]}

    def _joined(self, e: dict) -> list:
        self.joined[e["group"]] = e["epoch"]
        return []

    def _archive_key(self, e: dict) -> list:
        self.keys[e["akid"]] = e["created_at"]
        out, keep = [], []
        for h in self.held:
            if h["akid"] == e["akid"]:
                opened = self._open(h)
                if opened is not None:
                    out.append(opened)
            else:
                keep.append(h)
        self.held = keep
        return out

    def _archive(self, e: dict) -> list:
        if e["akid"] not in self.keys:
            self.held.append(e)
            return [{"hold": e["cursor"]}]
        opened = self._open(e)
        return [] if opened is None else [opened]

    @staticmethod
    def _other(e: dict) -> bool:
        """M§12.2, M§8.1 (spec-gap 194): an object that is neither content nor state history keeps has no place in it."""
        return e.get("object", "content") not in ("content",) + STATE_OBJECTS

    def _open(self, e: dict) -> dict | None:
        if self._other(e):
            return None  # spec-gap 194: an archive record carrying such an object is skipped without error
        if e.get("object", "content") in STATE_OBJECTS:
            # spec-gaps 63, 64: an archived receipt or call event restores state; it is not a conversation timeline entry
            if e["id"] in self.applied:
                return {"duplicate": e["id"]}
            self.applied.add(e["id"])
            return {"apply": e["cursor"]}
        return self._show(e)

    def _mls(self, e: dict) -> list:
        if e["group"] in self.joined and e["epoch"] < self.joined[e["group"]]:
            return [{"prejoin": e["seq"]}]
        return self._sent(e)

    def _sent(self, e: dict) -> list:
        if self._other(e):
            return []  # spec-gap 194: not shown, not archived, not applied, and no duplicate of anything later
        if e.get("object", "content") in STATE_OBJECTS:
            # spec-gap 68: a device archives the read watermark it sends, so a device added later knows where its
            # user had read (M§10.3, M§10.5); like any archived receipt it is state, not a timeline entry; a call
            # event too, sent or received (spec-gap 63)
            if e["id"] in self.applied:
                return [{"duplicate": e["id"]}]
            self.applied.add(e["id"])
            akid = self._current()
            return [] if akid is None else [{"archive": {"group": e["group"], "seq": e["seq"], "akid": akid}}]
        return self._from_mls(e)

    def _from_mls(self, e: dict) -> list:
        shown = self._show(e)
        out = [shown]
        if "show" in shown and self._current() is not None:
            out.append({"archive": {"group": e["group"], "seq": e["seq"], "akid": self._current()}})
        return out

    def snapshot(self) -> dict:
        order = sorted(self.shown.items(), key=lambda kv: kv[1])
        return {"timeline": [k for k, _ in order], "held": [h["cursor"] for h in self.held], "current_akid": self._current()}


class CommitRetry:
    """What a committing device does with the hub's answer (M§6.5; spec-gap 58).

    accepted → merge. `mailbox.commit-conflict` and `mailbox.stale-epoch` → discard the pending commit, sync until the
    winning commit is processed, and re-propose if the operation is still needed, at most `max_attempts` proposals in
    all, then surface. An unregistered `mailbox.*` condition takes the category fallback (core §15.3): re-sync, retry
    once, then surface. `mailbox.unknown-group` from a hub (spec-gap 60) is handled like a conflict when the sync shows
    the group moved to another hub (M§7.4), and surfaced otherwise. Any other refusal — `policy.blocked`, a registered
    token of any other kind, an unknown category — is discarded and surfaced without retry.
    """

    RETRY_REASONS = ("mailbox.commit-conflict", "mailbox.stale-epoch", "mailbox.unknown-group")

    def __init__(self, ctx: dict):
        self.max_attempts = ctx.get("max_attempts", 3)
        self.attempt = 1
        self.state = "pending"
        self.unknown_retry_used = False
        self.last_reason = None

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        return getattr(self, "_" + name)(e)

    def _surface(self, reason: str) -> list:
        self.state = "surfaced"
        return [{"discard": {}}, {"surface": reason}]

    def _answer(self, e: dict) -> list:
        reason = e.get("reason")
        self.last_reason = reason
        if reason is None:
            self.state = "merged"
            return [{"merge": {}}]
        from .registry import REASONS
        if reason in self.RETRY_REASONS:
            if self.attempt >= self.max_attempts:
                return self._surface(reason)
        elif (reason.split(".", 1)[0] == "mailbox" and reason not in REASONS and not self.unknown_retry_used
              and self.attempt < self.max_attempts):
            # §15.3 mailbox fallback: re-sync, retry once, then surface — inside M§6.5's bound of three proposals
            self.unknown_retry_used = True
        else:
            return self._surface(reason)
        self.state = "syncing"
        return [{"discard": {}}, {"sync": {}}]

    def _synced(self, e: dict) -> list:
        if self.last_reason == "mailbox.unknown-group" and not e.get("hub_moved", False):
            # spec-gap 60: the old hub of a moved group answers unknown-group; unless the sync showed a move, it is final
            self.state = "surfaced"
            return [{"surface": self.last_reason}]
        if not e["still_needed"]:
            self.state = "done"
            return [{"done": "no-longer-needed"}]
        self.attempt += 1
        self.state = "pending"
        return [{"repropose": {"attempt": self.attempt}}]

    def snapshot(self) -> dict:
        return {"attempt": self.attempt, "state": self.state}


SEQUENCED_CLASSES = ("handshake", "application")


class Resume:
    """M§5.4 `ack_through` and M§8.5 across a device restart (spec-gap 44).

    The state is exactly what the device holds durably: the ack cursor, per-group seq positions and
    the joined groups. Each item is processed and committed together with that state, or not at all.
    A redelivered sequenced item is recognised by its seq, never by decrypting it: MLS consumed its
    secret the first time. Holding across a seq gap is `GapTracker`'s job; traces here hold nothing.
    """

    def __init__(self, ctx: dict):
        self.cursor = ctx.get("cursor")
        self.groups = {g: {"contiguous": p["contiguous"], "seen": set(p["seen"])} for g, p in ctx.get("groups", {}).items()}
        self.joined = set(ctx.get("joined", []))
        # spec-gap 180: the `limit` the device syncs with, when the trace states one; halved for every envelope over the
        # cap, and back to this on restart (it is not durable state)
        self.base_limit = ctx.get("limit")
        self.limit = self.base_limit

    def step(self, ev: dict) -> list:
        (name, e), = ev.items()
        return getattr(self, "_" + name)(e)

    def _duplicate(self, it: dict) -> bool:
        if it["class"] in SEQUENCED_CLASSES:
            p = self.groups.get(it["group"])
            return p is not None and (it["seq"] <= p["contiguous"] or it["seq"] in p["seen"])
        return it["class"] == "welcome" and it["group"] in self.joined

    def _items(self, e: dict) -> list:
        out = []
        for it in e["items"]:
            if it["cursor"] == e.get("crash_at"):
                out.append({"crash": it["cursor"]})  # processed in memory, never committed: rolled back
                break
            dup = self._duplicate(it)
            if not dup and it.get("sibling"):
                # spec-gap 51: a welcome for another device of this identity holds none of this device's
                # KeyPackages; it is acknowledged but is not a join, so this device's own welcome still counts
                out.append({"sibling": it["cursor"]})
                self.cursor = it["cursor"]
                continue
            out.append({"duplicate" if dup else "process": it["cursor"]})
            # commit: the cursor advances past duplicates too, so they are acknowledged
            self.cursor = it["cursor"]
            if dup:
                continue
            if it["class"] in SEQUENCED_CLASSES:
                self._position(it["group"], it["seq"])
            elif it["class"] == "welcome":
                self.joined.add(it["group"])
                if it.get("seq") is not None:
                    # spec-gap 83: the welcome carries the seq of the commit that added this device — its exact position.
                    # What is at or below it is pre-join history; what follows is counted from there.
                    self.groups[it["group"]] = {"contiguous": it["seq"], "seen": set()}
        return out

    def _sent(self, e: dict) -> list:
        # spec-gap 47: the hub fans a device's own item back to its identity (M§6.5 rule 5), and MLS cannot
        # decrypt a device's own message; the seq in its `accepted` marks the copy as already processed
        self._position(e["group"], e["seq"])
        return []

    def _rejoined(self, e: dict) -> list:
        """M§6.5, M§6.8 (spec-gap 69): after re-joining by external commit the device treats every seq up to the
        highest it has seen as passed — those items are gone, or for epochs it can no longer reach."""
        p = self.groups.setdefault(e["group"], {"contiguous": 0, "seen": set()})
        p["contiguous"] = max([e["seq"], p["contiguous"], *p["seen"]])
        p["seen"] = set()
        self.joined.add(e["group"])
        return []

    def _removed(self, e: dict) -> list:
        """M§7.3 (spec-gap 127): a commit removed this device's identity. The group is no longer joined, so a welcome
        adding it back is a join; its seq positions stay, so items already processed remain duplicates."""
        self.joined.discard(e["group"])
        return []

    def _position(self, group: str, seq: int) -> None:
        if group not in self.groups:
            # spec-gap 69, the fallback of spec-gap 83: with no position from a welcome, a device counts from where it
            # starts — the first sequenced item it processes — not from seq 1
            self.groups[group] = {"contiguous": seq, "seen": set()}
            return
        p = self.groups[group]
        if seq > p["contiguous"]:
            p["seen"].add(seq)
        while p["contiguous"] + 1 in p["seen"]:
            p["contiguous"] += 1
            p["seen"].discard(p["contiguous"])

    def _sync(self, _e: dict) -> list:
        s = {"since": self.cursor}
        if self.cursor is not None:
            s["ack_through"] = self.cursor  # never ahead of what is committed
        if self.limit is not None:
            s["limit"] = self.limit
        return [{"sync": s}]

    def _restart(self, e: dict) -> list:
        self.__init__({**self.snapshot(), "limit": self.base_limit})  # only durable state survives
        return self._sync(e)

    def _too_large(self, e: dict) -> list:
        """M§5.4 (spec-gap 180): the mailbox answered the last `sync` with an envelope over the cap (§13.2). The same
        `sync` would get the same envelope, so the device syncs from the same cursor with half the limit, at least 1."""
        if self.limit == 1:
            # MAX_MLS_BYTES makes any one item fit: the mailbox is at fault, and the same sync waits out the §13.2 backoff
            return [{"backoff": {}}] + self._sync(e)
        self.limit = max(1, self.limit // 2)  # traces with `too_large` state the device's `limit` in context
        return self._sync(e)

    def _cursor_invalid(self, e: dict) -> list:
        self.cursor = None  # M§5.4: re-sync from null; seq positions and joined groups are kept
        # M§4.1, M§5.4 (spec-gap 278): the mailbox may hold nothing of the identity: its groups are registered first
        return ([{"register": sorted(self.joined)}] if self.joined else []) + self._sync(e)

    def snapshot(self) -> dict:
        return {"cursor": self.cursor,
                "groups": {g: {"contiguous": p["contiguous"], "seen": sorted(p["seen"])} for g, p in sorted(self.groups.items())},
                "joined": sorted(self.joined)}


def items_pages(v: dict) -> dict:
    """M§5.4 (spec-gap 180): a mailbox answers `sync` with `items` envelopes that each fit the `ws/2.0` cap (§13.2) as
    encoded and signed, never paging by count alone; the device follows `next` until it is `null`.

    The mailbox signs with the fixture key `context.mailbox_key`; each item's `mls` is `mls_bytes` zero bytes. What is
    reported is what every conforming mailbox shares, not where it splits: the cursors delivered, in order; whether every
    page fits the cap and holds at most `limit` items; and whether each page's `next` is its last cursor (`null` on the
    last page), with no empty page before it.
    Impl: a page is the longest prefix of the remaining items that fits, at most `limit`.
    """
    from .crypto import keypair_from_seed_name, b64url_encode as b64
    from . import envelope as env
    ctx, inp = v["context"], v["input"]
    key = keypair_from_seed_name(ctx["mailbox_key"])
    kid = key.kid
    now, limit = ctx["now"], inp.get("limit", 200)
    stored = [{**{k: x for k, x in it.items() if k != "mls_bytes"}, "mls": b64(bytes(it["mls_bytes"]))} for it in inp["items"]]
    sync_id = U.encode(now * 1000, bytes(10))

    def frame(page: list, nxt, n: int) -> str:
        payload = {"dsip": {"core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": []},
                   "type": "items", "id": U.encode(now * 1000, n.to_bytes(10, "big")), "from": key.did, "to": ctx["device"],
                   "in_reply_to": sync_id, "items": page, "next": nxt, "issued_at": now, "expires_at": now + 30}
        return env.frame(env.sign(payload, key, kid))

    def fits(f: str) -> bool:
        return len(f.encode("utf-8")) <= env.WS_MAX_ENVELOPE_BYTES

    cursors, fit, within, chain, rest, n = [], True, True, True, stored, 0
    while True:
        k = min(limit, len(rest))
        while k > 1 and not fits(frame(rest[:k], rest[k - 1]["cursor"], n)):
            k -= 1
        page = rest[:k]
        nxt = page[-1]["cursor"] if len(rest) > k else None
        f = frame(page, nxt, n)
        n += 1
        fit &= fits(f)
        within &= len(page) <= limit
        cursors += [it["cursor"] for it in page]
        rest = rest[k:]
        if nxt is None:
            chain &= not rest
            break
        chain &= bool(page) and nxt == page[-1]["cursor"]
    return {"cursors": cursors, "fit": fit, "within_limit": within, "next_chain": chain}


# ---------------------------------------------------------------- tranche 3: the MLS layer (M§6.2, M§6.3, M§8.4, M§11.1, M§12.2)

EXT_DSIP_DELEGATION = 0xF0D1   # M§17: private-use MLS ExtensionType (LeafNode) until registered
EXT_DSIP_CONVERSATION = 0xF0D2  # M§17: private-use MLS ExtensionType (GroupContext) until registered
CREDENTIAL_BASIC = 0x0001      # RFC 9420 CredentialType basic
MESSAGING_CAPABILITY = "dsip.messaging"  # M§6.2 (spec-gap 39)
NONCE_LEN, TAG_LEN = 12, 16


def vl_len(n: int) -> bytes:
    """RFC 9420 §2.1.2 variable-length vector length: minimal 1-, 2- or 4-byte QUIC-style integer."""
    if n < 1 << 6:
        return bytes([n])
    if n < 1 << 14:
        return (0x4000 | n).to_bytes(2, "big")
    if n < 1 << 30:
        return (0x80000000 | n).to_bytes(4, "big")
    raise ValueError("vector too long for MLS")


def encode_extension(ext_type: int, data: bytes) -> bytes:
    return ext_type.to_bytes(2, "big") + vl_len(len(data)) + data


def decode_extension(b: bytes) -> dict:
    if len(b) < 3:
        return reject("mls-truncated")
    prefix = b[2] >> 6
    if prefix == 3:  # 8-byte lengths exceed MLS's 30-bit bound
        return reject("mls-length-invalid")
    n = {0: 1, 1: 2, 2: 4}[prefix]
    if len(b) < 2 + n:
        return reject("mls-truncated")
    length = int.from_bytes(b[2:2 + n], "big") & ((1 << (8 * n - 2)) - 1)
    if (n == 2 and length < 1 << 6) or (n == 4 and length < 1 << 14):
        return reject("mls-length-non-minimal")
    data = b[2 + n:2 + n + length]
    if len(data) < length:
        return reject("mls-truncated")
    if len(b) > 2 + n + length:
        return reject("mls-trailing-bytes")
    return accept(extension_type=int.from_bytes(b[:2], "big"), data_hex=data.hex())


def check_mls_credential(inp: dict, ctx: dict) -> dict:
    """M§6.2: the DSIP authentication service for an MLS leaf."""
    from . import envelope as E
    from .crypto import b64url_decode
    cred = inp["credential"]
    if cred.get("credential_type") != CREDENTIAL_BASIC:
        return reject("credential-type")
    try:
        device = bytes.fromhex(cred["identity_hex"]).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return reject("credential-identity")
    import re
    if not re.match(r"^did:[a-z0-9]+:[A-Za-z0-9.%_:-]+$", device):
        return reject("credential-identity")
    exts = [e for e in inp.get("extensions", []) if e["extension_type"] == EXT_DSIP_DELEGATION]
    if not exts:
        return reject("delegation-missing")
    if len(exts) > 1:
        return reject("delegation-invalid")
    try:
        parts = bytes.fromhex(exts[0]["data_hex"]).decode("ascii").split(".")
    except (ValueError, UnicodeDecodeError):
        return reject("delegation-invalid")
    if len(parts) != 3:
        return reject("delegation-invalid")
    deleg = {"protected": parts[0], "payload": parts[1], "signature": parts[2]}
    names = E._names(deleg)
    if names is None or names[1] != device or not isinstance(names[0], str):
        return reject("delegation-invalid")
    v = E.verify_delegation(deleg, names[0], device, E.Context.from_vector(ctx), capability=MESSAGING_CAPABILITY)
    if not v.ok:
        return reject(v.code)
    # M§6.2 (2.0, spec-gap 203): the leaf key is the ML-DSA-44 key the delegation names in `mls_key`
    mls_key = json.loads(b64url_decode(parts[1]).decode("utf-8"))["mls_key"]
    if b64url_decode(mls_key).hex() != inp["signature_key_hex"]:
        return reject("credential-key-mismatch")
    return accept(identity=names[0], device=device)


def check_delegation_renewal(inp: dict, ctx: dict) -> dict:
    """M§12.3 (2.0, spec-gap 256): `device` of `identity`, holding `held`, receives `offered` in a `delegation-renewal`
    object. `held` is not verified again."""
    from . import envelope as E
    from .crypto import b64url_decode
    names, now = E._names(inp["offered"]), ctx["now"]
    if names != (inp["identity"], inp["device"]):
        return reject("delegation-invalid")
    new, held = (json.loads(b64url_decode(d["payload"])) for d in (inp["offered"], inp["held"]))
    # one that is early is judged as at its issued_at: what else is wrong with it is said first
    at = max(now, new["issued_at"]) if type(new.get("issued_at")) is int else now
    v = E.verify_delegation(inp["offered"], inp["identity"], inp["device"], E.Context.from_vector({**ctx, "now": at}), capability=MESSAGING_CAPABILITY)
    if not v.ok:
        return reject(v.code)
    if new["mls_key"] != held["mls_key"]:
        return reject("renewal-key-mismatch")
    if not set(held["capabilities"]) <= set(new["capabilities"]):
        return reject("renewal-capability")
    if new["issued_at"] <= held["issued_at"]:
        return reject("renewal-not-newer")
    if at > now:
        return reject("renewal-not-yet")
    return accept(issued_at=new["issued_at"], expires_at=new["expires_at"])


def delegation_renewal_send(inp: dict, now: int) -> dict:
    """M§12.3 (2.0, spec-gap 256): whether a device holding the controller key renews the delegation of `leaf` now."""
    leaf = inp["leaf"]
    at, end = leaf["issued_at"], leaf["expires_at"]
    due = now >= at + (end - at) // 2
    joined = leaf.get("joined")
    # sent before the device last joined: it cannot read that epoch
    unread = lambda r: joined is not None and r.get("epoch") is not None and r["epoch"] < joined
    waiting = any(at < r["issued_at"] < end and now < r["expires_at"] and r.get("refused") is not True and not unread(r)
                  for r in inp.get("sent", []))
    return accept(send=leaf["delegation"] == "valid" and due and not waiting)


def check_welcome_origin(inp: dict, ctx: dict) -> dict:
    """M§14.2 (2.0, spec-gap 208): a hub-forwarded welcome's `origin`, verified as a credential. Stages 2–7 of the
    envelope pipeline with a hello's binding (kid → from → on_behalf_of), no replay window and no expiry; then the
    payload is a `welcome-origin`, for this group, for this Welcome."""
    import hashlib
    from dataclasses import replace
    from . import envelope as E
    from .crypto import b64url_decode
    o = inp.get("origin")
    parts = o.split(".") if isinstance(o, str) else []
    if len(parts) != 3:
        return reject("origin-invalid")
    c = E.Context.from_vector(ctx)
    v, ver = E.verify_raw({"protected": parts[0], "payload": parts[1], "signature": parts[2]}, c)
    if not v.ok:
        return reject("origin-invalid")
    p = ver.payload
    if p["type"] != "welcome-origin" or not schema_ok("welcome-origin", p):
        return reject("origin-invalid")
    c = replace(c, key_records=list(c.key_records) + list(ver.header.get("dsip_keys") or []))
    presented = list(c.delegations) + [d for d in (ver.header.get("delegations") or []) if isinstance(d, dict)]
    # the adder is an MLS member: its delegation is one for messaging (M§6.2), not for calls
    if not E.check_binding(p["from"], ver.signer_did, presented, c, capability=MESSAGING_CAPABILITY).ok:
        return reject("origin-invalid")
    if not E.check_binding(p["on_behalf_of"], p["from"], presented, c, capability=MESSAGING_CAPABILITY).ok:
        return reject("origin-invalid")
    if p["group"] != inp.get("group"):
        return reject("origin-group")
    mls = inp.get("mls")
    if not isinstance(mls, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", mls) or len(mls) % 4 == 1:
        return reject("origin-welcome")  # no bytes, so no Welcome it could name
    if hashlib.sha256(b64url_decode(mls)).hexdigest() != p["welcome_sha256"]:
        return reject("origin-welcome")
    return accept(identity=p["on_behalf_of"], device=p["from"], issued_at=p["issued_at"])


def check_conversation_bytes(data: bytes) -> dict:
    """M§6.3: dsip_conversation extension data is UTF-8 JSON under §10.3, then the schema."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return reject("payload-not-utf8")
    try:
        from .wire import loads_as_written
        obj, bad_number, bad_text = loads_as_written(text)
    except (ValueError, RecursionError):
        return reject("payload-not-json")
    if not isinstance(obj, dict) or bad_text:  # §10.3, spec-gaps 188 and 255
        return reject("payload-not-json")
    if bad_number:
        return reject("payload-float")
    return check_conversation_ext(obj)


def seal_aad(inp: dict) -> bytes:
    """AAD by use: blob none (M§8.4); activity group_id ‖ epoch (M§11.1); archive group_id ‖ seq (M§12.2)."""
    use = inp["use"]
    if use == "blob":
        return b""
    counter = inp["epoch"] if use == "activity" else inp["seq"]
    return bytes.fromhex(inp["group_hex"]) + counter.to_bytes(8, "big")


def seal(inp: dict) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, nonce = bytes.fromhex(inp["key_hex"]), bytes.fromhex(inp["nonce_hex"])
    ct = AESGCM(key).encrypt(nonce, bytes.fromhex(inp["plaintext_hex"]), seal_aad(inp) or None)
    return {"sealed_hex": (nonce + ct).hex()}


def open_sealed(inp: dict) -> dict:
    import hashlib
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    stored = bytes.fromhex(inp["sealed_hex"])
    if inp["use"] == "blob":  # M§8.4 rule 7: size and hash before decrypting
        if len(stored) != inp["size"]:
            return reject("blob-size-mismatch")
        if hashlib.sha256(stored).hexdigest() != inp["sha256"]:
            return reject("blob-hash-mismatch")
    if len(stored) < NONCE_LEN + TAG_LEN:
        return reject("sealed-too-short")
    try:
        pt = AESGCM(bytes.fromhex(inp["key_hex"])).decrypt(stored[:NONCE_LEN], stored[NONCE_LEN:], seal_aad(inp) or None)
    except InvalidTag:
        return reject("aead-open-failed")
    return accept(plaintext_hex=pt.hex())


def registration_on_removal(inp: dict) -> dict:
    """M§5.7, M§6.6 (spec-gap 53): a group registration belongs to the identity, so a device removed from a group
    ends it (`left`) only when no leaf of its identity remains in the group."""
    return {"left": inp["me"] not in inp["remaining_identities"]}


# ---------------------------------------------------------------- first contact: HPKE and sealed introductions (M§6.9, M§14.1)

import hashlib as _hashlib

from . import pq

SEALED_ALG = "hpke-base-xwing-sha256-aes256gcm"   # §10.4 (2.0, spec-gap 199): X-Wing / HKDF-SHA256 / AES-256-GCM
SEALED_INFO = b"dsip sealed introduction v1"
PURPOSE_MAX_CHARS = 280  # §19.4


def xwing_public(seed: bytes) -> bytes:
    """The 1,216-byte X-Wing encapsulation key of a 32-byte seed (§10.4)."""
    return pq.xwing_public(seed)


def hpke_seal(pk_r: bytes, info: bytes, aad: bytes, pt: bytes, sk_e: bytes) -> tuple:
    """RFC 9180 base mode, single shot, with the sender's randomness supplied (generator use: deterministic
    vectors). `sk_e` is 32 bytes; X-Wing's 64-byte encapsulation seed is SHAKE256 of it."""
    return pq.hpke_seal(pk_r, info, aad, pt, _hashlib.shake_256(sk_e).digest(64))


def hpke_open(enc: bytes, sk_r: bytes, info: bytes, aad: bytes, ct: bytes):
    """RFC 9180 base mode, single shot; `sk_r` is the recipient's 32-byte X-Wing seed. None when it does not open."""
    return pq.hpke_open(sk_r, enc, info, aad, ct)


def hpke_derive_sk(ikm: bytes) -> bytes:
    """A 32-byte secret for a vector, from a label (generator use only; no part of the protocol)."""
    return _hashlib.sha256(b"dsip-vector:secret:" + ikm).digest()


def sealed_aad(p: dict) -> bytes:
    """M§14.1: id ‖ 0x00 ‖ from ‖ 0x00 ‖ to, so a sealed body cannot be spliced into another introduction."""
    return p["id"].encode() + b"\0" + p["from"].encode() + b"\0" + p["to"].encode()


def check_introduction(p: dict) -> dict:
    """M§14.1: an introduction under the profile — core §19.4 shape plus `sealed`, never both `purpose` and `sealed`."""
    from .schema import schema_errors  # the core v0.8 introduction schema carries `sealed`
    if schema_errors("introduction", p):
        return reject("schema-invalid")
    if "purpose" in p and "sealed" in p:
        return reject("introduction-purpose-and-sealed")
    if "sealed" in p and p["sealed"]["alg"] != SEALED_ALG:
        return reject("sealed-alg-unsupported")
    return accept(effective={"sealed": "sealed" in p})


def open_sealed_introduction(p: dict, recipient_seed: bytes) -> dict:
    v = check_introduction(p)
    if v["verdict"] != "accept":
        return v
    if "sealed" not in p:
        return accept(purpose=p.get("purpose"))
    sk = recipient_seed
    from .crypto import b64url_decode
    pt = hpke_open(b64url_decode(p["sealed"]["enc"]), sk, SEALED_INFO, sealed_aad(p), b64url_decode(p["sealed"]["ct"]))
    if pt is None:
        return reject("sealed-open-failed")
    from .wire import parse_payload  # §10.3: UTF-8, a JSON object, no floats
    body = parse_payload(pt, core_shape=False)[1]
    if body is None:
        return reject("sealed-plaintext-invalid")
    # §19.4: exactly `purpose`, optionally with `profile` (profile-card/1.0, spec-gap 186)
    # M§7.5 (spec-gap 226): and optionally `successor_of`, a string
    if (not isinstance(body, dict) or not {"purpose"} <= set(body) <= {"purpose", "profile", "successor_of"}
            or not isinstance(body["purpose"], str) or not isinstance(body.get("successor_of", ""), str)):
        return reject("sealed-plaintext-invalid")
    if len(body["purpose"]) > PURPOSE_MAX_CHARS:
        return reject("purpose-too-long")
    succ = {"successor_of": body["successor_of"]} if "successor_of" in body else {}
    if "profile" not in body:
        return accept(purpose=body["purpose"], **succ)
    card = take_card(body["profile"], introduction=True) if lists_profile_card(p) else None  # a card that fails leaves the purpose
    if card is None:
        return accept(purpose=body["purpose"], profile_ignored=True, **succ)
    return accept(purpose=body["purpose"], profile=card, **succ)


PROFILE_INFO = b"dsip profile card v1"
CARD_NAME_MAX_CHARS = 256
CARD_PICTURE_MAX_BYTES = 4096
GREETING_MAX_CHARS = 280
CARD_PICTURE_TYPES = ("image/jpeg", "image/png")


def lists_profile_card(p: dict) -> bool:
    return PROFILE_CARD_EXT in p["dsip"].get("extensions", [])


def take_card(card, introduction: bool = False) -> dict | None:
    """§19.4 (profile-card/1.0): the card as taken (its known members), or None when it is ignored. Whole or not at all,
    but for `greeting`, which is ignored by itself, and always on an introduction (spec-gap 276)."""
    if not isinstance(card, dict):
        return None
    out = {}
    if "display_name" in card:
        n = card["display_name"]
        if not isinstance(n, str) or not 1 <= len(n) <= CARD_NAME_MAX_CHARS:  # Unicode code points
            return None
        out["display_name"] = n
    if "picture" in card:
        pic = card["picture"]
        if not isinstance(pic, dict) or set(pic) != {"content_type", "data"}:
            return None
        ct, data = pic["content_type"], pic["data"]
        if not isinstance(ct, str) or not isinstance(data, str) or ct not in CARD_PICTURE_TYPES:
            return None
        # unpadded base64url; the bytes it encodes are floor(3n/4) for n characters
        if not re.fullmatch(r"[A-Za-z0-9_-]+", data) or len(data) % 4 == 1 or not 1 <= len(data) * 3 // 4 <= CARD_PICTURE_MAX_BYTES:
            return None
        out["picture"] = {"content_type": ct, "data": data}
    greeting = card.get("greeting")
    if not introduction and isinstance(greeting, dict):
        text = greeting.get("text")
        if isinstance(text, str) and 1 <= len(text) <= GREETING_MAX_CHARS:  # Unicode code points
            out["greeting"] = {"text": text}
    return out


def open_grant_profile(g: dict, recipient_seed: bytes) -> dict:
    """§19.4 (profile-card/1.0): the card a grant's `profile` carries, or why it is ignored. The grant stands either way."""
    if "profile" not in g:
        return accept(profile=None)
    if not lists_profile_card(g):
        return reject("profile-extension-unlisted")
    pr = g["profile"]
    if pr["alg"] != SEALED_ALG:
        return reject("sealed-alg-unsupported")
    from .crypto import b64url_decode
    try:
        enc, ct = b64url_decode(pr["enc"]), b64url_decode(pr["ct"])
    except ValueError:
        return reject("sealed-open-failed")
    pt = hpke_open(enc, recipient_seed, PROFILE_INFO, sealed_aad(g), ct)
    if pt is None:
        return reject("sealed-open-failed")
    from .wire import parse_payload  # §10.3: UTF-8, a JSON object, no floats
    body = parse_payload(pt, core_shape=False)[1]
    if body is None:
        return reject("sealed-plaintext-invalid")
    if not isinstance(body, dict) or set(body) != {"profile"}:
        return reject("sealed-plaintext-invalid")
    card = take_card(body["profile"])
    return reject("profile-card-invalid") if card is None else accept(profile=card)


def profile_card_send(inp: dict) -> dict:
    """§19.4 (profile-card/1.0), the sender's side: whether a card goes with this introduction or grant."""
    if not inp["sharing"]:  # consent: the user's standing choice, off by default
        return {"card": False, "why": "sharing-off"}
    peer = inp.get("peer") or {}
    doc = peer.get("document")
    doc_exts = doc.get("dsipExtensions") if isinstance(doc, dict) else None
    known = (PROFILE_CARD_EXT in (peer.get("listed") or [])
             or (isinstance(doc_exts, list) and PROFILE_CARD_EXT in doc_exts)
             or PROFILE_CARD_EXT in (peer.get("out_of_band") or []))
    if not known:
        return {"card": False, "why": "peer-unsupported"}
    if inp["carrier"] == "introduction":
        cap = inp.get("service_introduction_max_bytes")
        if inp["encoded_size"] > (INTRODUCTION_MAX_BYTES if cap is None else cap):
            return {"card": False, "why": "service-cap"}
    return {"card": True}


# ---------------------------------------------------------------- blob endpoint (M§5.6, M§8.4)

def blob_put(inp: dict) -> dict:
    """M§5.6: what a mailbox answers to `PUT {blob_endpoint}/{sha256}` (spec-gap 48 for statuses and tokens).

    `authorization` is the verified `Authorization: DSIP` envelope — `{identity, payload}` once the envelope
    pipeline, the device's delegation and the message rules (M§5.1) have passed — or null. Checks run in the
    order a server can make them: credential, addressee, served identity, URL binding, declared size (before
    reading the body), then the body itself; a blob already stored under that hash is an idempotent success.
    """
    mbx, req, auth = inp["mailbox"], inp["request"], inp.get("authorization")
    if auth is None:
        return {"status": 401, "reason": "policy.blocked"}
    p = auth["payload"]
    if p["to"] != mbx["did"]:  # an authorization minted for another mailbox
        return {"status": 403, "reason": "policy.blocked"}
    if auth["identity"] not in mbx["serves"]:  # M§5.6: the device must be delegated by an identity it serves
        return {"status": 403, "reason": "transport.unknown-recipient"}
    if req["path_sha256"] != p["sha256"]:  # the URL names the authorized blob
        return {"status": 400, "reason": "policy.blocked"}
    if p["size"] > mbx["max_blob_bytes"]:  # M§16
        return {"status": 413, "reason": "mailbox.object-too-large"}
    # spec-gap 99: the owner's quota, from the authorized size before the body is read; a hash already stored stores
    # nothing more, so it is never refused for quota (and is answered as the idempotent duplicate below)
    if (mbx.get("quota_bytes") is not None and p["sha256"] not in inp.get("stored", [])
            and mbx.get("used_bytes", 0) + p["size"] > mbx["quota_bytes"]):
        return {"status": 507, "reason": "mailbox.quota-exceeded"}
    if req["body_size"] != p["size"] or req["body_sha256"] != p["sha256"]:  # M§5.6
        return {"status": 400, "reason": "mailbox.blob-mismatch"}
    if p["sha256"] in inp.get("stored", []):
        return {"status": 200, "accepted": {"in_reply_to": p["id"], "duplicate": True}}
    return {"status": 201, "accepted": {"in_reply_to": p["id"]}}


def blob_get(inp: dict) -> dict:
    """M§8.4 rule 5: the hash is a capability; the mailbox serves exactly what it stored under it."""
    return {"status": 200 if inp["path_sha256"] in inp.get("stored", []) else 404}


def blob_replicate(inp: dict) -> dict:
    """M§8.4 rule 6 (spec-gap 65): whether a member mailbox replicates a manifest blob, and whether it keeps what it fetched.

    Without `fetched`: `fetch`, or `skip` with a reason — the owner's mode is not `sync`, the blob is already stored,
    it is larger than this mailbox's `max_blob_bytes`, or its `uri` is not https. With `fetched` (`{status, sha256,
    size}` of the response body): `store` only for a 200 whose body matches the manifest's `sha256` and `size`,
    otherwise `discard` (the item keeps the original `uri`).
    """
    e = inp["entry"]
    max_attempts = inp.get("max_attempts", BLOB_REPLICATION_ATTEMPTS)
    if "fetched" not in inp:
        if inp.get("mode") != "sync":
            return {"action": "skip", "reason": "mode"}
        if e["sha256"] in inp.get("stored", []):
            return {"action": "skip", "reason": "stored"}
        if e["size"] > inp["max_blob_bytes"]:
            return {"action": "skip", "reason": "too-large"}
        if not str(e.get("uri", "")).startswith("https://"):
            return {"action": "skip", "reason": "not-https"}
        return {"action": "fetch"}
    f = inp["fetched"]
    if f.get("status") != 200:
        # spec-gap 67: the origin was unreachable or had nothing to serve — worth trying again, boundedly
        return {"action": "discard", "reason": "unavailable", "retry": inp.get("attempt", 1) < max_attempts}
    if f.get("sha256") != e["sha256"] or f.get("size") != e["size"]:
        # the origin served something else: retrying fetches the same wrong bytes
        return {"action": "discard", "reason": "mismatch", "retry": False}
    return {"action": "store"}


BLOB_REPLICATION_ATTEMPTS = 5   # spec-gap 67
BLOB_RETENTION_S = 2592000      # M§8.4 rule 8 RECOMMENDED: 30 days


def blob_fetch(inp: dict) -> dict:
    """M§8.4 "Fetching" (spec-gap 106): what a device does after trying a content's blob sources in order.

    `tried` holds each source's result `{uri, status, sha256?, size?}`. The first 200 whose body matches the
    content's `blob` `sha256` and `size` is played. Otherwise, if any source had nothing to serve (not 200) the fetch
    is tried again, boundedly, like a mailbox's replication (spec-gap 67); if every source served the wrong bytes it
    is given up at once, since they would serve the same bytes again.
    """
    b = inp["blob"]
    for t in inp.get("tried", []):
        if t.get("status") == 200 and t.get("sha256") == b["sha256"] and t.get("size") == b["size"]:
            return {"action": "play", "source": t["uri"]}
    if any(t.get("status") != 200 for t in inp.get("tried", [])) or not inp.get("tried"):
        more = inp.get("attempt", 1) < inp.get("max_attempts", BLOB_REPLICATION_ATTEMPTS)
        return {"action": "retry" if more else "give-up", "reason": "unavailable"}
    return {"action": "give-up", "reason": "mismatch"}


def items_blobs(inp: dict) -> dict:
    """M§8.4 rule 6 (spec-gap 65): the `blobs` manifest a mailbox puts in `items` — `uri` rewritten to its own blob
    endpoint for every blob it holds, unchanged otherwise."""
    out = []
    for e in inp["manifest"]:
        e = dict(e)
        if e["sha256"] in inp.get("stored", []):
            e["uri"] = inp["blob_endpoint"].rstrip("/") + "/" + e["sha256"]
        out.append(e)
    return {"blobs": out}


def tree_retain(inp: dict) -> dict:
    """M§8.4 (2.0, spec-gap 211): whether a mailbox still has to keep a ratchet tree it holds. It keeps one that an
    item it stores names (a welcome not yet gone, a group's latest group-info), and any tree until `blob_retention_s`
    has passed since a deposit or item it handled last named it; after that it may delete it."""
    if inp.get("named_by_item"):
        return {"keep": True}
    return {"keep": inp["now"] - inp["named_at"] < inp.get("blob_retention_s", BLOB_RETENTION_S)}


def blob_sources(inp: dict) -> dict:
    """M§8.4 rules 6–7 (spec-gap 65): where a device fetches a content blob from, in order. A manifest entry for the
    same `sha256` and `size` at another `uri` (its own mailbox's copy) comes first, then the `uri` in the content
    object. Either way the device verifies `sha256` and `size` before decrypting."""
    b = inp["blob"]
    first = [e["uri"] for e in inp.get("manifest") or []
             if e.get("sha256") == b["sha256"] and e.get("size") == b["size"] and e.get("uri") != b["uri"]]
    return {"sources": first[:1] + [b["uri"]]}


# ---------------------------------------------------------------- discovery (M§4.2, §8.1)

def select_mailbox(inp: dict) -> dict:
    """M§4.2: the DID document is authoritative; hints serve only identities with no document entry.

    Entries are usable when they satisfy the service schema (wss, bindings, mailbox DID) and
    advertise `messaging/2.0`. Order is by `priority` (absent = 0), stable within a priority. The
    selected mailbox is the first usable one that accepts a connection; the owner's devices sync
    every usable one.
    """
    doc, hints = inp.get("document_entries") or [], inp.get("hint_entries") or []
    source = "did-document" if doc else ("hint" if hints else None)
    entries = doc or hints                      # §8.1 rule 6: no falling back to hints past a document
    usable, discarded = [], []
    for e in entries:
        if not schema_ok("mailbox-service", e) or MESSAGING_PROFILE not in (e.get("profiles") or []):
            discarded.append(e.get("uri"))
        else:
            usable.append(e)
    usable.sort(key=lambda e: e.get("priority", 0))   # Python's sort is stable
    order = [e["mailbox"] for e in usable]
    reachable = inp.get("reachable")
    selected = next((m for m in order if reachable is None or m in reachable), None)
    return {"source": source, "selected": selected, "order": order, "sync_targets": order, "discarded": discarded}


def mailbox_switch(inp: dict) -> dict:
    """M§4.2, M§15.4: an established conversation's mailbox never moves on a hint alone."""
    established, candidate = inp["established"], inp["candidate"]
    if candidate["mailbox"] == established["mailbox"]:
        return {"switch": False, "reason": "unchanged"}
    if candidate.get("source") != "did-document":
        return {"switch": False, "reason": "hint-sourced"}
    return {"switch": True, "reason": "did-document"}


# ---------------------------------------------------------------- runner

def run(v: dict) -> dict:
    inp = v["input"]
    check = inp.get("check")
    if check == "payload":
        name = inp["schema"]
        return accept() if schema_ok(name, inp["payload"]) else reject("schema-invalid")
    if check == "message":
        return check_message(inp["payload"])
    if check == "object":
        return check_object(inp["object"], v["context"])
    if check == "conversation-ext":
        return check_conversation_ext(inp["extension"])
    if check == "conversation-update":
        return check_conversation_update(inp["before"], inp["after"])
    if check == "mailbox-select":
        return select_mailbox(inp)
    if check == "mailbox-switch":
        return mailbox_switch(inp)
    if check == "mls-extension-encode":
        return {"hex": encode_extension(inp["extension_type"], bytes.fromhex(inp["data_hex"])).hex()}
    if check == "mls-extension-decode":
        return decode_extension(bytes.fromhex(inp["hex"]))
    if check == "mls-credential":
        return check_mls_credential(inp, v["context"])
    if check == "welcome-origin":
        return check_welcome_origin(inp, v["context"])
    if check == "mls-conversation-bytes":
        return check_conversation_bytes(bytes.fromhex(inp["data_hex"]))
    if check == "seal":
        return seal(inp)
    if check == "open":
        return open_sealed(inp)
    if check == "hpke-open":
        pt = hpke_open(bytes.fromhex(inp["enc_hex"]), bytes.fromhex(inp["sk_r_hex"]), bytes.fromhex(inp["info_hex"]),
                       bytes.fromhex(inp["aad_hex"]), bytes.fromhex(inp["ct_hex"]))
        return reject("hpke-open-failed") if pt is None else accept(plaintext_hex=pt.hex())
    if check == "xwing-public":
        return {"pk_hex": xwing_public(bytes.fromhex(inp["seed_hex"])).hex()}
    if check == "introduction":
        return check_introduction(inp["payload"])
    if check == "sealed-introduction-open":
        return open_sealed_introduction(inp["payload"], bytes.fromhex(inp["recipient_seed_hex"]))
    if check == "grant-profile-open":
        return open_grant_profile(inp["grant"], bytes.fromhex(inp["recipient_seed_hex"]))
    if check == "profile-card-send":
        return profile_card_send(inp)
    if check == "registration-on-removal":
        return registration_on_removal(inp)
    if check == "blob-put":
        return blob_put(inp)
    if check == "blob-fetch":
        return blob_fetch(inp)
    if check == "blob-replicate":
        return blob_replicate(inp)
    if check == "items-blobs":
        return items_blobs(inp)
    if check == "blob-sources":
        return blob_sources(inp)
    if check == "tree-retain":
        return tree_retain(inp)
    if check == "blob-get":
        return blob_get(inp)
    if check == "voicemail-offer":
        return voicemail_offer(inp)
    if check == "direct-select":
        return select_direct(inp["candidates"])
    if check == "call-event":
        return call_event_decision(inp)
    if check == "peer-timeline":
        return peer_timeline(inp)
    if check == "external-join":
        return check_external_join(inp)
    if check == "external-join-from":
        return check_external_join_from(inp)
    if check == "leave-proposals":
        return leave_proposals(inp)
    if check == "roster-change":
        return check_roster_change(inp)
    if check == "successor-introduction":
        return check_successor_introduction(inp)
    if check == "standalone-proposal":
        return check_standalone_proposal(inp)
    if check == "personal-group":
        return check_personal_group(inp)
    if check == "direct-group":
        return check_direct_group(inp)
    if check == "commit-form":
        return check_commit_form(inp)
    if check == "document-wait":
        return document_wait(inp)
    if check == "welcome-leaves":
        return check_welcome_leaves(inp)
    if check == "group-records":
        return group_records(inp)
    if check == "item-form":
        return check_item_form(inp)
    if check == "epoch-sender":
        return epoch_sender(inp)
    if check == "commit-leaves":
        return check_commit_leaves(inp)
    if check == "lapsed-leaf":
        return lapsed_leaf(inp)
    if check == "leaf-delegation":
        return leaf_delegation(inp)
    if check == "delegation-renewal":
        return check_delegation_renewal(inp, v["context"])
    if check == "delegation-renewal-send":
        return delegation_renewal_send(inp, v["context"]["now"])
    if check == "successor-check":
        return check_successor(inp)
    if check == "successor-select":
        return select_successor(inp["candidates"])
    if check == "items-pages":
        return items_pages(v)
    if check in ("hub-trace", "mailbox-trace", "client-trace", "gap-trace", "resume-trace", "history-trace", "commit-retry-trace",
                 "successor-trace", "hub-outage-trace", "move-arrival-trace", "enrolment-trace"):
        comp = {"hub-trace": Hub, "mailbox-trace": Mailbox, "client-trace": Client, "gap-trace": GapTracker,
                "resume-trace": Resume, "history-trace": History, "commit-retry-trace": CommitRetry,
                "successor-trace": SuccessorTracker, "hub-outage-trace": HubOutage,
                "move-arrival-trace": MoveArrival, "enrolment-trace": Enrolment}[check](v["context"])
        steps = []
        for st in inp["steps"]:
            emit = comp.step(st["event"])
            steps.append({"emit": emit, "state": comp.snapshot()})
        return {"steps": steps}
    return {"error": f"unknown messaging check {check}"}
