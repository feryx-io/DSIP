"""`messaging/` vectors — DSIP Messaging Profile 1.0 (v0.8 draft, cited M§n), tranche 1: message and
object shapes and stateless rules, hub traces and mailbox traces. Expectations are authored by hand
from the profile text; `dsipvec.messaging` and `dsip-messaging` must both reproduce them."""
from __future__ import annotations

import copy
import hashlib
import json

from .. import fixtures as F
from ..crypto import b64url_encode
from .common import NOW, uid, vector, accept, reject

VERSION = {"core": "2.0", "min_core": "2.0", "profiles": ["messaging/2.0"], "extensions": [], "critical": []}
ALICE, BOB, CAROL, MALLORY = "did:web:alice.example", F.BOB_WEB, "did:web:carol.example", "did:web:mallory.example"
APH, ALA, BPH, BLA = F.did("alice-phone"), F.did("alice-laptop"), F.did("bob-phone"), F.did("bob-laptop")
BTAB, CPH, MPH = "did:dsip:bobtabletaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", F.did("carol-phone"), F.did("mallory")
HUB_A, MBX_B = "did:web:mbx.alice.example", "did:web:mbx.bob.example"
GROUP = b64url_encode(uid("group-1").encode())
GROUP2 = b64url_encode(uid("group-2").encode())
CONV = uid("conversation-1")
SHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
KEY32 = b64url_encode(bytes(range(32)))
MLS = b64url_encode(b"\x00\x01mls-message")


def mv(vid, desc, refs, inp, expect, ctx=None):
    return vector(f"messaging/{vid}", "messaging", desc, refs, ctx or {}, inp, expect)


def trace(vid, desc, refs, check, ctx, steps):
    """steps: (event, emit, state) triples, all authored by hand."""
    return mv(vid, desc, refs, {"check": check, "steps": [{"event": e} for e, _, _ in steps]},
              {"steps": [{"emit": em, "state": st} for _, em, st in steps]}, ctx=ctx)


def c(n: int) -> str:
    return f"c:{n:016x}"


# ---------------------------------------------------------------- payload builders

def msg(t, label, frm, to, ttl=30, at=NOW, **fields):
    p = {"dsip": copy.deepcopy(VERSION), "type": t, "id": uid(label, at), "from": frm, "to": to}
    p.update(fields)
    p["issued_at"], p["expires_at"] = at, at + ttl
    return p


def deposit(label="dep", cls="application", ttl=30, **fields):
    base = {"group": GROUP, "class": cls}
    if cls in ("handshake", "application", "welcome", "group-info"):
        base["mls"] = MLS
    base.update(fields)
    return msg("deposit", label, APH, HUB_A, ttl=ttl, **base)


def content(label="m1", kind="text", purpose="message", at=NOW, sender=ALICE, **fields):
    o = {"object": "content", "id": uid(label, at), "conversation": CONV, "sender": sender, "sent_at": at,
         "kind": kind, "purpose": purpose}
    if kind == "text" and "text" not in fields:
        o["content_type"], o["text"] = "text/plain", "Dinner at 7?"
    o.update(fields)
    return o


def blob(**over):
    b = {"uri": f"https://mbx.alice.example/blobs/{SHA}", "sha256": SHA, "size": 482220, "key": KEY32,
         "alg": "A256GCM", "content_type": "audio/ogg; codecs=opus"}
    b.update(over)
    return b


OBJ_CTX = {"conversation": CONV, "conversation_kind": "direct", "leaf_identity": ALICE}


def vectors() -> list[dict]:
    out = []
    out += message_vectors()
    out += object_vectors()
    out += hub_vectors()
    out += mailbox_vectors()
    out += voicemail_offer_vectors()
    out += conversation_vectors()
    out += client_vectors()
    out += gap_vectors()
    out += history_vectors()
    out += commit_retry_vectors()
    out += resume_vectors()
    out += items_pages_vectors()
    out += mls_layer_vectors()
    out += discovery_vectors()
    out += blob_vectors()
    out += removal_registration_vectors()
    out += first_contact_vectors()
    out += revocation_vectors()
    out += restart_vectors()
    out += hub_change_vectors()
    out += hub_outage_vectors()
    out += move_arrival_vectors()
    out += enrolment_vectors()
    out += successor_vectors()
    out += external_join_vectors()
    out += external_join_from_vectors()
    out += commit_leaves_vectors()
    out += item_form_vectors()
    out += personal_group_vectors()
    out += group_rule_vectors()
    out += standalone_proposal_vectors()
    out += deposit_budget_vectors()
    out += successor_introduction_vectors()
    out += leave_vectors()
    out += roster_change_vectors()
    out += call_history_vectors()
    out += blob_replication_vectors()
    return out


# ---------------------------------------------------------------- messages (M§5)

def message_vectors():
    out = []

    def m(vid, desc, refs, payload, expect):
        out.append(mv(vid, desc, refs, {"check": "message", "payload": payload}, expect))

    m("deposit-application-valid", "Application deposit with an MLS message and a blob manifest.", ["M§5.2"],
      deposit(blobs=[{"uri": f"https://mbx.alice.example/blobs/{SHA}", "sha256": SHA, "size": 482220}]), accept())
    m("deposit-unknown-class-refused", "Deposit class is structural: an unregistered class is refused, not ignored.",
      ["M§5.2", "M§16"], deposit(cls="telemetry", sealed="AAAA"), reject("deposit-class-unsupported", "mailbox.unsupported-class"))
    m("deposit-lifetime-over-60s", "Profile messages are delivery envelopes: validity over 60 s is refused.", ["M§5.1"],
      deposit(ttl=61), reject("lifetime-exceeded"))
    m("deposit-ephemeral-valid", "Ephemeral deposit with sealed activity and a 10 s lifetime.", ["M§5.2", "M§11.2"],
      deposit(cls="ephemeral", ttl=10, sealed="c2VhbGVkLWFjdGl2aXR5"), accept())
    m("deposit-ephemeral-lifetime-over-10s", "Ephemeral activity may not outlive 10 s on the wire.", ["M§11.2"],
      deposit(cls="ephemeral", ttl=11, sealed="c2VhbGVkLWFjdGl2aXR5"), reject("lifetime-exceeded"))
    m("deposit-ephemeral-with-mls-refused", "Ephemeral activity never travels in the MLS secret tree.", ["M§5.2", "M§11.1"],
      deposit(cls="ephemeral", ttl=10, sealed="c2VhbGVk", mls=MLS), reject("deposit-fields"))
    m("deposit-application-with-archive-refused", "An application deposit may not carry archive fields.", ["M§5.2"],
      deposit(archive="YXJjaGl2ZQ"), reject("deposit-fields"))
    m("deposit-handshake-with-origin-valid", "A commit that adds carries the Welcome and the origin its device signed for it (spec-gap 208).",
      ["M§5.2", "M§14.2"], deposit(cls="handshake", welcome=MLS, origin="eyJ.origin.sig"), accept())
    m("deposit-application-with-origin-refused", "origin belongs to a handshake and to the welcome forwarded from it.", ["M§5.2"],
      deposit(origin="eyJ.origin.sig"), reject("deposit-fields"))
    m("deposit-welcome-missing-hub", "A welcome must name the group's hub so the mailbox can register it.", ["M§5.2", "M§6.6"],
      deposit(cls="welcome"), reject("deposit-fields"))
    m("deposit-welcome-valid", "Hub-forwarded welcome with hub, grant and origin.", ["M§5.2", "M§14.2"],
      deposit(cls="welcome", recipient=BOB, hub={"did": HUB_A, "uri": "wss://mbx.alice.example/dsip"},
              grants=["eyJ.grant.sig"], origin="eyJ.origin.sig"), accept())
    blob = {"uri": "https://mbx.alice.example/blobs/" + "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "size": 482220}
    m("deposit-application-fanout-valid", "A hub's fan-out to a member mailbox: `recipient` and `seq` belong to the addressing, not to a class.",
      ["M§5.2", "M§6.5"], deposit("fanout", recipient=BOB, seq=7), accept())
    m("deposit-handshake-with-blobs-refused", "The blob manifest names what content references: a handshake carries no content.",
      ["M§5.2", "M§8.4"], deposit("hs-blobs", cls="handshake", blobs=[blob]), reject("deposit-fields"))
    m("deposit-welcome-ratchet-tree-blob-valid", "A welcome too large to inline its ratchet tree names the tree blob (M§6.4).",
      ["M§5.2", "M§6.4"], deposit("w-tree", cls="welcome", recipient=BOB, hub={"did": HUB_A, "uri": "wss://mbx.alice.example/dsip"},
                                  ratchet_tree_blob=blob), accept())
    m("deposit-group-info-ratchet-tree-blob-valid", "A GroupInfo for external joins may name the tree blob the same way.",
      ["M§5.2", "M§6.4", "M§6.8"], deposit("gi-tree", cls="group-info", ratchet_tree_blob=blob), accept())
    m("deposit-welcome-with-seq-valid", "A hub-forwarded welcome carries the seq of the commit that added the device: where the "
      "new member starts counting the group (spec-gap 83). Before it, a welcome with a seq was refused.", ["M§5.2", "M§6.5"],
      deposit("w-seq", cls="welcome", recipient=BOB, hub={"did": HUB_A, "uri": "wss://mbx.alice.example/dsip"}, seq=3), accept())
    m("deposit-ephemeral-with-seq-refused", "Activity is never sequenced (M§11.2): an ephemeral deposit carries no seq.", ["M§5.2", "M§11.2"],
      deposit("e-seq", cls="ephemeral", ttl=10, sealed="c2VhbGVk", seq=3), reject("deposit-fields"))
    m("deposit-archive-valid", "Archive deposit with akid and item reference.", ["M§5.2", "M§12.2"],
      msg("deposit", "arch", BPH, MBX_B, group=GROUP, **{"class": "archive"}, archive="YXJjaGl2ZQ",
          akid=uid("akid-1"), ref_group=GROUP, ref_seq=42), accept())
    m("deposit-archive-missing-akid", "An archive item without its archive key id cannot be decrypted later.", ["M§5.2", "M§12.2"],
      msg("deposit", "arch2", BPH, MBX_B, group=GROUP, **{"class": "archive"}, archive="YXJjaGl2ZQ",
          ref_group=GROUP, ref_seq=42), reject("deposit-fields"))
    m("deposit-mls-at-cap-accepted", "An MLS value of exactly 131,072 decoded bytes fits.", ["M§5.1"],
      deposit(mls=b64url_encode(b"\x00" * 131072)), accept())
    m("deposit-mls-over-cap-refused", "An MLS value one byte over 131,072 decoded bytes is refused.", ["M§5.1", "M§8.3"],
      deposit(mls=b64url_encode(b"\x00" * 131073)), reject("object-too-large", "mailbox.object-too-large"))
    m("sync-valid", "Sync from a cursor with an acknowledgement and live push.", ["M§5.4"],
      msg("sync", "sync", BPH, MBX_B, since=c(3), ack_through=c(3), limit=200, live=True), accept())
    m("sync-limit-over-1000", "sync.limit is capped at 1000.", ["M§5.4"],
      msg("sync", "sync2", BPH, MBX_B, since=None, limit=1001), reject("schema-invalid"))
    m("items-valid", "Items response with one application item.", ["M§5.4"],
      msg("items", "items", MBX_B, BPH, in_reply_to=uid("sync"), next=None,
          items=[{"cursor": c(4), "stored_at": NOW, "class": "application", "source": HUB_A, "group": GROUP, "seq": 42, "mls": MLS}]),
      accept())
    m("items-welcome-with-ratchet-tree-blob-valid", "A welcome item hands the device the ratchet_tree_blob its deposit named (spec-gap 209).",
      ["M§5.4", "M§6.4"],
      msg("items", "items-tree", MBX_B, BPH, in_reply_to=uid("sync"), next=None,
          items=[{"cursor": c(5), "stored_at": NOW, "class": "welcome", "source": HUB_A, "group": GROUP, "seq": 1, "mls": MLS,
                  "hub": {"did": HUB_A, "uri": "wss://mbx.alice.example/dsip"},
                  "ratchet_tree_blob": {"uri": f"https://mbx.alice.example/blobs/{SHA}", "sha256": SHA, "size": 172985}}]),
      accept())
    eph = {"class": "ephemeral", "source": HUB_A, "group": GROUP, "sealed": MLS, "expires_at": NOW + 10}
    m("items-ephemeral-push-valid", "A pushed ephemeral item: sealed activity with the originating expires_at, no cursor.",
      ["M§5.4", "M§11.2"], msg("items", "itp", MBX_B, BPH, next=None, items=[eph]), accept())
    m("items-ephemeral-with-cursor-refused", "An ephemeral item is never stored, so it cannot carry a cursor.",
      ["M§11.2"], msg("items", "itc", MBX_B, BPH, next=None, items=[{**eph, "cursor": c(4)}]), reject("schema-invalid"))
    m("items-ephemeral-without-expiry-refused", "A pushed ephemeral item must carry the expires_at its receiver clears it at.",
      ["M§11.2"], msg("items", "ite", MBX_B, BPH, next=None, items=[{k: v for k, v in eph.items() if k != "expires_at"}]),
      reject("schema-invalid"))
    m("items-stored-class-ephemeral-refused", "A stored item cannot claim class ephemeral.",
      ["M§11.2"], msg("items", "its", MBX_B, BPH, next=None,
                      items=[{"cursor": c(4), "stored_at": NOW, "class": "ephemeral", "source": HUB_A, "group": GROUP}]),
      reject("schema-invalid"))
    m("accepted-valid", "Hub acceptance with seq.", ["M§5.3"],
      msg("accepted", "acc", HUB_A, APH, in_reply_to=uid("dep"), group=GROUP, seq=42), accept())
    m("key-packages-upload-valid", "KeyPackage upload with a last resort.", ["M§5.5"],
      msg("key-packages", "kpu", BPH, MBX_B, subject=BOB, key_packages=[MLS, MLS], last_resort=MLS), accept())
    m("key-packages-empty-refused", "A key-packages message must carry at least one KeyPackage.", ["M§5.5"],
      msg("key-packages", "kpe", BPH, MBX_B, subject=BOB, key_packages=[]), reject("key-packages-empty"))
    m("key-package-fetch-valid", "Fetch with a grant.", ["M§5.5", "M§14.2"],
      msg("key-package-fetch", "kpf", CPH, MBX_B, target=BOB, grant="eyJ.grant.sig"), accept())
    m("blob-put-valid", "Blob upload authorization.", ["M§5.6"],
      msg("blob-put", "bp", APH, HUB_A, ttl=60, sha256=SHA, size=482220), accept())
    m("blob-put-uppercase-sha-refused", "sha256 is lowercase hex.", ["M§5.6"],
      msg("blob-put", "bp2", APH, HUB_A, sha256=SHA.upper(), size=482220), reject("schema-invalid"))
    m("mailbox-config-valid", "Mode, admit, group confirmation and a revoked grant.", ["M§5.7"],
      msg("mailbox-config", "cfg", BPH, MBX_B, subject=BOB, mode="sync", admit="grant",
          groups=[{"group": GROUP, "hub": HUB_A, "state": "joined"}], revoked_grants=[uid("grant-x")]), accept())
    m("mailbox-config-introductions-sent-valid", "An owner device tells its mailbox which introductions it sent, so their grants are not rate-limited.",
      ["M§5.7", "M§14.1"], msg("mailbox-config", "cfg-is", BPH, MBX_B, subject=BOB, introductions_sent=[uid("intro-out")]), accept())
    m("mailbox-config-introductions-sent-not-ulid-refused", "introductions_sent holds introduction ids: ULIDs.",
      ["M§5.7"], msg("mailbox-config", "cfg-is2", BPH, MBX_B, subject=BOB, introductions_sent=["01HZINTROABC"]), reject("schema-invalid"))
    m("mailbox-config-introductions-valid", "An owner device lists an introduction it sent with the identity it was sent to.",
      ["M§5.7", "M§14.1"], msg("mailbox-config", "cfg-in", BPH, MBX_B, subject=BOB,
                              introductions=[{"id": uid("intro-out"), "to": ALICE}]), accept())
    m("mailbox-config-grants-held-valid", "An owner device lists a grant it holds with the identity that issued it.",
      ["M§5.7", "M§14.1"], msg("mailbox-config", "cfg-gh", BPH, MBX_B, subject=BOB,
                              grants_held=[{"id": uid("grant-held"), "from": ALICE}]), accept())
    m("mailbox-config-grants-held-without-from-refused", "An entry says whose grant it is.", ["M§5.7"],
      msg("mailbox-config", "cfg-gh2", BPH, MBX_B, subject=BOB, grants_held=[{"id": uid("grant-held")}]), reject("schema-invalid"))
    m("mailbox-config-dropped-contacts-valid", "An owner device names an identity it no longer keeps as a contact.",
      ["M§5.7"], msg("mailbox-config", "cfg-dc", BPH, MBX_B, subject=BOB, dropped_contacts=[ALICE]), accept())
    m("mailbox-config-dropped-contacts-not-did-refused", "dropped_contacts holds identities, not grant ids.", ["M§5.7"],
      msg("mailbox-config", "cfg-dc2", BPH, MBX_B, subject=BOB, dropped_contacts=[uid("grant-held")]), reject("schema-invalid"))
    m("mailbox-config-introductions-without-to-refused", "An entry says whose answer is expected.", ["M§5.7"],
      msg("mailbox-config", "cfg-in2", BPH, MBX_B, subject=BOB, introductions=[{"id": uid("intro-out")}]), reject("schema-invalid"))
    m("mailbox-config-introductions-bare-id-refused", "A bare id belongs in introductions_sent.", ["M§5.7"],
      msg("mailbox-config", "cfg-in3", BPH, MBX_B, subject=BOB, introductions=[uid("intro-out")]), reject("schema-invalid"))
    m("mailbox-config-subject-upper-case-refused", "A did:dsip has one spelling in the messaging schemas too (§7.2, spec-gap 246).",
      ["§7.2", "M§5.7"], msg("mailbox-config", "cfg-up", BPH, MBX_B, subject="did:dsip:" + F.did("bob")[len("did:dsip:"):].upper()),
      reject("schema-invalid"))
    m("mailbox-config-unknown-mode-refused", "An unregistered mailbox mode is refused.", ["M§4.4", "M§16"],
      msg("mailbox-config", "cfg2", BPH, MBX_B, subject=BOB, mode="archive-forever"),
      reject("mailbox-mode-unsupported", "mailbox.unsupported-mode"))
    m("mailbox-config-admit-invalid", "admit is grant or open.", ["M§5.7"],
      msg("mailbox-config", "cfg3", BPH, MBX_B, subject=BOB, admit="anyone"), reject("schema-invalid"))
    return out


# ---------------------------------------------------------------- objects (M§8, M§10–M§13)

def object_vectors():
    out = []

    def o(vid, desc, refs, obj, expect, ctx=None):
        out.append(mv(vid, desc, refs, {"check": "object", "object": obj}, expect, ctx=ctx or OBJ_CTX))

    o("content-text-valid", "Plain text message.", ["M§8.1", "M§8.2"], content(),
      accept(effective={"kind": "text", "purpose": "message"}))
    o("content-sender-not-leaf-identity", "content.sender must be the identity of the MLS sender leaf.", ["M§8.1", "M§6.2"],
      content(sender=BOB), reject("sender-mismatch"))
    o("content-wrong-conversation", "content.conversation must match the group's dsip_conversation.", ["M§8.1", "M§6.3"],
      content(conversation=uid("other-conv")), reject("conversation-mismatch"))
    o("content-ulid-sent-at-mismatch", "Content id timestamp more than 300 s from sent_at.", ["M§8.1", "§20.6"],
      {**content(), "id": uid("m-backdated", NOW - 3600)}, reject("ulid-sent-at-mismatch"))
    o("content-location-valid", "Location uses integer degrees × 10⁷.", ["M§8.2", "§10.3"],
      content("loc", kind="location", lat_e7=430481000, lon_e7=-761474000, accuracy_m=20),
      accept(effective={"kind": "location", "purpose": "message"}))
    o("content-location-float-refused", "A float coordinate violates §10.3 inside MLS plaintext too.", ["M§8.2", "§10.3"],
      content("locf", kind="location", lat_e7=43.0481, lon_e7=-76.1474), reject("payload-float"))
    ev = {"source": {"address": "192.0.2.7", "basis": "snmpv2c"},
          "alarm": {"resource": "192.0.2.7/3", "type": "link-down", "qualifier": "", "severity": "major", "cleared": False}}
    GW_CTX = {**OBJ_CTX, "leaf_capabilities": ["dsip.messaging", "dsip.events"]}  # a gateway's leaf (E§2)
    DEV = {"kind": "device-event", "purpose": "message"}
    o("content-device-event-valid", "A Device Events Profile `device-event` (v0.9, E§5) is a registered kind, from a gateway "
      "(its leaf's delegation carries `dsip.events`, E§2).", ["M§8.2", "E§5", "E§2"],
      content("dev", kind="device-event", event=ev), accept(effective=DEV), ctx=GW_CTX)
    o("content-device-event-without-capability", "A `device-event` from a device whose delegation lacks `dsip.events` is refused: "
      "only a gateway raises alarms (spec-gap 165).", ["E§2"],
      content("dev-nocap", kind="device-event", event=ev), reject("delegation-capability"),
      ctx={**OBJ_CTX, "leaf_capabilities": ["dsip.messaging"]})
    o("content-device-event-capabilities-absent", "No `leaf_capabilities` in the context is no capabilities (spec-gap 165).",
      ["E§2"], content("dev-nocap2", kind="device-event", event=ev), reject("delegation-capability"))
    o("content-device-event-without-event", "A `device-event` must carry `event`; `content-body` comes before the capability "
      "check.", ["M§8.2", "E§5"], content("dev0", kind="device-event"), reject("content-body"))

    def body(vid, desc, event, expect):  # spec-gap 166: E§5 Bodies, from a gateway
        o(vid, desc, ["E§5"], content(vid, kind="device-event", event=event), expect, ctx=GW_CTX)
    src = {"address": "192.0.2.7", "basis": "snmpv2c"}
    clear = {"resource": "192.0.2.7/3", "type": "link-down", "qualifier": "", "severity": None, "cleared": True}
    body("content-device-event-heartbeat-valid", "A heartbeat needs no `source`: its sender is the gateway itself.",
         {"heartbeat": {"interval_s": 60}}, accept(effective=DEV))
    body("content-device-event-clear-severity-null-valid", "A clear's severity is `null`.",
         {"source": src, "alarm": clear}, accept(effective=DEV))
    body("content-device-event-unknown-members-valid", "Unknown members are ignored, and tokens are not checked against "
         "their registries (an unknown basis renders as unauthenticated, E§2).",
         {"source": {"address": "192.0.2.7", "basis": "carrier-pigeon"}, "vendor": {"x": 1},
          "alarm": {**clear, "type": "smoke", "severity": "catastrophic", "cleared": False, "text": "smoke", "extra": True}},
         accept(effective=DEV))
    body("content-device-event-event-not-object", "`event` is an object.", "link down", reject("content-body"))
    body("content-device-event-without-source", "`source` is required unless `heartbeat` is present.",
         {"alarm": clear}, reject("content-body"))
    body("content-device-event-address-empty", "`source.address` is a non-empty string.",
         {"source": {"address": "", "basis": "snmpv2c"}}, reject("content-body"))
    body("content-device-event-basis-not-string", "`source.basis` is a string.",
         {"source": {"address": "192.0.2.7", "basis": 2}}, reject("content-body"))
    body("content-device-event-cleared-not-boolean", "`alarm.cleared` is a boolean.",
         {"source": src, "alarm": {**clear, "cleared": "true"}}, reject("content-body"))
    body("content-device-event-alarm-without-type", "`alarm.type` is required and non-empty.",
         {"source": src, "alarm": {**clear, "type": ""}}, reject("content-body"))
    body("content-device-event-qualifier-not-string", "`alarm.qualifier`, when present, is a string.",
         {"source": src, "alarm": {**clear, "qualifier": 3}}, reject("content-body"))
    body("content-device-event-heartbeat-interval-zero", "`heartbeat.interval_s` is an integer, at least 1.",
         {"heartbeat": {"interval_s": 0}}, reject("content-body"))
    body("content-device-event-raw-not-object", "`raw`, when present, is an object.",
         {"source": src, "raw": "trap"}, reject("content-body"))
    ALARM = {"resource": "192.0.2.7/3", "type": "link-down", "qualifier": ""}
    ACK = {"kind": "alarm-ack", "purpose": "message"}
    o("content-alarm-ack-valid", "An `alarm-ack` (E§5) names the alarm and the operator state; it needs no capability (E§2).",
      ["M§8.2", "E§5", "E§2"], content("ack", kind="alarm-ack", alarm=ALARM, state="ack"), accept(effective=ACK))
    o("content-alarm-ack-without-state", "An `alarm-ack` must carry `state`.", ["M§8.2", "E§5"],
      content("ack0", kind="alarm-ack", alarm=ALARM), reject("content-body"))
    o("content-alarm-ack-unknown-state-valid", "An unknown `state` is accepted; the alarm list ignores it (spec-gap 166).",
      ["E§5"], content("ack-shelved", kind="alarm-ack", alarm=ALARM, state="shelved"), accept(effective=ACK))
    o("content-alarm-ack-state-not-string", "`state` is a string.", ["E§5"],
      content("ack-num", kind="alarm-ack", alarm=ALARM, state=1), reject("content-body"))
    o("content-alarm-ack-without-resource", "The acknowledged `alarm` names its `resource`.", ["E§5"],
      content("ack-nores", kind="alarm-ack", alarm={"type": "link-down"}, state="ack"), reject("content-body"))
    o("content-unknown-kind-with-blob-is-file", "Unknown kind carrying a blob is offered as a file.", ["M§8.2"],
      content("hol", kind="hologram", blob=blob(content_type="model/gltf-binary")),
      accept(effective={"kind": "file", "purpose": "message"}))
    o("content-unknown-kind-without-blob-is-unsupported", "Unknown kind with no blob renders as an unsupported-message placeholder.",
      ["M§8.2"], content("poll", kind="poll", question="Pizza?"), accept(effective={"kind": "unsupported", "purpose": "message"}))
    o("content-unknown-purpose-is-message", "Unknown purpose is handled as message.", ["M§8.2"],
      content("pp", purpose="sticker"), accept(effective={"kind": "text", "purpose": "message"}))
    o("content-audio-missing-blob", "Audio content must carry its blob and duration.", ["M§8.2"],
      content("au", kind="audio", purpose="voice-message", duration_ms=5000), reject("content-body"))
    o("content-blob-key-wrong-length", "A blob key is exactly 32 bytes (43 base64url characters).", ["M§8.4"],
      content("au2", kind="audio", purpose="voice-message", duration_ms=5000, blob=blob(key=KEY32[:40])), reject("schema-invalid"))
    o("content-reaction-valid", "Reaction: one emoji replying to a target.", ["M§8.2"],
      content("r1", purpose="reaction", text="👍", reply_to=uid("m1")), accept(effective={"kind": "text", "purpose": "reaction"}))
    o("content-reaction-too-long", "A reaction text over 32 bytes is not a reaction.", ["M§8.2"],
      content("r2", purpose="reaction", text="👍" * 9, reply_to=uid("m1")), reject("reaction-invalid"))
    o("content-reaction-without-target", "A reaction must reply to a target.", ["M§8.2"],
      content("r3", purpose="reaction", text="👍", reply_to=None), reject("reaction-invalid"))
    o("content-voicemail-valid", "Voicemail: audio with blob, duration and the invite id.", ["M§13.1", "M§13.2"],
      content("vm", kind="audio", purpose="voicemail", duration_ms=28400, blob=blob(), session=uid("invite-1")),
      accept(effective={"kind": "audio", "purpose": "voicemail"}))
    o("content-voicemail-missing-session", "A voicemail names the unanswered session.", ["M§13.2"],
      content("vm2", kind="audio", purpose="voicemail", duration_ms=28400, blob=blob()), reject("content-body"))
    rc = {"object": "receipt", "id": uid("rc"), "conversation": CONV, "sender": ALICE, "sent_at": NOW}
    o("receipt-read-watermark-valid", "Read receipt is a per-conversation watermark.", ["M§10.3"],
      {**rc, "kind": "read", "through": uid("m1")}, accept(effective={"receipt": "read"}))
    o("receipt-read-with-targets-refused", "A read watermark carries through, not targets.", ["M§10.3"],
      {**rc, "kind": "read", "through": uid("m1"), "targets": [uid("m1")]}, reject("receipt-shape"))
    o("receipt-delivered-without-targets-refused", "delivered names its targets.", ["M§10.2"],
      {**rc, "kind": "delivered"}, reject("receipt-shape"))
    o("receipt-unknown-kind-ignored", "Unknown receipt kinds are ignored, never errors.", ["M§10", "M§17"],
      {**rc, "kind": "seen-by-ai", "targets": [uid("m1")]}, accept(effective={"render": "ignore"}))
    act = {"object": "activity", "conversation": CONV, "sender": ALICE, "state": "active"}
    o("activity-typing-valid", "Typing indicator.", ["M§11.1"], {**act, "activity": "typing"}, accept(effective={"activity": "typing"}))
    o("activity-unknown-is-generic", "Unknown activity renders as a generic active indicator.", ["M§11.1"],
      {**act, "activity": "drawing"}, accept(effective={"activity": "active"}))
    ak = {"object": "archive-key", "akid": uid("akid-1"), "key": KEY32, "created_at": NOW}
    o("archive-key-in-personal-group", "Archive keys travel in the personal group.", ["M§12.1"], ak, accept(),
      ctx={**OBJ_CTX, "conversation_kind": "personal"})
    o("archive-key-outside-personal-group-refused", "An archive key in a direct conversation would disclose it to the peer.",
      ["M§12.1"], ak, reject("personal-group-only"))
    PERSONAL = {**OBJ_CTX, "conversation_kind": "personal"}
    kk = {"object": "key-agreement-key", "key": KEY32, "delegation": {"protected": "e30", "payload": "e30", "signature": "AA"},
          "withheld": {APH: NOW - 60}}
    KR = ["M§12.4", "M§8.1"]
    o("key-agreement-key-in-personal-group", "A replaced key agreement key goes to the identity's own devices (spec-gap 251). "
      "Whether its delegation verifies is asked after this (`own-key`).", KR, kk, accept(), ctx=PERSONAL)
    o("key-agreement-key-outside-personal-group-refused", "Anywhere else it would disclose the key.", KR, kk, reject("personal-group-only"))
    o("key-agreement-key-from-another-identity-refused", "Nothing in a personal group is another's to send.", ["M§12.4", "M§7.1"], kk,
      reject("personal-foreign-sender"), ctx={**PERSONAL, "self": ALICE, "leaf_identity": BOB})
    o("key-agreement-key-without-withheld", "`withheld` may be absent.", KR, {k: v for k, v in kk.items() if k != "withheld"}, accept(), ctx=PERSONAL)
    o("key-agreement-key-no-delegation", "The identity's statement naming the key is required.", KR,
      {k: v for k, v in kk.items() if k != "delegation"}, reject("schema-invalid"), ctx=PERSONAL)
    o("key-agreement-key-short", "`key` is a 32-byte seed.", KR, {**kk, "key": KEY32[:-1]}, reject("schema-invalid"), ctx=PERSONAL)
    o("key-agreement-key-stray-bits", "43 characters whose last holds bits no byte uses are not the unpadded base64url of 32 bytes.",
      KR, {**kk, "key": KEY32[:-1] + "9"}, reject("schema-invalid"), ctx=PERSONAL)
    o("key-agreement-key-withheld-not-a-did", "`withheld` is keyed by device DIDs.", KR, {**kk, "withheld": {"tablet": NOW}},
      reject("schema-invalid"), ctx=PERSONAL)
    dr = {"object": "delegation-renewal", "delegation": {"protected": "e30", "payload": "e30", "signature": "AA"}}
    DR = ["M§12.3", "M§8.1"]
    o("delegation-renewal-in-personal-group", "A renewed delegation goes to the device it names among the identity's own "
      "(spec-gap 256). Whether it is taken is asked after this (`delegation-renewal`).", DR, dr, accept(), ctx=PERSONAL)
    o("delegation-renewal-outside-personal-group-refused", "It is sent nowhere else.", DR, dr, reject("personal-group-only"))
    o("delegation-renewal-from-another-identity-refused", "Nothing in a personal group is another's to send.", ["M§12.3", "M§7.1"], dr,
      reject("personal-foreign-sender"), ctx={**PERSONAL, "self": ALICE, "leaf_identity": BOB})
    o("delegation-renewal-no-delegation", "The delegation is what it carries.", DR, {"object": "delegation-renewal"},
      reject("schema-invalid"), ctx=PERSONAL)
    o("delegation-renewal-compact-refused", "An envelope object, not the compact form a leaf carries.", DR,
      {**dr, "delegation": "e30.e30.AA"}, reject("schema-invalid"), ctx=PERSONAL)
    gr = {"object": "group-record", "group": GROUP, "conversation": uid("gr-conv"), "kind": "group", "hub": HUB_A, "epoch": 7,
          "roster": [ALICE, BOB, CAROL], "at": NOW}
    o("group-record-in-personal-group", "A device tells its siblings what it knows of a group it is in (spec-gap 220).",
      ["M§6.8", "M§8.1"], gr, accept(), ctx={**OBJ_CTX, "conversation_kind": "personal"})
    o("group-record-outside-personal-group-refused", "A group record anywhere else is refused.", ["M§6.8", "M§8.1"], gr,
      reject("personal-group-only"))
    o("group-record-empty-roster", "A group has at least one identity.", ["M§6.8"], {**gr, "roster": []}, reject("schema-invalid"),
      ctx={**OBJ_CTX, "conversation_kind": "personal"})
    o("group-record-no-epoch", "The epoch is what orders two records, and a record against held state.", ["M§6.8"],
      {k: v for k, v in gr.items() if k != "epoch"}, reject("schema-invalid"), ctx={**OBJ_CTX, "conversation_kind": "personal"})
    ra = {"object": "recording-acceptance", "conversation": uid("rec-conv"), "recorders": ["did:dsip:bobrecorderaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], "accepted_at": NOW}
    o("recording-acceptance-in-personal-group", "A recording acceptance travels in the personal group, to the identity's "
      "other devices (Recording Profile C§5).", ["C§5", "M§8.1"], ra, accept(), ctx={**OBJ_CTX, "conversation_kind": "personal"})
    o("recording-acceptance-outside-personal-group-refused", "A recording acceptance outside the personal group is refused.",
      ["C§5", "M§8.1"], ra, reject("personal-group-only"))
    o("recording-acceptance-no-recorders", "An acceptance must name at least one recorder.", ["C§5"],
      {**ra, "recorders": []}, reject("schema-invalid"), ctx={**OBJ_CTX, "conversation_kind": "personal"})
    # Recording Profile C§9 (v0.13, spec-gap 121): a call record, in the direct conversation with the record-keeper
    rc_ctx = {**OBJ_CTX, "leaf_device": "did:dsip:alicephoneaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
    rc = {"object": "call-record", "session": uid("rec-call"), "device": "did:dsip:alicephoneaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "direction": "outbound",
          "peer": CAROL, "relay": "did:web:relay.alice.example", "invited_at": NOW, "answered_at": NOW + 4,
          "ended_at": NOW + 310, "outcome": "answered", "ended_by": "remote", "reason": "user.hangup", "media": ["audio"],
          "recording": {"state": "off"}, "evidence": ["a" * 64, "0123456789abcdef" * 4]}
    stored = accept(effective={"render": "ignore", "store": "call-record"})
    unanswered = {k: v for k, v in rc.items() if k != "answered_at"}
    o("call-record-valid", "A call record from the sending leaf's own device, in a direct conversation, is kept and never "
      "rendered (C§9).", ["C§9", "M§8.1"], rc, stored, ctx=rc_ctx)
    o("call-record-minimal", "Only session, device, direction, peer, the invite and end times, outcome and ended_by are "
      "required; a missed leg has no answered_at.", ["C§9"],
      {"object": "call-record", "session": uid("rec-call"), "device": "did:dsip:alicephoneaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "direction": "inbound",
       "peer": CAROL, "invited_at": NOW, "ended_at": NOW + 30, "outcome": "missed", "ended_by": "remote"}, stored, ctx=rc_ctx)
    o("call-record-times-equal", "invited_at, answered_at and ended_at may be equal: they only never decrease.", ["C§9"],
      {**rc, "answered_at": NOW, "ended_at": NOW}, stored, ctx=rc_ctx)
    o("call-record-unknown-outcome-kept", "An outcome outside the registry is kept as given (C§7: open registry).",
      ["C§9", "C§7"], {**unanswered, "outcome": "forwarded"}, stored, ctx=rc_ctx)
    o("call-record-device-not-sender-leaf", "A record's device must be the MLS sender leaf's device: a device cannot "
      "file another's records.", ["C§9", "M§6.2"], {**rc, "device": "did:dsip:alicelaptopaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, reject("sender-mismatch"),
      ctx=rc_ctx)
    o("call-record-sender-checked-before-conversation", "Both wrong: the sender is checked first.", ["C§9"],
      {**rc, "device": "did:dsip:alicelaptopaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, reject("sender-mismatch"), ctx={**rc_ctx, "conversation_kind": "personal"})
    o("call-record-in-personal-group-refused", "Call records go to the record-keeper's direct conversation, never the "
      "personal group.", ["C§9"], rc, reject("recorder-conversation-only"), ctx={**rc_ctx, "conversation_kind": "personal"})
    o("call-record-in-group-conversation-refused", "Nor a group conversation, whose other members would see them.",
      ["C§9"], rc, reject("recorder-conversation-only"), ctx={**rc_ctx, "conversation_kind": "group"})
    o("call-record-answered-without-answered-at", "An answered leg must carry answered_at.", ["C§9"], {**unanswered},
      reject("call-record-invalid"), ctx=rc_ctx)
    o("call-record-answered-at-on-missed-leg", "answered_at is present only on an answered leg.", ["C§9"],
      {**rc, "outcome": "missed", "direction": "inbound"}, reject("call-record-invalid"), ctx=rc_ctx)
    o("call-record-answered-before-invited", "Times never decrease: answered before invited is invalid.", ["C§9"],
      {**rc, "answered_at": NOW - 1}, reject("call-record-invalid"), ctx=rc_ctx)
    o("call-record-ended-before-answered", "Times never decrease: ended before answered is invalid.", ["C§9"],
      {**rc, "ended_at": NOW + 3}, reject("call-record-invalid"), ctx=rc_ctx)
    o("call-record-ended-before-invited", "Times never decrease, on a leg that was not answered too.", ["C§9"],
      {**unanswered, "outcome": "cancelled", "ended_at": NOW - 1}, reject("call-record-invalid"), ctx=rc_ctx)
    o("call-record-evidence-uppercase-refused", "Evidence is lowercase hex SHA-256.", ["C§9"],
      {**rc, "evidence": ["A" * 64]}, reject("schema-invalid"), ctx=rc_ctx)
    o("call-record-bad-ended-by-refused", "ended_by is local, remote or transport.", ["C§9"],
      {**rc, "ended_by": "peer"}, reject("schema-invalid"), ctx=rc_ctx)
    o("call-record-reason-not-a-reason-token", "reason is a category.condition token (§15).", ["C§9", "§15"],
      {**rc, "reason": "hangup"}, reject("schema-invalid"), ctx=rc_ctx)
    rd = {"object": "receipt", "id": uid("rp1"), "conversation": uid("other-conv"), "sender": ALICE, "sent_at": NOW,
          "kind": "read", "through": uid("m1")}
    o("receipt-read-in-personal-group-names-its-conversation",
      "An undisclosed read watermark travels in the personal group and names the conversation it describes.",
      ["M§10.5", "M§8.1"], rd, accept(effective={"receipt": "read"}), ctx={**OBJ_CTX, "conversation_kind": "personal"})
    o("receipt-delivered-in-personal-group-other-conversation-refused",
      "Only the read watermark is exempt: other objects in the personal group must name the personal group.",
      ["M§10.5", "M§8.1"], {**{k: v for k, v in rd.items() if k != "through"}, "kind": "delivered", "targets": [uid("m1")]},
      reject("conversation-mismatch"), ctx={**OBJ_CTX, "conversation_kind": "personal"})
    o("receipt-read-in-direct-conversation-other-conversation-refused",
      "Outside the personal group a read watermark must name its own conversation.", ["M§8.1"], rd, reject("conversation-mismatch"))
    # M§8.6 (spec-gap 193): a profile card sent in a direct conversation. Expectations authored from M§8.6 and §19.4.
    pc_pic = {"content_type": "image/jpeg", "data": b64url_encode(b"\xff\xd8\xff\xe0" + bytes(60))}
    pc_card = {"display_name": "Alice Example", "picture": pc_pic}
    pc_ctx = {**OBJ_CTX, "grant_from_sender": True}
    pc = lambda profile=pc_card, **f: {"object": "profile-card", "id": uid("card-1"), "conversation": CONV, "sender": ALICE,
                                       "sent_at": NOW, "profile": profile, **f}
    kept = lambda card: accept(effective={"render": "ignore", "store": "profile-card", "card": card})
    unkept = accept(effective={"render": "ignore"})
    o("profile-card-object-taken", "A card sent in a direct conversation by an identity whose live grant the receiver holds "
      "is taken: it is kept as that identity's card and never rendered as a message.", ["M§8.6", "§19.4"], pc(), kept(pc_card),
      ctx=pc_ctx)
    o("profile-card-object-name-only", "A card without a picture is taken as it is: the receiver then shows no picture.",
      ["M§8.6", "§19.4"], pc({"display_name": "Alice Example"}), kept({"display_name": "Alice Example"}), ctx=pc_ctx)
    o("profile-card-object-empty-card", "A card with neither name nor picture is a card: the sender shows as nothing now.",
      ["M§8.6", "§19.4"], pc({}), kept({}), ctx=pc_ctx)
    o("profile-card-object-unknown-member-dropped", "A card member the receiver does not know is ignored; the rest is taken.",
      ["M§8.6", "§19.4"], pc({**pc_card, "motto": "Carpe diem"}), kept(pc_card), ctx=pc_ctx)
    # M§13.4, §19.4 (spec-gap 276): the greeting on a card, ignored by itself when it breaks a rule
    hi = {"text": "In meetings today, best to text me."}
    GR = ["M§13.4", "M§8.6", "§19.4"]
    def gr(vid, desc, card, taken):
        o(f"profile-card-object-greeting-{vid}", desc, GR, pc(card), kept(taken), ctx=pc_ctx)
    gr("taken", "A card with a greeting: the line of text is kept with the rest.", {**pc_card, "greeting": hi}, {**pc_card, "greeting": hi})
    gr("alone", "A greeting is a choice of its own: a card may hold nothing else.", {"greeting": hi}, {"greeting": hi})
    gr("unknown-member-dropped", "A member of the greeting the receiver does not know is ignored; the text is taken.",
       {"greeting": {**hi, "audio": {"duration_ms": 28400}}}, {"greeting": hi})
    gr("without-text-ignored", "Nothing the receiver knows is in the greeting: there is none, and the card stands.",
       {**pc_card, "greeting": {"audio": {"duration_ms": 28400}}}, pc_card)
    gr("at-limit", "280 characters, counted as Unicode code points: 280 characters outside the BMP are taken.",
       {"greeting": {"text": "\U0001F600" * 280}}, {"greeting": {"text": "\U0001F600" * 280}})
    gr("too-long-ignored", "281 characters: the greeting is ignored by itself, and the name and the picture are taken.",
       {**pc_card, "greeting": {"text": "x" * 281}}, pc_card)
    gr("empty-ignored", "A greeting's text is at least one character.", {**pc_card, "greeting": {"text": ""}}, pc_card)
    gr("text-not-string-ignored", "And it is a string.", {**pc_card, "greeting": {"text": 7}}, pc_card)
    gr("not-an-object-ignored", "A greeting is an object, not the text itself.", {**pc_card, "greeting": "Text me."}, pc_card)
    o("profile-card-object-greeting-with-bad-picture-ignored", "A card that is ignored takes its greeting with it.", GR,
      pc({"greeting": hi, "picture": {"content_type": "image/gif", "data": pc_pic["data"]}}), unkept, ctx=pc_ctx)
    o("profile-card-object-bad-name-ignored", "A card that is not one (an empty display_name) is ignored whole; the object "
      "is not an error.", ["M§8.6", "§19.4"], pc({"display_name": "", "picture": pc_pic}), unkept, ctx=pc_ctx)
    o("profile-card-object-picture-over-limit-ignored", "A picture over 4,096 bytes makes the card ignored.",
      ["M§8.6", "§19.4"], pc({"picture": {"content_type": "image/jpeg", "data": b64url_encode(bytes(4097))}}), unkept, ctx=pc_ctx)
    o("profile-card-object-picture-other-type-ignored", "So does a picture of another content type.", ["M§8.6", "§19.4"],
      pc({"picture": {"content_type": "image/gif", "data": pc_pic["data"]}}), unkept, ctx=pc_ctx)
    o("profile-card-object-card-not-an-object-ignored", "A profile that is not a JSON object is ignored, not refused.",
      ["M§8.6", "§19.4"], pc("Alice Example"), unkept, ctx=pc_ctx)
    o("profile-card-object-without-grant-ignored", "A receiver that holds no live grant from the sender takes no card "
      "from it: there is no grant for the card to be kept with.", ["M§8.6"], pc(), unkept)
    o("profile-card-object-grant-flag-not-true-ignored", "Holding no grant, said outright.", ["M§8.6"], pc(), unkept,
      ctx={**OBJ_CTX, "grant_from_sender": False})
    o("profile-card-object-in-group-refused", "A card is sent to one party: in a group conversation it is refused.",
      ["M§8.6"], pc(), reject("direct-conversation-only"), ctx={**pc_ctx, "conversation_kind": "group"})
    o("profile-card-object-in-personal-group-refused", "Nor does it travel in the personal group.", ["M§8.6"], pc(),
      reject("direct-conversation-only"), ctx={**pc_ctx, "conversation_kind": "personal"})
    o("profile-card-object-sender-not-leaf", "The sender is the MLS sender leaf's identity: nobody sends another's card.",
      ["M§8.6", "M§8.1"], pc(sender=BOB), reject("sender-mismatch"), ctx=pc_ctx)
    o("profile-card-object-sender-checked-before-kind", "The sender is checked before the conversation's kind.",
      ["M§8.6"], pc(sender=BOB), reject("sender-mismatch"), ctx={**pc_ctx, "conversation_kind": "group"})
    o("profile-card-object-other-conversation", "It names the conversation it is sent in.", ["M§8.6", "M§8.1"],
      pc(conversation=uid("conversation-2")), reject("conversation-mismatch"), ctx=pc_ctx)
    o("profile-card-object-id-far-from-sent-at", "Its id is a ULID within 300 s of sent_at, as a content object's.",
      ["M§8.6", "M§8.1"], pc(sent_at=NOW + 301), reject("ulid-sent-at-mismatch"), ctx=pc_ctx)
    o("profile-card-object-id-at-tolerance", "Exactly 300 s apart is within it.", ["M§8.6", "M§8.1"], pc(sent_at=NOW + 300),
      kept(pc_card), ctx=pc_ctx)
    o("profile-card-object-without-profile", "The object carries profile.", ["M§8.6"],
      {k: v for k, v in pc().items() if k != "profile"}, reject("schema-invalid"), ctx=pc_ctx)
    o("profile-card-object-unknown-member-refused", "The object itself takes no other member.", ["M§8.6"],
      pc(text="hello"), reject("schema-invalid"), ctx=pc_ctx)
    o("unknown-object-ignored", "Unknown object types are ignored.", ["M§8.1"],
      {"object": "poll-vote", "choice": 2}, accept(effective={"render": "ignore"}))
    out.append(mv("conversation-ext-unknown-kind-is-group", "Unknown conversation kind is handled as group.", ["M§6.3"],
                  {"check": "conversation-ext", "extension": {"conversation": CONV, "kind": "channel", "hub": {"did": HUB_A},
                                                              "successor_of": None}},
                  accept(effective={"kind": "group"})))
    return out


# ---------------------------------------------------------------- hub traces (M§6.5–M§6.8, M§7.3, M§9.3, M§11.2)

def hub_ctx(epoch=1, roster=None, kind="direct", owner=None, retention=None):
    ctx = {"component": "hub", "hub": HUB_A, "group": GROUP, "kind": kind, "now": NOW, "epoch": epoch,
           "roster": roster if roster is not None else {ALICE: [ALA, APH], BOB: [BPH]}}
    if owner:
        ctx["owner"] = owner
    if retention is not None:
        ctx["mls_retention_s"] = retention
    return ctx


def dropped(identity, pending=(), welcomes=()):
    return {"dropped": {"identity": identity, "pending": list(pending), "welcomes": list(welcomes)}}


def hs(epoch, next_seq, roster, pending=None, group_info=False, moved_to=None, welcomes=None):
    return {"epoch": epoch, "next_seq": next_seq, "roster": roster, "pending": pending or {}, "group_info": group_info,
            "moved_to": moved_to, "welcomes": welcomes or {}}


def dep(label, device, identity, cls, epoch=None, digest=None, **kw):
    d = {"id": uid(label), "device": device, "identity": identity, "class": cls}
    if epoch is not None:
        d["epoch"] = epoch
    d["digest"] = digest or label
    d.update(kw)
    return {"deposit": d}


def acc(device, label, seq, dup=False):
    a = {"to": device, "in_reply_to": uid(label), "seq": seq}
    if dup:
        a["duplicate"] = True
    return {"accepted": a}


def acc_nc(device, label):
    """Acceptance with no seq: the item was stored but not sequenced."""
    return {"accepted": {"to": device, "in_reply_to": uid(label)}}


def err(device, label, reason):
    return {"error": {"to": device, "in_reply_to": uid(label), "reason": reason}}


def fan(to, seq, cls="application"):
    return {"fanout": {"to": to, "seq": seq, "class": cls}}


def hub_vectors():
    out = []
    R = {ALICE: [ALA, APH], BOB: [BPH]}
    refs = ["M§6.5"]

    out.append(trace("hub-application-sequenced-and-fanned-out",
                     "An application message is sequenced and fanned out to every member identity, the sender's own included.",
                     refs + ["M§9.1"], "hub-trace", hub_ctx(), [
                         (dep("a1", APH, ALICE, "application", 1), [acc(APH, "a1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-roster-given-unsorted",
                     "The hub is started with a member's devices in descending order: the device lists of the state it "
                     "reports are sorted all the same, touched by a commit or not (found by the fuzzer on 2.0's DIDs).",
                     refs + ["M§9.1"], "hub-trace", hub_ctx(roster={ALICE: sorted([ALA, APH], reverse=True), BOB: [BPH]}), [
                         (dep("a1", APH, ALICE, "application", 1), [acc(APH, "a1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, {ALICE: sorted([ALA, APH]), BOB: [BPH]}, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-commit-conflict",
                     "The first valid commit for an epoch wins; a second commit for the same epoch is refused.",
                     refs, "hub-trace", hub_ctx(), [
                         (dep("k1", APH, ALICE, "handshake", 1, commit={"adds": [], "removes": []}),
                          [acc(APH, "k1", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("k2", BPH, BOB, "handshake", 1, commit={"adds": [], "removes": []}),
                          [err(BPH, "k2", "mailbox.commit-conflict")], hs(2, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-stale-epoch",
                     "Application messages for the current or previous epoch are accepted; older ones are stale.",
                     refs, "hub-trace", hub_ctx(epoch=3), [
                         (dep("a2", APH, ALICE, "application", 2), [acc(APH, "a2", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(3, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("a3", BPH, BOB, "application", 1), [err(BPH, "a3", "mailbox.stale-epoch")],
                          hs(3, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-idempotent-redeposit",
                     "Re-depositing the same MLS bytes returns the original seq with duplicate and fans out nothing.",
                     ["M§9.3"], "hub-trace", hub_ctx(), [
                         (dep("a4", APH, ALICE, "application", 1, digest="d-a4"), [acc(APH, "a4", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("a4-retry", APH, ALICE, "application", 1, digest="d-a4"), [acc(APH, "a4-retry", 1, dup=True)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-non-member-refused", "A device of a non-member identity cannot deposit into the group.",
                     refs, "hub-trace", hub_ctx(), [
                         (dep("m1", MPH, MALLORY, "application", 1), [err(MPH, "m1", "policy.blocked")], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-fanout-waits-for-ack",
                     "Fan-out to each mailbox is in seq order: a later item waits until the earlier one is acknowledged.",
                     refs, "hub-trace", hub_ctx(), [
                         (dep("f1", APH, ALICE, "application", 1), [acc(APH, "f1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         ({"ack": {"identity": ALICE, "seq": 1}}, [], hs(1, 2, R, {BOB: [1]})),
                         (dep("f2", APH, ALICE, "application", 1), [acc(APH, "f2", 2), fan(ALICE, 2)],
                          hs(1, 3, R, {ALICE: [2], BOB: [1, 2]})),
                         ({"ack": {"identity": BOB, "seq": 2}}, [], hs(1, 3, R, {ALICE: [2], BOB: [1, 2]})),
                         ({"ack": {"identity": BOB, "seq": 1}}, [fan(BOB, 2)], hs(1, 3, R, {ALICE: [2], BOB: [2]})),
                     ]))
    out.append(trace("hub-commit-adds-identity-sends-welcome",
                     "A commit adding a new identity fans out to existing members and sends a welcome to the new one.",
                     refs + ["M§7.3"], "hub-trace", hub_ctx(kind="group"), [
                         (dep("add-carol", APH, ALICE, "handshake", 1, commit={"adds": [{"identity": CAROL, "device": CPH}], "removes": []}),
                          [acc(APH, "add-carol", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"),
                           fan(CAROL, 1, "welcome")],
                          hs(2, 2, {ALICE: [ALA, APH], BOB: [BPH], CAROL: [CPH]}, {ALICE: [1], BOB: [1]}, welcomes={CAROL: [1]})),
                     ]))
    out.append(trace("hub-commit-adds-own-device-sends-welcome",
                     "A member adding its own new device gets a welcome to its own identity: the new device is not in the group yet.",
                     refs + ["M§6.7", "M§12.3"], "hub-trace", hub_ctx(kind="group"), [
                         (dep("add-bla", BPH, BOB, "handshake", 1, commit={"adds": [{"identity": BOB, "device": BLA}], "removes": []}),
                          [acc(BPH, "add-bla", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"),
                           fan(BOB, 1, "welcome")],
                          hs(2, 2, {ALICE: [ALA, APH], BOB: sorted([BLA, BPH])}, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                     ]))
    RC = {ALICE: [ALA, APH], BOB: [BPH], CAROL: [CPH]}
    addc = dep("add-carol", APH, ALICE, "handshake", 1, commit={"adds": [{"identity": CAROL, "device": CPH}], "removes": []})
    out.append(trace("hub-welcome-queued-and-retried",
                     "A welcome is queued for the added identity and retried like any fan-out (spec-gap 66); nothing else goes to "
                     "that mailbox until it acknowledges, since until then it has no registration for the group.",
                     refs + ["M§6.6", "M§7.3"], "hub-trace", hub_ctx(kind="group"), [
                         (addc, [acc(APH, "add-carol", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(CAROL, 1, "welcome")],
                          hs(2, 2, RC, {ALICE: [1], BOB: [1]}, welcomes={CAROL: [1]})),
                         (dep("a1", APH, ALICE, "application", 2), [acc(APH, "a1", 2)],
                          hs(2, 3, RC, {ALICE: [1, 2], BOB: [1, 2], CAROL: [2]}, welcomes={CAROL: [1]})),
                         ({"ack": {"identity": CAROL, "seq": 1, "class": "welcome"}}, [fan(CAROL, 2)],
                          hs(2, 3, RC, {ALICE: [1, 2], BOB: [1, 2], CAROL: [2]})),
                         ({"ack": {"identity": CAROL, "seq": 2}}, [], hs(2, 3, RC, {ALICE: [1, 2], BOB: [1, 2]})),
                     ]))
    # spec-gap 119: a member's queues are bounded by mls_retention_s from the last acknowledgement
    ack_ = lambda i, n, cls=None: {"ack": dict({"identity": i, "seq": n}, **({"class": cls} if cls else {}))}
    out.append(trace("hub-queue-dropped-at-retention",
                     "A member identity that acknowledges nothing for mls_retention_s has its fan-out queue dropped; it stays "
                     "a member, and what is sequenced later is fanned out to it afresh (spec-gap 119).",
                     refs + ["M§4.4"], "hub-trace", hub_ctx(retention=100), [
                         (dep("a1", APH, ALICE, "application", 1), [acc(APH, "a1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (ack_(ALICE, 1), [], hs(1, 2, R, {BOB: [1]})),
                         (dep("a2", APH, ALICE, "application", 1), [acc(APH, "a2", 2), fan(ALICE, 2)],
                          hs(1, 3, R, {ALICE: [2], BOB: [1, 2]})),
                         ({"advance": 60}, [], hs(1, 3, R, {ALICE: [2], BOB: [1, 2]})),
                         (ack_(ALICE, 2), [], hs(1, 3, R, {BOB: [1, 2]})),
                         ({"advance": 39}, [], hs(1, 3, R, {BOB: [1, 2]})),
                         ({"advance": 1}, [dropped(BOB, [1, 2])], hs(1, 3, R, {})),
                         (dep("a3", APH, ALICE, "application", 1), [acc(APH, "a3", 3), fan(ALICE, 3), fan(BOB, 3)],
                          hs(1, 4, R, {ALICE: [3], BOB: [3]})),
                     ]))
    out.append(trace("hub-queue-clock-restarts-on-acknowledgement",
                     "The retention bound counts from the member's last acknowledgement, not from the oldest item: a slow "
                     "mailbox that keeps acknowledging is never dropped (spec-gap 119).",
                     refs + ["M§4.4"], "hub-trace", hub_ctx(retention=100), [
                         (dep("a1", APH, ALICE, "application", 1), [acc(APH, "a1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("a2", APH, ALICE, "application", 1), [acc(APH, "a2", 2)], hs(1, 3, R, {ALICE: [1, 2], BOB: [1, 2]})),
                         (ack_(ALICE, 1), [fan(ALICE, 2)], hs(1, 3, R, {ALICE: [2], BOB: [1, 2]})),
                         (ack_(ALICE, 2), [], hs(1, 3, R, {BOB: [1, 2]})),
                         ({"advance": 90}, [], hs(1, 3, R, {BOB: [1, 2]})),
                         (ack_(BOB, 1), [fan(BOB, 2)], hs(1, 3, R, {BOB: [2]})),
                         ({"advance": 99}, [], hs(1, 3, R, {BOB: [2]})),
                         ({"advance": 1}, [dropped(BOB, [2])], hs(1, 3, R, {})),
                     ]))
    out.append(trace("hub-welcome-dropped-at-retention-member-rejoins",
                     "An added identity whose welcome is never acknowledged has its welcome and the items held behind it dropped "
                     "at mls_retention_s; it stays a member, no longer held, and later rejoins by external commit (M§6.8, "
                     "spec-gap 119).",
                     refs + ["M§4.4", "M§6.8"], "hub-trace", hub_ctx(kind="group", retention=100), [
                         (addc, [acc(APH, "add-carol", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(CAROL, 1, "welcome")],
                          hs(2, 2, RC, {ALICE: [1], BOB: [1]}, welcomes={CAROL: [1]})),
                         (ack_(ALICE, 1), [], hs(2, 2, RC, {BOB: [1]}, welcomes={CAROL: [1]})),
                         (ack_(BOB, 1), [], hs(2, 2, RC, {}, welcomes={CAROL: [1]})),
                         (dep("a1", APH, ALICE, "application", 2), [acc(APH, "a1", 2), fan(ALICE, 2), fan(BOB, 2)],
                          hs(2, 3, RC, {ALICE: [2], BOB: [2], CAROL: [2]}, welcomes={CAROL: [1]})),
                         (ack_(ALICE, 2), [], hs(2, 3, RC, {BOB: [2], CAROL: [2]}, welcomes={CAROL: [1]})),
                         (ack_(BOB, 2), [], hs(2, 3, RC, {CAROL: [2]}, welcomes={CAROL: [1]})),
                         ({"advance": 100}, [dropped(CAROL, [2], [1])], hs(2, 3, RC, {})),
                         (dep("cj", CPH, CAROL, "handshake", 2, commit={"external": True, "adds": [{"identity": CAROL, "device": CPH}],
                                                                         "removes": [{"identity": CAROL, "device": CPH}]}),
                          # fan-out goes in identity order: Carol's DID sorts before Bob's
                          [acc(CPH, "cj", 3), fan(ALICE, 3, "handshake"), fan(CAROL, 3, "handshake"), fan(BOB, 3, "handshake")],
                          hs(3, 4, RC, {ALICE: [3], BOB: [3], CAROL: [3]})),
                     ]))
    out.append(trace("hub-welcome-resent-after-restart",
                     "A hub restart re-sends an unacknowledged welcome, so a member added while its mailbox was down still gets it "
                     "(spec-gap 66 closes the gap left open by spec-gap 59).", refs + ["M§7.3"], "hub-trace", hub_ctx(kind="group"), [
                         (addc, [acc(APH, "add-carol", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(CAROL, 1, "welcome")],
                          hs(2, 2, RC, {ALICE: [1], BOB: [1]}, welcomes={CAROL: [1]})),
                         ({"ack": {"identity": ALICE, "seq": 1}}, [], hs(2, 2, RC, {BOB: [1]}, welcomes={CAROL: [1]})),
                         (dep("a1", APH, ALICE, "application", 2), [acc(APH, "a1", 2), fan(ALICE, 2)],
                          hs(2, 3, RC, {ALICE: [2], BOB: [1, 2], CAROL: [2]}, welcomes={CAROL: [1]})),
                         ({"restart": {}}, [fan(ALICE, 2), fan(BOB, 1, "handshake"), fan(CAROL, 1, "welcome")],
                          hs(2, 3, RC, {ALICE: [2], BOB: [1, 2], CAROL: [2]}, welcomes={CAROL: [1]})),
                     ]))
    RB = {ALICE: [ALA, APH], BOB: sorted([BLA, BPH])}
    selfadd = dep("add-bob-laptop", BPH, BOB, "handshake", 1, commit={"adds": [{"identity": BOB, "device": BLA}], "removes": []})
    out.append(trace("hub-member-adding-its-own-device-is-not-held-behind-the-welcome",
                     "The hold behind an unacknowledged welcome is for an identity the commit brought in (no registration yet, M§6.6). "
                     "A member adding its own device is registered: it gets the commit at once, again after a restart, and the "
                     "welcome's acknowledgement re-sends nothing — its queue moves only on its own acknowledgements (spec-gap 87).",
                     refs + ["M§6.7"], "hub-trace", hub_ctx(kind="group"), [
                         (selfadd, [acc(BPH, "add-bob-laptop", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(BOB, 1, "welcome")],
                          hs(2, 2, RB, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                         ({"restart": {}}, [fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(BOB, 1, "welcome")],
                          hs(2, 2, RB, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                         ({"ack": {"identity": BOB, "seq": 1, "class": "welcome"}}, [], hs(2, 2, RB, {ALICE: [1], BOB: [1]})),
                         (dep("a1", APH, ALICE, "application", 2), [acc(APH, "a1", 2)], hs(2, 3, RB, {ALICE: [1, 2], BOB: [1, 2]})),
                         ({"ack": {"identity": BOB, "seq": 1}}, [fan(BOB, 2)], hs(2, 3, RB, {ALICE: [1, 2], BOB: [2]})),
                     ]))
    out.append(trace("hub-acknowledgement-does-not-lift-the-welcome-hold",
                     "An acknowledgement from an identity still waiting for its welcome moves its queue but sends nothing: the hold "
                     "lasts until the welcome itself is acknowledged (spec-gap 87).", refs, "hub-trace", hub_ctx(kind="group"), [
                         (addc, [acc(APH, "add-carol", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(CAROL, 1, "welcome")],
                          hs(2, 2, RC, {ALICE: [1], BOB: [1]}, welcomes={CAROL: [1]})),
                         (dep("a1", APH, ALICE, "application", 2), [acc(APH, "a1", 2)],
                          hs(2, 3, RC, {ALICE: [1, 2], BOB: [1, 2], CAROL: [2]}, welcomes={CAROL: [1]})),
                         (dep("a2", APH, ALICE, "application", 2), [acc(APH, "a2", 3)],
                          hs(2, 4, RC, {ALICE: [1, 2, 3], BOB: [1, 2, 3], CAROL: [2, 3]}, welcomes={CAROL: [1]})),
                         ({"ack": {"identity": CAROL, "seq": 2}}, [],
                          hs(2, 4, RC, {ALICE: [1, 2, 3], BOB: [1, 2, 3], CAROL: [3]}, welcomes={CAROL: [1]})),
                         ({"ack": {"identity": CAROL, "seq": 1, "class": "welcome"}}, [fan(CAROL, 3)],
                          hs(2, 4, RC, {ALICE: [1, 2, 3], BOB: [1, 2, 3], CAROL: [3]})),
                     ]))
    out.append(trace("hub-commit-readds-existing-device-no-welcome",
                     "A commit that adds no device new to its identity sends no welcome.",
                     refs + ["M§6.7"], "hub-trace", hub_ctx(kind="group"), [
                         (dep("upd", BPH, BOB, "handshake", 1, commit={"adds": [], "removes": []}),
                          [acc(BPH, "upd", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    RB3 = {ALICE: [ALA, APH], BOB: sorted([BLA, BPH])}
    out.append(trace("hub-commit-removes-and-adds-the-same-device-sends-welcome",
                     "A commit that removes a member's device and adds the same device again gives it a new leaf, whose secrets "
                     "only the welcome carries: the welcome is sent, though no device is new to the group (spec-gap 267).",
                     refs + ["M§6.7"], "hub-trace", hub_ctx(kind="group", roster=RB3), [
                         (dep("readd-bla", BPH, BOB, "handshake", 1,
                              commit={"adds": [{"identity": BOB, "device": BLA}], "removes": [{"identity": BOB, "device": BLA}]}),
                          [acc(BPH, "readd-bla", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(BOB, 1, "welcome")],
                          hs(2, 2, RB3, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                     ]))
    out.append(trace("hub-commit-adds-a-device-the-group-has-sends-welcome",
                     "A hub goes by the Adds of the commit, never by which devices are new to its roster: an Add of a device that is in "
                     "its roster already, with no Remove beside it, sends the welcome too, and leaves the roster as it is (spec-gap 267).",
                     refs + ["M§6.7"], "hub-trace", hub_ctx(kind="group", roster=RB3), [
                         (dep("add-bla-again", BPH, BOB, "handshake", 1,
                              commit={"adds": [{"identity": BOB, "device": BLA}], "removes": []}),
                          [acc(BPH, "add-bla-again", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(BOB, 1, "welcome")],
                          hs(2, 2, RB3, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                     ]))
    out.append(trace("hub-commit-adds-its-own-sender-sends-welcome",
                     "The same when the device added is the one that commits: only an external commit sends no welcome to its own "
                     "sender, and this is an ordinary one (spec-gap 267).",
                     refs + ["M§6.7"], "hub-trace", hub_ctx(kind="group", roster=RB3), [
                         (dep("add-self", BPH, BOB, "handshake", 1,
                              commit={"adds": [{"identity": BOB, "device": BPH}], "removes": []}),
                          [acc(BPH, "add-self", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), fan(BOB, 1, "welcome")],
                          hs(2, 2, RB3, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                     ]))
    out.append(trace("hub-add-other-identitys-device-refused",
                     "Adding a device to another member identity is reserved to that identity's own devices.",
                     ["M§7.3"], "hub-trace", hub_ctx(kind="group"), [
                         (dep("add-bla", APH, ALICE, "handshake", 1, commit={"adds": [{"identity": BOB, "device": BLA}], "removes": []}),
                          [err(APH, "add-bla", "policy.blocked")], hs(1, 1, R)),
                     ]))
    RB2 = {ALICE: [ALA, APH], BOB: sorted([BLA, BPH])}
    out.append(trace("hub-remove-whole-identity-allowed",
                     "Any member may remove another identity entirely; the removed identity still receives the commit.",
                     ["M§7.3", "M§6.5"], "hub-trace", hub_ctx(kind="group", roster=RB2), [
                         (dep("rm-bob", APH, ALICE, "handshake", 1,
                              commit={"adds": [], "removes": [{"identity": BOB, "device": BPH}, {"identity": BOB, "device": BLA}]}),
                          [acc(APH, "rm-bob", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, {ALICE: [ALA, APH]}, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-remove-partial-other-identity-refused",
                     "Removing only some devices of another identity is refused while their delegations are valid.",
                     ["M§7.3"], "hub-trace", hub_ctx(kind="group", roster=RB2), [
                         (dep("rm-bla", APH, ALICE, "handshake", 1, commit={"adds": [], "removes": [{"identity": BOB, "device": BLA}]}),
                          [err(APH, "rm-bla", "policy.blocked")], hs(1, 1, RB2)),
                     ]))
    out.append(trace("hub-remove-lapsed-delegation-leaf-allowed",
                     "Any member may remove a leaf whose delegation no longer verifies.",
                     ["M§7.3", "M§6.2"], "hub-trace", hub_ctx(kind="group", roster=RB2), [
                         (dep("rm-lapsed", APH, ALICE, "handshake", 1,
                              commit={"adds": [], "removes": [{"identity": BOB, "device": BLA, "delegation_valid": False}]}),
                          [acc(APH, "rm-lapsed", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, {ALICE: [ALA, APH], BOB: [BPH]}, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-external-commit-own-identity",
                     "A new device of a member identity may join by external commit, replacing that identity's stale leaf.",
                     ["M§6.8"], "hub-trace", hub_ctx(), [
                         (dep("ext-tab", BTAB, BOB, "handshake", 1,
                              commit={"external": True, "adds": [{"identity": BOB, "device": BTAB}],
                                      "removes": [{"identity": BOB, "device": BPH}]}),
                          [acc(BTAB, "ext-tab", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, {ALICE: [ALA, APH], BOB: [BTAB]}, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-external-commit-stranger-refused",
                     "An identity with no leaf in the group may not join by external commit.",
                     ["M§6.8"], "hub-trace", hub_ctx(), [
                         (dep("ext-carol", CPH, CAROL, "handshake", 1,
                              commit={"external": True, "adds": [{"identity": CAROL, "device": CPH}], "removes": []}),
                          [err(CPH, "ext-carol", "policy.blocked")], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-external-commit-personal-group-owner",
                     "The owner may re-join its own personal group by external commit even with no surviving leaf.",
                     ["M§6.8", "M§7.1"], "hub-trace", hub_ctx(kind="personal", owner=BOB, roster={}), [
                         (dep("ext-own", BTAB, BOB, "handshake", 1,
                              commit={"external": True, "adds": [{"identity": BOB, "device": BTAB}], "removes": []}),
                          [acc(BTAB, "ext-own", 1)], hs(2, 2, {BOB: [BTAB]})),
                     ]))
    out.append(trace("hub-invalid-commit-refused", "A commit that fails validation is refused and does not advance the epoch.",
                     refs, "hub-trace", hub_ctx(), [
                         (dep("bad", APH, ALICE, "handshake", 1, commit={"valid": False, "adds": [], "removes": []}),
                          [err(APH, "bad", "policy.blocked")], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-proposal-sequenced-no-epoch-change",
                     "A standalone proposal is sequenced and fanned out but does not advance the epoch.",
                     refs, "hub-trace", hub_ctx(), [
                         (dep("prop", BPH, BOB, "handshake", 1), [acc(BPH, "prop", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-ephemeral-forwarded-not-sequenced",
                     "Activity is forwarded to the other member identities: no seq, no acceptance, nothing queued.",
                     ["M§11.2"], "hub-trace", hub_ctx(), [
                         (dep("typ", APH, ALICE, "ephemeral", expires_at=NOW + 10), [{"forward": {"to": BOB, "class": "ephemeral"}}],
                          hs(1, 1, R)),
                     ]))
    out.append(trace("hub-ephemeral-expired-dropped", "Expired activity is dropped silently.",
                     ["M§11.2"], "hub-trace", hub_ctx(), [
                         (dep("typ-old", APH, ALICE, "ephemeral", expires_at=NOW - 1), [], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-ephemeral-at-expiry-dropped", "Activity reaching the hub at exactly its expires_at has expired "
                     "(§12.9, spec-gap 141) and is dropped silently.",
                     ["M§11.2", "§12.9"], "hub-trace", hub_ctx(), [
                         (dep("typ-edge", APH, ALICE, "ephemeral", expires_at=NOW), [], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-ephemeral-expiry-judged-at-the-hubs-clock",
                     "Expiry is judged at the hub's clock as time passes, not at the time it started: activity that was live at "
                     "the start is dropped once the hub's clock has passed its expires_at (found by fuzz.py, 2026-10-12).",
                     ["M§11.2"], "hub-trace", hub_ctx(), [
                         ({"advance": 20}, [], hs(1, 1, R)),
                         (dep("typ-late", APH, ALICE, "ephemeral", expires_at=NOW + 10), [], hs(1, 1, R)),
                         (dep("typ-live", APH, ALICE, "ephemeral", expires_at=NOW + 30), [{"forward": {"to": BOB, "class": "ephemeral"}}],
                          hs(1, 1, R)),
                     ]))
    # --- the order of a hub's refusals when several apply (spec-gap 81)
    out.append(trace("hub-refusal-order-class-before-membership",
                     "What a hub does not take at all is refused as such, whoever sends it: the class is checked before membership.",
                     ["M§6.5", "M§5.2"], "hub-trace", hub_ctx(), [
                         (dep("arch-m", MPH, MALLORY, "archive"), [err(MPH, "arch-m", "mailbox.unsupported-class")], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-refusal-order-expired-ephemeral-dropped-before-membership",
                     "Expired activity is dropped silently before the hub asks who sent it: nothing is answered, to anyone.",
                     ["M§11.2", "M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("typ-old-m", MPH, MALLORY, "ephemeral", expires_at=NOW - 1), [], hs(1, 1, R)),
                         (dep("typ-m", MPH, MALLORY, "ephemeral", expires_at=NOW + 10), [err(MPH, "typ-m", "policy.blocked")], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-refusal-order-redeposit-before-membership",
                     "A sequenced item's bytes were authenticated when first accepted: the same bytes again are answered "
                     "`accepted` with `duplicate` before membership or epoch is looked at — a member removed since, or a "
                     "retry arriving an epoch late, still learns its item was ordered. group-info is state, not sequenced: "
                     "no such shortcut.",
                     ["M§9.3", "M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("a4", APH, ALICE, "application", 1, digest="d-a4"), [acc(APH, "a4", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("a4-m", MPH, MALLORY, "application", 0, digest="d-a4"), [acc(MPH, "a4-m", 1, dup=True)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("gi-m", MPH, MALLORY, "group-info", 1, digest="d-a4"), [err(MPH, "gi-m", "policy.blocked")],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-refusal-order-external-join-authorization-before-epoch",
                     "A stranger's external commit is refused for who sent it, not for the epoch it names.",
                     ["M§6.8", "M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("ext-carol-late", CPH, CAROL, "handshake", 0,
                              commit={"external": True, "adds": [{"identity": CAROL, "device": CPH}], "removes": []}),
                          [err(CPH, "ext-carol-late", "policy.blocked")], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-unsupported-class-refused", "A hub stores no history: an archive deposit is refused.",
                     ["M§6.5", "M§5.2"], "hub-trace", hub_ctx(), [
                         (dep("arch", APH, ALICE, "archive"), [err(APH, "arch", "mailbox.unsupported-class")], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-group-info-accepted-not-sequenced",
                     "The hub keeps each group's latest GroupInfo — what a returning device external-joins from — and "
                     "forwards it to the members' mailboxes. It is not sequenced and does not advance the epoch.",
                     ["M§6.5", "M§6.8"], "hub-trace", hub_ctx(), [
                         (dep("gi1", APH, ALICE, "group-info", 1, view={"group": GROUP, "epoch": 1, "roster": R}),
                          [acc_nc(APH, "gi1"), {"fanout": {"to": ALICE, "class": "group-info"}},
                           {"fanout": {"to": BOB, "class": "group-info"}}], hs(1, 1, R, group_info=True)),
                         (dep("gi2", APH, ALICE, "group-info", 1, digest="gi2", view={"epoch": 1, "roster": R}),
                          [acc_nc(APH, "gi2"), {"fanout": {"to": ALICE, "class": "group-info"}},
                           {"fanout": {"to": BOB, "class": "group-info"}}], hs(1, 1, R, group_info=True)),
                         (dep("a1", APH, ALICE, "application", 1), [acc(APH, "a1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]}, group_info=True)),
                     ]))
    # spec-gap 221: the GroupInfo a hub keeps and hands on is one of the group as the hub has it
    V = {"group": GROUP, "epoch": 1, "roster": R}
    gi_ok = [acc_nc(APH, "gi"), {"fanout": {"to": ALICE, "class": "group-info"}}, {"fanout": {"to": BOB, "class": "group-info"}}]

    def gi_refused(vid, desc, view, reason, device=APH, **kw):
        out.append(trace(f"hub-group-info-{vid}", desc, ["M§6.5", "M§6.8"], "hub-trace", hub_ctx(), [
            (dep("gi-x", device, ALICE, "group-info", view=view, **kw), [err(device, "gi-x", reason)], hs(1, 1, R)),
            (dep("gi", APH, ALICE, "group-info", view=V), gi_ok, hs(1, 1, R, group_info=True)),
        ]))
    gi_refused("of-another-group-refused", "A GroupInfo of another group is not this group's, whoever deposits it; the hub "
               "keeps none of it and a true one is still taken.", {**V, "group": b64url_encode(uid("group-other").encode())},
               "mailbox.unknown-group")
    gi_refused("older-epoch-refused", "A GroupInfo of an epoch the group has left.", {**V, "epoch": 0}, "mailbox.stale-epoch")
    gi_refused("later-epoch-refused", "Or of one the hub has not ordered.", {**V, "epoch": 2}, "mailbox.stale-epoch")
    gi_refused("other-tree-refused", "The right group and epoch with other leaves: its tree is not the hub's.",
               {**V, "roster": {ALICE: [ALA, APH], BOB: [BPH], MALLORY: [MPH]}}, "policy.blocked")
    gi_refused("fewer-leaves-refused", "A leaf missing is another tree too.", {**V, "roster": {ALICE: [APH], BOB: [BPH]}},
               "policy.blocked")
    gi_refused("unread-refused", "A GroupInfo the hub could not read describes nothing.", None, "mailbox.stale-epoch")
    gi_refused("signer-not-a-leaf-refused", "The depositor signs the GroupInfo with a leaf of the group: a device of a member "
               "identity that has no leaf does not.", V, "policy.blocked", device=BTAB)
    gi_refused("order-membership-before-group", "Refusal order: the depositing device's membership before anything of the "
               "GroupInfo.", {"group": b64url_encode(uid("group-other").encode()), "epoch": 0, "roster": {}}, "policy.blocked", device=BTAB)
    gi_refused("order-group-before-epoch", "Refusal order: the group id before the epoch.",
               {"group": b64url_encode(uid("group-other").encode()), "epoch": 0, "roster": {}}, "mailbox.unknown-group")
    gi_refused("order-epoch-before-tree", "The epoch before the tree.", {**V, "epoch": 0, "roster": {}}, "mailbox.stale-epoch")
    out.append(trace("hub-group-info-follows-the-epoch", "After a commit the GroupInfo is the new epoch's, with the new leaves; "
                     "the one that was good before is not.", ["M§6.5", "M§6.8"], "hub-trace", hub_ctx(), [
                         (dep("k", APH, ALICE, "handshake", 1, commit={"adds": [{"identity": BOB, "device": BTAB}], "removes": []},
                              digest="k-221"), [err(APH, "k", "policy.blocked")], hs(1, 1, R)),
                         (dep("k2", BPH, BOB, "handshake", 1, commit={"adds": [{"identity": BOB, "device": BTAB}], "removes": []}),
                          [acc(BPH, "k2", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"),
                           {"fanout": {"to": BOB, "seq": 1, "class": "welcome"}}],
                          hs(2, 2, {ALICE: [ALA, APH], BOB: [BTAB, BPH]}, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                         (dep("gi-old", APH, ALICE, "group-info", view=V), [err(APH, "gi-old", "mailbox.stale-epoch")],
                          hs(2, 2, {ALICE: [ALA, APH], BOB: [BTAB, BPH]}, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                         (dep("gi", APH, ALICE, "group-info", view={"epoch": 2, "roster": {ALICE: [ALA, APH], BOB: [BTAB, BPH]}}),
                          gi_ok, hs(2, 2, {ALICE: [ALA, APH], BOB: [BTAB, BPH]}, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]},
                                    group_info=True)),
                     ]))
    R2 = {ALICE: [ALA, APH], BOB: [BTAB, BPH]}
    add_tab = {"adds": [{"identity": BOB, "device": BTAB}], "removes": []}
    after_add = [acc(BPH, "k", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), {"fanout": {"to": BOB, "seq": 1, "class": "welcome"}}]
    out.append(trace("hub-commit-group-info-kept-and-handed-on", "A commit may carry the GroupInfo of the group as it leaves it: "
                     "the hub checks it with the commit, keeps it as the latest and hands it on after the commit and its "
                     "welcome, unsequenced.", ["M§6.5", "M§5.2"], "hub-trace", hub_ctx(), [
                         (dep("k", BPH, BOB, "handshake", 1, commit={**add_tab, "group_info": {"group": GROUP, "epoch": 2, "roster": R2}}),
                          after_add + [{"fanout": {"to": ALICE, "class": "group-info"}}, {"fanout": {"to": BOB, "class": "group-info"}}],
                          hs(2, 2, R2, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]}, group_info=True)),
                     ]))

    def carried_refused(vid, desc, gi):
        out.append(trace(f"hub-commit-group-info-{vid}", desc, ["M§6.5", "M§5.2"], "hub-trace", hub_ctx(), [
            (dep("kx", BPH, BOB, "handshake", 1, commit={**add_tab, "group_info": gi}, digest="kx-221"),
             [err(BPH, "kx", "policy.blocked")], hs(1, 1, R)),
            (dep("k", BPH, BOB, "handshake", 1, commit=add_tab), after_add, hs(2, 2, R2, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
        ]))
    carried_refused("of-the-epoch-before-refused", "A carried GroupInfo of the epoch the commit leaves is not of the group it "
                    "makes: the commit is refused, nothing changes, and the same change without it is ordered.",
                    {"group": GROUP, "epoch": 1, "roster": R})
    carried_refused("without-the-commits-change-refused", "The right epoch, but its leaves are not the commit's result.",
                    {"group": GROUP, "epoch": 2, "roster": R})
    carried_refused("of-another-group-refused", "Another group's.", {"group": b64url_encode(uid("group-other").encode()), "epoch": 2, "roster": R2})
    carried_refused("unread-refused", "One the hub cannot read.", None)
    out.append(trace("hub-commit-group-info-after-validity", "The commit's own validity and M§7.3 are judged first; all three "
                     "refusals are policy.blocked, and none changes anything.", ["M§6.5", "M§7.3"], "hub-trace", hub_ctx(), [
                         (dep("k1", APH, ALICE, "handshake", 1, commit={**add_tab, "group_info": {"group": GROUP, "epoch": 2, "roster": R2}}),
                          [err(APH, "k1", "policy.blocked")], hs(1, 1, R)),
                         (dep("k", BPH, BOB, "handshake", 1, commit=add_tab), after_add, hs(2, 2, R2, {ALICE: [1], BOB: [1]}, welcomes={BOB: [1]})),
                     ]))
    out.append(trace("hub-refused-commit-changes-nothing", "A hub's view changes only by a commit it orders: after one refused "
                     "for its roster change (M§7.3) and one refused as invalid, the next good commit for the same epoch is "
                     "ordered against the same roster.", ["M§6.5", "M§7.3"], "hub-trace", hub_ctx(), [
                         (dep("r1", APH, ALICE, "handshake", 1, commit={"adds": [{"identity": BOB, "device": BTAB}], "removes": []}),
                          [err(APH, "r1", "policy.blocked")], hs(1, 1, R)),
                         (dep("r2", APH, ALICE, "handshake", 1, commit={"valid": False, "adds": [{"identity": CAROL, "device": CPH}],
                                                                        "removes": []}),
                          [err(APH, "r2", "policy.blocked")], hs(1, 1, R)),
                         (dep("ok", BPH, BOB, "handshake", 1, commit={"adds": [], "removes": []}),
                          [acc(BPH, "ok", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-group-info-from-non-member-refused",
                     "Only a member may publish the group's GroupInfo.", ["M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("gi-m", MPH, MALLORY, "group-info", 1), [err(MPH, "gi-m", "policy.blocked")], hs(1, 1, R)),
                     ]))
    return out


# ---------------------------------------------------------------- mailbox traces (M§4.4, M§5.4–M§5.7, M§6.6, M§12.2, M§14.2)

def mbx_ctx(**over):
    ctx = {"component": "mailbox", "mailbox": MBX_B, "owner": BOB, "serves": [BOB], "devices": [BLA, BPH], "now": NOW,
           "mode": "sync", "admit": "grant", "pending_group_ttl": 604800, "pending_group_max_items": 2,
           "groups": {}, "key_packages": {}}
    ctx.update(over)
    return ctx


def ms(items=(), groups=None, kps=None):
    return {"items": list(items), "groups": groups or {}, "key_packages": kps or {}}


def grant(label="g1", scope=("dsip.message",), valid_until=NOW + 86400, frm=BOB, to=CAROL):
    return {"id": uid(label), "from": frm, "to": to, "scope": list(scope), "valid_until": valid_until}


def welcome(label="w1", adder=CAROL, device=CPH, grant_=None, group=GROUP, hub=HUB_A, recipient=BOB, successor_of=None,
            digest="d-welcome-1", size=None):
    e = {"id": uid(label), "from": device, "adder_identity": adder, "recipient": recipient, "group": group, "hub": hub,
         "grant": grant_, "digest": digest}
    if size is not None:
        e["size"] = size
    if successor_of is not None:
        e["successor_of"] = successor_of
    return {"welcome": e}


def macc(to, label, cur=None, dup=False):
    a = {"to": to, "in_reply_to": uid(label)}
    if cur is not None:
        a["cursor"] = cur
    if dup:
        a["duplicate"] = True
    return {"accepted": a}


def hubdep(label, seq, cls="application", group=GROUP, frm=HUB_A, recipient=BOB, size=None):
    e = {"id": uid(label), "from": frm, "recipient": recipient, "group": group, "seq": seq, "class": cls}
    if size is not None:
        e["size"] = size
    return {"hub_deposit": e}


def mailbox_vectors():
    out = []
    P = {GROUP: "pending"}
    J = {GROUP: "joined"}
    T = "mailbox-trace"

    out.append(trace("mailbox-welcome-with-grant-registers-pending",
                     "A welcome from an identity holding a dsip.message grant is stored and registers the group as pending.",
                     ["M§14.2", "M§6.6"], T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-redelivered-duplicate",
                     "A hub retrying a welcome it saw no acknowledgement for — the same MLS bytes — gets a duplicate "
                     "acknowledgement with the first welcome's cursor; the group is registered once (spec-gap 66).",
                     ["M§14.2", "M§6.6", "M§9.3"], T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         (welcome(label="w1-retry", grant_=grant()), [macc(CPH, "w1-retry", c(1), dup=True)], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-for-another-device-stored",
                     "A second welcome for a registered group with different MLS bytes is a new invitation — an owner device "
                     "adding a sibling (M§6.7) — and is stored.", ["M§14.2", "M§6.7", "M§12.3"], T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         (welcome(label="w2", adder=BOB, device=BPH, digest="d-welcome-2"), [macc(BPH, "w2", c(2))], ms([c(1), c(2)], P)),
                     ]))
    out.append(trace("mailbox-welcome-after-leaving-registers-again",
                     "Once the owner has left the group, a new welcome re-registers it as pending; a redelivery of the welcome "
                     "already stored stays a duplicate, whatever the registration.", ["M§14.2", "M§5.7"], T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         ({"config": {"id": uid("cfg"), "device": BPH, "groups": [{"group": GROUP, "state": "left"}]}},
                          [macc(BPH, "cfg")], ms([c(1)])),
                         (welcome(label="w1-again", grant_=grant()), [macc(CPH, "w1-again", c(1), dup=True)], ms([c(1)])),
                         (welcome(label="w2", grant_=grant(), digest="d-welcome-3"), [macc(CPH, "w2", c(2))], ms([c(1), c(2)], P)),
                     ]))
    out.append(trace("mailbox-welcome-without-grant-refused",
                     "Without a grant (and admit grant) the welcome is refused with first-contact-required.",
                     ["M§14.2", "§19.4"], T, mbx_ctx(), [
                         (welcome(), [err(CPH, "w1", "policy.first-contact-required")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-revoked-grant-refused",
                     "A grant listed in revoked_grants no longer authorizes.", ["M§14.2", "M§5.7"], T, mbx_ctx(), [
                         ({"config": {"id": uid("cfg"), "device": BPH, "revoked_grants": [uid("g1")]}}, [macc(BPH, "cfg")], ms()),
                         (welcome(grant_=grant()), [err(CPH, "w1", "policy.first-contact-required")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-expired-grant-refused", "A grant past valid_until no longer authorizes.",
                     ["M§14.2"], T, mbx_ctx(), [
                         (welcome(grant_=grant(valid_until=NOW)), [err(CPH, "w1", "policy.first-contact-required")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-invite-grant-accepted",
                     "A dsip.invite grantee may create a conversation (to leave voicemail).", ["M§14.2", "M§13.2"], T, mbx_ctx(), [
                         (welcome(grant_=grant(scope=("dsip.invite",))), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-subscribe-grant-refused", "A dsip.subscribe-only grant does not authorize messaging.",
                     ["M§14.2", "§19.4"], T, mbx_ctx(), [
                         (welcome(grant_=grant(scope=("dsip.subscribe",))), [err(CPH, "w1", "policy.first-contact-required")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-grant-for-other-grantee-refused", "A grant names its grantee; another identity cannot use it.",
                     ["M§14.2"], T, mbx_ctx(), [
                         (welcome(grant_=grant(to=MALLORY)), [err(CPH, "w1", "policy.first-contact-required")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-admit-open", "An owner with admit open accepts welcomes without a grant.",
                     ["M§14.2", "M§5.7"], T, mbx_ctx(admit="open"), [
                         (welcome(), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-from-own-device", "A device of the owner identity needs no grant.",
                     ["M§14.2", "M§6.7"], T, mbx_ctx(), [
                         (welcome(adder=BOB, device=BPH), [macc(BPH, "w1", c(1))], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-successor-group-no-grant",
                     "`successor_of` authorizes nothing at a mailbox (spec-gap 226): a successor's welcome with no grant is "
                     "first contact like any other; with the grant the member's device gave its creator it is admitted.",
                     ["M§7.5", "M§14.2"], T,
                     mbx_ctx(groups={GROUP: {"hub": "did:web:dead-hub.example", "state": "joined"}}), [
                         (welcome(group=GROUP2, successor_of=GROUP), [err(CPH, "w1", "policy.first-contact-required")],
                          ms(groups={GROUP: "joined"})),
                         (welcome(label="w2", group=GROUP2, successor_of=GROUP, grant_=grant()), [macc(CPH, "w2", c(1))],
                          ms([c(1)], {GROUP: "joined", GROUP2: "pending"})),
                     ]))
    out.append(trace("mailbox-welcome-unknown-recipient", "A mailbox refuses deposits for identities it does not serve.",
                     ["M§15.5", "§13.2"], T, mbx_ctx(), [
                         (welcome(recipient=ALICE, grant_=grant()), [err(CPH, "w1", "transport.unknown-recipient")], ms()),
                     ]))
    # --- hub-forwarded welcomes (M§14.2, spec-gap 46)
    def hub_welcome(label="w1", origin=None, issued_at=NOW, grant_=None, adder_claim=None):
        e = {"id": uid(label), "from": HUB_A, "via_hub": True, "recipient": BOB, "group": GROUP, "hub": HUB_A,
             "grant": grant_, "issued_at": issued_at}
        if origin is not None:
            e["origin"] = origin
        if adder_claim is not None:
            e["adder_identity"] = adder_claim
        return {"welcome": e}

    def origin(identity=CAROL, group=GROUP, issued_at=NOW - 2):
        return {"identity": identity, "group": group, "issued_at": issued_at}

    g46 = ["M§14.2", "M§6.5"]
    out.append(trace("mailbox-welcome-hub-forwarded-origin-proves-adder",
                     "A welcome fanned out by the hub is admitted when its origin (the adder device's signed deposit) proves "
                     "an adder holding the owner's grant.", g46, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(), grant_=grant()), [macc(HUB_A, "w1", c(1))], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-hub-forwarded-origin-at-skew-bound",
                     "An origin issued 300 s before the hub deposit is accepted (spec-gap 118: age within the pending-group "
                     "retention, not skew).", g46, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(issued_at=NOW - 300), grant_=grant()), [macc(HUB_A, "w1", c(1))], ms([c(1)], P)),
                     ]))
    g118 = ["M§14.2", "M§6.5", "M§6.6"]
    out.append(trace("mailbox-welcome-hub-forwarded-origin-after-outage-accepted",
                     "A welcome re-sent an hour after the commit (the hub retried through an outage) still proves its adder: "
                     "the origin's age is bounded by the pending-group retention, not by 300 s (spec-gap 118).", g118, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(issued_at=NOW - 3600), grant_=grant()), [macc(HUB_A, "w1", c(1))], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-hub-forwarded-origin-older-than-retention-refused",
                     "An origin older than pending_group_ttl before the hub deposit proves nothing: policy.blocked (spec-gap 118).",
                     g118, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(issued_at=NOW - 604801), grant_=grant()), [err(HUB_A, "w1", "policy.blocked")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-hub-forwarded-origin-at-retention-bound",
                     "An origin exactly pending_group_ttl before the hub deposit is still accepted (spec-gap 118).", g118, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(issued_at=NOW - 604800), grant_=grant()), [macc(HUB_A, "w1", c(1))], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-hub-forwarded-origin-at-future-bound",
                     "An origin issued 300 s after the hub deposit (clock skew) is still accepted (spec-gap 118).", g118, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(issued_at=NOW + 300), grant_=grant()), [macc(HUB_A, "w1", c(1))], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-welcome-hub-forwarded-origin-from-the-future-refused",
                     "An origin more than 300 s after the hub deposit proves nothing: policy.blocked (spec-gap 118).", g118, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(issued_at=NOW + 301), grant_=grant()), [err(HUB_A, "w1", "policy.blocked")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-hub-forwarded-without-origin-refused",
                     "A hub-forwarded welcome without origin is refused: the hub's own connection does not prove who added the owner.",
                     g46, T, mbx_ctx(), [
                         (hub_welcome(grant_=grant(), adder_claim=CAROL), [err(HUB_A, "w1", "policy.blocked")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-hub-forwarded-origin-other-group-refused",
                     "An origin deposit for another group cannot vouch for this welcome.", g46, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(group=GROUP2), grant_=grant()), [err(HUB_A, "w1", "policy.blocked")], ms()),
                     ]))
    out.append(trace("mailbox-welcome-hub-forwarded-origin-identity-wins",
                     "The adder is the origin's identity, not any claim beside it: a grant to Carol does not admit Mallory's add.",
                     g46, T, mbx_ctx(), [
                         (hub_welcome(origin=origin(identity=MALLORY), grant_=grant(), adder_claim=CAROL),
                          [err(HUB_A, "w1", "policy.first-contact-required")], ms()),
                     ]))

    # --- forwarding a device's deposit to its group's hub (M§5.2, M§6.6, spec-gap 45)
    def fwd(label="f1", identity=BOB, device=BPH, group=GROUP, to=HUB_A):
        return {"forward": {"id": uid(label), "device": device, "identity": identity, "group": group, "to": to}}

    g45 = ["M§5.2", "M§6.6"]
    JG = {GROUP: {"hub": HUB_A, "state": "joined"}}
    out.append(trace("mailbox-forward-to-registered-hub",
                     "An owner device's deposit addressed to the hub registered for its group is forwarded unchanged; nothing is stored.",
                     g45, T, mbx_ctx(groups=JG), [
                         (fwd(), [{"forward": {"to": HUB_A, "id": uid("f1")}}], ms(groups=J)),
                     ]))
    out.append(trace("mailbox-forward-pending-group",
                     "A group registered by a welcome but not yet confirmed is forwarded too.", g45, T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         (fwd(), [{"forward": {"to": HUB_A, "id": uid("f1")}}], ms([c(1)], P)),
                     ]))
    out.append(trace("mailbox-forward-unregistered-group-refused",
                     "A mailbox does not forward for a group it has no registration for: it cannot tell a hub from any other service.",
                     g45, T, mbx_ctx(), [
                         (fwd(), [err(BPH, "f1", "mailbox.unknown-group")], ms()),
                     ]))
    out.append(trace("mailbox-forward-other-service-refused",
                     "A deposit for a registered group addressed to a service other than its hub is not forwarded.",
                     g45, T, mbx_ctx(groups=JG), [
                         (fwd(to="did:web:elsewhere.example"), [err(BPH, "f1", "mailbox.unknown-group")], ms(groups=J)),
                     ]))
    out.append(trace("mailbox-forward-other-identity-refused",
                     "A mailbox forwards only for its owner's devices; it is not an open relay.", g45, T, mbx_ctx(groups=JG), [
                         (fwd(identity=CAROL, device=CPH), [err(CPH, "f1", "policy.blocked")], ms(groups=J)),
                     ]))

    out.append(trace("mailbox-hub-deposit-unregistered-group", "Hub fan-out for a group not registered for the owner is refused.",
                     ["M§6.6"], T, mbx_ctx(), [
                         (hubdep("h1", 1), [err(HUB_A, "h1", "mailbox.unknown-group")], ms()),
                     ]))
    out.append(trace("mailbox-hub-deposit-wrong-hub", "Only the registered hub of a group may fan out into it.",
                     ["M§6.6"], T, mbx_ctx(groups={GROUP: {"hub": HUB_A, "state": "joined"}}), [
                         (hubdep("h1", 1, frm="did:web:rogue-hub.example"), [err("did:web:rogue-hub.example", "h1", "mailbox.unknown-group")], ms(groups=J)),
                     ]))
    out.append(trace("mailbox-pending-group-bounded",
                     "A pending group admits a bounded number of items before its owner confirms it.", ["M§6.6"], T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(2))], ms([c(1), c(2)], P)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(3))], ms([c(1), c(2), c(3)], P)),
                         (hubdep("h3", 3), [err(HUB_A, "h3", "mailbox.quota-exceeded")], ms([c(1), c(2), c(3)], P)),
                     ]))
    out.append(trace("mailbox-pending-group-confirmed",
                     "After the owner confirms the group, the pending bound no longer applies.", ["M§6.6", "M§5.7"], T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(2))], ms([c(1), c(2)], P)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(3))], ms([c(1), c(2), c(3)], P)),
                         ({"config": {"id": uid("cfg"), "device": BPH, "groups": [{"group": GROUP, "state": "joined"}]}},
                          [macc(BPH, "cfg")], ms([c(1), c(2), c(3)], J)),
                         (hubdep("h3", 3), [macc(HUB_A, "h3", c(4))], ms([c(1), c(2), c(3), c(4)], J)),
                     ]))
    out.append(trace("mailbox-pending-group-expires",
                     "An unconfirmed pending group is dropped with its items after pending_group_ttl.", ["M§6.6"], T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(2))], ms([c(1), c(2)], P)),
                         ({"advance": 604800}, [], ms([c(1), c(2)], P)),
                         ({"advance": 1}, [], ms()),
                     ]))
    out.append(trace("mailbox-pending-group-expiry-keeps-archive-records",
                     "What a pending group's expiry drops is the hub deposits it admitted. An archive record that references the group "
                     "is the owner's history (M§12.2), stored whatever the group's registration, and stays (spec-gap 91).",
                     ["M§6.6", "M§12.2"], T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(2))], ms([c(1), c(2)], P)),
                         ({"archive": {"id": uid("ar1"), "device": BPH, "ref_group": GROUP, "ref_seq": 1}}, [macc(BPH, "ar1", c(3))],
                          ms([c(1), c(2), c(3)], P)),
                         ({"advance": 604801}, [], ms([c(3)])),
                     ]))
    out.append(trace("mailbox-welcome-after-pending-group-expiry-is-stored-anew",
                     "A welcome is a redelivery only while the mailbox still holds one with those MLS bytes for the group: after the "
                     "pending registration expired and took the first welcome with it, the same welcome again is a new invitation "
                     "— stored, registered pending again, its own cursor (spec-gap 94).", ["M§6.6", "M§14.2"], T,
                     mbx_ctx(admit="open"), [
                         (welcome(), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         ({"advance": 604801}, [], ms()),
                         (welcome(label="w1-again"), [macc(CPH, "w1-again", c(2))], ms([c(2)], P)),
                     ]))
    out.append(trace("mailbox-welcome-same-bytes-for-another-group-is-its-own",
                     "The redelivery check is per group: a welcome for another group is stored on its own, whatever its bytes "
                     "(spec-gap 94).", ["M§6.6", "M§14.2"], T, mbx_ctx(admit="open"), [
                         (welcome(), [macc(CPH, "w1", c(1))], ms([c(1)], P)),
                         (welcome(label="w2", group=GROUP2), [macc(CPH, "w2", c(2))], ms([c(1), c(2)], {GROUP: "pending", GROUP2: "pending"})),
                     ]))
    out.append(trace("mailbox-sync-and-live-push",
                     "sync returns stored items; with live, new items are pushed to the bound device until it unbinds.",
                     ["M§5.4", "M§9.1"], T, mbx_ctx(groups={GROUP: {"hub": HUB_A, "state": "joined"}}), [
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": None, "live": True}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s1"), "cursors": [c(1)], "next": None}}], ms([c(1)], J)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(2)), {"push": {"to": BPH, "cursor": c(2)}}], ms([c(1), c(2)], J)),
                         ({"unbind": {"device": BPH}}, [], ms([c(1), c(2)], J)),
                         (hubdep("h3", 3), [macc(HUB_A, "h3", c(3))], ms([c(1), c(2), c(3)], J)),
                     ]))
    out.append(trace("mailbox-group-info-supersedes",
                     "A mailbox keeps only the latest GroupInfo per group; a new one replaces the stored copy "
                     "(M§5.2 class table), while other classes accumulate.",
                     ["M§5.2", "M§6.6"], T, mbx_ctx(groups={GROUP: {"hub": HUB_A, "state": "joined"}}), [
                         (hubdep("gi1", None, cls="group-info"), [macc(HUB_A, "gi1", c(1))], ms([c(1)], J)),
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(2))], ms([c(1), c(2)], J)),
                         (hubdep("gi2", None, cls="group-info"), [macc(HUB_A, "gi2", c(3))], ms([c(2), c(3)], J)),
                     ]))
    out.append(trace("mailbox-sync-cursor-invalid", "A cursor the mailbox never issued is refused; the device re-syncs from null.",
                     ["M§5.4"], T, mbx_ctx(), [
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": c(9)}}, [err(BPH, "s1", "mailbox.cursor-invalid")], ms()),
                     ]))
    out.append(trace("mailbox-sync-pagination", "sync honours limit and returns next when more items remain.",
                     ["M§5.4"], T, mbx_ctx(groups={GROUP: {"hub": HUB_A, "state": "joined"}}), [
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         (hubdep("h3", 3), [macc(HUB_A, "h3", c(3))], ms([c(1), c(2), c(3)], J)),
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": None, "limit": 2}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s1"), "cursors": [c(1), c(2)], "next": c(2)}}], ms([c(1), c(2), c(3)], J)),
                         ({"sync": {"id": uid("s2"), "device": BPH, "since": c(2), "limit": 2}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s2"), "cursors": [c(3)], "next": None}}], ms([c(1), c(2), c(3)], J)),
                     ]))
    QJ = {GROUP: {"hub": HUB_A, "state": "joined"}}
    out.append(trace("mailbox-queue-mode-deletes-after-every-device-acks",
                     "In queue mode an item is deleted only once every registered device has acknowledged it.",
                     ["M§4.4"], T, mbx_ctx(mode="queue", groups=QJ), [
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": c(2), "ack_through": c(2)}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms([c(1), c(2)], J)),
                         ({"sync": {"id": uid("s2"), "device": BLA, "since": c(1), "ack_through": c(1)}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s2"), "cursors": [c(2)], "next": None}}], ms([c(2)], J)),
                         ({"sync": {"id": uid("s3"), "device": BLA, "since": c(2), "ack_through": c(2)}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s3"), "cursors": [], "next": None}}], ms([], J)),
                     ]))
    out.append(trace("mailbox-ack-through-never-issued-refused",
                     "Two items in queue mode. Each device acknowledges a cursor the mailbox never issued, one of them asking for "
                     "live delivery: both are refused, nothing is deleted and nothing bound. The third item, which comes after, "
                     "is not acknowledged by that: it stays when both devices have acknowledged the first two (spec-gap 253).",
                     ["M§5.4", "M§4.4"], T, mbx_ctx(mode="queue", groups=QJ), [
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": c(1), "ack_through": c(9), "live": True}},
                          [err(BPH, "s1", "mailbox.cursor-invalid")], ms([c(1), c(2)], J)),
                         ({"sync": {"id": uid("s2"), "device": BLA, "since": None, "ack_through": c(3)}},
                          [err(BLA, "s2", "mailbox.cursor-invalid")], ms([c(1), c(2)], J)),
                         (hubdep("h3", 3), [macc(HUB_A, "h3", c(3))], ms([c(1), c(2), c(3)], J)),
                         ({"sync": {"id": uid("s3"), "device": BPH, "since": c(3), "ack_through": c(2)}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s3"), "cursors": [], "next": None}}], ms([c(1), c(2), c(3)], J)),
                         ({"sync": {"id": uid("s4"), "device": BLA, "since": c(3), "ack_through": c(2)}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s4"), "cursors": [], "next": None}}], ms([c(3)], J)),
                     ]))
    inv = lambda s: [err(BPH, s, "mailbox.cursor-invalid")]
    out.append(trace("mailbox-cursor-in-another-form-was-never-issued",
                     "Ten items, the tenth's cursor ending in `a`. A cursor is an opaque string: the same with `A`, and the one "
                     "with the number 0, were never issued, as `since` or as `ack_through` (spec-gap 253).", ["M§5.4"], T,
                     mbx_ctx(groups=QJ), [
                         *[(hubdep(f"h{n}", n), [macc(HUB_A, f"h{n}", c(n))], ms([c(k) for k in range(1, n + 1)], J)) for n in range(1, 11)],
                         *[({"sync": {"id": uid(f"s{i}"), "device": BPH, **m}}, inv(f"s{i}"), ms([c(k) for k in range(1, 11)], J))
                           for i, m in enumerate([{"since": c(10).upper().replace("C:", "c:")}, {"since": c(0)},
                                                  {"since": c(10), "ack_through": c(10).upper().replace("C:", "c:")},
                                                  {"since": c(10), "ack_through": c(0)}])],
                         ({"sync": {"id": uid("s9"), "device": BPH, "since": c(10), "ack_through": c(10)}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s9"), "cursors": [], "next": None}}],
                          ms([c(k) for k in range(1, 11)], J)),
                     ]))
    out.append(trace("mailbox-lower-ack-through-takes-nothing-back",
                     "In queue mode a device acknowledges two items and then, from an older state, only the first. The second is "
                     "still acknowledged by it, and goes when the other device has acknowledged both (spec-gap 253).",
                     ["M§5.4", "M§4.4"], T, mbx_ctx(mode="queue", groups=QJ), [
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": c(2), "ack_through": c(2)}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms([c(1), c(2)], J)),
                         ({"sync": {"id": uid("s2"), "device": BPH, "since": c(2), "ack_through": c(1)}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s2"), "cursors": [], "next": None}}], ms([c(1), c(2)], J)),
                         ({"sync": {"id": uid("s3"), "device": BLA, "since": c(2), "ack_through": c(2)}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s3"), "cursors": [], "next": None}}], ms([], J)),
                     ]))
    out.append(trace("mailbox-sync-mode-retains-after-ack",
                     "In sync mode acknowledged items are retained so later devices can reconstruct history.",
                     ["M§4.4", "M§12"], T, mbx_ctx(groups=QJ), [
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": c(1), "ack_through": c(1)}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms([c(1)], J)),
                         ({"sync": {"id": uid("s2"), "device": BLA, "since": c(1), "ack_through": c(1)}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s2"), "cursors": [], "next": None}}], ms([c(1)], J)),
                     ]))
    out.append(trace("mailbox-ephemeral-pushed-never-stored",
                     "Ephemeral fan-out reaches only currently bound devices and is never stored or acknowledged.",
                     ["M§11.2"], T, mbx_ctx(groups=QJ), [
                         ({"sync": {"id": uid("s1"), "device": BLA, "since": None, "live": True}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms([], J)),
                         (hubdep("typ", None, cls="ephemeral"), [{"push": {"to": BLA, "class": "ephemeral"}}], ms([], J)),
                     ]))
    out.append(trace("mailbox-ephemeral-expired-dropped",
                     "An ephemeral item past the originating deposit's expires_at is dropped, even for a bound device.",
                     ["M§11.2"], T, mbx_ctx(groups=QJ), [
                         ({"sync": {"id": uid("s1"), "device": BLA, "since": None, "live": True}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms([], J)),
                         ({"hub_deposit": {**hubdep("typ", None, cls="ephemeral")["hub_deposit"], "expires_at": NOW + 10}},
                          [{"push": {"to": BLA, "class": "ephemeral"}}], ms([], J)),
                         ({"advance": 11}, [], ms([], J)),
                         ({"hub_deposit": {**hubdep("typ2", None, cls="ephemeral")["hub_deposit"], "expires_at": NOW + 10}}, [], ms([], J)),
                     ]))
    out.append(trace("mailbox-ephemeral-dropped-at-expiry",
                     "An ephemeral item is pushed a second before the originating deposit's expires_at and dropped at it "
                     "(§12.9, spec-gap 141).", ["M§11.2", "§12.9"], T, mbx_ctx(groups=QJ), [
                         ({"sync": {"id": uid("s1"), "device": BLA, "since": None, "live": True}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms([], J)),
                         ({"advance": 9}, [], ms([], J)),
                         ({"hub_deposit": {**hubdep("typ", None, cls="ephemeral")["hub_deposit"], "expires_at": NOW + 10}},
                          [{"push": {"to": BLA, "class": "ephemeral"}}], ms([], J)),
                         ({"advance": 1}, [], ms([], J)),
                         ({"hub_deposit": {**hubdep("typ2", None, cls="ephemeral")["hub_deposit"], "expires_at": NOW + 10}}, [], ms([], J)),
                     ]))
    out.append(trace("mailbox-archive-first-wins",
                     "The first archive item per (group, seq) is kept; later ones are acknowledged as duplicates.",
                     ["M§12.2"], T, mbx_ctx(groups=QJ), [
                         ({"archive": {"id": uid("ar1"), "device": BPH, "ref_group": GROUP, "ref_seq": 42}}, [macc(BPH, "ar1", c(1))], ms([c(1)], J)),
                         ({"archive": {"id": uid("ar2"), "device": BLA, "ref_group": GROUP, "ref_seq": 42}},
                          [macc(BLA, "ar2", c(1), dup=True)], ms([c(1)], J)),
                     ]))
    out.append(trace("mailbox-archive-pushed-to-other-bound-devices",
                     "A new archive item is pushed to bound devices other than the one that deposited it.",
                     ["M§12.2", "M§5.4"], T, mbx_ctx(groups=QJ), [
                         ({"sync": {"id": uid("s1"), "device": BLA, "since": None, "live": True}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms([], J)),
                         ({"sync": {"id": uid("s2"), "device": BPH, "since": None, "live": True}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s2"), "cursors": [], "next": None}}], ms([], J)),
                         ({"archive": {"id": uid("ar1"), "device": BPH, "ref_group": GROUP, "ref_seq": 7}},
                          [macc(BPH, "ar1", c(1)), {"push": {"to": BLA, "cursor": c(1)}}], ms([c(1)], J)),
                     ]))
    out.append(trace("mailbox-archive-refused-in-queue-mode", "Queue-mode mailboxes keep no history and refuse archive items.",
                     ["M§12.2", "M§4.4"], T, mbx_ctx(mode="queue"), [
                         ({"archive": {"id": uid("ar1"), "device": BPH, "ref_group": GROUP, "ref_seq": 42}},
                          [err(BPH, "ar1", "mailbox.unsupported-class")], ms()),
                     ]))
    out.append(trace("mailbox-trace-config-unknown-mode-refused", "An unregistered mode is refused and nothing changes.",
                     ["M§4.4", "M§16"], T, mbx_ctx(), [
                         ({"config": {"id": uid("cfg"), "device": BPH, "mode": "forever"}}, [err(BPH, "cfg", "mailbox.unsupported-mode")], ms()),
                         ({"archive": {"id": uid("ar1"), "device": BPH, "ref_group": GROUP, "ref_seq": 1}}, [macc(BPH, "ar1", c(1))], ms([c(1)])),
                     ]))
    KP = {BLA: {"one_time": 1, "last_resort": True}, BPH: {"one_time": 0, "last_resort": False}}
    out.append(trace("mailbox-key-packages-single-use-then-last-resort",
                     "Each fetch consumes one KeyPackage per device; an exhausted device falls back to its last resort, "
                     "and a device with neither is omitted.",
                     ["M§5.5"], T, mbx_ctx(key_packages=KP), [
                         ({"kp_fetch": {"id": uid("f1"), "from": CPH, "from_identity": CAROL, "target": BOB, "grant": grant()}},
                          [{"key_packages": {"to": CPH, "in_reply_to": uid("f1"), "devices": {BLA: "one-time"}}}],
                          ms(kps={BLA: {"one_time": 0, "last_resort": True}, BPH: {"one_time": 0, "last_resort": False}})),
                         ({"kp_fetch": {"id": uid("f2"), "from": CPH, "from_identity": CAROL, "target": BOB, "grant": grant()}},
                          [{"key_packages": {"to": CPH, "in_reply_to": uid("f2"), "devices": {BLA: "last-resort"}}}],
                          ms(kps={BLA: {"one_time": 0, "last_resort": True}, BPH: {"one_time": 0, "last_resort": False}})),
                         ({"kp_upload": {"id": uid("u1"), "device": BPH, "count": 2, "last_resort": True}}, [macc(BPH, "u1")],
                          ms(kps={BLA: {"one_time": 0, "last_resort": True}, BPH: {"one_time": 2, "last_resort": True}})),
                         ({"kp_fetch": {"id": uid("f3"), "from": CPH, "from_identity": CAROL, "target": BOB, "grant": grant()}},
                          [{"key_packages": {"to": CPH, "in_reply_to": uid("f3"), "devices": {BLA: "last-resort", BPH: "one-time"}}}],
                          ms(kps={BLA: {"one_time": 0, "last_resort": True}, BPH: {"one_time": 1, "last_resort": True}})),
                     ]))
    out.append(trace("mailbox-key-package-fetch-unauthorized", "A fetch without authorization is refused and consumes nothing.",
                     ["M§5.5", "M§14.2"], T, mbx_ctx(key_packages={BPH: {"one_time": 3, "last_resort": True}}), [
                         ({"kp_fetch": {"id": uid("f1"), "from": MPH, "from_identity": MALLORY, "target": BOB, "grant": None}},
                          [err(MPH, "f1", "policy.first-contact-required")], ms(kps={BPH: {"one_time": 3, "last_resort": True}})),
                     ]))
    out.append(trace("mailbox-key-package-fetch-none-available", "With no KeyPackage and no last resort for any device the fetch fails.",
                     ["M§5.5", "M§16"], T, mbx_ctx(), [
                         ({"kp_fetch": {"id": uid("f1"), "from": CPH, "from_identity": CAROL, "target": BOB, "grant": grant()}},
                          [err(CPH, "f1", "mailbox.no-key-packages")], ms()),
                     ]))
    out.append(trace("mailbox-key-package-upload-bounded", "A mailbox keeps at most 100 one-time KeyPackages per device.",
                     ["M§5.5"], T, mbx_ctx(key_packages={BPH: {"one_time": 90, "last_resort": False}}), [
                         ({"kp_upload": {"id": uid("u1"), "device": BPH, "count": 20}}, [macc(BPH, "u1")],
                          ms(kps={BPH: {"one_time": 100, "last_resort": False}})),
                     ]))
    # M§5.5 "How long a KeyPackage is kept" (spec-gap 260): `until` is when the KeyPackages of an upload end
    kp = lambda n, last: {BPH: {"one_time": n, "last_resort": last}}
    up = lambda label, count, until, last=False: {"kp_upload": {"id": uid(label), "device": BPH, "count": count, "until": until,
                                                                **({"last_resort": True} if last else {})}}
    get = lambda label: {"kp_fetch": {"id": uid(label), "from": CPH, "from_identity": CAROL, "target": BOB, "grant": grant()}}
    got = lambda label, kind: [{"key_packages": {"to": CPH, "in_reply_to": uid(label), "devices": {BPH: kind}}}]
    out.append(trace("mailbox-key-packages-end", "A KeyPackage is served up to the second before it ends, one-time or last "
                     "resort; from then on the device has none, until it uploads again.",
                     ["M§5.5", "M§16"], T, mbx_ctx(), [
                         (up("u1", 2, NOW + 100, last=True), [macc(BPH, "u1")], ms(kps=kp(2, True))),
                         ({"advance": 99}, [], ms(kps=kp(2, True))),
                         (get("f1"), got("f1", "one-time"), ms(kps=kp(1, True))),
                         ({"advance": 1}, [], ms(kps=kp(0, False))),
                         (get("f2"), [err(CPH, "f2", "mailbox.no-key-packages")], ms(kps=kp(0, False))),
                         (up("u2", 1, NOW + 1000), [macc(BPH, "u2")], ms(kps=kp(1, False))),
                         (get("f3"), got("f3", "one-time"), ms(kps=kp(0, False))),
                     ]))
    out.append(trace("mailbox-key-packages-ended-ones-are-passed-over", "The KeyPackages of an earlier delegation have ended and "
                     "are passed over: the next one served is of the later upload, and so is the last resort, after a "
                     "restart too.",
                     ["M§5.5", "M§9"], T, mbx_ctx(), [
                         (up("u1", 3, NOW + 100, last=True), [macc(BPH, "u1")], ms(kps=kp(3, True))),
                         (up("u2", 1, NOW + 1000, last=True), [macc(BPH, "u2")], ms(kps=kp(4, True))),
                         ({"restart": {}}, [], ms(kps=kp(4, True))),
                         ({"advance": 100}, [], ms(kps=kp(1, True))),
                         (get("f1"), got("f1", "one-time"), ms(kps=kp(0, True))),
                         (get("f2"), got("f2", "last-resort"), ms(kps=kp(0, True))),
                     ]))
    out.append(trace("mailbox-key-packages-the-oldest-give-way", "An upload past the bound takes the place of the oldest: when the "
                     "earlier ones end, the later ones are there.",
                     ["M§5.5"], T, mbx_ctx(), [
                         (up("u1", 100, NOW + 100), [macc(BPH, "u1")], ms(kps=kp(100, False))),
                         (up("u2", 2, NOW + 1000), [macc(BPH, "u2")], ms(kps=kp(100, False))),
                         ({"advance": 100}, [], ms(kps=kp(2, False))),
                         (get("f1"), got("f1", "one-time"), ms(kps=kp(1, False))),
                     ]))
    out.append(trace("mailbox-key-packages-ended-ones-count-for-nothing", "KeyPackages that have ended leave room: an upload after "
                     "that displaces none that has not.",
                     ["M§5.5"], T, mbx_ctx(), [
                         (up("u1", 2, NOW + 1000), [macc(BPH, "u1")], ms(kps=kp(2, False))),
                         (up("u2", 98, NOW + 100), [macc(BPH, "u2")], ms(kps=kp(100, False))),
                         ({"advance": 100}, [], ms(kps=kp(2, False))),
                         (up("u3", 98, NOW + 500), [macc(BPH, "u3")], ms(kps=kp(100, False))),
                         ({"advance": 400}, [], ms(kps=kp(2, False))),
                     ]))
    out.append(trace("mailbox-key-packages-ended-upload-refused", "An upload whose KeyPackages have ended is refused, and nothing of "
                     "it is kept.",
                     ["M§5.5", "M§16"], T, mbx_ctx(key_packages=kp(1, True)), [
                         (up("u1", 2, NOW, last=True), [err(BPH, "u1", "policy.blocked")], ms(kps=kp(1, True))),
                         (up("u2", 1, NOW + 1), [macc(BPH, "u2")], ms(kps=kp(2, True))),
                         ({"advance": 1}, [], ms(kps=kp(1, True))),
                     ]))

    # --- owner quota (M§4.3 quota_bytes, M§4.4, M§14.3; spec-gap 99): a stored item's `size` counts against the
    # owner's quota_bytes; a deposit that would exceed it is refused mailbox.quota-exceeded before anything is
    # stored or registered. Redeliveries are never refused. Introductions are bounded by the §19.4 inbox instead.
    def mq(items=(), groups=None, used=0):
        return {**ms(items, groups), "used_bytes": used}
    QJ_ = {GROUP: {"hub": HUB_A, "state": "joined"}}
    Q = "mailbox.quota-exceeded"
    G99 = ["M§4.4", "M§14.3"]
    out.append(trace("mailbox-quota-refuses-a-deposit-that-would-exceed-it",
                     "600 of 1,000 bytes used: a 500-byte item is refused, a 400-byte one fills the quota exactly.", G99, T,
                     mbx_ctx(groups=QJ_, quota_bytes=1000), [
                         (hubdep("h1", 1, size=600), [macc(HUB_A, "h1", c(1))], mq([c(1)], J, 600)),
                         (hubdep("h2", 2, size=500), [err(HUB_A, "h2", Q)], mq([c(1)], J, 600)),
                         (hubdep("h3", 2, size=400), [macc(HUB_A, "h3", c(2))], mq([c(1), c(2)], J, 1000)),
                     ]))
    out.append(trace("mailbox-quota-never-refuses-a-redelivery",
                     "A full mailbox still acknowledges a hub's retry of an item it holds: nothing new is stored.", G99 + ["M§9.3"], T,
                     mbx_ctx(groups=QJ_, quota_bytes=1000), [
                         (hubdep("h1", 1, size=1000), [macc(HUB_A, "h1", c(1))], mq([c(1)], J, 1000)),
                         (hubdep("h1r", 1, size=1000), [macc(HUB_A, "h1r", c(1), dup=True)], mq([c(1)], J, 1000)),
                     ]))
    out.append(trace("mailbox-quota-counts-archive-records",
                     "Archive records are stored for the owner and count against the quota like any item.", G99 + ["M§12.2"], T,
                     mbx_ctx(groups=QJ_, quota_bytes=1000), [
                         (hubdep("h1", 1, size=900), [macc(HUB_A, "h1", c(1))], mq([c(1)], J, 900)),
                         ({"archive": {"id": uid("ar1"), "device": BPH, "ref_group": GROUP, "ref_seq": 1, "size": 200}},
                          [err(BPH, "ar1", Q)], mq([c(1)], J, 900)),
                         ({"archive": {"id": uid("ar2"), "device": BPH, "ref_group": GROUP, "ref_seq": 1, "size": 100}},
                          [macc(BPH, "ar2", c(2))], mq([c(1), c(2)], J, 1000)),
                     ]))
    out.append(trace("mailbox-quota-refused-welcome-registers-nothing",
                     "A welcome too large for the remaining quota is refused and leaves no pending group behind.", G99 + ["M§6.6"], T,
                     mbx_ctx(quota_bytes=500), [
                         (welcome("w1", grant_=grant(), size=600), [err(CPH, "w1", Q)], mq([], {}, 0)),
                         (welcome("w2", grant_=grant(), size=400, digest="d-welcome-2"), [macc(CPH, "w2", c(1))],
                          mq([c(1)], P, 400)),
                     ]))
    out.append(trace("mailbox-quota-freed-when-queue-mode-items-leave",
                     "In queue mode, an item every device has acknowledged is deleted and its bytes are free again.", G99, T,
                     mbx_ctx(mode="queue", groups=QJ_, quota_bytes=1000), [
                         (hubdep("h1", 1, size=600), [macc(HUB_A, "h1", c(1))], mq([c(1)], J, 600)),
                         (hubdep("h2", 2, size=500), [err(HUB_A, "h2", Q)], mq([c(1)], J, 600)),
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": c(1), "ack_through": c(1)}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], mq([c(1)], J, 600)),
                         ({"sync": {"id": uid("s2"), "device": BLA, "since": c(1), "ack_through": c(1)}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s2"), "cursors": [], "next": None}}], mq([], J, 0)),
                         (hubdep("h3", 2, size=500), [macc(HUB_A, "h3", c(2))], mq([c(2)], J, 500)),
                     ]))
    out.append(trace("mailbox-quota-survives-restart",
                     "The quota and the bytes in use are durable: after a restart the same deposit is still refused.", G99 + ["M§9.3"], T,
                     mbx_ctx(groups=QJ_, quota_bytes=1000), [
                         (hubdep("h1", 1, size=700), [macc(HUB_A, "h1", c(1))], mq([c(1)], J, 700)),
                         ({"restart": {}}, [], mq([c(1)], J, 700)),
                         (hubdep("h2", 2, size=400), [err(HUB_A, "h2", Q)], mq([c(1)], J, 700)),
                     ]))
    out.append(trace("mailbox-quota-counts-the-group-info-a-deposit-would-replace",
                     "Only the latest GroupInfo is kept, but the one a deposit would replace still counts while the deposit is "
                     "checked: nothing is removed unless the deposit is accepted.", G99 + ["M§5.2"], T,
                     mbx_ctx(groups=QJ_, quota_bytes=1000), [
                         (hubdep("gi1", 1, cls="group-info", size=600), [macc(HUB_A, "gi1", c(1))], mq([c(1)], J, 600)),
                         (hubdep("gi2", 2, cls="group-info", size=500), [err(HUB_A, "gi2", Q)], mq([c(1)], J, 600)),
                         (hubdep("gi3", 2, cls="group-info", size=400), [macc(HUB_A, "gi3", c(2))], mq([c(2)], J, 400)),
                     ]))
    out.append(trace("mailbox-quota-does-not-apply-to-introductions",
                     "Introductions are bounded by the §19.4 inbox, never by quota: refusing one would tell a stranger the "
                     "recipient exists and is full. The held introduction's size is not counted.", G99 + ["§19.4"], T,
                     mbx_ctx(quota_bytes=100, intro_limit=5, intro_window=3600, inbox_cap=16), [
                         ({"first_contact": {"id": uid("i1"), "from": APH, "sender_identity": ALICE, "recipient": BOB,
                                             "kind": "introduction", "expires_at": NOW + 604800, "size": 500}},
                          [macc(APH, "i1", c(1))], mq([c(1)], {}, 0)),
                     ]))
    # spec-gap 241: what a contact sends is outside the §19.4 inbox, so the quota bounds it
    def fc(label, size, session=None, kind="grant", sender=ALICE, device=APH):
        e = {"id": uid(label), "from": device, "sender_identity": sender, "recipient": BOB, "kind": kind,
             "expires_at": NOW + 604800, "size": size}
        return {"first_contact": {**e, **({"session": session} if session else {})}}
    HG, IG = uid("grant-held"), uid("intro-sent")
    out.append(trace("mailbox-quota-counts-a-contacts-grants",
                     "A grant that follows one the owner holds counts against the quota. The one that would exceed it is refused "
                     "and changes no entry, so a smaller one that follows the same grant is solicited and stored; that one "
                     "deposited again would exceed the quota and is refused too (spec-gap 241).", G99 + ["M§5.7", "M§14.1"], T,
                     mbx_ctx(quota_bytes=1000, intro_limit=1, intro_window=3600, inbox_cap=16), [
                         ({"config": {"id": uid("cfg-gh"), "device": BPH, "grants_held": [{"id": HG, "from": ALICE}]}},
                          [macc(BPH, "cfg-gh")], mq()),
                         (fc("g1", 600, HG), [macc(APH, "g1", c(1))], mq([c(1)], {}, 600)),
                         (fc("g2", 500, uid("g1")), [err(APH, "g2", Q)], mq([c(1)], {}, 600)),
                         (fc("g3", 400, uid("g1")), [macc(APH, "g3", c(2))], mq([c(1), c(2)], {}, 1000)),
                         (fc("g3", 400, uid("g1")), [err(APH, "g3", Q)], mq([c(1), c(2)], {}, 1000)),
                     ]))
    out.append(trace("mailbox-quota-does-not-apply-to-an-introductions-answer",
                     "The grant that answers the owner's introduction is stored past the quota and not counted, and so is a "
                     "stranger's. The answer deposited again is a contact's: refused at the quota, stored and counted within it "
                     "(spec-gap 241).", G99 + ["M§5.7", "M§14.1"], T,
                     mbx_ctx(quota_bytes=100, intro_limit=5, intro_window=3600, inbox_cap=16), [
                         ({"config": {"id": uid("cfg-in"), "device": BPH, "introductions": [{"id": IG, "to": ALICE}]}},
                          [macc(BPH, "cfg-in")], mq()),
                         (fc("g1", 400, IG), [macc(APH, "g1", c(1))], mq([c(1)], {}, 0)),
                         (fc("g2", 400, uid("other"), sender=CAROL, device=CPH), [macc(CPH, "g2", c(2))], mq([c(1), c(2)], {}, 0)),
                         (fc("g1", 400, IG), [err(APH, "g1", Q)], mq([c(1), c(2)], {}, 0)),
                         (fc("g1", 100, IG), [macc(APH, "g1", c(3))], mq([c(1), c(2), c(3)], {}, 100)),
                     ]))
    return out


# ---------------------------------------------------------------- tranche 2: voicemail offer (M§13.2)

def voicemail_offer_vectors():
    out = []
    VM = {"max_duration_s": 180}

    def vo(vid, desc, outcome, expect, voicemail=VM, can_send=True, **video):
        inp = {"check": "voicemail-offer", "voicemail": voicemail, "can_send": can_send, "outcome": outcome, **video}
        out.append(mv(f"voicemail-offer-{vid}", desc, ["M§13.2"], inp, expect))

    yes = {"offer": True, "kind": "audio", "max_duration_s": 180}
    no = {"offer": False}
    vo("no-answer", "reject user.no-answer offers voicemail.", {"type": "reject", "reason": "user.no-answer"}, yes)
    vo("declined", "reject user.declined offers voicemail.", {"type": "reject", "reason": "user.declined"}, yes)
    vo("busy", "reject endpoint.busy offers voicemail.", {"type": "reject", "reason": "endpoint.busy"}, yes)
    vo("unavailable", "reject endpoint.unavailable offers voicemail.", {"type": "reject", "reason": "endpoint.unavailable"}, yes)
    vo("caller-timeout", "The caller's own cancel session.timeout (T-Establish/T-Ring) offers voicemail.",
       {"type": "cancel", "reason": "session.timeout"}, yes)
    vo("blocked", "user.blocked never offers voicemail.", {"type": "reject", "reason": "user.blocked"}, no)
    vo("policy", "policy.* never offers voicemail.", {"type": "reject", "reason": "policy.first-contact-required"}, no)
    vo("identity", "identity.* never offers voicemail.", {"type": "reject", "reason": "identity.not-in-service"}, no)
    vo("media", "media.* never offers voicemail.", {"type": "reject", "reason": "media.unsupported"}, no)
    vo("answered-elsewhere", "session.answered-elsewhere is not a missed call and never offers voicemail.",
       {"type": "cancel", "reason": "session.answered-elsewhere"}, no)
    vo("registered-endpoint-capability", "A registered endpoint token outside the list (endpoint.capability) does not offer.",
       {"type": "reject", "reason": "endpoint.capability"}, no)
    vo("unregistered-endpoint-condition", "An unregistered endpoint.* condition falls back to its category and offers "
       "(endpoint state prevented the call, like busy or unavailable).", {"type": "reject", "reason": "endpoint.do-not-disturb"}, yes)
    vo("unregistered-user-condition", "An unregistered user.* condition does not offer (conservative: it may be block-like).",
       {"type": "reject", "reason": "user.stepped-out"}, no)
    vo("not-advertised", "No voicemail advertisement in the callee's DSIPMailbox entry: no offer.",
       {"type": "reject", "reason": "user.no-answer"}, no, voicemail=None)
    vo("cannot-send", "No conversation and no authorization to create one: no offer.",
       {"type": "reject", "reason": "user.no-answer"}, no, can_send=False)
    vo("no-max-duration", "An advertisement without max_duration_s still offers, with no duration bound in the result.",
       {"type": "reject", "reason": "user.no-answer"}, {"offer": True, "kind": "audio"}, voicemail={})
    # spec-gap 276: the caller gives up on a call that rings, to leave a message instead
    vo("cancelled-while-ringing", "The caller ended a call that was ringing: a voicemail is offered (\"leave a message instead\").",
       {"type": "cancel", "reason": "user.cancelled", "rang": True}, yes)
    vo("cancelled-before-ringing", "Ended before any ringing progress, nothing is offered: the callee may have been about to refuse.",
       {"type": "cancel", "reason": "user.cancelled", "rang": False}, no)
    vo("cancelled-ringing-unsaid", "Not said to have rung, it has not.", {"type": "cancel", "reason": "user.cancelled"}, no)
    vo("cancelled-while-ringing-not-advertised", "The other conditions hold as ever: no voicemail advertisement, no offer.",
       {"type": "cancel", "reason": "user.cancelled", "rang": True}, no, voicemail=None)
    vo("cancelled-while-ringing-cannot-send", "Nor to a callee the caller cannot send to.",
       {"type": "cancel", "reason": "user.cancelled", "rang": True}, no, can_send=False)
    vo("answered-elsewhere-after-ringing", "Having rung makes no other reason one that offers.",
       {"type": "cancel", "reason": "session.answered-elsewhere", "rang": True}, no)
    vo("policy-after-ringing", "Nor a refusal after it rang.", {"type": "reject", "reason": "policy.blocked", "rang": True}, no)
    # M§13.4: the greeting is shown with the offer and only then
    hi = {"text": "In meetings today, best to text me."}
    vo("greeting-shown", "The callee's card holds a greeting: it is shown with the offer.", {"type": "reject", "reason": "user.no-answer"},
       {**yes, "greeting": hi}, greeting=hi)
    vo("greeting-shown-after-cancel", "So it is when the caller ended a ringing call.",
       {"type": "cancel", "reason": "user.cancelled", "rang": True}, {**yes, "greeting": hi}, greeting=hi)
    vo("greeting-not-shown-when-blocked", "No offer, no greeting: user.blocked.", {"type": "reject", "reason": "user.blocked"}, no, greeting=hi)
    vo("greeting-not-shown-without-voicemail", "Nor for a callee that takes no voicemail.",
       {"type": "reject", "reason": "user.no-answer"}, no, voicemail=None, greeting=hi)
    # spec-gap 184: video only after an attempt that offered video, to a callee whose entry accepts it
    no_answer = {"type": "reject", "reason": "user.no-answer"}
    video = {"offer": True, "kind": "video", "max_duration_s": 180}
    vo("video-call-accepts-video", "A video attempt, unanswered, to a callee whose entry accepts video: a video voicemail.",
       no_answer, video, call_video=True, accepts=["text", "audio", "video"])
    vo("video-call-accepts-no-video", "A video attempt to a callee whose entry does not list video: a voice voicemail.",
       no_answer, yes, call_video=True, accepts=["text", "audio"])
    vo("video-call-no-accepts", "A video attempt to a callee whose entry has no accepts: a voice voicemail (accepts is "
       "what the owner's clients render; nothing listed, nothing promised).", no_answer, yes, call_video=True)
    vo("audio-call-accepts-video", "An audio-only attempt to a callee that accepts video: still a voice voicemail.",
       no_answer, yes, call_video=False, accepts=["audio", "video"])
    vo("video-call-busy", "The video rule rides on the outcome rule: endpoint.busy after a video attempt, video accepted.",
       {"type": "reject", "reason": "endpoint.busy"}, video, call_video=True, accepts=["video"])
    vo("video-call-blocked", "No offer is no offer, video or not: user.blocked after a video attempt.",
       {"type": "reject", "reason": "user.blocked"}, no, call_video=True, accepts=["video"])
    return out


# ---------------------------------------------------------------- tranche 2: conversation convergence (M§7.2, M§7.5)

def conversation_vectors():
    out = []
    c_early, c_late = uid("dc-a", NOW - 2), uid("dc-b", NOW)
    out.append(mv("direct-select-lower-ulid-wins", "Two concurrent direct conversations converge on the lower ULID.", ["M§7.2"],
                  {"check": "direct-select", "candidates": [{"conversation": c_late, "issued_at": NOW},
                                                           {"conversation": c_early, "issued_at": NOW - 2}]},
                  {"winner": c_early, "discarded": []}))
    backdated = uid("dc-backdated", NOW - 3600)
    out.append(mv("direct-select-backdated-discarded",
                  "A conversation ULID backdated an hour against its creating deposit's issued_at cannot win (§20.6 guard).",
                  ["M§7.2", "§20.6"],
                  {"check": "direct-select", "candidates": [{"conversation": c_late, "issued_at": NOW},
                                                           {"conversation": backdated, "issued_at": NOW}]},
                  {"winner": c_late, "discarded": [backdated]}))
    out.append(mv("successor-check-valid", "A predecessor member re-creating the group with predecessor members is accepted.",
                  ["M§7.5"], {"check": "successor-check", "predecessor_roster": [ALICE, BOB, CAROL], "creator": BOB,
                              "roster": [ALICE, BOB, CAROL]}, accept()))
    out.append(mv("successor-check-roster-shrink-valid", "A successor may omit predecessor members.", ["M§7.5"],
                  {"check": "successor-check", "predecessor_roster": [ALICE, BOB, CAROL], "creator": BOB, "roster": [ALICE, BOB]},
                  accept()))
    out.append(mv("successor-check-creator-not-member", "A successor created by a non-member is a new conversation, not a successor.",
                  ["M§7.5"], {"check": "successor-check", "predecessor_roster": [ALICE, BOB], "creator": MALLORY,
                              "roster": [ALICE, BOB, MALLORY]}, reject("successor-invalid")))
    out.append(mv("successor-check-adds-outsider", "A successor that adds an identity outside the predecessor roster is rejected.",
                  ["M§7.5"], {"check": "successor-check", "predecessor_roster": [ALICE, BOB], "creator": BOB,
                              "roster": [ALICE, BOB, MALLORY]}, reject("successor-invalid")))
    # Pick two group ULIDs whose base64url text sorts opposite to the ULIDs themselves.
    ga, gb = None, None
    for i in range(200):
        u1, u2 = uid(f"succ-a-{i}", NOW), uid(f"succ-b-{i}", NOW)
        lo, hi = sorted([u1, u2])
        b_lo, b_hi = b64url_encode(lo.encode()), b64url_encode(hi.encode())
        if b_lo > b_hi:
            ga, gb = b_lo, b_hi
            break
    assert ga is not None
    out.append(mv("successor-select-compares-decoded-ulid",
                  "Concurrent successors converge on the lowest group_id compared as the decoded ULID; here the base64url "
                  "text sorts the other way.", ["M§7.5"],
                  {"check": "successor-select", "candidates": [gb, ga]}, {"winner": ga, "discarded": []}))
    junk = b64url_encode(b"not-a-ulid")
    out.append(mv("successor-select-invalid-group-id-discarded", "A group_id that is not a ULID cannot win.", ["M§7.5", "M§6.3"],
                  {"check": "successor-select", "candidates": [junk, ga]}, {"winner": ga, "discarded": [junk]}))
    return out


# ---------------------------------------------------------------- tranche 2: client receipts and activity (M§10, M§11.2)

def cl_ctx(me=BOB, delivered=True, read=False, played=False, activity=False, members=2):
    return {"component": "client", "me": me, "device": BPH, "now": NOW, "member_identities": members,
            "policy": {"delivered": delivered, "read": read, "played": played, "activity": activity}}


def cs(timeline=(), delivered=None, played=None, read_through=None, activity=None):
    return {"timeline": list(timeline), "delivered": delivered or {}, "played": played or {}, "read_through": read_through or {},
            "activity": activity or {}}


def item(seq, obj):
    return {"seq": seq, "object": obj}


def ct(label, sender=ALICE, kind="text"):
    return {"object": "content", "id": uid(label), "sender": sender, "kind": kind}


def rc(kind, sender, at=NOW, **kw):
    return {"object": "receipt", "kind": kind, "sender": sender, "sent_at": at, **kw}


def sync(*items):
    return {"sync": {"items": list(items)}}


def send(to, receipt, **kw):
    return {"send": {"to": to, "receipt": receipt, **kw}}


def client_vectors():
    out = []
    T = "client-trace"
    m1, m2, m3, vm = uid("m1"), uid("m2"), uid("m3"), uid("vm")

    out.append(trace("client-delivered-sent-once-per-batch",
                     "After a sync batch the device sends one delivered receipt covering every new item from other identities.",
                     ["M§10.2"], T, cl_ctx(), [
                         (sync(item(1, ct("m1")), item(2, ct("m2")), item(3, ct("m3", sender=BOB))),
                          [send("conversation", "delivered", targets=[m1, m2])], cs([m1, m2, m3])),
                         (sync(item(1, ct("m1"))), [], cs([m1, m2, m3])),
                     ]))
    out.append(trace("client-delivered-suppressed-by-sibling-in-batch",
                     "A sibling device's delivered receipt later in the same batch suppresses this device's receipt for that item.",
                     ["M§10.2"], T, cl_ctx(), [
                         (sync(item(1, ct("m1")), item(2, ct("m2")), item(3, rc("delivered", BOB, targets=[m1]))),
                          [{"archive": {"seq": 3}}, send("conversation", "delivered", targets=[m2])], cs([m1, m2], delivered={m1: {BOB: NOW}})),
                     ]))
    out.append(trace("client-delivered-off-by-policy", "delivered receipts are not sent when the user has them off.",
                     ["M§10.2", "M§10.5"], T, cl_ctx(delivered=False), [
                         (sync(item(1, ct("m1"))), [], cs([m1])),
                     ]))
    out.append(trace("client-delivered-not-in-large-group", "No delivered receipts in groups over 32 member identities.",
                     ["M§10.2"], T, cl_ctx(members=33), [
                         (sync(item(1, ct("m1"))), [], cs([m1])),
                     ]))
    out.append(trace("client-receipts-collapse-first-by-seq",
                     "Duplicate delivered receipts from one identity collapse; the first by seq keeps its timestamp.",
                     ["M§10.2"], T, cl_ctx(me=ALICE, delivered=False), [
                         (sync(item(1, ct("m1")), item(2, rc("delivered", BOB, at=NOW + 1, targets=[m1])),
                               item(3, rc("delivered", BOB, at=NOW + 2, targets=[m1]))),
                          [{"archive": {"seq": 2}}], cs([m1], delivered={m1: {BOB: NOW + 1}})),
                     ]))
    out.append(trace("client-receipt-from-content-sender-ignored",
                     "An identity's receipt about its own content is not a sender-visible receipt.", ["M§10.2"], T,
                     cl_ctx(me=BOB, delivered=False), [
                         (sync(item(1, ct("m1")), item(2, rc("delivered", ALICE, targets=[m1]))), [], cs([m1])),
                     ]))
    out.append(trace("client-played-only-for-media", "played applies to audio and video content only.", ["M§10.4"], T,
                     cl_ctx(me=ALICE, delivered=False), [
                         (sync(item(1, ct("m1")), item(2, ct("vm", kind="audio")),
                               item(3, rc("played", BOB, targets=[m1, vm]))),
                          [{"archive": {"seq": 3}}], cs([m1, vm], played={vm: {BOB: NOW}})),
                     ]))
    out.append(trace("client-read-watermark-monotone",
                     "A read watermark only advances; a lower or unknown through is ignored.", ["M§10.3"], T,
                     cl_ctx(me=ALICE, delivered=False), [
                         (sync(item(1, ct("m1")), item(2, ct("m2")), item(3, rc("read", BOB, through=m2))),
                          [{"archive": {"seq": 3}}], cs([m1, m2], read_through={BOB: m2})),
                         (sync(item(4, rc("read", BOB, through=m1))), [], cs([m1, m2], read_through={BOB: m2})),
                         (sync(item(5, rc("read", BOB, through=uid("never-seen")))), [], cs([m1, m2], read_through={BOB: m2})),
                     ]))
    out.append(trace("client-read-through-the-readers-own-content",
                     "A watermark marks a position in the conversation, which may be the reader's own message: it is applied. "
                     "\"A receipt from the identity that sent the target\" (M§10.2) is about delivered and played.", ["M§10.3", "M§10.2"], T,
                     cl_ctx(me=ALICE, delivered=False), [
                         (sync(item(1, ct("m1")), item(2, ct("m2", sender=BOB)), item(3, rc("read", BOB, through=m2)),
                               item(4, rc("delivered", BOB, targets=[m2]))),
                          [{"archive": {"seq": 3}}], cs([m1, m2], read_through={BOB: m2})),
                     ]))
    out.append(trace("client-read-private-goes-to-personal-group",
                     "With read receipts off, the device still syncs its watermark, to its personal group only.",
                     ["M§10.5"], T, cl_ctx(delivered=False, read=False), [
                         (sync(item(1, ct("m1"))), [], cs([m1])),
                         ({"read": {"through": m1}}, [send("personal", "read", through=m1)], cs([m1], read_through={BOB: m1})),
                     ]))
    out.append(trace("client-read-disclosed-goes-to-conversation",
                     "With read receipts opted in, the watermark goes to the conversation group.", ["M§10.5", "M§10.3"], T,
                     cl_ctx(delivered=False, read=True), [
                         (sync(item(1, ct("m1"))), [], cs([m1])),
                         ({"read": {"through": m1}}, [send("conversation", "read", through=m1)], cs([m1], read_through={BOB: m1})),
                     ]))
    out.append(trace("client-read-sibling-watermark-suppresses",
                     "A sibling device's watermark already covering the item means reading it here sends nothing.",
                     ["M§10.3"], T, cl_ctx(delivered=False, read=True), [
                         (sync(item(1, ct("m1")), item(2, ct("m2")), item(3, rc("read", BOB, through=m2))),
                          [{"archive": {"seq": 3}}], cs([m1, m2], read_through={BOB: m2})),
                         ({"read": {"through": m1}}, [], cs([m1, m2], read_through={BOB: m2})),
                     ]))
    out.append(trace("client-read-rate-limited",
                     "At most one watermark per conversation per 5 s: a later read is held and the latest watermark sent when the "
                     "interval passes.", ["M§10.3"], T, cl_ctx(delivered=False, read=True), [
                         (sync(item(1, ct("m1")), item(2, ct("m2")), item(3, ct("m3"))), [], cs([m1, m2, m3])),
                         ({"read": {"through": m1}}, [send("conversation", "read", through=m1)], cs([m1, m2, m3], read_through={BOB: m1})),
                         ({"advance": 1}, [], cs([m1, m2, m3], read_through={BOB: m1})),
                         ({"read": {"through": m2}}, [], cs([m1, m2, m3], read_through={BOB: m2})),
                         ({"read": {"through": m3}}, [], cs([m1, m2, m3], read_through={BOB: m3})),
                         ({"advance": 3}, [], cs([m1, m2, m3], read_through={BOB: m3})),
                         ({"advance": 1}, [send("conversation", "read", through=m3)], cs([m1, m2, m3], read_through={BOB: m3})),
                     ]))
    out.append(trace("client-played-sent-once-when-opted-in", "A played receipt is sent once, for media, when opted in.",
                     ["M§10.4", "M§10.5"], T, cl_ctx(delivered=False, played=True), [
                         (sync(item(1, ct("vm", kind="audio")), item(2, ct("m1"))), [], cs([vm, m1])),
                         ({"play": {"id": m1}}, [], cs([vm, m1])),
                         ({"play": {"id": vm}}, [send("conversation", "played", targets=[vm])], cs([vm, m1])),
                         ({"play": {"id": vm}}, [], cs([vm, m1])),
                     ]))
    out.append(trace("client-played-off-by-default", "played receipts are not sent without opt-in.", ["M§10.5"], T,
                     cl_ctx(delivered=False), [
                         (sync(item(1, ct("vm", kind="audio"))), [], cs([vm])),
                         ({"play": {"id": vm}}, [], cs([vm])),
                     ]))
    out.append(trace("client-duplicate-content-collapses",
                     "The same content id arriving again (another mailbox, a successor group) is collapsed and keeps its first place.",
                     ["M§8.5"], T, cl_ctx(delivered=False), [
                         (sync(item(1, ct("m1")), item(2, ct("m2"))), [], cs([m1, m2])),
                         (sync(item(7, ct("m1"))), [], cs([m1, m2])),
                     ]))
    act = lambda a, st: {"activity": {"activity": a, "state": st}}
    typing = lambda st: {"send": {"to": "conversation", "activity": "typing", "state": st}}
    out.append(trace("client-activity-refresh-bounded",
                     "Typing refreshes are sent at most every 5 s; stopped is always sent.", ["M§11.2"], T,
                     cl_ctx(delivered=False, activity=True), [
                         (act("typing", "active"), [typing("active")], cs()),
                         ({"advance": 2}, [], cs()),
                         (act("typing", "active"), [], cs()),
                         ({"advance": 3}, [], cs()),
                         (act("typing", "active"), [typing("active")], cs()),
                         (act("typing", "stopped"), [typing("stopped")], cs()),
                         (act("typing", "active"), [typing("active")], cs()),
                     ]))
    out.append(trace("client-activity-off-by-default", "Activity is not sent without opt-in.", ["M§11.2", "M§10.5"], T,
                     cl_ctx(delivered=False), [
                         (act("typing", "active"), [], cs()),
                     ]))
    ain = lambda sender, activity="typing", state="active", exp=NOW + 10: {"activity_in": {"sender": sender, "activity": activity,
                                                                                      "state": state, "expires_at": exp}}
    out.append(trace("client-activity-shown-until-expiry",
                     "A received activity is shown until the expires_at of its last refresh, then cleared with no message: "
                     "shown a second before it, gone at it (§12.9, spec-gap 141).",
                     ["M§11.2", "§12.9"], T, cl_ctx(), [
                         (ain(ALICE), [], cs(activity={ALICE: {"typing": NOW + 10}})),
                         ({"advance": 9}, [], cs(activity={ALICE: {"typing": NOW + 10}})),
                         ({"advance": 1}, [], cs()),
                     ]))
    out.append(trace("client-activity-refresh-extends",
                     "A refresh before expiry moves the indicator's deadline to the refresh's expires_at.",
                     ["M§11.2"], T, cl_ctx(), [
                         (ain(ALICE), [], cs(activity={ALICE: {"typing": NOW + 10}})),
                         ({"advance": 5}, [], cs(activity={ALICE: {"typing": NOW + 10}})),
                         (ain(ALICE, exp=NOW + 15), [], cs(activity={ALICE: {"typing": NOW + 15}})),
                         ({"advance": 8}, [], cs(activity={ALICE: {"typing": NOW + 15}})),
                         ({"advance": 3}, [], cs()),
                     ]))
    out.append(trace("client-activity-stopped-clears",
                     "stopped clears that activity at once and leaves the sender's other activities.",
                     ["M§11.2"], T, cl_ctx(), [
                         (ain(ALICE), [], cs(activity={ALICE: {"typing": NOW + 10}})),
                         (ain(ALICE, "uploading"), [], cs(activity={ALICE: {"typing": NOW + 10, "uploading": NOW + 10}})),
                         (ain(ALICE, state="stopped"), [], cs(activity={ALICE: {"uploading": NOW + 10}})),
                     ]))
    out.append(trace("client-activity-expired-on-arrival-ignored",
                     "An activity that arrives after its expires_at is never shown.",
                     ["M§11.2"], T, cl_ctx(), [
                         ({"advance": 20}, [], cs()),
                         (ain(ALICE), [], cs()),
                     ]))
    return out


# ---------------------------------------------------------------- tranche 2: seq gaps (M§6.5)

def gap_vectors():
    out = []
    out.append(trace("gap-timeout-configurable",
                     "A device may hold for less than the RECOMMENDED 300 s before re-joining (spec-gap 69): the timeout is the "
                     "device's, the rule is not.", ["M§6.5", "M§6.8"], "gap-trace", {"component": "gap", "now": NOW, "contiguous": 1,
                                                                                     "gap_timeout": 5}, [
                         ({"item": {"seq": 3, "class": "handshake"}}, [{"hold": 3}], {"contiguous": 1, "held": [3]}),
                         ({"advance": 4}, [], {"contiguous": 1, "held": [3]}),
                         ({"advance": 1}, [{"rejoin": {"held": [3]}}], {"contiguous": 3, "held": []}),
                     ]))
    T = "gap-trace"
    ctx = {"component": "gap", "now": NOW, "contiguous": 0}
    it = lambda seq, cls="application": {"item": {"seq": seq, "class": cls}}
    g = lambda contiguous, held=(): {"contiguous": contiguous, "held": list(held)}
    out.append(trace("gap-in-order", "Items in seq order are processed as they arrive.", ["M§6.5"], T, ctx, [
        (it(1, "handshake"), [{"process": 1}], g(1)),
        (it(2), [{"process": 2}], g(2)),
    ]))
    out.append(trace("gap-application-across-gap-processed",
                     "An application item beyond a gap is processed; nothing is held.", ["M§6.5"], T, ctx, [
                         (it(1), [{"process": 1}], g(1)),
                         (it(3), [{"process": 3}], g(1)),
                         (it(2), [{"process": 2}], g(3)),
                     ]))
    out.append(trace("gap-handshake-held-until-filled",
                     "A handshake item beyond a gap is held, and so is everything after it, until the gap fills.", ["M§6.5"], T, ctx, [
                         (it(1), [{"process": 1}], g(1)),
                         (it(3, "handshake"), [{"hold": 3}], g(1, [3])),
                         (it(4), [{"hold": 4}], g(1, [3, 4])),
                         (it(2), [{"process": 2}, {"process": 3}, {"process": 4}], g(4)),
                     ]))
    out.append(trace("gap-timeout-rejoins",
                     "A gap not filled within 300 s of the first held item makes the device re-join by external commit.",
                     ["M§6.5", "M§6.8"], T, ctx, [
                         (it(1), [{"process": 1}], g(1)),
                         (it(3, "handshake"), [{"hold": 3}], g(1, [3])),
                         ({"advance": 299}, [], g(1, [3])),
                         ({"advance": 1}, [{"rejoin": {"held": [3]}}], g(3)),
                         (it(2), [{"duplicate": 2}], g(3)),
                     ]))
    out.append(trace("gap-duplicate-seq", "A seq already processed is reported as a duplicate and not processed again.",
                     ["M§6.5", "M§8.5"], T, ctx, [
                         (it(1), [{"process": 1}], g(1)),
                         (it(1), [{"duplicate": 1}], g(1)),
                     ]))
    return out


def resume_vectors():
    """What a device keeps across a restart (M§5.4 `ack_through`, M§8.5; spec-gap 44). Every item is
    processed and committed with the ack cursor and seq positions atomically, or not at all."""
    out = []
    T = "resume-trace"
    ctx = {"component": "resume", "cursor": None, "groups": {}, "joined": []}
    refs = ["M§5.4", "M§8.5"]

    def it(n, cls="application", seq=None, group=GROUP):
        d = {"cursor": c(n), "class": cls, "group": group}
        if seq is not None:
            d["seq"] = seq
        return d

    def items(*its, crash_at=None):
        e = {"items": list(its)}
        if crash_at is not None:
            e["crash_at"] = c(crash_at)
        return {"items": e}

    def st(cursor=None, groups=None, joined=()):
        return {"cursor": None if cursor is None else c(cursor),
                "groups": {g: {"contiguous": p[0], "seen": list(p[1]) if len(p) > 1 else []} for g, p in (groups or {}).items()},
                "joined": list(joined)}

    def sync(cursor):
        return [{"sync": {"since": None} if cursor is None else {"since": c(cursor), "ack_through": c(cursor)}}]

    def again(*groups):  # spec-gap 278: after a refused cursor
        return [{"register": sorted(groups)}] + sync(None)

    W = it(1, "welcome")
    out.append(trace("resume-rejoin-passes-every-seq-seen",
                     "After re-joining by external commit (M§6.8) the device treats every seq up to the highest it has seen as "
                     "passed (spec-gap 69): those items are gone or for epochs it cannot reach, and a later redelivery is a "
                     "duplicate.", refs + ["M§6.5", "M§6.8"], T, ctx, [
                         (items(W, it(2, seq=1), it(3, seq=4)),
                          [{"process": c(1)}, {"process": c(2)}, {"process": c(3)}], st(3, {GROUP: (1, [4])}, [GROUP])),
                         ({"rejoined": {"group": GROUP, "seq": 6}}, [], st(3, {GROUP: (6,)}, [GROUP])),
                         (items(it(4, seq=5), it(5, seq=7)), [{"duplicate": c(4)}, {"process": c(5)}],
                          st(5, {GROUP: (7,)}, [GROUP])),
                     ]))
    out.append(trace("resume-restart-syncs-from-committed-cursor",
                     "After a restart the device resumes from, and acknowledges through, the last item it committed.", refs, T, ctx, [
                         (items(W, it(2, seq=1), it(3, seq=2)), [{"process": c(1)}, {"process": c(2)}, {"process": c(3)}],
                          st(3, {GROUP: (2,)}, [GROUP])),
                         ({"restart": {}}, sync(3), st(3, {GROUP: (2,)}, [GROUP])),
                     ]))
    out.append(trace("resume-crash-rolls-back-uncommitted-item",
                     "An item processed but not committed when the device dies is rolled back with its MLS state, "
                     "so it is not acknowledged and is processed normally when redelivered.", refs, T, ctx, [
                         (items(W, it(2, seq=1), it(3, seq=2), crash_at=3), [{"process": c(1)}, {"process": c(2)}, {"crash": c(3)}],
                          st(2, {GROUP: (1,)}, [GROUP])),
                         ({"restart": {}}, sync(2), st(2, {GROUP: (1,)}, [GROUP])),
                         (items(it(3, seq=2)), [{"process": c(3)}], st(3, {GROUP: (2,)}, [GROUP])),
                     ]))
    out.append(trace("resume-crash-before-first-commit-no-ack",
                     "A device that commits nothing before dying re-syncs from null and acknowledges nothing.", refs, T, ctx, [
                         (items(W, crash_at=1), [{"crash": c(1)}], st()),
                         ({"restart": {}}, sync(None), st()),
                         (items(W), [{"process": c(1)}], st(1, joined=[GROUP])),
                     ]))
    out.append(trace("resume-cursor-invalid-redelivery-collapses-by-seq",
                     "After mailbox.cursor-invalid the device re-syncs from null; sequenced items it already processed "
                     "are recognised by seq without decrypting them (their MLS secrets are gone), and new ones are processed.",
                     refs + ["M§6.5"], T, ctx, [
                         (items(W, it(2, seq=1), it(3, seq=2)), [{"process": c(1)}, {"process": c(2)}, {"process": c(3)}],
                          st(3, {GROUP: (2,)}, [GROUP])),
                         ({"cursor_invalid": {}}, again(GROUP), st(None, {GROUP: (2,)}, [GROUP])),
                         (items(it(7, seq=1), it(8, seq=2), it(9, seq=3)),
                          [{"duplicate": c(7)}, {"duplicate": c(8)}, {"process": c(9)}], st(9, {GROUP: (3,)}, [GROUP])),
                     ]))
    out.append(trace("resume-duplicate-is-acknowledged",
                     "A duplicate still advances the ack cursor: it is already durably processed, and an unacknowledged "
                     "item would be retained and redelivered forever.", refs + ["M§4.4"], T,
                     {"component": "resume", "cursor": c(3), "groups": {GROUP: {"contiguous": 2, "seen": []}}, "joined": [GROUP]}, [
                         (items(it(4, seq=2)), [{"duplicate": c(4)}], st(4, {GROUP: (2,)}, [GROUP])),
                         ({"sync": {}}, sync(4), st(4, {GROUP: (2,)}, [GROUP])),
                     ]))
    out.append(trace("resume-welcome-for-joined-group-is-duplicate",
                     "A redelivered welcome for a group the device already joined is a duplicate; its KeyPackage is consumed.",
                     refs + ["M§6.6"], T, ctx, [
                         (items(W), [{"process": c(1)}], st(1, joined=[GROUP])),
                         ({"cursor_invalid": {}}, again(GROUP), st(None, joined=[GROUP])),
                         (items(W), [{"duplicate": c(1)}], st(1, joined=[GROUP])),
                     ]))
    out.append(trace("resume-seq-positions-per-group",
                     "Seq positions are per group: the same seq in another group is not a duplicate.", refs + ["M§6.5"], T, ctx, [
                         (items(it(1, "welcome"), it(2, "welcome", group=GROUP2), it(3, seq=1), it(4, seq=1, group=GROUP2)),
                          [{"process": c(1)}, {"process": c(2)}, {"process": c(3)}, {"process": c(4)}],
                          st(4, {GROUP: (1,), GROUP2: (1,)}, sorted([GROUP, GROUP2]))),
                         ({"cursor_invalid": {}}, again(GROUP, GROUP2), st(None, {GROUP: (1,), GROUP2: (1,)}, sorted([GROUP, GROUP2]))),
                         (items(it(5, seq=1), it(6, seq=2, group=GROUP2)), [{"duplicate": c(5)}, {"process": c(6)}],
                          st(6, {GROUP: (1,), GROUP2: (2,)}, sorted([GROUP, GROUP2]))),
                     ]))
    # --- spec-gap 83: where a device starts counting a group
    WS = {**it(1, "welcome"), "seq": 7}
    out.append(trace("resume-welcome-seq-is-the-starting-position",
                     "A welcome carries the seq of the commit that added the device (spec-gap 83): that is the device's position in "
                     "the group at once. Everything at or below it is pre-join history — a duplicate, never a gap — and what "
                     "follows is counted from there.", refs + ["M§6.5", "M§12.3"], T, ctx, [
                         (items(WS), [{"process": c(1)}], st(1, {GROUP: (7,)}, [GROUP])),
                         (items(it(2, seq=5), it(3, seq=8), it(4, seq=10)), [{"duplicate": c(2)}, {"process": c(3)}, {"process": c(4)}],
                          st(4, {GROUP: (8, [10])}, [GROUP])),
                         (items(it(5, seq=9)), [{"process": c(5)}], st(5, {GROUP: (10,)}, [GROUP])),
                     ]))
    out.append(trace("resume-late-item-after-the-join-is-processed",
                     "Why the position comes from the welcome and not from arrival order: after a hub handover wait (spec-gap 71) a "
                     "mailbox stores the old hub's late items behind newer ones. The first item a new member meets is then not its "
                     "first: the lower one that follows is real, and is processed.", refs + ["M§6.5", "M§7.4"], T, ctx, [
                         (items(WS, it(2, seq=9)), [{"process": c(1)}, {"process": c(2)}], st(2, {GROUP: (7, [9])}, [GROUP])),
                         (items(it(3, seq=8)), [{"process": c(3)}], st(3, {GROUP: (9,)}, [GROUP])),
                     ]))
    out.append(trace("resume-welcome-without-seq-starts-at-the-first-item",
                     "A welcome with no seq (a hub that does not send it yet; a group the device created) leaves the old rule: the "
                     "first sequenced item the device processes is its position (spec-gap 69), and a lower one later is history.",
                     refs + ["M§6.5"], T, ctx, [
                         (items(W, it(2, seq=4)), [{"process": c(1)}, {"process": c(2)}], st(2, {GROUP: (4,)}, [GROUP])),
                         (items(it(3, seq=2), it(4, seq=5)), [{"duplicate": c(3)}, {"process": c(4)}], st(4, {GROUP: (5,)}, [GROUP])),
                     ]))
    out.append(trace("resume-rejoin-is-a-join",
                     "Re-joining by external commit (M§6.8) is a join like any other: the group is joined, and a welcome for it "
                     "that turns up later is a duplicate (found by fuzz.py).", refs + ["M§6.8"], T, ctx, [
                         ({"rejoined": {"group": GROUP, "seq": 6}}, [], st(None, {GROUP: (6,)}, [GROUP])),
                         (items(W), [{"duplicate": c(1)}], st(1, {GROUP: (6,)}, [GROUP])),
                     ]))
    out.append(trace("resume-sibling-welcome-seq-sets-no-position",
                     "A sibling's welcome is not a join (M§12.3): its seq says nothing about this device.", refs + ["M§12.3"], T, ctx, [
                         (items({**WS, "sibling": True}), [{"sibling": c(1)}], st(1, {}, [])),
                     ]))
    out.append(trace("resume-seq-beyond-gap-remembered",
                     "An application item processed beyond a seq gap is remembered durably, so its redelivery is a duplicate "
                     "while the missing seq is still processed.", refs + ["M§6.5"], T, ctx, [
                         (items(W, it(2, seq=1), it(3, seq=3)), [{"process": c(1)}, {"process": c(2)}, {"process": c(3)}],
                          st(3, {GROUP: (1, [3])}, [GROUP])),
                         ({"restart": {}}, sync(3), st(3, {GROUP: (1, [3])}, [GROUP])),
                         ({"cursor_invalid": {}}, again(GROUP), st(None, {GROUP: (1, [3])}, [GROUP])),
                         (items(it(4, seq=1), it(5, seq=2), it(6, seq=3)), [{"duplicate": c(4)}, {"process": c(5)}, {"duplicate": c(6)}],
                          st(6, {GROUP: (3,)}, [GROUP])),
                     ]))
    out.append(trace("resume-own-item-by-accepted-seq",
                     "A device's own item comes back through its identity's mailbox (M§6.5 rule 5) and cannot be decrypted by it; "
                     "the seq from its accepted marks the copy as processed, including past a gap.", refs + ["M§6.5", "M§5.3"], T,
                     {"component": "resume", "cursor": c(1), "groups": {GROUP: {"contiguous": 1, "seen": []}}, "joined": [GROUP]}, [
                         ({"sent": {"group": GROUP, "seq": 3}}, [], st(1, {GROUP: (1, [3])}, [GROUP])),
                         ({"sent": {"group": GROUP, "seq": 2}}, [], st(1, {GROUP: (3,)}, [GROUP])),
                         (items(it(2, seq=2), it(3, seq=3), it(4, seq=4)), [{"duplicate": c(2)}, {"duplicate": c(3)}, {"process": c(4)}],
                          st(4, {GROUP: (4,)}, [GROUP])),
                     ]))
    sib = {**it(1, "welcome"), "sibling": True}
    out.append(trace("resume-sibling-welcome-is-not-a-join",
                     "A new device syncing from null meets its sibling's welcome for a group: acknowledged, not a join, so the "
                     "device's own welcome for that group is still processed.", refs + ["M§12.3", "M§6.7"], T, ctx, [
                         (items(sib), [{"sibling": c(1)}], st(1)),
                         (items(it(2, "welcome")), [{"process": c(2)}], st(2, joined=[GROUP])),
                         (items({**it(3, "welcome"), "sibling": True}), [{"duplicate": c(3)}], st(3, joined=[GROUP])),
                     ]))
    out.append(trace("resume-group-info-not-deduplicated",
                     "Unsequenced group-info is state, not conversation: a redelivered one is processed again (it replaces the "
                     "latest GroupInfo idempotently).", refs + ["M§5.2", "M§6.8"], T, ctx, [
                         (items(it(1, "group-info")), [{"process": c(1)}], st(1)),
                         ({"cursor_invalid": {}}, sync(None), st()),
                         (items(it(1, "group-info")), [{"process": c(1)}], st(1)),
                     ]))
    # spec-gap 127: a device whose identity a commit removed is no longer in the group; a later welcome re-adding it is a join
    out.append(trace("resume-removed-then-welcome-is-a-join",
                     "A commit removed this device's identity (M§7.3); when a member adds it back, the new welcome is a join "
                     "from its seq, not a duplicate of the first one (spec-gap 127).", refs + ["M§7.3", "M§6.6"], T, ctx, [
                         (items(W, it(2, seq=1)), [{"process": c(1)}, {"process": c(2)}], st(2, {GROUP: (1,)}, [GROUP])),
                         ({"removed": {"group": GROUP}}, [], st(2, {GROUP: (1,)}, [])),
                         (items(it(3, "welcome", seq=14)), [{"process": c(3)}], st(3, {GROUP: (14,)}, [GROUP])),
                         (items(it(4, seq=15)), [{"process": c(4)}], st(4, {GROUP: (15,)}, [GROUP])),
                     ]))
    out.append(trace("resume-removed-keeps-seq-positions",
                     "Removal ends the join, not the seq positions: items already processed stay duplicates when redelivered "
                     "(spec-gap 127).", refs + ["M§7.3"], T, ctx, [
                         (items(W, it(2, seq=1), it(3, seq=2)), [{"process": c(1)}, {"process": c(2)}, {"process": c(3)}],
                          st(3, {GROUP: (2,)}, [GROUP])),
                         ({"removed": {"group": GROUP}}, [], st(3, {GROUP: (2,)}, [])),
                         ({"cursor_invalid": {}}, sync(None), st(None, {GROUP: (2,)}, [])),
                         (items(it(5, seq=1), it(6, seq=2)), [{"duplicate": c(5)}, {"duplicate": c(6)}], st(6, {GROUP: (2,)}, [])),
                     ]))
    out.append(trace("resume-removed-survives-restart",
                     "The removal is durable state: after a restart a welcome for the group is still a join (spec-gap 127).",
                     refs + ["M§7.3"], T, ctx, [
                         (items(W), [{"process": c(1)}], st(1, joined=[GROUP])),
                         ({"removed": {"group": GROUP}}, [], st(1)),
                         ({"restart": {}}, sync(1), st(1)),
                         (items(it(2, "welcome", seq=9)), [{"process": c(2)}], st(2, {GROUP: (9,)}, [GROUP])),
                     ]))
    # --- spec-gap 278: a mailbox that does not know the cursor has none of the device's groups registered
    out.append(trace("resume-cursor-invalid-registers-the-groups",
                     "A mailbox that does not know a cursor it issued may hold nothing of the identity (its enrolment ended and began "
                     "afresh): before it syncs from null the device registers every group it is in, one it re-joined included and "
                     "one it was removed from not (spec-gap 278).", refs + ["M§4.1", "M§5.7", "M§6.6"], T, ctx, [
                         (items(W), [{"process": c(1)}], st(1, joined=[GROUP])),
                         ({"rejoined": {"group": GROUP2, "seq": 6}}, [], st(1, {GROUP2: (6,)}, sorted([GROUP, GROUP2]))),
                         ({"cursor_invalid": {}}, again(GROUP, GROUP2), st(None, {GROUP2: (6,)}, sorted([GROUP, GROUP2]))),
                         ({"removed": {"group": GROUP}}, [], st(None, {GROUP2: (6,)}, [GROUP2])),
                         ({"cursor_invalid": {}}, again(GROUP2), st(None, {GROUP2: (6,)}, [GROUP2])),
                     ]))
    out.append(trace("resume-other-syncs-register-nothing",
                     "Only a refused cursor says that the mailbox may have forgotten the identity: a plain sync, one after a restart and "
                     "one from null before anything was received register nothing (spec-gap 278).", refs + ["M§4.1", "M§5.7"], T,
                     {**ctx, "joined": [GROUP]}, [
                         ({"sync": {}}, sync(None), st(None, joined=[GROUP])),
                         ({"restart": {}}, sync(None), st(None, joined=[GROUP])),
                         (items(it(2, seq=1)), [{"process": c(2)}], st(2, {GROUP: (1,)}, [GROUP])),
                         ({"sync": {}}, sync(2), st(2, {GROUP: (1,)}, [GROUP])),
                         ({"restart": {}}, sync(2), st(2, {GROUP: (1,)}, [GROUP])),
                     ]))
    # --- spec-gap 180: an envelope over the cap from the device's own mailbox
    L = {**ctx, "limit": 200}

    def lsync(cursor, limit):
        s_ = {"since": None} if cursor is None else {"since": c(cursor), "ack_through": c(cursor)}
        return [{"sync": {**s_, "limit": limit}}]

    out.append(trace("resume-too-large-halves-the-limit",
                     "A mailbox answered the sync with an envelope over the cap (spec-gap 180). The same sync would get the "
                     "same envelope, so the device syncs from the same cursor with half the limit, again on each refusal; "
                     "the reduced limit stays for later syncs, and a restart returns to the device's own.",
                     refs + ["§13.2"], T, L, [
                         (items(W, it(2, seq=1)), [{"process": c(1)}, {"process": c(2)}], st(2, {GROUP: (1,)}, [GROUP])),
                         ({"too_large": {}}, lsync(2, 100), st(2, {GROUP: (1,)}, [GROUP])),
                         ({"too_large": {}}, lsync(2, 50), st(2, {GROUP: (1,)}, [GROUP])),
                         (items(it(3, seq=2)), [{"process": c(3)}], st(3, {GROUP: (2,)}, [GROUP])),
                         ({"sync": {}}, lsync(3, 50), st(3, {GROUP: (2,)}, [GROUP])),
                         ({"restart": {}}, lsync(3, 200), st(3, {GROUP: (2,)}, [GROUP])),
                     ]))
    out.append(trace("resume-too-large-from-null",
                     "Before anything is committed the retry is from null, with no acknowledgement, at half the limit (spec-gap 180).",
                     refs + ["§13.2"], T, {**ctx, "limit": 7}, [
                         ({"too_large": {}}, lsync(None, 3), st()),
                         ({"too_large": {}}, lsync(None, 1), st()),
                     ]))
    out.append(trace("resume-too-large-at-one-backs-off",
                     "At a limit of 1 the mailbox is at fault, since MAX_MLS_BYTES makes any one item fit: the device does not "
                     "go below 1, and sends the same sync again only after the §13.2 reconnection backoff (spec-gap 180).",
                     refs + ["§13.2", "M§5.1"], T, {**ctx, "cursor": c(4), "limit": 2}, [
                         ({"too_large": {}}, lsync(4, 1), st(4)),
                         ({"too_large": {}}, [{"backoff": {}}] + lsync(4, 1), st(4)),
                         ({"cursor_invalid": {}}, lsync(None, 1), st()),
                     ]))
    out.append(trace("resume-removed-other-group-unaffected",
                     "Removal from one group leaves every other group joined.", refs + ["M§7.3"], T, ctx, [
                         (items(W, it(2, "welcome", group=GROUP2)), [{"process": c(1)}, {"process": c(2)}],
                          st(2, {}, sorted([GROUP, GROUP2]))),
                         ({"removed": {"group": GROUP}}, [], st(2, {}, [GROUP2])),
                         (items(it(3, "welcome", group=GROUP2)), [{"duplicate": c(3)}], st(3, {}, [GROUP2])),
                     ]))
    return out


# ---------------------------------------------------------------- tranche 3: the MLS layer (M§6.2, M§6.3, M§8.4, M§11.1, M§12.2)

EXT_DELEG, EXT_CONV = 0xF0D1, 0xF0D2


def compact(env: dict) -> str:
    return f"{env['protected']}.{env['payload']}.{env['signature']}"



def items_pages_vectors():
    """M§5.4: every `items` envelope fits the `ws/2.0` cap as encoded and signed (§13.2, spec-gap 180). Each vector holds
    items whose `mls` is `mls_bytes` long; the mailbox pages them however it likes, and what is expected is what every
    conforming paging shares: all cursors in order, every page within the cap and the limit, `next` chained."""
    out = []
    ctx = {"component": "mailbox-pages", "mailbox_key": "relay", "device": F.did("bob-phone"), "now": NOW}
    refs = ["M§5.4", "§13.2"]

    def items(*sizes):
        return [{"cursor": c(i + 1), "stored_at": NOW, "class": "application", "source": HUB_A, "group": GROUP,
                 "seq": i + 1, "mls_bytes": n} for i, n in enumerate(sizes)]

    def ok(n):
        return {"cursors": [c(i + 1) for i in range(n)], "fit": True, "within_limit": True, "next_chain": True}

    M = 131072  # MAX_MLS_BYTES, M§5.1 (2.0, spec-gap 200)
    out.append(mv("items-pages-fit-the-cap",
                  "Five items at MAX_MLS_BYTES under a limit of 200: one envelope would be about 875 KB, so the mailbox sends "
                  "several, each within the cap, and the device reaches every item by following next (spec-gap 180). Paging "
                  "by count alone sends one envelope the device must refuse.",
                  refs + ["M§5.1"], {"check": "items-pages", "limit": 200, "items": items(*[M] * 5)}, ok(5), ctx=ctx))
    out.append(mv("items-pages-many-small-items",
                  "Fifty-four items of 4,000 bytes each: under the count limit, over the cap as "
                  "one envelope (spec-gap 180).",
                  refs, {"check": "items-pages", "limit": 200, "items": items(*[4000] * 54)}, ok(54), ctx=ctx))
    out.append(mv("items-pages-mixed-sizes",
                  "Small items between large ones: every page fits and none is empty, wherever the mailbox splits (spec-gap 180).",
                  refs, {"check": "items-pages", "limit": 200, "items": items(100, M, 100, M, M, 100, 100, M)}, ok(8), ctx=ctx))
    out.append(mv("items-pages-limit-still-bounds",
                  "Items that fit easily are still paged by the device's limit.",
                  refs, {"check": "items-pages", "limit": 2, "items": items(100, 100, 100, 100, 100)}, ok(5), ctx=ctx))
    out.append(mv("items-pages-one-item-at-max",
                  "A single item at MAX_MLS_BYTES fits one envelope: next is null at once.",
                  refs + ["M§5.1"], {"check": "items-pages", "limit": 200, "items": items(M)}, ok(1), ctx=ctx))
    return out


def mls_layer_vectors():
    import struct
    import hashlib
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from .common import default_context
    out = []

    # --- Extension wire encoding (RFC 9420 §2.1.2 lengths), expected bytes built with struct, not the reference encoder
    def enc(vid, desc, ext_type, data: bytes, header: bytes):
        out.append(mv(f"mls-extension-encode-{vid}", desc, ["M§6.2", "M§6.3", "M§17"],
                      {"check": "mls-extension-encode", "extension_type": ext_type, "data_hex": data.hex()},
                      {"hex": (struct.pack(">H", ext_type) + header + data).hex()}))

    enc("1-byte-length", "63 bytes of data take a one-byte length.", EXT_DELEG, b"d" * 63, bytes([63]))
    enc("2-byte-length", "64 bytes of data need the two-byte length form (0b01 prefix).", EXT_DELEG, b"d" * 64, struct.pack(">H", 0x4000 | 64))
    enc("4-byte-length", "16,384 bytes of data need the four-byte form (0b10 prefix).", EXT_CONV, b"c" * 16384,
        struct.pack(">I", 0x80000000 | 16384))
    deleg_msg = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH,
                                  capabilities=("dsip.signaling", "dsip.messaging"))
    enc("dsip-delegation-compact", "A real dsip_delegation: the compact delegation envelope as ASCII bytes.", EXT_DELEG,
        compact(deleg_msg).encode(), struct.pack(">H", 0x4000 | len(compact(deleg_msg))))

    def dec(vid, desc, raw: bytes, expect):
        out.append(mv(f"mls-extension-decode-{vid}", desc, ["M§6.2", "M§17"], {"check": "mls-extension-decode", "hex": raw.hex()}, expect))

    dec("valid", "A well-formed extension decodes to its type and data.", struct.pack(">HB", EXT_DELEG, 3) + b"abc",
        accept(extension_type=EXT_DELEG, data_hex=b"abc".hex()))
    dec("non-minimal-length", "A length of 3 in the two-byte form is non-minimal and rejected.",
        struct.pack(">HH", EXT_DELEG, 0x4003) + b"abc", reject("mls-length-non-minimal"))
    dec("eight-byte-length", "The 0b11 (8-byte) length form exceeds MLS's 30-bit bound.",
        struct.pack(">HQ", EXT_DELEG, 0xC000000000000003) + b"abc", reject("mls-length-invalid"))
    dec("truncated-header", "Two bytes of a two-byte length form is truncated.", struct.pack(">HB", EXT_DELEG, 0x40), reject("mls-truncated"))
    dec("truncated-data", "Declared length longer than the data.", struct.pack(">HB", EXT_DELEG, 5) + b"abc", reject("mls-truncated"))
    dec("trailing-bytes", "Bytes after the declared data are rejected.", struct.pack(">HB", EXT_DELEG, 3) + b"abcd", reject("mls-trailing-bytes"))

    # --- the DSIP authentication service (M§6.2)
    msg_caps = ("dsip.signaling", "dsip.messaging")
    ctx = default_context()

    def cred(vid, desc, device_did, sig_pub_hex, delegation, expect, credential_type=1, identity_hex=None, extra_ext=None, ctx=ctx):
        exts = [] if delegation is None else [{"extension_type": EXT_DELEG, "data_hex": delegation}]
        exts += extra_ext or []
        inp = {"check": "mls-credential",
               "credential": {"credential_type": credential_type, "identity_hex": identity_hex or device_did.encode().hex()},
               "signature_key_hex": sig_pub_hex, "extensions": exts}
        out.append(mv(f"mls-credential-{vid}", desc, ["M§6.2", "§7.4"], inp, expect, ctx=ctx))

    pub = lambda n: F.KEYS[n].mls_public.hex()   # the leaf signature key: the device's ML-DSA-44 MLS key
    hx = lambda env: compact(env).encode().hex()
    good = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH, capabilities=msg_caps)
    carried = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH, capabilities=msg_caps,
                                header_extra={"dsip_keys": F.key_records("alice")})
    cred("valid-did-dsip-subject", "Basic credential naming alice-phone, and a dsip.messaging delegation from alice whose `mls_key` is the leaf's ML-DSA-44 signature key.",
         APH, pub("alice-phone"), hx(good), accept(identity=F.did("alice"), device=APH))
    web = F.make_delegation(F.KEYS["bob"], F.BOB_WEB, BPH, capabilities=msg_caps, signer_kid=F.web_kid(F.BOB_WEB))
    cred("valid-did-web-subject", "A did:web identity's delegation, verified through its DID document.", BPH, pub("bob-phone"), hx(web),
         accept(identity=F.BOB_WEB, device=BPH))
    sig_only = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH)
    cred("signaling-only-delegation", "A delegation for calls only (no dsip.messaging) does not admit an MLS leaf.",
         APH, pub("alice-phone"), hx(sig_only), reject("delegation-capability"))
    expired = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH, capabilities=msg_caps, issued_at=NOW - 86400 * 10, expires_at=NOW - 1)
    cred("expired-delegation", "An expired delegation makes the leaf unauthenticated.", APH, pub("alice-phone"), hx(expired),
         reject("delegation-expired"))
    from .. import envelope as E

    # --- a renewed delegation at the device it is for (M§12.3, spec-gap 256)
    DAY = 86_400
    ALICE_ID = F.did("alice")

    def ren(at, life=30 * DAY, caps=msg_caps, signer="alice", subject=None, device=APH, **kw):
        return F.make_delegation(F.KEYS[signer], subject or ALICE_ID, device, issued_at=at, expires_at=at + life, capabilities=caps, **kw)

    held = ren(NOW - 16 * DAY)

    def rn(vid, desc, offered, expect, held=held, identity=ALICE_ID, device=APH, ctx=ctx):
        out.append(mv(f"delegation-renewal-{vid}", desc + " (spec-gap 256)", ["M§12.3", "§7.4"],
                      {"check": "delegation-renewal", "identity": identity, "device": device, "held": held, "offered": offered}, expect, ctx=ctx))

    def taken(at, life=30 * DAY):
        return accept(issued_at=at, expires_at=at + life)

    revoked_at = lambda at: default_context(revocations=[E.sign(
        {"dsip": F.VERSION, "type": "delegation-revocation", "id": uid("renewal-rev", at), "from": ALICE_ID, "subject": ALICE_ID,
         "device": APH, "revoked_at": at, "reason": "lost", "issued_at": at, "expires_at": at + 300}, F.KEYS["alice"], F.kid("alice"))])
    rn("taken", "A sibling that holds the identity's key renewed this device's delegation: it is the one it presents now.",
       ren(NOW - 60), taken(NOW - 60))
    rn("taken-after-the-held-one-ran-out", "The one held ended meanwhile: what counts is the new one.", ren(NOW - 60), taken(NOW - 60),
       held=ren(NOW - 31 * DAY))
    rn("taken-although-it-ends-sooner", "The later `issued_at` decides, not the later end: the identity may shorten.",
       ren(NOW - 60, DAY), taken(NOW - 60, DAY))
    rn("taken-with-a-further-capability", "The identity may give the device more.", ren(NOW - 60, caps=msg_caps + ("dsip.record",)),
       taken(NOW - 60))
    rn("taken-capabilities-in-another-order", "Capabilities are a set.", ren(NOW - 60, caps=msg_caps[::-1]), taken(NOW - 60))
    rn("taken-did-web", "A did:web identity's, verified through its DID document.",
       ren(NOW - 60, signer="bob", subject=F.BOB_WEB, device=BPH, signer_kid=F.web_kid(F.BOB_WEB)), taken(NOW - 60),
       held=ren(NOW - 16 * DAY, signer="bob", subject=F.BOB_WEB, device=BPH, signer_kid=F.web_kid(F.BOB_WEB)), identity=F.BOB_WEB, device=BPH)
    rn("another-device", "The renewal of a sibling: that device's to take.", ren(NOW - 60, device=ALA), reject("delegation-invalid"))
    rn("another-identity", "The same device under another identity: not this identity's renewal.",
       ren(NOW - 60, signer="bob", subject=F.did("bob")), reject("delegation-invalid"))
    rn("signed-by-a-device", "A sibling without the identity's key cannot renew anything.",
       ren(NOW - 60, signer="alice-laptop"), reject("delegation-invalid"))
    rn("over-30-days", "One that lasts longer than D-Delegation is no delegation.", ren(NOW - 60, 30 * DAY + 1), reject("delegation-invalid"))
    rn("without-messaging", "A messaging device's delegation carries dsip.messaging.", ren(NOW - 60, caps=("dsip.signaling",)),
       reject("delegation-capability"))
    rn("ran-out", "It came too late: it has ended itself.", ren(NOW - 15 * DAY, 15 * DAY), reject("delegation-expired"))
    rn("not-yet", "Its `issued_at` is ahead of this device's clock and nothing else is wrong: kept, and taken then.", ren(NOW + 60),
       reject("renewal-not-yet"))
    rn("not-yet-at-its-second", "At that second it is taken.", ren(NOW), taken(NOW))
    rn("not-yet-other-mls-key", "Early, and never to be taken: what else is wrong is said, and it is not kept.",
       ren(NOW + 60, mls=F.mls_key(ALA)), reject("renewal-key-mismatch"))
    rn("not-yet-revoked", "Early, and signed before the device was revoked.", ren(NOW + 60), reject("delegation-revoked"), ctx=revoked_at(NOW + 90))
    rn("not-yet-over-30-days", "Early, and no delegation at all.", ren(NOW + 60, 30 * DAY + 1), reject("delegation-invalid"))
    rn("revoked", "The device was revoked after the renewal was signed.", ren(NOW - 60), reject("delegation-revoked"), ctx=revoked_at(NOW - 30))
    rn("revoked-before-it", "One signed after the revocation is a new enrolment.", ren(NOW - 60), taken(NOW - 60), ctx=revoked_at(NOW - 120))
    rn("other-mls-key", "It names an MLS key that is not this device's.", ren(NOW - 60, mls=F.mls_key(ALA)), reject("renewal-key-mismatch"))
    rn("capability-dropped", "It lacks one the device has: a renewal takes nothing away.", ren(NOW - 60), reject("renewal-capability"),
       held=ren(NOW - 16 * DAY, caps=msg_caps + ("dsip.record",)))
    rn("same", "The one held already.", held, reject("renewal-not-newer"))
    rn("same-time-ends-later", "Issued in the same second: the one held stays.", ren(NOW - 16 * DAY, 30 * DAY),
       reject("renewal-not-newer"), held=ren(NOW - 16 * DAY, 20 * DAY))
    rn("older", "An older one, delivered late.", ren(NOW - 20 * DAY), reject("renewal-not-newer"))
    rn("order-key-before-capability", "The key is judged before the capabilities.", ren(NOW - 60, mls=F.mls_key(ALA)),
       reject("renewal-key-mismatch"), held=ren(NOW - 16 * DAY, caps=msg_caps + ("dsip.record",)))
    rn("order-capability-before-time", "And those before the time.", ren(NOW - 20 * DAY), reject("renewal-capability"),
       held=ren(NOW - 16 * DAY, caps=msg_caps + ("dsip.record",)))

    # --- whether a device that holds the identity's key sends one
    def rs(vid, desc, send, at, end, sent=None, delegation="valid"):
        inp = {"check": "delegation-renewal-send", "leaf": {"delegation": delegation, "issued_at": at, "expires_at": end}}
        if sent is not None:
            inp["sent"] = [{"issued_at": a, "expires_at": b, **({"refused": True} if no else {})} for a, b, *no in sent]
        out.append(mv(f"delegation-renewal-send-{vid}", desc + " (spec-gap 256)", ["M§12.3"], inp, accept(send=send), ctx={"now": NOW}))
    A, Z = NOW - 16 * DAY, NOW + 14 * DAY
    rs("past-half", "Past half its lifetime, and none sent.", True, A, Z)
    rs("at-half", "At half to the second.", True, NOW - 15 * DAY, NOW + 15 * DAY)
    rs("before-half", "A second before.", False, NOW - 15 * DAY + 1, NOW + 15 * DAY + 1)
    rs("odd-lifetime", "Half of an odd number of seconds is rounded down.", True, NOW - 50, NOW + 51)
    rs("odd-lifetime-before", "A second before that.", False, NOW - 49, NOW + 52)
    rs("lapsed", "Its delegation has run out: the device is enrolled again.", False, NOW - 30 * DAY, NOW, delegation="lapsed")
    rs("revoked", "A revoked device's leaf is lapsed, whatever time is left.", False, A, Z, delegation="lapsed")
    rs("invalid", "One the identity never signed.", False, A, Z, delegation="invalid")
    rs("one-waiting", "One was sent and the leaf does not carry it yet.", False, A, Z, [(NOW - DAY, NOW + 29 * DAY)])
    rs("one-waiting-until-the-last-second", "It is live for another second.", False, A, Z, [(NOW - DAY, NOW + 1)])
    rs("the-one-waiting-ran-out", "The one sent has ended and was never taken: another may be sent.", True, A, Z, [(NOW - DAY, NOW)])
    rs("the-last-one-is-carried", "The leaf carries the renewal sent last time, and it is due again.", True, A, Z, [(A, Z)])
    rs("enrolled-again-since", "The device was enrolled again after the one sent: that one waits for nobody.", True, A, Z, [(A - DAY, Z - DAY)])
    rs("the-one-waiting-is-refused", "A sibling sent one the device does not take (another key, a capability missing): nothing "
       "is on its way.", True, A, Z, [(NOW - DAY, NOW + 29 * DAY, True)])
    rs("one-refused-one-waiting", "A good one sent after it is.", False, A, Z, [(NOW - DAY, NOW + 29 * DAY, True), (NOW - 60, NOW + 29 * DAY)])
    rs("one-early-waiting", "Its `issued_at` is ahead of this device's clock too: the device keeps it, so it waits.", False, A, Z,
       [(NOW + 60, NOW + 30 * DAY)])
    rs("one-early-past-the-end", "Dated a year ahead by a faulty sender: the device keeps it, and its delegation runs "
       "out long before.", True, A, Z, [(NOW + 365 * DAY, NOW + 395 * DAY)])
    rs("one-early-at-the-end", "Its time comes in the second the leaf's delegation ends: too late.", True, A, Z, [(Z, Z + 30 * DAY)])
    rs("one-early-before-the-end", "A second sooner it can still be taken, so it waits.", False, A, Z, [(Z - 1, Z + 30 * DAY - 1)])
    def rj(vid, desc, send, joined, *sent, at=A, end=Z):
        inp = {"check": "delegation-renewal-send",
               "leaf": {"delegation": "valid", "issued_at": at, "expires_at": end, **({} if joined is None else {"joined": joined})},
               "sent": [{"issued_at": a, "expires_at": b, **({} if e is None else {"epoch": e})} for a, b, e in sent]}
        out.append(mv(f"delegation-renewal-send-{vid}", desc + " (spec-gap 256)", ["M§12.3"], inp, accept(send=send), ctx={"now": NOW}))
    day_old = (NOW - DAY, NOW + 29 * DAY)
    rj("sent-before-it-joined", "The device joined the group again after the one sent, and cannot read the epoch it was "
       "sent in: nothing is on its way.", True, 8, (*day_old, 7))
    rj("sent-in-the-epoch-it-joined", "Sent in the first epoch the device can read.", False, 8, (*day_old, 8))
    rj("sent-after-it-joined", "Sent in a later one.", False, 8, (*day_old, 11))
    rj("sent-before-and-after-it-joined", "The second is one it can read.", False, 8, (*day_old, 7), (NOW - 60, NOW + 29 * DAY, 9))
    rj("early-sent-before-it-joined", "One ahead of the clock is kept only by a device that could read it.", True, 8,
       (NOW + 60, NOW + 30 * DAY, 7))
    rj("before-half-sent-before-it-joined", "None is due yet, whatever the device can read.", False, 8, (*day_old, 7),
       at=NOW - 15 * DAY + 1, end=NOW + 15 * DAY + 1)
    rj("joined-unknown", "Nobody is known to have joined since: it waits.", False, None, (*day_old, 7))
    rj("first-epoch", "Epoch 0 is an epoch like another.", True, 1, (*day_old, 0))
    rs("two-sent-one-waiting", "Any one that waits is enough.", False, A, Z, [(A, Z), (NOW - DAY, NOW + 29 * DAY)])

    rev = lambda **kw: E.sign({"dsip": F.VERSION, "type": "delegation-revocation", "id": uid("leaf-rev", NOW - 60),
                               "from": F.did("alice"), "subject": F.did("alice"), "device": APH, "revoked_at": NOW - 60,
                               "reason": "lost", "issued_at": NOW - 60, "expires_at": NOW + 240},
                              F.KEYS["alice"], F.kid("alice"), **kw)
    cred("delegation-revoked", "A revocation the verifier holds covers the leaf's delegation: revocation is the last of "
         "§7.4's checks on a leaf as on an envelope.", APH, pub("alice-phone"), hx(good), reject("delegation-revoked"),
         ctx=default_context(revocations=[rev()]))
    other = F.make_delegation(F.KEYS["alice"], F.did("alice"), ALA, capabilities=msg_caps)
    cred("delegation-for-other-device", "The delegation names alice-laptop but the credential names alice-phone.",
         APH, pub("alice-phone"), hx(other), reject("delegation-invalid"))
    forged = F.make_delegation(F.KEYS["mallory"], F.did("alice"), APH, capabilities=msg_caps, signer_kid=F.KEYS["mallory"].kid)
    cred("delegation-not-signed-by-subject", "mallory signs a delegation claiming alice as subject.", APH, pub("alice-phone"), hx(forged),
         reject("delegation-invalid"))
    cred("signature-key-mismatch", "The leaf signature key is another device's MLS key, not the one the delegation names.", APH, pub("alice-laptop"), hx(good),
         reject("credential-key-mismatch"))
    cred("signature-key-is-the-dsip-key", "The leaf signature key is not the device's DSIP signing key: no MLS suite signs "
         "with the composite, and its ML-DSA-65 half is not used on its own.", APH, F.KEYS["alice-phone"].public[:1952].hex(), hx(good),
         reject("credential-key-mismatch"))
    no_key = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH, capabilities=msg_caps, mls=None)
    cred("delegation-without-mls-key", "A dsip.messaging delegation that names no `mls_key` is not a delegation (§7.4).",
         APH, pub("alice-phone"), hx(no_key), reject("delegation-invalid"))
    too_long = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH, capabilities=msg_caps,
                                 issued_at=F.NOW - 86400, expires_at=F.NOW - 86400 + 2_592_001)
    cred("delegation-lasts-too-long", "A leaf whose delegation lasts more than 2,592,000 s carries no delegation "
         "(§7.4, spec-gap 231).", APH, pub("alice-phone"), hx(too_long), reject("delegation-invalid"))
    stray = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH, mls=F.mls_key(APH))
    cred("mls-key-without-messaging", "A delegation without dsip.messaging MUST NOT carry `mls_key`: refused as invalid, "
         "before its missing capability is looked at.", APH, pub("alice-phone"), hx(stray), reject("delegation-invalid"))
    short = F.make_delegation(F.KEYS["alice"], F.did("alice"), APH, capabilities=msg_caps, mls=b64url_encode(bytes(32)))
    cred("mls-key-not-ml-dsa-44", "`mls_key` that is not the base64url of 1,312 bytes (here 32, an Ed25519 key's length).",
         APH, bytes(32).hex(), hx(short), reject("delegation-invalid"))
    cred("delegation-carries-subject-record", "The verifier holds no key record of alice; the delegation's own protected "
         "header carries it in `dsip_keys` (M§6.2).", APH, pub("alice-phone"), hx(carried),
         accept(identity=F.did("alice"), device=APH), ctx=default_context(key_records=[]))
    cred("delegation-subject-record-missing", "The same delegation without the record, to that verifier: its signature "
         "cannot be checked.", APH, pub("alice-phone"), hx(good), reject("delegation-invalid"),
         ctx=default_context(key_records=[]))
    cred("delegation-missing", "A leaf without dsip_delegation cannot be authenticated.", APH, pub("alice-phone"), None,
         reject("delegation-missing"))
    cred("delegation-not-compact", "dsip_delegation data must be the compact envelope, not JSON.", APH, pub("alice-phone"),
         json.dumps(good).encode().hex(), reject("delegation-invalid"))
    cred("x509-credential", "Only the basic credential type is used in 2.0.", APH, pub("alice-phone"), hx(good), reject("credential-type"),
         credential_type=2)
    cred("identity-not-utf8", "The credential identity must be UTF-8.", APH, pub("alice-phone"), hx(good), reject("credential-identity"),
         identity_hex="ff" + APH.encode().hex())
    cred("identity-not-a-did", "The credential identity must be a device DID.", APH, pub("alice-phone"), hx(good),
         reject("credential-identity"), identity_hex=b"Alice's phone".hex())
    cred("duplicate-delegation-extension", "Two dsip_delegation extensions on one leaf are refused.", APH, pub("alice-phone"), hx(good),
         reject("delegation-invalid"), extra_ext=[{"extension_type": EXT_DELEG, "data_hex": hx(good)}])

    # --- dsip_conversation bytes (M§6.3)
    def conv(vid, desc, data: bytes, expect):
        out.append(mv(f"mls-conversation-bytes-{vid}", desc, ["M§6.3", "§10.3"], {"check": "mls-conversation-bytes", "data_hex": data.hex()},
                      expect))

    ext = {"conversation": CONV, "kind": "direct", "hub": {"did": HUB_A, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": None}
    conv("valid", "UTF-8 JSON extension data naming the conversation and hub.", json.dumps(ext, separators=(",", ":")).encode(),
         accept(effective={"kind": "direct"}))
    conv("not-utf8", "Extension data that is not UTF-8.", b"\xff\xfe{}", reject("payload-not-utf8"))
    conv("not-json", "Extension data that is not a JSON object.", b"[1,2]", reject("payload-not-json"))
    conv("lone-surrogate", "Extension data whose string holds a lone surrogate escape is not §10.3 JSON (spec-gap 188).",
         json.dumps(ext, separators=(",", ":")).encode()[:-1] + b',"x_note":"\\ud83d"}', reject("payload-not-json"))
    conv("float", "A float anywhere violates §10.3.", json.dumps({**ext, "version": 1.5}).encode(), reject("payload-float"))
    conv("integer-out-of-range", "An integer above 2^53−1 violates §10.3 like a float (spec-gap 247).",
         json.dumps({**ext, "version": 2 ** 53}).encode(), reject("payload-float"))
    conv("negative-zero", "-0 likewise.", json.dumps({**ext, "version": 0}).replace('"version": 0', '"version": -0').encode(),
         reject("payload-float"))
    conv("nan", "NaN is no number of JSON: the data is not JSON, and not a float.",
         json.dumps({**ext, "version": 0}).replace('"version": 0', '"version": NaN').encode(), reject("payload-not-json"))
    conv("repeated-member", "Extension data that names `hub` twice is not §10.3 JSON (spec-gap 255).",
         json.dumps(ext, separators=(",", ":")).encode()[:-1] + b',"hub":{"did":"' + MBX_B.encode() + b'","uri":"wss://mbx.bob.example/dsip"}}',
         reject("payload-not-json"))
    conv("missing-hub", "The hub is required.", json.dumps({"conversation": CONV, "kind": "group"}).encode(), reject("schema-invalid"))

    # --- AES-GCM formats: stored = nonce(12) ‖ ciphertext ‖ tag(16). Expected values come from pyca/cryptography;
    #     dsip-messaging computes them independently with RustCrypto aes-gcm.
    key = bytes(range(32))
    nonce = bytes(range(100, 112))
    group = uid("group-1").encode()

    def sealed_of(pt: bytes, aad: bytes) -> bytes:
        return nonce + AESGCM(key).encrypt(nonce, pt, aad or None)

    blob_pt = b"OggS" + bytes(60)
    blob_sealed = sealed_of(blob_pt, b"")
    act_pt = b"eyJ.activity.sig"
    act_aad = group + (7).to_bytes(8, "big")
    arch_pt = json.dumps({"object": "archive-record", "seq": 42}).encode()
    arch_aad = group + (42).to_bytes(8, "big")
    base = {"key_hex": key.hex(), "nonce_hex": nonce.hex()}

    def sv(vid, desc, refs, inp, expect):
        out.append(mv(vid, desc, refs, inp, expect))

    sv("seal-blob", "Blob sealing: AES-256-GCM, empty AAD, stored as nonce ‖ ciphertext ‖ tag.", ["M§8.4"],
       {"check": "seal", "use": "blob", **base, "plaintext_hex": blob_pt.hex()}, {"sealed_hex": blob_sealed.hex()})
    sv("seal-activity", "Activity sealing binds group_id ‖ epoch (u64 big-endian) as AAD.", ["M§11.1"],
       {"check": "seal", "use": "activity", **base, "group_hex": group.hex(), "epoch": 7, "plaintext_hex": act_pt.hex()},
       {"sealed_hex": sealed_of(act_pt, act_aad).hex()})
    sv("seal-archive", "Archive sealing binds group_id ‖ seq (u64 big-endian) as AAD.", ["M§12.2"],
       {"check": "seal", "use": "archive", **base, "group_hex": group.hex(), "seq": 42, "plaintext_hex": arch_pt.hex()},
       {"sealed_hex": sealed_of(arch_pt, arch_aad).hex()})
    blob_ref = {"sha256": hashlib.sha256(blob_sealed).hexdigest(), "size": len(blob_sealed)}
    sv("open-blob-valid", "A blob whose size and hash match opens.", ["M§8.4"],
       {"check": "open", "use": "blob", "key_hex": key.hex(), "sealed_hex": blob_sealed.hex(), **blob_ref}, accept(plaintext_hex=blob_pt.hex()))
    tampered = bytearray(blob_sealed)
    tampered[20] ^= 1
    sv("open-blob-hash-mismatch", "A blob whose bytes do not match the manifest hash is discarded before decryption.", ["M§8.4"],
       {"check": "open", "use": "blob", "key_hex": key.hex(), "sealed_hex": bytes(tampered).hex(), **blob_ref}, reject("blob-hash-mismatch"))
    sv("open-blob-size-mismatch", "A blob whose length does not match the manifest size is discarded.", ["M§8.4"],
       {"check": "open", "use": "blob", "key_hex": key.hex(), "sealed_hex": blob_sealed[:-1].hex(), **blob_ref}, reject("blob-size-mismatch"))
    sv("open-activity-wrong-epoch", "Activity sealed for epoch 7 does not open as epoch 8: the AAD binds the epoch.", ["M§11.1"],
       {"check": "open", "use": "activity", "key_hex": key.hex(), "group_hex": group.hex(), "epoch": 8,
        "sealed_hex": sealed_of(act_pt, act_aad).hex()}, reject("aead-open-failed"))
    sv("open-archive-valid", "An archive record opens under its group and seq.", ["M§12.2"],
       {"check": "open", "use": "archive", "key_hex": key.hex(), "group_hex": group.hex(), "seq": 42,
        "sealed_hex": sealed_of(arch_pt, arch_aad).hex()}, accept(plaintext_hex=arch_pt.hex()))
    sv("open-archive-moved-to-other-seq", "An archive record replayed under another seq does not open.", ["M§12.2"],
       {"check": "open", "use": "archive", "key_hex": key.hex(), "group_hex": group.hex(), "seq": 43,
        "sealed_hex": sealed_of(arch_pt, arch_aad).hex()}, reject("aead-open-failed"))
    sv("open-too-short", "Sealed data shorter than nonce plus tag.", ["M§8.4"],
       {"check": "open", "use": "archive", "key_hex": key.hex(), "group_hex": group.hex(), "seq": 1, "sealed_hex": bytes(27).hex()},
       reject("sealed-too-short"))

    # --- a hub-forwarded welcome's origin (M§14.2; 2.0, spec-gap 208): the adder device's signed welcome-origin
    from .common import signed
    WELCOME = b"\x00\x01mls-welcome"
    W64 = b64url_encode(WELCOME)
    WSHA = hashlib.sha256(WELCOME).hexdigest()
    AL = F.did("alice")

    def worigin(label="wo", frm=APH, obo=AL, at=NOW - 2, **over):
        p = msg("welcome-origin", label, frm, HUB_A, at=at, on_behalf_of=obo, group=GROUP, welcome_sha256=WSHA)
        p.update(over)
        return {k: v for k, v in p.items() if v is not None}

    # the mailbox holds alice-phone's delegation for messaging beside the standard one, which is for calls only
    octx = default_context(delegations=F.standard_delegations() + [F.make_delegation(F.KEYS["alice"], AL, APH, capabilities=msg_caps)])

    def wo(vid, desc, origin, expect, group=GROUP, mls=W64, ctx=octx):
        out.append(mv(f"welcome-origin-{vid}", desc, ["M§14.2", "M§5.2"],
                      {"check": "welcome-origin", "origin": origin, "group": group, "mls": mls}, expect, ctx=ctx))

    good_o = compact(signed(worigin(), "alice-phone"))
    proven = accept(identity=AL, device=APH, issued_at=NOW - 2)
    wo("valid", "The adder device's welcome-origin for this group and this Welcome proves the adder: the identity it acts for.",
       good_o, proven)
    carol_deleg = F.make_delegation(F.KEYS["carol"], F.did("carol"), CPH, capabilities=msg_caps,
                                    header_extra={"dsip_keys": F.key_records("carol")})
    wo("presents-its-credentials",
       "A mailbox that holds nothing of the adder verifies the origin from what its header presents: the device's key record and its delegation, which carries the identity's.",
       compact(signed(worigin("wo-c", frm=CPH, obo=F.did("carol")), "carol-phone", header_extra={"delegations": [carol_deleg]})),
       accept(identity=F.did("carol"), device=CPH, issued_at=NOW - 2), ctx={"now": NOW})
    wo("identity-signs-for-itself", "An identity that signs with its own key is its own adder: from and on_behalf_of are the same DID.",
       compact(signed(worigin("wo-self", frm=AL, obo=AL), "alice")), accept(identity=AL, device=AL, issued_at=NOW - 2))
    wo("after-an-outage", "An origin is a credential: its own replay window and expires_at do not apply (the mailbox bounds its age against the hub deposit).",
       compact(signed(worigin("wo-old", at=NOW - 3600), "alice-phone")), accept(identity=AL, device=APH, issued_at=NOW - 3600))
    head, pay, sig = good_o.split(".")
    wo("signature-invalid", "An origin whose signature does not verify proves nothing.",
       f"{head}.{pay}.{sig[:-8]}AAAAAAAA", reject("origin-invalid"))
    wo("not-compact", "An origin that is not a three-part compact envelope.", f"{head}.{pay}", reject("origin-invalid"))
    wo("handshake-deposit-refused", "1.0's origin, the adder's whole handshake deposit, is not a welcome-origin.",
       compact(signed(msg("deposit", "wo-dep", APH, HUB_A, at=NOW - 2, **{"class": "handshake"}, group=GROUP, mls=MLS, welcome=W64), "alice-phone")),
       reject("origin-invalid"))
    wo("missing-welcome-sha256", "A welcome-origin names its Welcome.",
       compact(signed(worigin("wo-nosha", welcome_sha256=None), "alice-phone")), reject("origin-invalid"))
    wo("uppercase-sha256", "welcome_sha256 is lowercase hex.",
       compact(signed(worigin("wo-upper", welcome_sha256=WSHA.upper()), "alice-phone")), reject("origin-invalid"))
    wo("device-not-delegated", "The signing device holds no delegation from the identity it names: nothing binds it to the adder.",
       compact(signed(worigin("wo-mal", frm=MPH, obo=AL), "mallory")), reject("origin-invalid"))
    old_deleg = F.make_delegation(F.KEYS["carol"], F.did("carol"), CPH, capabilities=msg_caps, issued_at=NOW - 86400 * 10,
                                  expires_at=NOW - 1, header_extra={"dsip_keys": F.key_records("carol")})
    wo("delegation-expired", "The delegation is judged at the time of the check: one that has expired binds nothing.",
       compact(signed(worigin("wo-exp", frm=CPH, obo=F.did("carol")), "carol-phone", header_extra={"delegations": [old_deleg]})),
       reject("origin-invalid"), ctx={"now": NOW})
    calls_only = F.make_delegation(F.KEYS["carol"], F.did("carol"), CPH, header_extra={"dsip_keys": F.key_records("carol")})
    wo("held-delegation-for-calls-only", "The standard context holds alice-phone's delegation for calls and none for messaging.",
       good_o, reject("origin-invalid"), ctx=ctx)
    wo("delegation-for-calls-only", "The adder is an MLS member: a delegation without dsip.messaging does not bind its device (M§6.2).",
       compact(signed(worigin("wo-calls", frm=CPH, obo=F.did("carol")), "carol-phone", header_extra={"delegations": [calls_only]})),
       reject("origin-invalid"), ctx={"now": NOW})
    msg_only = F.make_delegation(F.KEYS["carol"], F.did("carol"), CPH, capabilities=("dsip.messaging",),
                                 header_extra={"dsip_keys": F.key_records("carol")})
    wo("delegation-for-messaging-only", "A device delegated for messaging and not for calls is bound: dsip.signaling is not what an origin needs.",
       compact(signed(worigin("wo-msg", frm=CPH, obo=F.did("carol")), "carol-phone", header_extra={"delegations": [msg_only]})),
       accept(identity=F.did("carol"), device=CPH, issued_at=NOW - 2), ctx={"now": NOW})
    wo("delegation-revoked", "A revocation the mailbox holds applies as at stage 7: the origin of a revoked device proves nothing, though it was signed before.",
       good_o, reject("origin-invalid"), ctx={**octx, "revocations": [rev()]})
    wo("not-a-string", "An origin is the compact text, not an envelope object.", signed(worigin(), "alice-phone"), reject("origin-invalid"))
    wo("welcome-not-base64url", "An mls value that decodes to no bytes is no Welcome an origin could name.", good_o, reject("origin-welcome"), mls="!!!!")
    wo("other-group", "An origin for another group cannot vouch for this welcome.", good_o, reject("origin-group"), group=GROUP2)
    wo("other-welcome", "An origin that names another Welcome: the hub cannot attach an adder's proof to bytes the adder did not make.",
       good_o, reject("origin-welcome"), mls=b64url_encode(b"\x00\x01another-welcome"))
    wo("other-group-and-welcome", "The group is checked before the Welcome.", good_o, reject("origin-group"), group=GROUP2,
       mls=b64url_encode(b"\x00\x01another-welcome"))
    out.append(mv("welcome-origin-message-valid", "A welcome-origin is a profile message with a schema of its own.", ["M§14.2", "M§5.1"],
                  {"check": "message", "payload": worigin()}, accept()))
    out.append(mv("welcome-origin-message-missing-on-behalf-of", "It names the identity its device acts for.", ["M§14.2", "M§5.1"],
                  {"check": "message", "payload": worigin(on_behalf_of=None)}, reject("schema-invalid")))

    return out


# ---------------------------------------------------------------- step 1: mailbox discovery (M§4.2, §8.1; spec-gap 37)

MBX_A2 = "did:web:mbx2.bob.example"


def entry(mailbox=MBX_B, uri=None, priority=None, profiles=("messaging/2.0",), **over):
    e = {"uri": uri or f"wss://{mailbox.split(':')[-1]}/dsip", "bindings": ["ws/2.0"], "mailbox": mailbox}
    if priority is not None:
        e["priority"] = priority
    if profiles is not None:
        e["profiles"] = list(profiles)
    e.update(over)
    return e


def discovery_vectors():
    out = []

    def sel(vid, desc, inp, expect):
        out.append(mv(f"mailbox-select-{vid}", desc, ["M§4.2", "§8.1"], {"check": "mailbox-select", **inp}, expect))

    primary, secondary = entry(MBX_B, priority=0), entry(MBX_A2, priority=1)
    sel("priority-order", "The lowest priority entry is the primary mailbox; devices sync both.",
        {"document_entries": [secondary, primary]},
        {"source": "did-document", "selected": MBX_B, "order": [MBX_B, MBX_A2], "sync_targets": [MBX_B, MBX_A2], "discarded": []})
    sel("skips-unreachable", "A sender deposits to the lowest priority entry that accepts the connection.",
        {"document_entries": [primary, secondary], "reachable": [MBX_A2]},
        {"source": "did-document", "selected": MBX_A2, "order": [MBX_B, MBX_A2], "sync_targets": [MBX_B, MBX_A2], "discarded": []})
    sel("absent-priority-is-zero", "An entry with no priority sorts as priority 0, before an explicit 1.",
        {"document_entries": [secondary, entry(MBX_B)]},
        {"source": "did-document", "selected": MBX_B, "order": [MBX_B, MBX_A2], "sync_targets": [MBX_B, MBX_A2], "discarded": []})
    tie_a, tie_b = entry(MBX_B, priority=0), entry(MBX_A2, priority=0)
    sel("equal-priority-keeps-document-order", "Entries of equal priority keep the order the document lists them in.",
        {"document_entries": [tie_b, tie_a]},
        {"source": "did-document", "selected": MBX_A2, "order": [MBX_A2, MBX_B], "sync_targets": [MBX_A2, MBX_B], "discarded": []})
    plain = entry(MBX_A2, uri="ws://mbx2.bob.example/dsip", priority=0)
    sel("plaintext-uri-discarded", "A ws:// mailbox is never used (§13.2: wss only).",
        {"document_entries": [plain, secondary]},
        {"source": "did-document", "selected": MBX_A2, "order": [MBX_A2], "sync_targets": [MBX_A2],
         "discarded": ["ws://mbx2.bob.example/dsip"]})
    no_did = {"uri": "wss://mbx3.bob.example/dsip", "bindings": ["ws/2.0"], "profiles": ["messaging/2.0"]}
    sel("entry-without-mailbox-did-discarded",
        "Without the mailbox DID a client cannot check whose hello it got, so the entry is unusable.",
        {"document_entries": [no_did, primary]},
        {"source": "did-document", "selected": MBX_B, "order": [MBX_B], "sync_targets": [MBX_B],
         "discarded": ["wss://mbx3.bob.example/dsip"]})
    other_profile = entry(MBX_A2, priority=0, profiles=("verified-broadcast/1.0",))
    sel("profile-mismatch-discarded", "A service that does not advertise messaging/2.0 cannot serve the profile.",
        {"document_entries": [other_profile, secondary]},
        {"source": "did-document", "selected": MBX_A2, "order": [MBX_A2], "sync_targets": [MBX_A2],
         "discarded": ["wss://mbx2.bob.example/dsip"]})
    hint = entry(MBX_B, priority=0, service="DSIPMailbox")
    sel("did-key-uses-hints", "An identity with no DID document may advertise its mailbox in a signed DHT hint.",
        {"document_entries": [], "hint_entries": [hint]},
        {"source": "hint", "selected": MBX_B, "order": [MBX_B], "sync_targets": [MBX_B], "discarded": []})
    sel("document-wins-over-hint", "With a document entry present, hints are not consulted at all (§8.1 authority order).",
        {"document_entries": [secondary], "hint_entries": [hint]},
        {"source": "did-document", "selected": MBX_A2, "order": [MBX_A2], "sync_targets": [MBX_A2], "discarded": []})
    sel("unusable-document-does-not-fall-back-to-hints",
        "A document whose only entry is unusable does not hand the choice to a hint: a device-signed hint must not "
        "override the authoritative source.",
        {"document_entries": [plain], "hint_entries": [hint]},
        {"source": "did-document", "selected": None, "order": [], "sync_targets": [],
         "discarded": ["ws://mbx2.bob.example/dsip"]})
    sel("no-mailbox-advertised", "An identity with no mailbox cannot receive asynchronous content.",
        {"document_entries": [], "hint_entries": []},
        {"source": None, "selected": None, "order": [], "sync_targets": [], "discarded": []})

    def sw(vid, desc, established, candidate, expect):
        out.append(mv(f"mailbox-switch-{vid}", desc, ["M§4.2", "M§15.4"],
                      {"check": "mailbox-switch", "established": established, "candidate": candidate}, expect))

    sw("hint-refused", "A hint never moves an established conversation's mailbox.",
       {"mailbox": MBX_B, "source": "did-document"}, {"mailbox": MBX_A2, "source": "hint"},
       {"switch": False, "reason": "hint-sourced"})
    sw("document-allowed", "A changed DID document entry does move it.",
       {"mailbox": MBX_B, "source": "did-document"}, {"mailbox": MBX_A2, "source": "did-document"},
       {"switch": True, "reason": "did-document"})
    sw("unchanged", "The same mailbox is not a switch.",
       {"mailbox": MBX_B, "source": "did-document"}, {"mailbox": MBX_B, "source": "hint"},
       {"switch": False, "reason": "unchanged"})

    for vid, desc, e, ok in [
        ("valid", "A full DSIPMailbox serviceEndpoint.", entry(MBX_B, priority=0, accepts=["text", "audio"],
                                                              voicemail={"max_duration_s": 180}), True),
        ("plaintext-uri", "ws:// is refused by shape.", entry(MBX_B, uri="ws://mbx.bob.example/dsip"), False),
        ("unknown-field", "Unknown fields are refused by the closed schema.", entry(MBX_B, surprise=1), False),
    ]:
        out.append(mv(f"mailbox-service-{vid}", desc, ["M§4.2"], {"check": "payload", "schema": "mailbox-service", "payload": e},
                      accept() if ok else reject("schema-invalid")))
    return out


# ---------------------------------------------------------------- blob endpoint (M§5.6, M§8.4, spec-gap 48)

def blob_vectors():
    out = []
    sha = SHA
    other = "0" * 64
    MBX = {"did": HUB_A, "serves": [ALICE], "max_blob_bytes": 1048576}

    def put(label, desc, refs, expect, auth="ok", to=HUB_A, identity=ALICE, size=482220, path=sha, body_size=None,
            body_sha=None, stored=(), mbx=MBX):
        a = None
        if auth == "ok":
            a = {"identity": identity, "payload": {"type": "blob-put", "id": uid("bp"), "from": APH, "to": to,
                                                   "sha256": sha, "size": size}}
        inp = {"check": "blob-put", "mailbox": mbx, "authorization": a,
               "request": {"path_sha256": path, "body_size": size if body_size is None else body_size,
                           "body_sha256": sha if body_sha is None else body_sha},
               "stored": list(stored)}
        return mv(f"blob-put-{label}", desc, refs, inp, expect)

    acc = lambda dup=False: {"in_reply_to": uid("bp"), **({"duplicate": True} if dup else {})}
    R = ["M§5.6", "M§8.4"]
    out.append(put("stored-201", "An authorized upload whose body matches is stored: 201 with a signed accepted.", R,
                   {"status": 201, "accepted": acc()}))
    out.append(put("same-hash-again-200", "Re-uploading a stored hash is an idempotent success: 200, accepted with duplicate.",
                   R + ["M§9.3"], {"status": 200, "accepted": acc(True)}, stored=[sha]))
    out.append(put("unauthorized-401", "No verifiable Authorization: DSIP envelope: 401 policy.blocked.", R,
                   {"status": 401, "reason": "policy.blocked"}, auth=None))
    out.append(put("other-mailbox-403", "An authorization minted for another mailbox cannot be replayed here: 403 policy.blocked.",
                   R, {"status": 403, "reason": "policy.blocked"}, to=MBX_B))
    out.append(put("unserved-identity-403", "A device of an identity this mailbox does not serve: 403 transport.unknown-recipient.",
                   R + ["M§15.5"], {"status": 403, "reason": "transport.unknown-recipient"}, identity=BOB))
    out.append(put("path-mismatch-400", "The URL must name the hash the envelope authorizes: 400 policy.blocked.", R,
                   {"status": 400, "reason": "policy.blocked"}, path=other))
    out.append(put("over-max-413", "A declared size over max_blob_bytes is refused before the body is read: 413 mailbox.object-too-large.",
                   R + ["M§16"], {"status": 413, "reason": "mailbox.object-too-large"}, size=1048577))
    out.append(put("at-max-201", "A blob of exactly max_blob_bytes is accepted.", R, {"status": 201, "accepted": acc()}, size=1048576))
    out.append(put("body-size-mismatch-400", "A body whose length differs from the authorized size: 400 mailbox.blob-mismatch.",
                   R, {"status": 400, "reason": "mailbox.blob-mismatch"}, body_size=482219))
    out.append(put("body-hash-mismatch-400", "A body whose SHA-256 differs from the authorized hash: 400 mailbox.blob-mismatch.",
                   R, {"status": 400, "reason": "mailbox.blob-mismatch"}, body_sha=other))
    # owner quota (M§4.3 quota_bytes, M§14.3; spec-gap 99): checked from the authorized size, before the body is read
    QM = lambda used: {**MBX, "quota_bytes": 1000000, "used_bytes": used}
    R99 = R + ["M§4.3", "M§14.3"]
    out.append(put("over-quota-507", "600,000 of 1,000,000 quota bytes used and 482,220 more authorized: 507 mailbox.quota-exceeded, "
                   "refused before the body is read.", R99, {"status": 507, "reason": "mailbox.quota-exceeded"}, mbx=QM(600000)))
    out.append(put("fills-quota-201", "An upload that fills the quota exactly is stored.", R99,
                   {"status": 201, "accepted": acc()}, mbx=QM(517780)))
    out.append(put("over-quota-before-body-check-507", "Quota is decided from the authorization, so it is reported before a body "
                   "mismatch the server never reads.", R99, {"status": 507, "reason": "mailbox.quota-exceeded"},
                   mbx=QM(600000), body_sha=other))
    out.append(put("over-max-and-quota-413", "Over max_blob_bytes and over quota: the size bound comes first, 413.", R99,
                   {"status": 413, "reason": "mailbox.object-too-large"}, mbx=QM(600000), size=1048577))
    out.append(put("stored-hash-at-full-quota-200", "Re-uploading a stored hash stores nothing, so a full quota does not refuse it.",
                   R99 + ["M§9.3"], {"status": 200, "accepted": acc(True)}, mbx=QM(1000000), stored=[sha]))
    out.append(mv("blob-get-stored-200", "GET of a stored hash returns its ciphertext; the hash is the capability.", ["M§8.4"],
                  {"check": "blob-get", "path_sha256": sha, "stored": [sha]}, {"status": 200}))
    out.append(mv("blob-get-unknown-404", "GET of a hash the mailbox does not hold: 404.", ["M§8.4"],
                  {"check": "blob-get", "path_sha256": other, "stored": [sha]}, {"status": 404}))
    return out


# ---------------------------------------------------------------- history across devices (M§12, spec-gap 51)

def history_vectors():
    out = []
    T = "history-trace"
    refs = ["M§12.2", "M§12.3", "M§8.5"]
    K1, K2 = uid("akid-1"), uid("akid-2")
    ctx = {"component": "history", "keys": [], "joined": {}}

    def arch(n, seq, akid=K1, group=GROUP, label=None):
        return {"archive": {"cursor": c(n), "akid": akid, "group": group, "seq": seq, "id": label or f"m{seq}"}}

    def mls(seq, epoch=1, group=GROUP, label=None):
        return {"mls": {"group": group, "seq": seq, "epoch": epoch, "id": label or f"m{seq}"}}

    def key(akid=K1, at=NOW):
        return {"archive_key": {"akid": akid, "created_at": at}}

    def hst(timeline=(), held=(), current=None):
        return {"timeline": list(timeline), "held": [c(n) for n in held], "current_akid": current}

    ar = lambda seq, akid=K1, group=GROUP: {"archive": {"group": group, "seq": seq, "akid": akid}}
    out.append(trace("history-archive-before-key-held",
                     "A new device meets archive records before the personal-group welcome that brings their key: they are held, "
                     "then shown in seq order when the key arrives.", refs + ["M§12.1"], T, ctx, [
                         (arch(1, 2), [{"hold": c(1)}], hst(held=[1])),
                         (arch(2, 1), [{"hold": c(2)}], hst(held=[1, 2])),
                         (key(), [{"show": "m2"}, {"show": "m1"}], hst(["m1", "m2"], current=K1)),
                     ]))
    out.append(trace("history-held-released-per-key",
                     "Only records under the arriving key are released.", refs + ["M§12.4"], T, ctx, [
                         (arch(1, 1, K1), [{"hold": c(1)}], hst(held=[1])),
                         (arch(2, 2, K2), [{"hold": c(2)}], hst(held=[1, 2])),
                         (key(K2, NOW + 60), [{"show": "m2"}], hst(["m2"], held=[1], current=K2)),
                         (key(K1, NOW), [{"show": "m1"}], hst(["m1", "m2"], current=K2)),
                     ]))
    out.append(trace("history-archive-and-mls-copies-collapse",
                     "The archive record of an object the device already has from MLS is a duplicate, and so is the reverse.",
                     refs, T, {**ctx, "keys": [{"akid": K1, "created_at": NOW}]}, [
                         (mls(1), [{"show": "m1"}, {"archive": ar(1)["archive"]}], hst(["m1"], current=K1)),
                         (arch(5, 1), [{"duplicate": "m1"}], hst(["m1"], current=K1)),
                         (arch(6, 2), [{"show": "m2"}], hst(["m1", "m2"], current=K1)),
                         (mls(2), [{"duplicate": "m2"}], hst(["m1", "m2"], current=K1)),
                     ]))
    out.append(trace("history-timeline-in-seq-order",
                     "Display order is hub seq order, whatever order MLS items and archive records arrive in.",
                     refs, T, {**ctx, "keys": [{"akid": K1, "created_at": NOW}]}, [
                         (mls(3), [{"show": "m3"}, {"archive": ar(3)["archive"]}], hst(["m3"], current=K1)),
                         (arch(4, 1), [{"show": "m1"}], hst(["m1", "m3"], current=K1)),
                         (arch(5, 2), [{"show": "m2"}], hst(["m1", "m2", "m3"], current=K1)),
                     ]))
    out.append(trace("history-prejoin-mls-skipped",
                     "MLS items from epochs before the device joined cannot be decrypted by it and are skipped; its join epoch onward is shown.",
                     refs, T, ctx, [
                         ({"joined": {"group": GROUP, "epoch": 3}}, [], hst()),
                         (mls(4, epoch=2), [{"prejoin": 4}], hst()),
                         (mls(5, epoch=3), [{"show": "m5"}], hst(["m5"])),
                     ]))
    out.append(trace("history-no-key-no-archive",
                     "A device without an archive key shows MLS content but cannot archive it.", refs, T, ctx, [
                         (mls(1), [{"show": "m1"}], hst(["m1"])),
                     ]))
    out.append(trace("history-archives-under-newest-key",
                     "After a rotation the current key is the one created last, and new archive records use it.",
                     refs + ["M§12.4", "M§12.1"], T, ctx, [
                         (key(K2, NOW), [], hst(current=K2)),
                         (key(K1, NOW + 60), [], hst(current=K1)),
                         (mls(1), [{"show": "m1"}, {"archive": ar(1, K1)["archive"]}], hst(["m1"], current=K1)),
                     ]))
    out.append(trace("history-own-sent-content-archived",
                     "A device archives its own sent content too (with the seq of its accepted), so a later device sees both sides.",
                     refs + ["M§5.3"], T, {**ctx, "keys": [{"akid": K1, "created_at": NOW}]}, [
                         ({"sent": {"group": GROUP, "seq": 7, "id": "mine"}}, [{"show": "mine"}, {"archive": ar(7)["archive"]}],
                          hst(["mine"], current=K1)),
                     ]))
    return out


def removal_registration_vectors():
    refs = ["M§5.7", "M§6.6", "M§12.4"]
    return [
        mv("registration-on-removal-sibling-remains",
           "A device removed while another device of its identity stays in the group must not end the identity's registration.",
           refs, {"check": "registration-on-removal", "me": BOB, "remaining_identities": [ALICE, BOB]}, {"left": False}),
        mv("registration-on-removal-last-leaf",
           "When the removed device was its identity's last leaf, the registration ends with left.",
           refs + ["M§7.3"], {"check": "registration-on-removal", "me": BOB, "remaining_identities": [ALICE]}, {"left": True}),
    ]


# ---------------------------------------------------------------- first contact (M§6.9, M§14.1; spec-gaps 36, 54, 55)

# The 2.0 sealing suite (§10.4): HPKE base mode, X-Wing (KEM 0x647a) / HKDF-SHA256 / AES-256-GCM, sequence 0.
# A known answer made outside this harness: sealed by the Rust `x-wing` and `hpke-rs` (libcrux) crates in the 2.0
# spike, and opened there by Python (`cryptography`), TypeScript (`@noble/post-quantum`) and Rust alike. The
# recipient seed is the octets 0x40..0x5f; its encapsulation key was the same in all three.
XWING_KAT = {
    "seed": bytes(range(64, 96)).hex(),
    "info": b"dsip sealed body v1".hex(),
    "aad": b"invite\x0001J5Y0Q6K8ZJ4M2N7P9R3S5T7V\x00did:dsip:a\x00did:dsip:b".hex(),
    "pt": b'{"x":1}'.ljust(256, b" ").hex(),
    "pk": "8ae7b6a66a5c79052ae2a28eb315aa11b227ad381c81114cfca4ca1267021bbb3135434600125de08c54caf262086a187090690baa89ed07bdf549159747957bb2554ca15b70403153291793b24198c534044874bb10627a6c0420805403bba3d1e145135003a9d2cdfb227ac38c69f641252388a033084be6ec17421c99e9b98a045a5d01897a9ae8c2c3e799462b683e758e043a0570276797f62b36e8313c6027069a881f6109f675cc56ec0a3f9a1c573c7dba70821797a1ba420347bcac38163377c04c894a1522b29e9ee23986a360d5321e70998f121b87929b93f9a27e4f645284f584f12256d11597d8a8b328f8395d369e715783cb151fb1698cd568bbccb570dff18f94153649a54deb7a5b848bcca110c4a9439c8a64aad1f3c902e3693e7b1c68e96fe85128d784a62c60179b4a6d4ab82a49099f7ca6b3b83a7156f32a14e152c25592df10794957a2327418682765b85082f61136fcf2aa09552f9769bfdc3825ab42444255181645bbc4e597185763728094d0935e2ea2635b117978b7a55893240ba443affc64a3c448934ab07b455b28d82cdb627b23943ed34c37c56a73f7bc076349ccc2e96119a723f83089076c6c8215236ee3665b10032e140fccc588043363d374c0b8a4ab41ab6e25f7c6dfa909643a58c1a63337c06df7588f5becb3ce173a69a3aef9f896a5a070d236109cb0139fd1b79ac0ce0d714dc2e18550661c1d95921f8caf72b3785f556e80349fba1b3a37640ebac2622feb940d70a3e3d7b2d5847b0cc367a9d66da5b98325ac51dea15beb2aa4a0b2055f9416252b6d1ac6bfb80732927a670ee382c5eb31f8a7988648b9326440ae04c4e1129e14f19d1bfc9963e8b4d4f853dd426cc62a9f721056b1800694601c0853c767c3b2707829d9ec111aeba4fc90a39dd10553627b4be43af489a03b66aa68b8cd81ac2fd7f59575f7a76adcb7b00c33d91156d8ea31a7636f963513a85a0d94240e7f0b98c7498e8e565e943a255da6b22a50b0dbb73035a866294acca30a56a3338ba8158bae23b59658018ee474cb8b8675fab6e896278884cdd3b22799d8106f0c18d8024c2f3cb53d87bb3f03baa73ca7bfe9c92b55a89b52cb0d6888e9462144e74d1a72400196aeb6b149a18297a7bc1ba1226be35202b547baeefb4ddde48750782b00a2ca739bbcff5039a35ac4a9647eb7b3695e846dedc4444f878b84b30f1f872ebe275f29a757055a30ea42409cf7630060c710bb738d5888c9e325bed86ec2e12ce843231b52422e9219c0578182eb18c5621eee9a1f3f389ff537706b50628d9b7b1b67634ae66426879484217e6235608d042fba81b67d44bab77020d095c94e67260b5ba2b7871911e86b66401c5484ac94a5af7d58435dc7c82e45a16832013e86cb9526a5f67b18e2db7151d609c532a1ce5451c4816734f1283bdc57106412df716f5a84ab2be713bf99801ed665cc56c582056fda516914bcc93c2b573a59cd14303966d39d25b2af55c36f15e6061c5a9cd6f77edcc914881782aaa5c2eff46de4c25b59f1b23d3cb5185aca298800a293595d9a7ff583a9d2345552a10bfea5cafd97b0603aabfd349b655b4e7a759ba5ec2e5aa3f668c0b61ebd38ebc9b96936d6bd62d0e6f2f38e6317053a79b21af2758dee4063f5235fffd2459717c02e6b3632392aab26db88c44e70e7a72711",
    "enc": "2a62794d03eacd41a7fe990a3cea091c0e211453d8cbf34e4a54586848df6c565461565439d4e4558f81c809c2967a676a20a81471ca3802adfbdefa21451d2ccd411fc0d8a673519b9a64ffd0d24069208b45dc0d78ca565ef5985d79a714d58fa7398ec8565346326d7b902f0000d044080c958efd2721dc59e99af6a6393574f2788dd46dcc0f2bd86a283facd26a558535f5e07b4e7bcd137dc06f8ba160e335f88da81b77e3ff137ca1cfe6d5217219a7f7b7b541639a9f10a208aa6acf835b2e53a4d7610442b9602e8fe42c51607cb27e9f18890b559eea56469bc389f1c4501bf084813cb0622fd2f3a927068c6109cfdc0215e4fe618bc77a50e2cc6338c8f3900664d5bcde52da6ca079a3ae33706bab4fbbf96a1aed6a6594ca51c2d374b5bdf8db7c84e4d43389bc351b7414dbfe3f7fab5f5b277a44a8e350a41d7e0ebd9c718b2c88a5c2e88440d9ea62aead5768132c4d35706286375ea90179574fca2b7a0cdc57571ba10d98095b08a3c71817de7adf7283decaa7bfb79bd5dfb142ebcbc1604f2e8cea6a6f91fc8f3ba26db7692ee6b28b3346db5cde0b941c9712cd89cb3e8187c0b5860e84d9e81d867555920a076ea2d27be0ad51f1cd95ba9aaf3e0fc86fdd5cc723e16952fb9396994b6b67085f495297078f52126b43061f0fb5f735444c53fdf4cede11701d858315d96decdc6773e8baec87baea9d3b11cf72269c54cbfe6e2f5d32d54d8a04480e29f2ed5a4120839dc7f2ad4fc396902fe51a2030c31c8ce30d31d38c6b3b10b076c3f5cdd6734fb359ea97982be70b53fe4838840cffbaedf5d27f6b4f77ca717b42aac8d54bea62ec0136669a0f750faaf427b5f6ac2397d77acbeed568429960999127c097fcec7bcd0d8c68e5e2c7b59010fd21521a54ccd98cb597b180299747429d59f28095be1d4e47344ed96137d19a2fe5daa37f4482827f05c81d857d20d275867ea40e24c356e0d75e65c76bed593dc1cbd40826d0a1ab3e928d9924a3d7912435d9b606ae9c6fcd50a0dc3944a95ed4e6dd1bf5edbcac238c7d04778831a3b7fa47985eb52ddfa2797d8e78eb63a79fc7e5696071358396813b96c13fc49e07f27977ad2286078fbd501c2d4b31ecb92807572fdb8745cd4dd8ca766253b638e9312d658bac91d905d288fecae2ba97578eea5e78853da487f5619bdeb57aa10ab097819695ec4c4fec3b6d80fee217c51cf97287b708d40960a9a9aa0558baa8cbefdfd9d6699ce59d27420ce0cd1987d22cf487aeb1783d538847de3ae184fabe5f84c62519906a5aa9765d9d2d62b21ec91d585225e3cfc819586a81418a7d7112f5b678d7f34b2c92323d7abd4e132877bed56c4b61b220a4f5b961878902e2d86202ee704a8269f152a4ffb8e6e775bd3cd9ca3aaf698016c2c7d7bbc35aa13b0586709066de290add68ff803eca76f9e1287fae3c73dfd1d88baee5a2174f3d976101e66f23e8c81301b236aba80888225fc4867308183878cccb058c170557e7a285ce79e872ce1a8e805c16ee18e48f8e246b2402b3a8ed3c25045201521063f92d",
    "ct": "a0df8215342a00bdb31ffa8b5297a117db0ba011edb60a83810d6923735e6227784986b3035672971b532db686c9cedb5d303d3f91cabeda686c280d4af04857c939b3d88fcf4f3f6a3c9d0032eb979f6c18ca3e99d3aff99ac3cf27b12174a76d2c095376b5289b7fc371ccab6a797ecdcc0a783acf07a11a20af2868d5410c872646821d24f5af495667af2008eac549d6153a070b6c57b965a98d539f750d231c1a1ec89ae8773a5cfa2f7a7f106853f8860647434bcb7a906bc67f9eb9312e5136153bc93f9ccf2e8dae246b45dbbaec16a9acea51118941312bae85a2028aacec47d60a2404e58334d719e2692ddbb6f3546572bbc09d43acb6b97536860df1831a4f2ba32d5842e6ee3afa4db1",
}


def _hpke_self_test():
    """The reference is checked against the known answer, and its sealing against its opening, before any vector
    is written."""
    from .. import messaging as M
    r = {k: bytes.fromhex(v) for k, v in XWING_KAT.items()}
    assert M.xwing_public(r["seed"]) == r["pk"], "X-Wing key derivation"
    assert M.hpke_open(r["enc"], r["seed"], r["info"], r["aad"], r["ct"]) == r["pt"], "X-Wing HPKE open"
    enc, ct = M.hpke_seal(r["pk"], r["info"], r["aad"], r["pt"], bytes(32))
    assert len(enc) == 1120 and M.hpke_open(enc, r["seed"], r["info"], r["aad"], ct) == r["pt"], "seal then open"


def first_contact_vectors():
    from .. import messaging as M
    _hpke_self_test()
    out = []
    A = XWING_KAT
    open_inp = lambda **o: {"check": "hpke-open", "enc_hex": A["enc"], "sk_r_hex": A["seed"], "info_hex": A["info"],
                            "aad_hex": A["aad"], "ct_hex": A["ct"], **o}
    out.append(mv("hpke-open-xwing-known-answer", "A value sealed by an independent X-Wing HPKE opens to its plaintext: the "
                  "suite of §10.4 and M§6.9. `sk_r_hex` is the recipient's 32-byte X-Wing seed.",
                  ["M§6.9", "§10.4"], open_inp(), accept(plaintext_hex=A["pt"])))
    out.append(mv("hpke-open-xwing-wrong-aad", "The same ciphertext under another AAD does not open.", ["M§6.9", "§10.4"],
                  open_inp(aad_hex="436f756e742d31"), reject("hpke-open-failed")))
    out.append(mv("hpke-open-xwing-wrong-info", "Nor under another info.", ["M§6.9", "§10.4"],
                  open_inp(info_hex="00" + A["info"]), reject("hpke-open-failed")))
    out.append(mv("hpke-open-xwing-short-enc", "An `enc` that is not 1,120 bytes (here 1.0's 32) does not open.", ["M§6.9", "§10.4"],
                  open_inp(enc_hex=A["enc"][:64]), reject("hpke-open-failed")))
    out.append(mv("hpke-open-xwing-altered-kem-ciphertext", "One bit of the ML-KEM part of `enc` changed: ML-KEM decapsulates to "
                  "another secret without failing, and the AEAD does not open.", ["M§6.9", "§10.4"],
                  open_inp(enc_hex="%02x" % (int(A["enc"][:2], 16) ^ 1) + A["enc"][2:]), reject("hpke-open-failed")))
    out.append(mv("xwing-public-known-answer", "The encapsulation key of an X-Wing seed: SHAKE256 expands the seed to the "
                  "ML-KEM-768 seed and the X25519 secret; the key is the two public keys, 1,216 bytes.", ["§10.4"],
                  {"check": "xwing-public", "seed_hex": A["seed"]}, {"pk_hex": A["pk"]}))

    bob_seed = F.KEYS["bob"].ka_seed          # the X-Wing seed behind the #ka key of bob's key record (§7.2)
    mallory_seed = F.KEYS["mallory"].ka_seed
    bob_x = F.KEYS["bob"].ka_public

    def intro(label="intro", purpose=None, frm=ALICE, to=BOB):
        p = {"dsip": {**VERSION, "profiles": ["messaging/2.0"]}, "type": "introduction", "id": uid(label), "from": frm, "to": to,
             "identity": {"display_name": "Alice"}, "issued_at": NOW, "expires_at": NOW + 604800}
        if purpose is not None:
            p["purpose"] = purpose
        return p

    def sealed(p, body: bytes, pk=bob_x, eph=b"eph"):
        sk_e = M.hpke_derive_sk(hashlib.sha256(b"dsip-vector:ephemeral:" + eph).digest())
        enc, ct = M.hpke_seal(pk, M.SEALED_INFO, M.sealed_aad(p), body, sk_e)
        return {**p, "sealed": {"alg": M.SEALED_ALG, "enc": b64url_encode(enc), "ct": b64url_encode(ct)}}

    purpose = "We met at the Syracuse mesh meetup; following up about the antenna group buy."
    good = sealed(intro(), json.dumps({"purpose": purpose}).encode())
    R = ["M§14.1", "M§6.9"]
    so = lambda vid, desc, p, expect, seed=bob_seed, refs=R: out.append(mv(vid, desc, refs,
        {"check": "sealed-introduction-open", "payload": p, "recipient_seed_hex": seed.hex()}, expect))
    so("sealed-introduction-opens", "A sealed introduction opens under the recipient's key agreement key to its purpose.", good,
       accept(purpose=purpose))
    so("sealed-introduction-successor-of", "The sealed plaintext of a successor's creator names the dead group beside the "
       "purpose (spec-gap 226).", sealed(intro(), json.dumps({"purpose": purpose, "successor_of": GROUP}).encode()),
       accept(purpose=purpose, successor_of=GROUP), refs=R + ["M§7.5"])
    so("sealed-introduction-successor-of-not-a-string-refused", "It is a string.",
       sealed(intro(), json.dumps({"purpose": purpose, "successor_of": 7}).encode()), reject("sealed-plaintext-invalid"),
       refs=R + ["M§7.5"])
    so("sealed-introduction-wrong-recipient", "Only the recipient's key opens it.", good, reject("sealed-open-failed"), seed=mallory_seed)
    so("sealed-introduction-spliced-to-other-recipient",
       "The AAD binds id, from and to: the same sealed body under another `to` does not open.", {**good, "to": CAROL},
       reject("sealed-open-failed"))
    so("sealed-introduction-spliced-to-other-sender", "Nor under another `from`.", {**good, "from": MALLORY}, reject("sealed-open-failed"))
    so("sealed-introduction-spliced-to-other-id", "Nor under another `id`.", {**good, "id": uid("other-intro")}, reject("sealed-open-failed"))
    so("sealed-introduction-unsupported-alg", "An unknown sealing algorithm is refused before any attempt to open.",
       {**good, "sealed": {**good["sealed"], "alg": "hpke-base-p256-sha256-aes128gcm"}}, reject("sealed-alg-unsupported"))
    so("sealed-introduction-purpose-too-long", "A sealed purpose is still at most 280 characters.",
       sealed(intro("long"), json.dumps({"purpose": "x" * 281}).encode()), reject("purpose-too-long"))
    so("sealed-introduction-plaintext-not-purpose", "The plaintext is exactly {\"purpose\": …}.",
       sealed(intro("extra"), json.dumps({"purpose": "hi", "phone": "+1"}).encode()), reject("sealed-plaintext-invalid"))
    so("sealed-introduction-plaintext-not-json", "A plaintext that is not JSON is refused.", sealed(intro("raw"), b"hello"),
       reject("sealed-plaintext-invalid"))
    so("sealed-introduction-plain-purpose-passes-through", "An unsealed introduction yields its purpose unchanged.",
       intro("plain", purpose="Hello"), accept(purpose="Hello"))
    # --- profile cards (§19.4, extension profile-card/1.0; spec-gap 186)
    EXT = "profile-card/1.0"
    P = ["§19.4", "M§14.1"]
    with_ext = lambda p: {**p, "dsip": {**p["dsip"], "extensions": [EXT]}}
    pic_bytes = lambda n: (b"\xff\xd8\xff\xe0" + hashlib.sha256(b"dsip-vector:picture").digest() * 129)[:n]
    pic = lambda n, ct="image/jpeg": {"content_type": ct, "data": b64url_encode(pic_bytes(n))}
    name = "Alice Example"
    card = {"display_name": name, "picture": pic(64)}
    body = lambda c, purpose=purpose, **more: json.dumps({"purpose": purpose, "profile": c, **more}).encode()
    cardv = lambda vid, desc, c, expect_card, purpose=purpose: so(
        vid, desc, sealed(with_ext(intro(vid)), body(c, purpose)),
        accept(purpose=purpose, profile=expect_card) if expect_card is not None else accept(purpose=purpose, profile_ignored=True),
        refs=P)
    cardv("sealed-introduction-profile-card-opens",
          "With profile-card/1.0 the sealed plaintext holds the introducer's card beside the purpose: a name and a picture.",
          card, card)
    cardv("sealed-introduction-profile-card-name-only", "A card may be a name alone.", {"display_name": name}, {"display_name": name})
    cardv("sealed-introduction-profile-card-picture-only", "Or a picture alone.", {"picture": pic(64, "image/png")},
          {"picture": pic(64, "image/png")})
    cardv("sealed-introduction-profile-card-empty-purpose",
          "An introduction that states no purpose and carries a card seals the empty string.", card, card, purpose="")
    cardv("sealed-introduction-profile-card-empty", "A card with no member is a card: it claims nothing.", {}, {})
    cardv("sealed-introduction-profile-card-unknown-member-dropped",
          "A receiver ignores card members it does not know: the card is taken without them.",
          {**card, "pronouns": "she/her"}, card)
    cardv("sealed-introduction-profile-card-picture-at-limit", "A picture of exactly 4,096 bytes is taken.",
          {"picture": pic(4096)}, {"picture": pic(4096)})
    cardv("sealed-introduction-profile-card-picture-over-limit",
          "A picture of 4,097 bytes: the card is ignored and the purpose stands.", {"display_name": name, "picture": pic(4097)}, None)
    cardv("sealed-introduction-profile-card-picture-type-unlisted", "A picture is image/jpeg or image/png; any other type ignores the card.",
          {"picture": pic(64, "image/gif")}, None)
    cardv("sealed-introduction-profile-card-picture-extra-member", "picture is exactly content_type and data.",
          {"picture": {**pic(64), "width": 64}}, None)
    cardv("sealed-introduction-profile-card-picture-without-data", "A picture without data ignores the card.",
          {"picture": {"content_type": "image/png"}}, None)
    cardv("sealed-introduction-profile-card-picture-padded", "data is unpadded base64url: padding ignores the card.",
          {"picture": {"content_type": "image/png", "data": "iVBORw=="}}, None)
    cardv("sealed-introduction-profile-card-picture-bad-length", "A base64url string of length 1 mod 4 encodes nothing.",
          {"picture": {"content_type": "image/png", "data": "iVBOR"}}, None)
    cardv("sealed-introduction-profile-card-picture-empty", "A picture is at least one byte.",
          {"picture": {"content_type": "image/png", "data": ""}}, None)
    cardv("sealed-introduction-profile-card-name-at-limit",
          "display_name is at most 256 characters, counted as Unicode code points: 256 characters outside the BMP are taken.",
          {"display_name": "\U0001F600" * 256}, {"display_name": "\U0001F600" * 256})
    cardv("sealed-introduction-profile-card-name-too-long", "257 characters ignore the card.", {"display_name": "x" * 257}, None)
    cardv("sealed-introduction-profile-card-name-empty", "display_name is at least one character.", {"display_name": ""}, None)
    cardv("sealed-introduction-profile-card-name-not-string", "display_name is a string.", {"display_name": 7}, None)
    cardv("sealed-introduction-profile-card-not-object", "A card that is not a JSON object is ignored.", "Alice Example", None)
    cardv("sealed-introduction-profile-card-whole-or-nothing",
          "A card is taken whole or not at all: a good name with a bad picture leaves no name.",
          {"display_name": name, "picture": pic(64, "image/svg+xml")}, None)
    cardv("sealed-introduction-profile-card-greeting-ignored",
          "A greeting is for contacts: on an introduction it is ignored, and the rest of the card is taken (spec-gap 276).",
          {**card, "greeting": {"text": "Text me."}}, card)
    cardv("sealed-introduction-profile-card-greeting-alone-ignored", "A card that held only a greeting claims nothing.",
          {"greeting": {"text": "Text me."}}, {})
    so("sealed-introduction-profile-card-extension-unlisted",
       "A card on an introduction that does not list profile-card/1.0 is ignored; the purpose stands.",
       sealed(intro("card-unlisted"), body(card)), accept(purpose=purpose, profile_ignored=True), refs=P)
    so("sealed-introduction-profile-card-without-purpose", "The plaintext still holds purpose: a card alone is refused.",
       sealed(with_ext(intro("card-alone")), json.dumps({"profile": card}).encode()), reject("sealed-plaintext-invalid"), refs=P)
    so("sealed-introduction-profile-card-other-member", "purpose and profile are the only members.",
       sealed(with_ext(intro("card-extra")), body(card, phone="+1")), reject("sealed-plaintext-invalid"), refs=P)
    so("sealed-introduction-profile-card-purpose-too-long", "The purpose is checked as before, card or not.",
       sealed(with_ext(intro("card-long")), body(card, "x" * 281)), reject("purpose-too-long"), refs=P)
    so("sealed-introduction-extension-listed-no-card",
       "An introducer that supports the extension lists it on every sealed introduction, with or without a card.",
       sealed(with_ext(intro("listed-no-card")), json.dumps({"purpose": purpose}).encode()), accept(purpose=purpose), refs=P)

    so("sealed-introduction-plaintext-lone-surrogate",
       "A sealed plaintext is §10.3 JSON: one whose string holds a lone surrogate escape is refused (spec-gap 188).",
       sealed(intro("ls"), b'{"purpose":"hi \\ud83d"}'), reject("sealed-plaintext-invalid"), refs=["M§14.1", "§10.3"])
    so("sealed-introduction-plaintext-repeated-member", "And one that names a member twice (spec-gap 255).",
       sealed(intro("rm"), b'{"purpose":"hi","purpose":"ho"}'), reject("sealed-plaintext-invalid"), refs=["M§14.1", "§10.3"])
    so("sealed-introduction-plaintext-float", "And one that holds a float anywhere.",
       sealed(with_ext(intro("fl")), b'{"purpose":"hi","profile":{"x":1.5}}'), reject("sealed-plaintext-invalid"), refs=["M§14.1", "§10.3"])
    so("sealed-introduction-plaintext-bom", "And one that starts with a byte-order mark.",
       sealed(intro("bom"), b'\xef\xbb\xbf{"purpose":"hi"}'), reject("sealed-plaintext-invalid"), refs=["M§14.1", "§10.3"])
    alice_seed = F.KEYS["alice"].ka_seed
    alice_x = F.KEYS["alice"].ka_public

    def grant_card(label, c=card, pk=alice_x, exts=(EXT,), alg=M.SEALED_ALG, plaintext=None, aad_from=None, info=M.PROFILE_INFO):
        g = msg("grant", label, BPH, ALICE, session=uid(f"{label}-intro", NOW - 60), scope=["dsip.invite"], valid_until=NOW + 86400)
        g["dsip"] = {**g["dsip"], "extensions": list(exts)}
        pt = plaintext if plaintext is not None else json.dumps({"profile": c}).encode()
        sk_e = M.hpke_derive_sk(hashlib.sha256(b"dsip-vector:ephemeral:" + label.encode()).digest())
        enc, ct = M.hpke_seal(pk, info, M.sealed_aad(aad_from or g), pt, sk_e)
        return {**g, "profile": {"alg": alg, "enc": b64url_encode(enc), "ct": b64url_encode(ct)}}

    go = lambda vid, desc, g, expect, seed=alice_seed: out.append(mv(vid, desc, ["§19.4"],
        {"check": "grant-profile-open", "grant": g, "recipient_seed_hex": seed.hex()}, expect))
    gok = grant_card("gp-ok")
    go("grant-profile-opens", "A grant carries the grantor's card sealed to the grantee identity: it opens to the card.", gok,
       accept(profile=card))
    go("grant-profile-name-only", "A card without a picture.", grant_card("gp-name", {"display_name": "Bob"}),
       accept(profile={"display_name": "Bob"}))
    go("grant-profile-greeting", "A grant's card carries the grantor's greeting (spec-gap 276).",
       grant_card("gp-greeting", {**card, "greeting": {"text": "Text me."}}), accept(profile={**card, "greeting": {"text": "Text me."}}))
    go("grant-profile-greeting-too-long", "A greeting that breaks its rule is ignored by itself.",
       grant_card("gp-greeting-long", {**card, "greeting": {"text": "x" * 281}}), accept(profile=card))
    go("grant-profile-absent", "A grant without profile carries no card.",
       {k: v for k, v in gok.items() if k != "profile"}, accept(profile=None))
    go("grant-profile-wrong-recipient", "Only the grantee identity's key opens it. The card is ignored and the grant stands.", gok,
       reject("sealed-open-failed"), seed=mallory_seed)
    go("grant-profile-bound-to-other-grant", "The AAD binds the grant's id, from and to: a card sealed for another grant does not open.",
       grant_card("gp-splice", aad_from={**gok, "id": uid("gp-other")}), reject("sealed-open-failed"))
    go("grant-profile-sealed-as-purpose", "The info string separates a card from a sealed purpose.",
       grant_card("gp-info", info=M.SEALED_INFO), reject("sealed-open-failed"))
    go("grant-profile-unsupported-alg", "Another alg is ignored before any attempt to open.",
       grant_card("gp-alg", alg="hpke-base-p256-sha256-aes128gcm"), reject("sealed-alg-unsupported"))
    go("grant-profile-plaintext-bare-card", "The plaintext is {\"profile\": card}, not the card itself.",
       grant_card("gp-bare", plaintext=json.dumps(card).encode()), reject("sealed-plaintext-invalid"))
    go("grant-profile-plaintext-other-member", "The plaintext holds profile and nothing else.",
       grant_card("gp-extra", plaintext=json.dumps({"profile": card, "purpose": "hi"}).encode()), reject("sealed-plaintext-invalid"))
    go("grant-profile-plaintext-not-json", "A plaintext that is not JSON.", grant_card("gp-raw", plaintext=b"hello"),
       reject("sealed-plaintext-invalid"))
    go("grant-profile-plaintext-lone-surrogate", "The plaintext is §10.3 JSON: a name holding a lone surrogate escape is not (spec-gap 188).",
       grant_card("gp-ls", plaintext=b'{"profile":{"display_name":"\\ud83d"}}'), reject("sealed-plaintext-invalid"))
    go("grant-profile-card-invalid", "A card that fails its rules (a picture over 4,096 bytes) is ignored.",
       grant_card("gp-big", {"display_name": "Bob", "picture": pic(4097)}), reject("profile-card-invalid"))
    go("grant-profile-card-not-object", "A card that is not an object is ignored.", grant_card("gp-str", "Bob"),
       reject("profile-card-invalid"))
    go("grant-profile-extension-unlisted", "A grant that carries profile lists profile-card/1.0; one that does not has its card ignored, "
       "before anything is opened.", grant_card("gp-unlisted", exts=()), reject("profile-extension-unlisted"))

    def ps(vid, desc, expect, sharing=True, carrier="grant", listed=(), document=None, oob=(), size=600, cap=None):
        inp = {"check": "profile-card-send", "sharing": sharing, "carrier": carrier,
               "peer": {"listed": list(listed), "document": document, "out_of_band": list(oob)}, "encoded_size": size}
        if cap is not None:
            inp["service_introduction_max_bytes"] = cap
        out.append(mv(vid, desc, ["§19.4", "§11.4"], inp, expect))
    yes, no = {"card": True}, lambda why: {"card": False, "why": why}
    doc = lambda *exts: {"id": BOB, "dsipExtensions": list(exts)}
    ps("profile-card-send-grant-to-listing-introducer",
       "The introduction listed profile-card/1.0, so the grant answering it may carry the grantor's card.", yes, listed=[EXT])
    ps("profile-card-send-sharing-off", "A card leaves a device only by its user's standing choice.", no("sharing-off"),
       sharing=False, listed=[EXT])
    ps("profile-card-send-sharing-off-comes-first", "Consent is decided before anything about the peer.", no("sharing-off"), sharing=False)
    ps("profile-card-send-peer-unknown", "Nothing says the receiving identity supports the extension: no card.", no("peer-unsupported"))
    ps("profile-card-send-peer-lists-other-extension", "Another extension says nothing about this one.", no("peer-unsupported"),
       listed=["sealed-body/1.0"], document=doc("sealed-body/1.0"))
    ps("profile-card-send-document-lists-it", "The receiving identity's DID document lists it in dsipExtensions.", yes,
       carrier="introduction", document=doc("sealed-body/1.0", EXT), size=3000)
    ps("profile-card-send-document-without-array", "A document without dsipExtensions says nothing.", no("peer-unsupported"),
       carrier="introduction", document={"id": BOB}, size=3000)
    ps("profile-card-send-hint-lists-it",
       "A did:dsip identity never met: its verified, current reachability hint lists the extension, which is the identity saying so (spec-gap 189).",
       yes, carrier="introduction", listed=[EXT], size=3000)
    ps("profile-card-send-out-of-band", "The identity said so itself with the address it gave: a did:dsip has no document.", yes,
       carrier="introduction", oob=[EXT], size=3000)
    ps("profile-card-send-introduction-over-service-default",
       "An introduction over 32,768 bytes is not handed to a service that advertises no introduction_max_bytes: it goes without the card.",
       no("service-cap"), carrier="introduction", oob=[EXT], size=40000)
    ps("profile-card-send-introduction-over-service-cap", "Nor to one that advertises less than the envelope.", no("service-cap"),
       carrier="introduction", oob=[EXT], size=40000, cap=36000)
    ps("profile-card-send-introduction-at-service-cap", "An envelope of exactly the advertised size is handed over.", yes,
       carrier="introduction", oob=[EXT], size=45056, cap=45056)
    ps("profile-card-send-introduction-within-service-cap", "A service that advertises 45,056 takes it.", yes,
       carrier="introduction", oob=[EXT], size=40000, cap=45056)
    ps("profile-card-send-grant-not-capped", "The introduction cap is the introduction's: a grant is bounded by the transport only.", yes,
       listed=[EXT], size=30000)

    ic = lambda vid, desc, p, expect: out.append(mv(vid, desc, ["M§14.1", "§19.4"], {"check": "introduction", "payload": p}, expect))
    ic("introduction-sealed-valid", "The profile's introduction may carry sealed instead of purpose.", good, accept(effective={"sealed": True}))
    ic("introduction-purpose-and-sealed-refused", "purpose and sealed MUST NOT both be present.", {**good, "purpose": "Hi"},
       reject("introduction-purpose-and-sealed"))
    ic("introduction-sealed-missing-ct-refused", "A sealed body names alg, enc and ct.",
       {**good, "sealed": {k: v for k, v in good["sealed"].items() if k != "ct"}}, reject("schema-invalid"))
    ic("introduction-neither-purpose-nor-sealed", "As in core §19.4, purpose is optional.", intro("bare"), accept(effective={"sealed": False}))

    # deposits carrying first contact (spec-gap 54)
    env = "eyJ.introduction.sig"
    m = lambda vid, desc, payload, expect: out.append(mv(vid, desc, ["M§14.1", "M§5.2"], {"check": "message", "payload": payload}, expect))
    fc = lambda cls, label, **f: msg("deposit", label, APH, MBX_B, **{"class": cls, **f})
    m("deposit-introduction-valid", "An introduction travels to the recipient's mailbox as a deposit: the signed envelope, a recipient, no group.",
      fc("introduction", "di", recipient=BOB, envelope=env), accept())
    m("deposit-grant-valid", "The grant answering it travels back the same way.", fc("grant", "dg", recipient=ALICE, envelope=env), accept())
    m("deposit-introduction-with-group-refused", "A first-contact deposit names no group.",
      fc("introduction", "dig", recipient=BOB, envelope=env, group=GROUP), reject("schema-invalid"))
    m("deposit-introduction-without-recipient-refused", "A first-contact deposit names its recipient.",
      fc("introduction", "dir", envelope=env), reject("schema-invalid"))
    m("deposit-introduction-over-cap-refused", "The carried introduction is still capped at 32,768 bytes (§19.4).",
      fc("introduction", "dic", recipient=BOB, envelope="e" * 32769), reject("introduction-too-large", "transport.envelope-too-large"))
    m("deposit-introduction-at-cap-accepted", "Exactly 32,768 bytes is allowed.",
      fc("introduction", "dia", recipient=BOB, envelope="e" * 32768), accept())

    # the larger cap of profile-card/1.0 (spec-gap 186): the mailbox reads the carried payload for `sealed` and the extension
    def compact(total, ext=True, seal=True):
        p = with_ext(intro("big")) if ext else intro("big")
        if seal:
            p = {**p, "sealed": {"alg": M.SEALED_ALG, "enc": "N" * 1494, "ct": "c" * (total * 3 // 4 - 2400)}}
        else:
            p = {**p, "identity": {"display_name": "Alice", "claims": [{"blob": "c" * (total * 3 // 4 - 800)}]}}
        head = "eyJ." + b64url_encode(json.dumps(p, separators=(",", ":")).encode()) + "."
        assert len(head) < total, (len(head), total)
        return head + "s" * (total - len(head))
    m("deposit-introduction-card-over-core-cap-accepted",
      "An introduction that carries sealed and lists profile-card/1.0 may be up to 45,056 bytes.",
      fc("introduction", "dpc", recipient=BOB, envelope=compact(40000)), accept())
    m("deposit-introduction-card-at-cap-accepted", "Exactly 45,056 bytes is allowed.",
      fc("introduction", "dpa", recipient=BOB, envelope=compact(45056)), accept())
    m("deposit-introduction-card-over-cap-refused", "45,057 bytes is not.",
      fc("introduction", "dpo", recipient=BOB, envelope=compact(45057)), reject("introduction-too-large", "transport.envelope-too-large"))
    m("deposit-introduction-sealed-unlisted-over-core-cap-refused", "sealed without the extension stays at 32,768.",
      fc("introduction", "dpu", recipient=BOB, envelope=compact(32769, ext=False)), reject("introduction-too-large", "transport.envelope-too-large"))
    m("deposit-introduction-listed-unsealed-over-core-cap-refused", "The extension without sealed stays at 32,768.",
      fc("introduction", "dpn", recipient=BOB, envelope=compact(32769, seal=False)), reject("introduction-too-large", "transport.envelope-too-large"))

    # mailbox rules (spec-gap 54, §19.4 carried to mailboxes)
    T = "mailbox-trace"
    ctx = mbx_ctx(intro_limit=2, intro_window=3600, inbox_cap=3)
    def intro_ev(label, sender=ALICE, device=APH, recipient=BOB, kind="introduction", exp=NOW + 604800):
        return {"first_contact": {"id": uid(label), "from": device, "sender_identity": sender, "recipient": recipient,
                                  "kind": kind, "expires_at": exp}}
    acc_c = lambda to, label, n: macc(to, label, c(n))
    out.append(trace("mailbox-introduction-stored-for-owner",
                     "An introduction for the owner is stored as a request item and pushed to bound devices; it is never a message.",
                     ["M§14.1", "§19.4"], T, ctx, [
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": None, "live": True}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1), {"push": {"to": BPH, "cursor": c(1)}}], ms([c(1)])),
                     ]))
    out.append(trace("mailbox-introduction-unknown-recipient-indistinguishable",
                     "An introduction for an identity the mailbox does not serve is accepted and dropped: a sender cannot tell it from delivery.",
                     ["§19.4", "M§15.5"], T, ctx, [
                         (intro_ev("i1", recipient="did:web:nobody.example"), [macc(APH, "i1")], ms()),
                     ]))
    out.append(trace("mailbox-introduction-rate-limited-per-sender",
                     "Introductions are rate-limited per sender identity: over the limit is policy.rate-limited with retry_after.",
                     ["§19.4", "M§14.3"], T, ctx, [
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         ({"advance": 100}, [], ms([c(1)])),
                         (intro_ev("i2", recipient="did:web:nobody.example"), [macc(APH, "i2")], ms([c(1)])),
                         (intro_ev("i3"), [{"error": {"to": APH, "in_reply_to": uid("i3"), "reason": "policy.rate-limited", "retry_after": 3500}}],
                          ms([c(1)])),
                         ({"advance": 3500}, [], ms([c(1)])),
                         (intro_ev("i4"), [acc_c(APH, "i4", 2)], ms([c(1), c(2)])),
                     ]))
    out.append(trace("mailbox-introduction-inbox-limit-oldest-gives-way",
                     "The inbox's limit is never answered (spec-gap 240; this vector was "
                     "`mailbox-introduction-rate-limited-per-inbox` and answered policy.rate-limited): at it a third sender's "
                     "introduction is stored and the oldest one held gives way.", ["§19.4", "M§14.3"], T, ctx, [
                         (intro_ev("i1", sender=CAROL, device=CPH), [acc_c(CPH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2", sender=MALLORY, device=MPH), [acc_c(MPH, "i2", 2)], ms([c(1), c(2)])),
                         (intro_ev("i3"), [acc_c(APH, "i3", 3)], ms([c(2), c(3)])),
                     ]))
    # --- grants: solicited ones are not metered (spec-gap 81)
    SENT = uid("intro-out")

    def grant_ev(label, session=None, exp=NOW + 30):
        e = intro_ev(label, kind="grant", exp=exp)
        if session is not None:
            e["first_contact"]["session"] = session
        return e

    def sent_cfg(label="cfg-is", ids=(SENT,)):
        return {"config": {"id": uid(label), "device": BPH, "introductions_sent": list(ids)}}

    limited = lambda label: [{"error": {"to": APH, "in_reply_to": uid(label), "reason": "policy.rate-limited", "retry_after": 3600}}]
    grefs = ["§19.4", "M§14.1", "M§14.3"]
    out.append(trace("mailbox-unsolicited-grant-takes-the-introduction-budget",
                     "A grant that answers nothing the owner sent is an unsolicited write into the mailbox: it counts, and is limited, "
                     "like an introduction — naming a session the owner never sent changes nothing.", grefs, T, ctx, [
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (grant_ev("g1"), [acc_c(APH, "g1", 2)], ms([c(1), c(2)])),
                         (grant_ev("g2", session=SENT), limited("g2"), ms([c(1), c(2)])),
                     ]))
    out.append(trace("mailbox-solicited-grant-bypasses-the-rate-limit",
                     "The owner's device tells its mailbox which introductions it sent (mailbox-config introductions_sent). A grant "
                     "answering one is the reply the owner asked for: stored though the sender is over its budget, and not counted.",
                     grefs + ["M§5.7"], T, ctx, [
                         (sent_cfg(), [macc(BPH, "cfg-is")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (intro_ev("i3"), limited("i3"), ms([c(1), c(2)])),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 3)], ms([c(1), c(2), c(3)])),
                     ]))
    out.append(trace("mailbox-solicited-grant-bypass-is-single-use",
                     "One introduction, one answer: the entry is consumed, so a second grant naming it is unsolicited again.",
                     grefs + ["M§5.7"], T, ctx, [
                         (sent_cfg(), [macc(BPH, "cfg-is")], ms()),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (grant_ev("g2", session=SENT), [acc_c(APH, "g2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g3", session=SENT), [acc_c(APH, "g3", 3)], ms([c(1), c(2), c(3)])),
                         (grant_ev("g4", session=SENT), limited("g4"), ms([c(1), c(2), c(3)])),
                     ]))
    out.append(trace("mailbox-introductions-sent-survives-restart",
                     "What a mailbox answers from is durable (spec-gap 59): the introductions its owner sent are, too.",
                     grefs + ["M§6.6"], T, ctx, [
                         (sent_cfg(), [macc(BPH, "cfg-is")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         ({"restart": {}}, [], ms([c(1), c(2)])),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 3)], ms([c(1), c(2), c(3)])),
                     ]))
    def to_cfg(label="cfg-in", to=ALICE, **more):
        return {"config": {"id": uid(label), "device": BPH, "introductions": [{"id": SENT, "to": to}], **more}}
    out.append(trace("mailbox-solicited-grant-from-the-identity-introduced-to",
                     "The owner's device lists the introduction with the identity it was sent to. That identity's grant is the "
                     "answer asked for: stored though its sender is over its budget (spec-gap 239).", grefs + ["M§5.7"], T, ctx, [
                         (to_cfg(), [macc(BPH, "cfg-in")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (intro_ev("i3"), limited("i3"), ms([c(1), c(2)])),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 3)], ms([c(1), c(2), c(3)])),
                     ]))
    out.append(trace("mailbox-grant-from-another-identity-is-unsolicited",
                     "The introduction went to Carol. A grant naming it from Alice is not its answer: it takes the introduction "
                     "budget like any unsolicited grant, twice stored and then limited, and the entry stays, so Carol's grant, "
                     "which is the answer, is stored whatever the inbox has taken (spec-gap 239). Her second grant naming it finds "
                     "no entry and is unsolicited: stored at the inbox's limit, the oldest counted item giving way "
                     "(spec-gap 240; it was answered policy.rate-limited).", grefs + ["M§5.7"], T, ctx, [
                         (to_cfg(to=CAROL), [macc(BPH, "cfg-in")], ms()),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (grant_ev("g2", session=SENT), [acc_c(APH, "g2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g3", session=SENT), limited("g3"), ms([c(1), c(2)])),
                         ({"first_contact": {**grant_ev("g4", session=SENT)["first_contact"], "from": CPH, "sender_identity": CAROL}},
                          [acc_c(CPH, "g4", 3)], ms([c(1), c(2), c(3)])),
                         ({"first_contact": {**grant_ev("g5", session=SENT)["first_contact"], "from": CPH, "sender_identity": CAROL}},
                          [acc_c(CPH, "g5", 4)], ms([c(2), c(3), c(4)])),
                     ]))
    out.append(trace("mailbox-introductions-survive-restart-and-win-over-the-bare-list",
                     "The entries are durable, and an id listed both ways is held to its `to`: after a restart Alice's grant "
                     "naming an introduction sent to Carol is still unsolicited.", grefs + ["M§5.7", "M§6.6"], T, ctx, [
                         (to_cfg(to=CAROL, introductions_sent=[SENT]), [macc(BPH, "cfg-in")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         ({"restart": {}}, [], ms([c(1), c(2)])),
                         (grant_ev("g1", session=SENT), limited("g1"), ms([c(1), c(2)])),
                     ]))
    carol_grant = lambda label, session=SENT: {"first_contact": {**grant_ev(label, session=session)["first_contact"], "from": CPH, "sender_identity": CAROL}}
    out.append(trace("mailbox-introduction-listed-both-ways-one-answer",
                     "An id listed both ways is one introduction: Carol's answer consumes both entries, so a later grant naming "
                     "it is unsolicited, counted from the first (two stored, the third limited).", grefs + ["M§5.7"], T, ctx, [
                         (to_cfg(to=CAROL, introductions_sent=[SENT]), [macc(BPH, "cfg-in")], ms()),
                         (carol_grant("g1"), [acc_c(CPH, "g1", 1)], ms([c(1)])),
                         (grant_ev("g2", session=SENT), [acc_c(APH, "g2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g3", session=SENT), [acc_c(APH, "g3", 3)], ms([c(1), c(2), c(3)])),
                         (grant_ev("g4", session=SENT), limited("g4"), ms([c(1), c(2), c(3)])),
                     ]))
    HELD = uid("grant-held")

    def held_cfg(frm=ALICE, **more):
        return {"config": {"id": uid("cfg-gh"), "device": BPH, "grants_held": [{"id": HELD, "from": frm}], **more}}
    out.append(trace("mailbox-grant-following-a-held-grant",
                     "The owner's device lists a grant it holds from Alice. Alice's grant that follows it is an existing "
                     "contact's: stored though the inbox and Alice are over their budget. Its id takes the entry's place, so "
                     "the grant that follows that one is stored too; one that names the first again is unsolicited, and "
                     "limited (spec-gap 241).", grefs + ["M§5.7"], T, ctx, [
                         (held_cfg(), [macc(BPH, "cfg-gh")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (intro_ev("i3"), limited("i3"), ms([c(1), c(2)])),
                         (grant_ev("g1", session=HELD), [acc_c(APH, "g1", 3)], ms([c(1), c(2), c(3)])),
                         (grant_ev("g2", session=uid("g1")), [acc_c(APH, "g2", 4)], ms([c(1), c(2), c(3), c(4)])),
                         (grant_ev("g3", session=HELD), limited("g3"), ms([c(1), c(2), c(3), c(4)])),
                     ]))
    out.append(trace("mailbox-grant-following-a-held-grant-from-another-identity",
                     "The held grant is Carol's. Alice's grants naming it are unsolicited: two stored, the third limited, and "
                     "the entry stays, so Carol's follower is stored whatever the inbox has taken. Carol's next grant naming "
                     "the first one again finds no entry and is unsolicited: stored at the inbox's limit, the oldest counted "
                     "item giving way (spec-gaps 241, 240).", grefs + ["M§5.7"], T, ctx, [
                         (held_cfg(frm=CAROL), [macc(BPH, "cfg-gh")], ms()),
                         (grant_ev("g1", session=HELD), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (grant_ev("g2", session=HELD), [acc_c(APH, "g2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g3", session=HELD), limited("g3"), ms([c(1), c(2)])),
                         (carol_grant("g4", session=HELD), [acc_c(CPH, "g4", 3)], ms([c(1), c(2), c(3)])),
                         (carol_grant("g5", session=HELD), [acc_c(CPH, "g5", 4)], ms([c(2), c(3), c(4)])),
                     ]))
    out.append(trace("mailbox-grant-following-an-unlisted-grant",
                     "With nothing listed, a grant that follows a grant is counted like any unsolicited grant.", grefs, T, ctx, [
                         (grant_ev("g1", session=HELD), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (grant_ev("g2", session=uid("g1")), [acc_c(APH, "g2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g3", session=uid("g2")), limited("g3"), ms([c(1), c(2)])),
                     ]))
    out.append(trace("mailbox-grants-held-survive-restart",
                     "The list is durable, and so is the entry a follower left in its place.", grefs + ["M§5.7", "M§6.6"], T, ctx, [
                         (held_cfg(), [macc(BPH, "cfg-gh")], ms()),
                         ({"restart": {}}, [], ms()),
                         (grant_ev("g1", session=HELD), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (intro_ev("i1"), [acc_c(APH, "i1", 2)], ms([c(1), c(2)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 3)], ms([c(1), c(2), c(3)])),
                         ({"restart": {}}, [], ms([c(1), c(2), c(3)])),
                         (grant_ev("g2", session=uid("g1")), [acc_c(APH, "g2", 4)], ms([c(1), c(2), c(3), c(4)])),
                     ]))
    out.append(trace("mailbox-grant-following-an-introductions-answer",
                     "Alice answers the introduction the owner sent her: the mailbox enters her grant as one the owner holds. "
                     "What she sends next follows it and is stored though she is over her budget; Carol's grant naming it "
                     "is unsolicited, and the oldest counted item gives way to it (spec-gaps 240, 241).", grefs + ["M§5.7"], T, ctx, [
                         (to_cfg(), [macc(BPH, "cfg-in")], ms()),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (intro_ev("i1"), [acc_c(APH, "i1", 2)], ms([c(1), c(2)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 3)], ms([c(1), c(2), c(3)])),
                         ({"restart": {}}, [], ms([c(1), c(2), c(3)])),
                         (carol_grant("g2", session=uid("g1")), [acc_c(CPH, "g2", 4)], ms([c(1), c(3), c(4)])),
                         (grant_ev("g3", session=uid("g1")), [acc_c(APH, "g3", 5)], ms([c(1), c(3), c(4), c(5)])),
                         (grant_ev("g4", session=uid("g3")), [acc_c(APH, "g4", 6)], ms([c(1), c(3), c(4), c(5), c(6)])),
                     ]))
    out.append(trace("mailbox-grant-following-an-answer-from-nobody-named",
                     "An introduction listed by its id alone does not say whose answer is expected: the grant that answers it is "
                     "solicited and is not entered, so the one that follows it is counted.", grefs + ["M§5.7"], T, ctx, [
                         ({"config": {"id": uid("cfg-in"), "device": BPH, "introductions_sent": [SENT]}}, [macc(BPH, "cfg-in")], ms()),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (intro_ev("i1"), [acc_c(APH, "i1", 2)], ms([c(1), c(2)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 3)], ms([c(1), c(2), c(3)])),
                         (grant_ev("g2", session=uid("g1")), limited("g2"), ms([c(1), c(2), c(3)])),
                     ]))
    drop = lambda who, **more: {"config": {"id": uid("cfg-dc"), "device": BPH, "dropped_contacts": [who], **more}}
    out.append(trace("mailbox-dropped-contact-is-first-contact-again",
                     "Alice's grant has followed one the owner holds. The owner drops her: her next follower, which names the "
                     "latest entry, is unsolicited and limited, after a restart too. Carol's entry stays (spec-gap 241).",
                     grefs + ["M§5.7", "M§6.6"], T, ctx, [
                         (held_cfg(), [macc(BPH, "cfg-gh")], ms()),
                         ({"config": {"id": uid("cfg-g2"), "device": BPH, "grants_held": [{"id": uid("held-c"), "from": CAROL}]}},
                          [macc(BPH, "cfg-g2")], ms()),
                         (grant_ev("g1", session=HELD), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (drop(ALICE), [macc(BPH, "cfg-dc")], ms([c(1)])),
                         ({"restart": {}}, [], ms([c(1)])),
                         (intro_ev("i1"), [acc_c(APH, "i1", 2)], ms([c(1), c(2)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 3)], ms([c(1), c(2), c(3)])),
                         (grant_ev("g2", session=uid("g1")), limited("g2"), ms([c(1), c(2), c(3)])),
                         (carol_grant("g3", session=uid("held-c")), [acc_c(CPH, "g3", 4)], ms([c(1), c(2), c(3), c(4)])),
                     ]))
    out.append(trace("mailbox-dropped-contact-introduction-entry-goes",
                     "The owner drops an identity it has introduced itself to: that identity's answer is unsolicited.",
                     grefs + ["M§5.7"], T, ctx, [
                         (to_cfg(), [macc(BPH, "cfg-in")], ms()),
                         (drop(ALICE), [macc(BPH, "cfg-dc")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g1", session=SENT), limited("g1"), ms([c(1), c(2)])),
                     ]))
    out.append(trace("mailbox-dropped-contact-introduction-listed-both-ways",
                     "The introduction to the dropped identity was listed both ways: both entries go, so a grant that names it is "
                     "unsolicited: it is counted, and the oldest counted item gives way to it.", grefs + ["M§5.7"], T, ctx, [
                         (to_cfg(introductions_sent=[SENT]), [macc(BPH, "cfg-in")], ms()),
                         (drop(ALICE), [macc(BPH, "cfg-dc")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (carol_grant("g1", session=SENT), [acc_c(CPH, "g1", 3)], ms([c(2), c(3)])),
                     ]))
    out.append(trace("mailbox-dropped-contact-listed-in-the-same-message",
                     "What a message drops goes before what it lists is added: one that drops Alice and lists a grant held from "
                     "her leaves that entry alone.", grefs + ["M§5.7"], T, ctx, [
                         (held_cfg(), [macc(BPH, "cfg-gh")], ms()),
                         (drop(ALICE, grants_held=[{"id": uid("held-2"), "from": ALICE}]), [macc(BPH, "cfg-dc")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g1", session=HELD), limited("g1"), ms([c(1), c(2)])),
                         (grant_ev("g2", session=uid("held-2")), [acc_c(APH, "g2", 3)], ms([c(1), c(2), c(3)])),
                     ]))
    out.append(trace("mailbox-solicited-grant-deposited-again",
                     "Alice's follower is deposited twice, the first `accepted` lost: the second is solicited too, whatever the "
                     "budgets have taken, and changes no entry, so the next follower is as well. Once that one has taken the "
                     "entry's place, the older grant deposited again is counted (spec-gap 241).", grefs + ["M§5.7"], T, ctx, [
                         (held_cfg(), [macc(BPH, "cfg-gh")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g1", session=HELD), [acc_c(APH, "g1", 3)], ms([c(1), c(2), c(3)])),
                         (grant_ev("g1", session=HELD), [acc_c(APH, "g1", 4)], ms([c(1), c(2), c(3), c(4)])),
                         (grant_ev("g2", session=uid("g1")), [acc_c(APH, "g2", 5)], ms([c(1), c(2), c(3), c(4), c(5)])),
                         (grant_ev("g1", session=HELD), limited("g1"), ms([c(1), c(2), c(3), c(4), c(5)])),
                     ]))
    out.append(trace("mailbox-held-grant-deposited-again-naming-anothers-introduction",
                     "Alice deposits a grant the owner has listed as held from her. Its `session` names an introduction sent to "
                     "Carol, which makes it no answer; its own id makes it one deposited again. Carol's answer is still awaited.",
                     grefs + ["M§5.7"], T, ctx, [
                         ({"config": {"id": uid("cfg-gh"), "device": BPH, "introductions": [{"id": SENT, "to": CAROL}],
                                      "grants_held": [{"id": uid("g1"), "from": ALICE}]}}, [macc(BPH, "cfg-gh")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 3)], ms([c(1), c(2), c(3)])),
                         (carol_grant("g2", session=SENT), [acc_c(CPH, "g2", 4)], ms([c(1), c(2), c(3), c(4)])),
                     ]))
    out.append(trace("mailbox-introductions-answer-deposited-again",
                     "The grant that answers a listed introduction, deposited twice: its entry is the mailbox's own, and the "
                     "second is solicited. Carol's grant under the same id is not hers to repeat: it is counted, and the oldest "
                     "counted item gives way to it.",
                     grefs + ["M§5.7"], T, ctx, [
                         (to_cfg(), [macc(BPH, "cfg-in")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 3)], ms([c(1), c(2), c(3)])),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 4)], ms([c(1), c(2), c(3), c(4)])),
                         (carol_grant("g1"), [acc_c(CPH, "g1", 5)], ms([c(2), c(3), c(4), c(5)])),
                     ]))
    out.append(trace("mailbox-grants-held-introduction-entry-first",
                     "An id is looked for among the introductions first: listed as an introduction sent to Carol and as a grant "
                     "held from Alice, it is an introduction, and Alice's grant naming it is unsolicited.", grefs + ["M§5.7"], T, ctx, [
                         ({"config": {"id": uid("cfg-gh"), "device": BPH, "introductions": [{"id": HELD, "to": CAROL}],
                                      "grants_held": [{"id": HELD, "from": ALICE}]}}, [macc(BPH, "cfg-gh")], ms()),
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2"), [acc_c(APH, "i2", 2)], ms([c(1), c(2)])),
                         (grant_ev("g1", session=HELD), limited("g1"), ms([c(1), c(2)])),
                     ]))
    out.append(trace("mailbox-introduction-inbox-bound-oldest-gives-way",
                     "At the bounded inbox (§19.4 RECOMMENDED 16) an introduction is stored and the oldest one held gives way "
                     "(spec-gap 240; this vector was `mailbox-introduction-inbox-bound-silent` and held the old ones).",
                     ["§19.4"], T, mbx_ctx(intro_limit=10, inbox_cap=2), [
                         (intro_ev("i1", sender=CAROL, device=CPH), [acc_c(CPH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2", sender=MALLORY, device=MPH), [acc_c(MPH, "i2", 2)], ms([c(1), c(2)])),
                         (intro_ev("i3"), [acc_c(APH, "i3", 3)], ms([c(2), c(3)])),
                     ]))
    tok = lambda label, **kw: {"first_contact": {**intro_ev(label, **kw)["first_contact"], "token": True}}
    cap2 = mbx_ctx(intro_limit=2, intro_window=3600, inbox_cap=2)
    out.append(trace("mailbox-introduction-with-a-token-is-outside-the-bounds",
                     "An introduction bearing a valid contact token is not counted, for its sender or for the inbox, makes "
                     "nothing give way and never gives way itself (spec-gap 240).", ["§19.4", "M§14.3"], T, cap2, [
                         (intro_ev("i1", sender=CAROL, device=CPH), [acc_c(CPH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2", sender=MALLORY, device=MPH), [acc_c(MPH, "i2", 2)], ms([c(1), c(2)])),
                         (tok("i3"), [acc_c(APH, "i3", 3)], ms([c(1), c(2), c(3)])),
                         (tok("i4"), [acc_c(APH, "i4", 4)], ms([c(1), c(2), c(3), c(4)])),
                         (intro_ev("i5"), [acc_c(APH, "i5", 5)], ms([c(2), c(3), c(4), c(5)])),
                         (intro_ev("i6", sender=CAROL, device=CPH), [acc_c(CPH, "i6", 6)], ms([c(3), c(4), c(5), c(6)])),
                         (intro_ev("i7", sender=MALLORY, device=MPH), [acc_c(MPH, "i7", 7)], ms([c(3), c(4), c(6), c(7)])),
                     ]))
    out.append(trace("mailbox-introduction-inbox-limit-passes-with-its-window",
                     "The inbox's limit is of a window: once it has passed, an introduction is stored beside what is held, "
                     "until the hold bound, where the oldest gives way.", ["§19.4", "M§14.3"], T, ctx, [
                         (intro_ev("i1", sender=CAROL, device=CPH), [acc_c(CPH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2", sender=MALLORY, device=MPH), [acc_c(MPH, "i2", 2)], ms([c(1), c(2)])),
                         ({"advance": 3600}, [], ms([c(1), c(2)])),
                         (intro_ev("i3"), [acc_c(APH, "i3", 3)], ms([c(1), c(2), c(3)])),
                         (intro_ev("i4", sender=CAROL, device=CPH), [acc_c(CPH, "i4", 4)], ms([c(2), c(3), c(4)])),
                     ]))
    out.append(trace("mailbox-unsolicited-grant-is-held-in-the-same-bound",
                     "An unsolicited grant is a stranger's write like an introduction: it counts toward the hold bound and "
                     "gives way in its turn.", ["§19.4", "M§14.1"], T, mbx_ctx(intro_limit=10, inbox_cap=2), [
                         (intro_ev("i1", sender=CAROL, device=CPH), [acc_c(CPH, "i1", 1)], ms([c(1)])),
                         (grant_ev("g1"), [acc_c(APH, "g1", 2)], ms([c(1), c(2)])),
                         (intro_ev("i2", sender=MALLORY, device=MPH), [acc_c(MPH, "i2", 3)], ms([c(2), c(3)])),
                         (intro_ev("i3", sender=MALLORY, device=MPH), [acc_c(MPH, "i3", 4)], ms([c(3), c(4)])),
                     ]))
    out.append(trace("mailbox-solicited-grant-never-gives-way",
                     "A solicited grant is not counted and does not give way.", ["§19.4", "M§14.1"], T,
                     mbx_ctx(intro_limit=10, inbox_cap=1), [
                         (sent_cfg(), [macc(BPH, "cfg-is")], ms()),
                         (grant_ev("g1", session=SENT), [acc_c(APH, "g1", 1)], ms([c(1)])),
                         (intro_ev("i1", sender=CAROL, device=CPH), [acc_c(CPH, "i1", 2)], ms([c(1), c(2)])),
                         (intro_ev("i2", sender=MALLORY, device=MPH), [acc_c(MPH, "i2", 3)], ms([c(1), c(3)])),
                     ]))
    out.append(trace("mailbox-introduction-inboxes-apart",
                     "The inbox is the recipient's: with a bound of one, an introduction for another identity the mailbox "
                     "serves is held beside Bob's, and the next one for Bob takes the place of Bob's.", ["§19.4"], T,
                     mbx_ctx(intro_limit=10, inbox_cap=1, serves=[BOB, CAROL]), [
                         (intro_ev("i1"), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         (intro_ev("i2", sender=MALLORY, device=MPH, recipient=CAROL), [acc_c(MPH, "i2", 2)], ms([c(1), c(2)])),
                         (intro_ev("i3", sender=MALLORY, device=MPH), [acc_c(MPH, "i3", 3)], ms([c(2), c(3)])),
                     ]))
    out.append(trace("mailbox-introduction-inbox-bound-of-none",
                     "A bound of 0 holds no counted introduction: accepted, without a cursor, and not held. One bearing a "
                     "valid token is held.", ["§19.4"], T, mbx_ctx(intro_limit=10, inbox_cap=0), [
                         (intro_ev("i1", sender=CAROL, device=CPH), [macc(CPH, "i1")], ms()),
                         (tok("i2"), [acc_c(APH, "i2", 1)], ms([c(1)])),
                     ]))
    out.append(trace("mailbox-introduction-dropped-at-expiry",
                     "A held introduction is kept only until its envelope expires: kept a second before its expires_at, "
                     "dropped at it (§12.9, spec-gap 141).", ["§19.4", "§12.9"], T, ctx, [
                         (intro_ev("i1", exp=NOW + 600), [acc_c(APH, "i1", 1)], ms([c(1)])),
                         ({"advance": 599}, [], ms([c(1)])),
                         ({"advance": 1}, [], ms()),
                     ]))
    out.append(trace("mailbox-grant-stored-for-owner",
                     "A grant answering the owner's introduction is stored for the owner the same way.", ["M§14.1", "§19.4"], T,
                     mbx_ctx(owner=ALICE, serves=[ALICE], devices=[APH], intro_limit=2, intro_window=3600, inbox_cap=3), [
                         (intro_ev("g1", sender=BOB, device=BPH, recipient=ALICE, kind="grant", exp=NOW + 30), [acc_c(BPH, "g1", 1)], ms([c(1)])),
                     ]))
    return out


# ---------------------------------------------------------------- revoking a device delegation (M§12.4, §7.4; spec-gap 57)

def revocation_vectors():
    from .. import envelope as E
    from .common import default_context
    out = []
    bob_key = F.KEYS["bob"]
    msg_caps = ("dsip.signaling", "dsip.messaging")
    deleg = lambda device, ia=NOW - 86400: F.make_delegation(bob_key, F.BOB_WEB, device, capabilities=msg_caps, issued_at=ia,
                                                              signer_kid=F.web_kid(F.BOB_WEB))

    def revocation(device=BLA, revoked_at=NOW - 60, signer=None, kid=None, subject=F.BOB_WEB, frm=None, label="rev"):
        p = {"dsip": {**VERSION, "profiles": ["messaging/2.0"]}, "type": "delegation-revocation", "id": uid(label, revoked_at),
             "from": frm or subject, "subject": subject, "device": device, "revoked_at": revoked_at, "reason": "lost",
             "issued_at": revoked_at, "expires_at": revoked_at + 300}
        return E.sign(p, signer or bob_key, kid or F.web_kid(F.BOB_WEB))

    # The record, its verification stage and the binding it affects are core v0.8 (§7.4): envelope/delegation-revoked-*,
    # payload/delegation-revocation-*, semantic/delegation-revocation-*. What stays here is the mailbox's reaction.
    R = ["§7.4", "M§12.4", "M§4.3"]
    T = "mailbox-trace"
    out.append(trace("mailbox-revoked-device-closed-and-forgotten",
                     "An owner device's mailbox-config carrying a revocation closes the revoked device's live binding now, drops it "
                     "from the registered devices and discards its KeyPackages.", R + ["M§5.7", "M§5.5"], T,
                     mbx_ctx(key_packages={BLA: {"one_time": 2, "last_resort": True}, BPH: {"one_time": 1}}), [
                         ({"sync": {"id": uid("s1"), "device": BLA, "since": None, "live": True}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s1"), "cursors": [], "next": None}}],
                          ms(kps={BLA: {"one_time": 2, "last_resort": True}, BPH: {"one_time": 1, "last_resort": False}})),
                         ({"config": {"id": uid("cfg"), "device": BPH, "revoked_devices": [BLA]}},
                          [macc(BPH, "cfg"), {"close": {"device": BLA, "reason": "delegation-revoked"}}],
                          ms(kps={BPH: {"one_time": 1, "last_resort": False}})),
                         ({"kp_fetch": {"id": uid("f1"), "from": CPH, "from_identity": BOB, "target": BOB, "grant": None}},
                          [{"key_packages": {"to": CPH, "in_reply_to": uid("f1"), "devices": {BPH: "one-time"}}}],
                          ms(kps={BPH: {"one_time": 0, "last_resort": False}})),
                     ]))
    out.append(trace("mailbox-revoked-device-uploads-no-key-packages",
                     "A revoked device that has no live binding: nothing is closed, it is forgotten with its KeyPackages, and an "
                     "upload from it, no registered device now, is refused and leaves nothing.", ["M§5.5", "M§5.7"], T,
                     mbx_ctx(key_packages={BLA: {"one_time": 2, "last_resort": True}}), [
                         ({"config": {"id": uid("cfg"), "device": BPH, "revoked_devices": [BLA]}}, [macc(BPH, "cfg")], ms()),
                         ({"kp_upload": {"id": uid("u1"), "device": BLA, "count": 2, "last_resort": True}},
                          [{"error": {"to": BLA, "in_reply_to": uid("u1"), "reason": "policy.blocked"}}], ms()),
                         ({"kp_fetch": {"id": uid("f1"), "from": CPH, "from_identity": BOB, "target": BOB, "grant": None}},
                          [{"error": {"to": CPH, "in_reply_to": uid("f1"), "reason": "mailbox.no-key-packages"}}], ms()),
                     ]))
    kp1 = ms(kps={BLA: {"one_time": 1, "last_resort": False}})
    blocked = lambda label, dev=BLA: [{"error": {"to": dev, "in_reply_to": uid(label), "reason": "policy.blocked"}}]
    out.append(trace("mailbox-binding-ends-with-its-delegation",
                     "A device's access lasts as long as the delegation it bound with (`context.delegation_until`). A second "
                     "before its end nothing happens; at it the live binding is closed and the device's owner operations are "
                     "refused, while its registration and KeyPackages stay and the other device is untouched. Bound again "
                     "with a delegation that verifies, it is served (M§4.3, §7.4, spec-gap 234).", R, T,
                     {**mbx_ctx(key_packages={BLA: {"one_time": 1}}), "delegation_until": {BLA: NOW + 100}}, [
                         ({"sync": {"id": uid("s1"), "device": BLA, "since": None, "live": True}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], kp1),
                         ({"advance": 99}, [], kp1),
                         ({"advance": 1}, [{"close": {"device": BLA, "reason": "delegation-expired"}}], kp1),
                         ({"sync": {"id": uid("s2"), "device": BLA, "since": None, "live": True}}, blocked("s2"), kp1),
                         ({"kp_upload": {"id": uid("u1"), "device": BLA, "count": 1}}, blocked("u1"), kp1),
                         ({"config": {"id": uid("cfg"), "device": BLA, "revoked_devices": [BPH]}}, blocked("cfg"), kp1),
                         ({"forward": {"id": uid("fw"), "device": BLA, "identity": BOB, "group": GROUP, "to": HUB_A}}, blocked("fw"), kp1),
                         ({"sync": {"id": uid("s3"), "device": BPH, "since": None, "live": False}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s3"), "cursors": [], "next": None}}], kp1),
                         ({"delegation": {"device": BLA, "until": NOW + 5000}}, [], kp1),
                         ({"sync": {"id": uid("s4"), "device": BLA, "since": None, "live": True}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s4"), "cursors": [], "next": None}}], kp1),
                         ({"advance": 4000}, [], kp1),
                     ]))
    out.append(trace("mailbox-delegation-ends-while-not-bound",
                     "A device with no live binding when its delegation ends is closed nowhere, and its next owner operation "
                     "is refused all the same.", R, T,
                     {**mbx_ctx(key_packages={BLA: {"one_time": 1}}), "delegation_until": {BLA: NOW + 100}}, [
                         ({"sync": {"id": uid("s1"), "device": BLA, "since": None, "live": False}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], kp1),
                         ({"advance": 100}, [], kp1),
                         ({"sync": {"id": uid("s2"), "device": BLA, "since": None, "live": False}}, blocked("s2"), kp1),
                     ]))
    return out


# ---------------------------------------------------------------- a committing device and the hub's answer (M§6.5, spec-gap 58)

def commit_retry_vectors():
    out = []
    T = "commit-retry-trace"
    ctx = {"component": "commit-retry", "max_attempts": 3}
    refs = ["M§6.5", "§15.3"]
    ans = lambda reason=None: {"answer": {"reason": reason} if reason else {}}
    synced = lambda needed=True: {"synced": {"still_needed": needed}}
    st = lambda attempt, state: {"attempt": attempt, "state": state}
    retry = [{"discard": {}}, {"sync": {}}]
    out.append(trace("commit-retry-accepted", "A commit the hub accepts is merged; nothing else happens.", refs, T, ctx, [
        (ans(), [{"merge": {}}], st(1, "merged")),
    ]))
    out.append(trace("commit-retry-conflict-reproposed",
                     "On mailbox.commit-conflict the device discards its pending commit, syncs until the winning commit is processed, "
                     "and re-proposes at the new epoch.", refs, T, ctx, [
                         (ans("mailbox.commit-conflict"), retry, st(1, "syncing")),
                         (synced(), [{"repropose": {"attempt": 2}}], st(2, "pending")),
                         (ans(), [{"merge": {}}], st(2, "merged")),
                     ]))
    out.append(trace("commit-retry-conflict-no-longer-needed",
                     "If the winning commit already did what this one meant to (the identity is already added), nothing is re-proposed.",
                     refs, T, ctx, [
                         (ans("mailbox.commit-conflict"), retry, st(1, "syncing")),
                         (synced(False), [{"done": "no-longer-needed"}], st(1, "done")),
                     ]))
    out.append(trace("commit-retry-stale-epoch-like-conflict",
                     "mailbox.stale-epoch means the device was further behind; it is handled the same way.", refs, T, ctx, [
                         (ans("mailbox.stale-epoch"), retry, st(1, "syncing")),
                         (synced(), [{"repropose": {"attempt": 2}}], st(2, "pending")),
                         (ans(), [{"merge": {}}], st(2, "merged")),
                     ]))
    out.append(trace("commit-retry-bounded",
                     "At most three proposals in all: a third conflict is surfaced, so contention cannot loop forever.", refs, T, ctx, [
                         (ans("mailbox.commit-conflict"), retry, st(1, "syncing")),
                         (synced(), [{"repropose": {"attempt": 2}}], st(2, "pending")),
                         (ans("mailbox.stale-epoch"), retry, st(2, "syncing")),
                         (synced(), [{"repropose": {"attempt": 3}}], st(3, "pending")),
                         (ans("mailbox.commit-conflict"), [{"discard": {}}, {"surface": "mailbox.commit-conflict"}], st(3, "surfaced")),
                     ]))
    out.append(trace("commit-retry-blocked-surfaces",
                     "policy.blocked (the commit broke M§7.3 or failed validation) is discarded and surfaced, never retried.", refs, T, ctx, [
                         (ans("policy.blocked"), [{"discard": {}}, {"surface": "policy.blocked"}], st(1, "surfaced")),
                     ]))
    out.append(trace("commit-retry-registered-mailbox-condition-surfaces",
                     "A registered mailbox condition that is not about ordering (quota) is surfaced without retry.", refs, T, ctx, [
                         (ans("mailbox.quota-exceeded"), [{"discard": {}}, {"surface": "mailbox.quota-exceeded"}], st(1, "surfaced")),
                     ]))
    out.append(trace("commit-retry-unknown-mailbox-condition-retries-once",
                     "An unregistered mailbox condition takes the category fallback: re-sync, retry once, then surface.", refs, T, ctx, [
                         (ans("mailbox.hub-draining"), retry, st(1, "syncing")),
                         (synced(), [{"repropose": {"attempt": 2}}], st(2, "pending")),
                         (ans("mailbox.hub-draining"), [{"discard": {}}, {"surface": "mailbox.hub-draining"}], st(2, "surfaced")),
                     ]))
    out.append(trace("commit-retry-unknown-mailbox-condition-after-a-conflict",
                     "The category fallback's one retry is its own: an unregistered mailbox condition met after a conflict's "
                     "re-proposal is still retried once, inside the bound of three proposals.", refs, T, ctx, [
                         (ans("mailbox.commit-conflict"), retry, st(1, "syncing")),
                         (synced(), [{"repropose": {"attempt": 2}}], st(2, "pending")),
                         (ans("mailbox.hub-draining"), retry, st(2, "syncing")),
                         (synced(), [{"repropose": {"attempt": 3}}], st(3, "pending")),
                         (ans("mailbox.hub-draining"), [{"discard": {}}, {"surface": "mailbox.hub-draining"}], st(3, "surfaced")),
                     ]))
    out.append(trace("commit-retry-fallback-retry-stays-inside-the-bound",
                     "At most three proposals for one operation, whatever the refusals were: after two conflicts the third "
                     "proposal is the last, so an unregistered mailbox condition is surfaced, not retried (found by fuzz.py: "
                     "the fallback's retry escaped the bound in two implementations).", refs, T, ctx, [
                         (ans("mailbox.commit-conflict"), retry, st(1, "syncing")),
                         (synced(), [{"repropose": {"attempt": 2}}], st(2, "pending")),
                         (ans("mailbox.stale-epoch"), retry, st(2, "syncing")),
                         (synced(), [{"repropose": {"attempt": 3}}], st(3, "pending")),
                         (ans("mailbox.hub-draining"), [{"discard": {}}, {"surface": "mailbox.hub-draining"}], st(3, "surfaced")),
                     ]))
    out.append(trace("commit-retry-unknown-category-surfaces",
                     "An unrecognized category is session.failed to this device: surfaced without retry.", refs, T, ctx, [
                         (ans("x-hubs.overloaded"), [{"discard": {}}, {"surface": "x-hubs.overloaded"}], st(1, "surfaced")),
                     ]))
    return out


# ---------------------------------------------------------------- a service restart and hub redelivery (M§5, M§6.5; spec-gap 59)

def restart_vectors():
    out = []
    RESTART = {"restart": {}}
    J = {GROUP: "joined"}
    QJ = {GROUP: {"hub": HUB_A, "state": "joined"}}
    T = "mailbox-trace"
    R = ["M§5.4", "M§6.6"]

    def sync_ev(label, device, since=None, **kw):
        return {"sync": {"id": uid(label), "device": device, "since": since, **kw}}

    def items(device, label, cursors, nxt=None):
        return {"items": {"to": device, "in_reply_to": uid(label), "cursors": list(cursors), "next": nxt}}

    push = lambda device, cur: {"push": {"to": device, "cursor": cur}}

    out.append(trace("mailbox-restart-keeps-items-cursors-acks-registrations",
                     "A mailbox restart keeps its items, cursor counter, per-device acknowledgements and group registrations: "
                     "queue-mode deletion still waits for the device that acknowledged before the restart, and new items continue "
                     "the cursor sequence.", R + ["M§4.4"], T, mbx_ctx(mode="queue", groups=QJ), [
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         (sync_ev("s1", BPH, c(2), ack_through=c(2)), [items(BPH, "s1", [])], ms([c(1), c(2)], J)),
                         (RESTART, [], ms([c(1), c(2)], J)),
                         (sync_ev("s2", BLA, c(1), ack_through=c(1)), [items(BLA, "s2", [c(2)])], ms([c(2)], J)),
                         (hubdep("h3", 3), [macc(HUB_A, "h3", c(3))], ms([c(2), c(3)], J)),
                     ]))
    out.append(trace("mailbox-restart-drops-live-bindings",
                     "Live bindings are connections and do not survive a restart: nothing is pushed until the device syncs live again, "
                     "and what arrived meanwhile is returned by that sync.", R + ["M§9.1"], T, mbx_ctx(groups=QJ), [
                         (sync_ev("s1", BPH, live=True), [items(BPH, "s1", [])], ms([], J)),
                         (RESTART, [], ms([], J)),
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (sync_ev("s2", BPH, live=True), [items(BPH, "s2", [c(1)])], ms([c(1)], J)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(2)), push(BPH, c(2))], ms([c(1), c(2)], J)),
                     ]))
    out.append(trace("mailbox-restart-pending-ttl-continues",
                     "A pending group's age is kept across a restart: pending_group_ttl counts from the welcome, not from the restart.",
                     R, T, mbx_ctx(), [
                         (welcome(grant_=grant()), [macc(CPH, "w1", c(1))], ms([c(1)], {GROUP: "pending"})),
                         ({"advance": 604000}, [], ms([c(1)], {GROUP: "pending"})),
                         (RESTART, [], ms([c(1)], {GROUP: "pending"})),
                         ({"advance": 800}, [], ms([c(1)], {GROUP: "pending"})),
                         ({"advance": 1}, [], ms()),
                     ]))
    KP = {BPH: {"one_time": 1, "last_resort": True}}
    out.append(trace("mailbox-restart-keeps-key-packages-revoked-grants-archive-index",
                     "KeyPackages, revoked grants and the archive index survive a restart: a revoked grant stays revoked, a KeyPackage "
                     "served once is not served again, and a second archive for the same (group, seq) is still a duplicate.",
                     R + ["M§5.5", "M§5.7", "M§12.2"], T, mbx_ctx(key_packages=KP), [
                         ({"config": {"id": uid("cfg"), "device": BPH, "revoked_grants": [uid("g1")]}}, [macc(BPH, "cfg")],
                          ms(kps={BPH: {"one_time": 1, "last_resort": True}})),
                         ({"kp_fetch": {"id": uid("f1"), "from": CPH, "from_identity": BOB, "target": BOB, "grant": None}},
                          [{"key_packages": {"to": CPH, "in_reply_to": uid("f1"), "devices": {BPH: "one-time"}}}],
                          ms(kps={BPH: {"one_time": 0, "last_resort": True}})),
                         ({"archive": {"id": uid("ar1"), "device": BPH, "ref_group": GROUP, "ref_seq": 42}}, [macc(BPH, "ar1", c(1))],
                          ms([c(1)], kps={BPH: {"one_time": 0, "last_resort": True}})),
                         (RESTART, [], ms([c(1)], kps={BPH: {"one_time": 0, "last_resort": True}})),
                         (welcome(grant_=grant()), [err(CPH, "w1", "policy.first-contact-required")],
                          ms([c(1)], kps={BPH: {"one_time": 0, "last_resort": True}})),
                         ({"kp_fetch": {"id": uid("f2"), "from": CPH, "from_identity": BOB, "target": BOB, "grant": None}},
                          [{"key_packages": {"to": CPH, "in_reply_to": uid("f2"), "devices": {BPH: "last-resort"}}}],
                          ms([c(1)], kps={BPH: {"one_time": 0, "last_resort": True}})),
                         ({"archive": {"id": uid("ar2"), "device": BLA, "ref_group": GROUP, "ref_seq": 42}}, [macc(BLA, "ar2", c(1), dup=True)],
                          ms([c(1)], kps={BPH: {"one_time": 0, "last_resort": True}})),
                     ]))
    ictx = mbx_ctx(intro_limit=1, intro_window=3600, inbox_cap=16)
    intro = lambda label: {"first_contact": {"id": uid(label), "from": APH, "sender_identity": ALICE, "recipient": BOB,
                                             "kind": "introduction", "expires_at": NOW + 604800}}
    out.append(trace("mailbox-restart-keeps-introduction-rate-window",
                     "The first-contact rate window survives a restart, so restarting a mailbox does not reset a sender's allowance.",
                     R + ["§19.4", "M§14.3"], T, ictx, [
                         (intro("i1"), [macc(APH, "i1", c(1))], ms([c(1)])),
                         (RESTART, [], ms([c(1)])),
                         ({"advance": 600}, [], ms([c(1)])),
                         (intro("i2"), [{"error": {"to": APH, "in_reply_to": uid("i2"), "reason": "policy.rate-limited", "retry_after": 3000}}],
                          ms([c(1)])),
                     ]))
    G59 = ["M§6.5", "M§6.6", "M§9.3"]
    out.append(trace("mailbox-hub-deposit-redelivered-idempotent",
                     "A hub retries a fan-out it saw no acknowledgement for, so the same (group, seq) can arrive twice: the second is "
                     "accepted with the original cursor and duplicate, and is neither stored nor pushed again.", G59, T,
                     mbx_ctx(groups=QJ), [
                         (sync_ev("s1", BLA, live=True), [items(BLA, "s1", [])], ms([], J)),
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1)), push(BLA, c(1))], ms([c(1)], J)),
                         (hubdep("h1-retry", 1), [macc(HUB_A, "h1-retry", c(1), dup=True)], ms([c(1)], J)),
                         (hubdep("h2", 2), [macc(HUB_A, "h2", c(2)), push(BLA, c(2))], ms([c(1), c(2)], J)),
                     ]))
    out.append(trace("mailbox-hub-deposit-redelivered-after-deletion",
                     "A redelivery of an item already deleted in queue mode is still a duplicate (the hub delivers in seq order, so a "
                     "seq at or below the group's highest is not new); it carries no cursor and nothing is stored.", G59 + ["M§4.4"], T,
                     mbx_ctx(mode="queue", groups=QJ), [
                         (hubdep("h1", 1), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (sync_ev("s1", BPH, c(1), ack_through=c(1)), [items(BPH, "s1", [])], ms([c(1)], J)),
                         (sync_ev("s2", BLA, c(1), ack_through=c(1)), [items(BLA, "s2", [])], ms([], J)),
                         (hubdep("h1-retry", 1), [macc(HUB_A, "h1-retry", dup=True)], ms([], J)),
                     ]))

    H = "hub-trace"
    RR = {ALICE: [ALA, APH], BOB: [BPH]}
    out.append(trace("hub-restart-resends-unacknowledged-heads",
                     "A hub restart keeps every fan-out queue and re-sends the head of each unacknowledged one (retry before later "
                     "items); acknowledged items are not re-sent.", ["M§6.5"], H, hub_ctx(), [
                         (dep("a1", APH, ALICE, "application", 1), [acc(APH, "a1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, RR, {ALICE: [1], BOB: [1]})),
                         ({"ack": {"identity": ALICE, "seq": 1}}, [], hs(1, 2, RR, {BOB: [1]})),
                         (dep("a2", APH, ALICE, "application", 1), [acc(APH, "a2", 2), fan(ALICE, 2)],
                          hs(1, 3, RR, {ALICE: [2], BOB: [1, 2]})),
                         (RESTART, [fan(ALICE, 2), fan(BOB, 1)], hs(1, 3, RR, {ALICE: [2], BOB: [1, 2]})),
                         ({"ack": {"identity": BOB, "seq": 1}}, [fan(BOB, 2)], hs(1, 3, RR, {ALICE: [2], BOB: [2]})),
                     ]))
    out.append(trace("hub-restart-keeps-epoch-and-digests",
                     "A hub restart keeps the epoch, the sequence counter and the deposit digests: a retried deposit is still a "
                     "duplicate, a commit for the old epoch still conflicts, and new items continue the sequence.",
                     ["M§6.5", "M§9.3"], H, hub_ctx(), [
                         (dep("k1", APH, ALICE, "handshake", 1, commit={"adds": [], "removes": []}),
                          [acc(APH, "k1", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")], hs(2, 2, RR, {ALICE: [1], BOB: [1]})),
                         ({"ack": {"identity": ALICE, "seq": 1}}, [], hs(2, 2, RR, {BOB: [1]})),
                         ({"ack": {"identity": BOB, "seq": 1}}, [], hs(2, 2, RR)),
                         (RESTART, [], hs(2, 2, RR)),
                         (dep("k1-retry", APH, ALICE, "handshake", 1, digest="k1", commit={"adds": [], "removes": []}),
                          [acc(APH, "k1-retry", 1, dup=True)], hs(2, 2, RR)),
                         (dep("k2", BPH, BOB, "handshake", 1, commit={"adds": [], "removes": []}),
                          [err(BPH, "k2", "mailbox.commit-conflict")], hs(2, 2, RR)),
                         (dep("a1", BPH, BOB, "application", 2), [acc(BPH, "a1", 2), fan(ALICE, 2), fan(BOB, 2)],
                          hs(2, 3, RR, {ALICE: [2], BOB: [2]})),
                     ]))
    return out


# ---------------------------------------------------------------- moving a group to another hub (M§7.4; spec-gap 60)

# ---------------------------------------------------------------- the hub cannot be reached (M§9.4; spec-gap 72)

def hub_outage_vectors():
    out = []
    T = "hub-outage-trace"
    refs = ["M§9.4", "M§9.3", "§13.2"]
    ctx = {"component": "hub-outage", "now": NOW}

    def snap(state, pending=(), attempt=0, down_for=None, handover_attempt=0):
        return {"state": state, "pending": list(pending), "attempt": attempt, "down_for": down_for,
                "handover_attempt": handover_attempt}

    def dep(i):
        return {"deposit": {"id": uid(i)}}

    def unreachable(i):
        return {"answer": {"id": uid(i), "reason": "mailbox.hub-unreachable"}}

    def accepted(i):
        return {"answer": {"id": uid(i)}}

    a, b, c = uid("o-a"), uid("o-b"), uid("o-c")
    out.append(trace("hub-outage-pending-and-backoff",
                     "A deposit the mailbox could not hand to the hub stays pending and is re-deposited as the same bytes with the "
                     "§13.2 backoff: 1 s, doubling, 60 s ceiling; the attempt count and the outage's age are visible.", refs, T, ctx, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (unreachable("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         ({"advance": 1}, [{"forward": a}], snap("down", [a], 1, 1)),
                         (unreachable("o-a"), [{"retry_in": 2}], snap("down", [a], 2, 1)),
                         ({"advance": 1}, [], snap("down", [a], 2, 2)),
                         ({"advance": 1}, [{"forward": a}], snap("down", [a], 2, 3)),
                         (unreachable("o-a"), [{"retry_in": 4}], snap("down", [a], 3, 3)),
                         ({"advance": 4}, [{"forward": a}], snap("down", [a], 3, 7)),
                         (unreachable("o-a"), [{"retry_in": 8}], snap("down", [a], 4, 7)),
                         ({"advance": 8}, [{"forward": a}], snap("down", [a], 4, 15)),
                         (unreachable("o-a"), [{"retry_in": 16}], snap("down", [a], 5, 15)),
                         ({"advance": 16}, [{"forward": a}], snap("down", [a], 5, 31)),
                         (unreachable("o-a"), [{"retry_in": 32}], snap("down", [a], 6, 31)),
                         ({"advance": 32}, [{"forward": a}], snap("down", [a], 6, 63)),
                         (unreachable("o-a"), [{"retry_in": 60}], snap("down", [a], 7, 63)),
                         ({"advance": 60}, [{"forward": a}], snap("down", [a], 7, 123)),
                         (unreachable("o-a"), [{"retry_in": 60}], snap("down", [a], 8, 123)),
                     ]))
    out.append(trace("hub-outage-queues-then-flushes-in-order",
                     "While the hub is down, later deposits queue behind the pending one; the first accepted answer ends the "
                     "outage, flushes the queue in order and resets the backoff.", refs + ["M§9.2"], T, ctx, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (unreachable("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         (dep("o-b"), [{"queued": b}], snap("down", [a, b], 1, 0)),
                         (dep("o-c"), [{"queued": c}], snap("down", [a, b, c], 1, 0)),
                         ({"advance": 1}, [{"forward": a}], snap("down", [a, b, c], 1, 1)),
                         (accepted("o-a"), [{"sent": a}, {"forward": b}, {"forward": c}], snap("up", [b, c])),
                         (accepted("o-b"), [{"sent": b}], snap("up", [c])),
                         (accepted("o-c"), [{"sent": c}], snap("up")),
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (unreachable("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                     ]))
    out.append(trace("hub-outage-no-answer-is-an-outage",
                     "Silence is an outage too: a deposit with no answer at all is retried like one refused hub-unreachable.",
                     refs, T, ctx, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         ({"no_answer": {"id": a}}, [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         ({"advance": 1}, [{"forward": a}], snap("down", [a], 1, 1)),
                         (accepted("o-a"), [{"sent": a}], snap("up")),
                     ]))
    full = lambda i: {"answer": {"id": uid(i), "reason": "mailbox.quota-exceeded"}}
    out.append(trace("hub-outage-storage-refusal-is-an-outage",
                     "A hub that cannot store the deposit (M§9.3, spec-gap 99) is unavailable to the sender: the item stays "
                     "pending with the same backoff, later content queues behind it, and an accepted ends it and flushes.",
                     refs, T, ctx, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (full("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         (dep("o-b"), [{"queued": b}], snap("down", [a, b], 1, 0)),
                         ({"advance": 1}, [{"forward": a}], snap("down", [a, b], 1, 1)),
                         (full("o-a"), [{"retry_in": 2}], snap("down", [a, b], 2, 1)),
                         ({"advance": 2}, [{"forward": a}], snap("down", [a, b], 2, 3)),
                         (accepted("o-a"), [{"sent": a}, {"forward": b}], snap("up", [b])),
                         (accepted("o-b"), [{"sent": b}], snap("up")),
                     ]))
    out.append(trace("hub-outage-storage-refusal-reaches-the-threshold",
                     "A hub that stays unable to store for hub_timeout is the successor trigger, as an unreachable one is.",
                     refs + ["M§7.5"], T, {**ctx, "hub_timeout": 3600}, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (full("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         ({"advance": 1}, [{"forward": a}], snap("down", [a], 1, 1)),
                         (full("o-a"), [{"retry_in": 2}], snap("down", [a], 2, 1)),
                         ({"advance": 3598}, [{"forward": a}], snap("down", [a], 2, 3599)),
                         (full("o-a"), [{"retry_in": 4}], snap("down", [a], 3, 3599)),
                         ({"advance": 1}, [{"successor": {"pending": [a]}}], snap("abandoned", [], 3, 3600)),
                     ]))
    out.append(trace("hub-outage-other-refusal-is-not-an-outage",
                     "A refusal for any other reason takes the item out of the outbox for its own handling (M§6.5 for a commit); "
                     "the hub is not down.", refs + ["M§6.5"], T, ctx, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         ({"answer": {"id": a, "reason": "policy.blocked"}}, [{"refused": {"id": a, "reason": "policy.blocked"}}], snap("up")),
                         (dep("o-b"), [{"forward": b}], snap("up", [b])),
                         (accepted("o-b"), [{"sent": b}], snap("up")),
                         ({"answer": {"id": b}}, [], snap("up")),
                     ]))
    out.append(trace("hub-outage-refused-while-down-leaves-nothing-to-retry",
                     "During an outage the pending item is refused for a reason of its own: it leaves the outbox, and the retry that "
                     "was due finds nothing to send. The outage itself ends only with an accepted.", refs, T, ctx, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (unreachable("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         ({"answer": {"id": a, "reason": "policy.blocked"}}, [{"refused": {"id": a, "reason": "policy.blocked"}}],
                          snap("down", [], 1, 0)),
                         ({"advance": 1}, [], snap("down", [], 1, 1)),
                     ]))
    out.append(trace("hub-outage-successor-after-threshold",
                     "A hub down for hub_timeout is the M§7.5 trigger: the device creates the successor group and hands it the "
                     "pending items to re-encrypt; the dead group's outbox is abandoned and takes no more deposits.",
                     refs + ["M§7.5"], T, {**ctx, "hub_timeout": 3600}, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (unreachable("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         (dep("o-b"), [{"queued": b}], snap("down", [a, b], 1, 0)),
                         ({"advance": 1}, [{"forward": a}], snap("down", [a, b], 1, 1)),
                         (unreachable("o-a"), [{"retry_in": 2}], snap("down", [a, b], 2, 1)),
                         ({"advance": 3598}, [{"forward": a}], snap("down", [a, b], 2, 3599)),
                         (unreachable("o-a"), [{"retry_in": 4}], snap("down", [a, b], 3, 3599)),
                         ({"advance": 1}, [{"successor": {"pending": [a, b]}}], snap("abandoned", [], 3, 3600)),
                         ({"advance": 100}, [], snap("abandoned", [], 3, 3700)),
                         (dep("o-c"), [{"refuse": "group-abandoned"}], snap("abandoned", [], 3, 3700)),
                     ]))
    out.append(trace("hub-outage-threshold-counts-from-the-current-outage",
                     "An accepted answer ends an outage; the threshold counts from the start of the next one, not the first.",
                     refs + ["M§7.5"], T, {**ctx, "hub_timeout": 3600}, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (unreachable("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         ({"advance": 3000}, [{"forward": a}], snap("down", [a], 1, 3000)),
                         (accepted("o-a"), [{"sent": a}], snap("up")),
                         (dep("o-b"), [{"forward": b}], snap("up", [b])),
                         (unreachable("o-b"), [{"retry_in": 1}], snap("down", [b], 1, 0)),
                         ({"advance": 3599}, [{"forward": b}], snap("down", [b], 1, 3599)),
                         (unreachable("o-b"), [{"retry_in": 2}], snap("down", [b], 2, 3599)),
                         ({"advance": 1}, [{"successor": {"pending": [b]}}], snap("abandoned", [], 2, 3600)),
                     ]))
    failed, retry = {"handover_failed": {}}, [{"handover": "retry"}]
    out.append(trace("hub-outage-handover-failure-retried-with-backoff",
                     "The hand-over to the successor can fail (no successor could be created, or an item could not be moved): "
                     "the abandoned outbox retries it with the §13.2 backoff started afresh — 1 s, doubling, 60 s ceiling — "
                     "one retry per schedule, and still takes no deposits.",
                     refs + ["M§7.5"], T, {**ctx, "hub_timeout": 10}, [
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (unreachable("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         ({"advance": 10}, [{"successor": {"pending": [a]}}], snap("abandoned", [], 1, 10)),
                         (failed, [{"handover_retry_in": 1}], snap("abandoned", [], 1, 10, 1)),
                         ({"advance": 1}, retry, snap("abandoned", [], 1, 11, 1)),
                         ({"advance": 5}, [], snap("abandoned", [], 1, 16, 1)),
                         (failed, [{"handover_retry_in": 2}], snap("abandoned", [], 1, 16, 2)),
                         ({"advance": 1}, [], snap("abandoned", [], 1, 17, 2)),
                         (dep("o-b"), [{"refuse": "group-abandoned"}], snap("abandoned", [], 1, 17, 2)),
                         ({"advance": 1}, retry, snap("abandoned", [], 1, 18, 2)),
                         (failed, [{"handover_retry_in": 4}], snap("abandoned", [], 1, 18, 3)),
                         ({"advance": 4}, retry, snap("abandoned", [], 1, 22, 3)),
                         (failed, [{"handover_retry_in": 8}], snap("abandoned", [], 1, 22, 4)),
                         ({"advance": 8}, retry, snap("abandoned", [], 1, 30, 4)),
                         (failed, [{"handover_retry_in": 16}], snap("abandoned", [], 1, 30, 5)),
                         ({"advance": 16}, retry, snap("abandoned", [], 1, 46, 5)),
                         (failed, [{"handover_retry_in": 32}], snap("abandoned", [], 1, 46, 6)),
                         ({"advance": 32}, retry, snap("abandoned", [], 1, 78, 6)),
                         (failed, [{"handover_retry_in": 60}], snap("abandoned", [], 1, 78, 7)),
                         ({"advance": 59}, [], snap("abandoned", [], 1, 137, 7)),
                         ({"advance": 1}, retry, snap("abandoned", [], 1, 138, 7)),
                         (failed, [{"handover_retry_in": 60}], snap("abandoned", [], 1, 138, 8)),
                     ]))
    out.append(trace("hub-outage-handover-failed-outside-abandonment-is-nothing",
                     "handover_failed means something only once the outbox is abandoned: with the hub up or down it emits "
                     "nothing and changes nothing, and the ordinary retry goes on; two failures before the retry both count, "
                     "and the later schedule replaces the earlier.",
                     refs + ["M§7.5"], T, {**ctx, "hub_timeout": 10}, [
                         (failed, [], snap("up")),
                         (dep("o-a"), [{"forward": a}], snap("up", [a])),
                         (unreachable("o-a"), [{"retry_in": 1}], snap("down", [a], 1, 0)),
                         (failed, [], snap("down", [a], 1, 0)),
                         ({"advance": 1}, [{"forward": a}], snap("down", [a], 1, 1)),
                         ({"advance": 9}, [{"successor": {"pending": [a]}}], snap("abandoned", [], 1, 10)),
                         (failed, [{"handover_retry_in": 1}], snap("abandoned", [], 1, 10, 1)),
                         (failed, [{"handover_retry_in": 2}], snap("abandoned", [], 1, 10, 2)),
                         ({"advance": 1}, [], snap("abandoned", [], 1, 11, 2)),
                         ({"advance": 1}, retry, snap("abandoned", [], 1, 12, 2)),
                     ]))
    # the mailbox's side of it
    out.append(trace("mailbox-forward-hub-unreachable-answered",
                     "A forwarded deposit the mailbox could not hand to the group's hub (connection refused, or lost with the "
                     "deposit in flight) is answered mailbox.hub-unreachable, so the device keeps it pending (M§9.4).",
                     ["M§9.4", "M§5.2", "M§16"], "mailbox-trace", mbx_ctx(groups={GROUP: {"hub": HUB_A, "state": "joined"}}), [
                         ({"forward": {"id": uid("fw-1"), "device": BPH, "identity": BOB, "group": GROUP, "to": HUB_A}},
                          [{"forward": {"to": HUB_A, "id": uid("fw-1")}}], ms([], {GROUP: "joined"})),
                         ({"forward_failed": {"id": uid("fw-1"), "device": BPH, "to": HUB_A}},
                          [err(BPH, "fw-1", "mailbox.hub-unreachable")], ms([], {GROUP: "joined"})),
                     ]))
    return out


def hub_change_vectors():
    out = []
    HUB_B = "did:web:mbx.bob.example"
    R = {ALICE: [ALA, APH], BOB: [BPH]}
    refs = ["M§7.4", "M§6.5"]
    move = {"adds": [], "removes": [], "moves_to": HUB_B}

    out.append(trace("hub-move-ordered-then-refuses",
                     "The commit moving the group is ordered and fanned out like any other; afterwards the old hub refuses every "
                     "deposit for the group with mailbox.unknown-group.", refs, "hub-trace", hub_ctx(), [
                         (dep("mv", BPH, BOB, "handshake", 1, commit=move),
                          [acc(BPH, "mv", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("a1", APH, ALICE, "application", 1), [err(APH, "a1", "mailbox.unknown-group")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("k2", APH, ALICE, "handshake", 2, commit={"adds": [], "removes": []}), [err(APH, "k2", "mailbox.unknown-group")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("gi", APH, ALICE, "group-info"), [err(APH, "gi", "mailbox.unknown-group")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("ty", APH, ALICE, "ephemeral", expires_at=NOW + 10), [err(APH, "ty", "mailbox.unknown-group")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                     ]))
    out.append(trace("hub-move-drains-queues",
                     "What the old hub ordered before and including the move is still delivered, in order, as mailboxes acknowledge.",
                     refs, "hub-trace", hub_ctx(), [
                         (dep("a1", APH, ALICE, "application", 1), [acc(APH, "a1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("mv", BPH, BOB, "handshake", 1, commit=move), [acc(BPH, "mv", 2)],
                          hs(2, 3, R, {ALICE: [1, 2], BOB: [1, 2]}, moved_to=HUB_B)),
                         ({"ack": {"identity": ALICE, "seq": 1}}, [fan(ALICE, 2, "handshake")], hs(2, 3, R, {ALICE: [2], BOB: [1, 2]}, moved_to=HUB_B)),
                         ({"ack": {"identity": BOB, "seq": 1}}, [fan(BOB, 2, "handshake")], hs(2, 3, R, {ALICE: [2], BOB: [2]}, moved_to=HUB_B)),
                     ]))
    out.append(trace("hub-move-new-hub-continues-numbering",
                     "The new hub starts after the seq the old hub gave the moving commit (handover_seq), so (group, seq) stays "
                     "unique for the conversation's life — archive records are bound to it (M§12.2).", refs + ["M§12.2"], "hub-trace",
                     {**hub_ctx(epoch=2), "hub": HUB_B, "next_seq": 3}, [
                         (dep("a2", APH, ALICE, "application", 2), [acc(APH, "a2", 3), fan(ALICE, 3), fan(BOB, 3)],
                          hs(2, 4, R, {ALICE: [3], BOB: [3]})),
                     ]))

    # spec-gap 128: the group comes back to a hub it left. The daemon has read the GroupInfo (it names this hub) and
    # hands the machine its epoch and roster as `view`, with the `handover_seq` the other hub gave the moving commit.
    gi_fan = [{"fanout": {"to": ALICE, "class": "group-info"}}, {"fanout": {"to": BOB, "class": "group-info"}}]
    back = {"epoch": 4, "roster": R}
    out.append(trace("hub-move-back-group-info-of-another-group-refused",
                     "A GroupInfo that would bring a group back is of that group (spec-gap 221): another group's is refused "
                     "before anything else is asked of it, the group stays away, and the true one returns it.",
                     refs + ["M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("mv", BPH, BOB, "handshake", 1, commit=move), [acc(BPH, "mv", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("gx", MPH, MALLORY, "group-info", handover_seq=5,
                              view={"group": b64url_encode(uid("group-other").encode()), "epoch": 4, "roster": {MALLORY: [MPH]}}),
                          [err(MPH, "gx", "mailbox.unknown-group")], hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("gi", APH, ALICE, "group-info", handover_seq=5, view={**back, "group": GROUP}), [acc_nc(APH, "gi")] + gi_fan,
                          hs(4, 6, R, {ALICE: [1], BOB: [1]}, group_info=True)),
                     ]))
    out.append(trace("hub-move-back-from-a-device-without-a-leaf-refused",
                     "The GroupInfo that brings a group back is deposited by a device with a leaf in it: another device of a "
                     "member identity does not return it.", refs + ["M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("mv", BPH, BOB, "handshake", 1, commit=move), [acc(BPH, "mv", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("gx", BTAB, BOB, "group-info", handover_seq=5, view=back), [err(BTAB, "gx", "policy.blocked")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                     ]))
    out.append(trace("hub-move-back-returns-the-group",
                     "A group that moved away comes back: the committer's group-info deposit carries handover_seq and names this "
                     "hub again, so the hub hosts it from the GroupInfo's epoch and roster and numbers on from handover_seq + 1. "
                     "What it ordered before the group left still drains first, in order (spec-gap 128).",
                     refs + ["M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("a1", APH, ALICE, "application", 1), [acc(APH, "a1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("mv", BPH, BOB, "handshake", 1, commit=move), [acc(BPH, "mv", 2)],
                          hs(2, 3, R, {ALICE: [1, 2], BOB: [1, 2]}, moved_to=HUB_B)),
                         ({"ack": {"identity": BOB, "seq": 1}}, [fan(BOB, 2, "handshake")], hs(2, 3, R, {ALICE: [1, 2], BOB: [2]}, moved_to=HUB_B)),
                         (dep("gi", APH, ALICE, "group-info", handover_seq=5, view=back), [acc_nc(APH, "gi")] + gi_fan,
                          hs(4, 6, R, {ALICE: [1, 2], BOB: [2]}, group_info=True)),
                         (dep("a6", APH, ALICE, "application", 4), [acc(APH, "a6", 6)],
                          hs(4, 7, R, {ALICE: [1, 2, 6], BOB: [2, 6]}, group_info=True)),
                         ({"ack": {"identity": BOB, "seq": 2}}, [fan(BOB, 6)], hs(4, 7, R, {ALICE: [1, 2, 6], BOB: [6]}, group_info=True)),
                         ({"ack": {"identity": ALICE, "seq": 1}}, [fan(ALICE, 2, "handshake")], hs(4, 7, R, {ALICE: [2, 6], BOB: [6]}, group_info=True)),
                     ]))
    out.append(trace("hub-move-back-renumbering-refused",
                     "A return whose handover_seq is below the hub's next seq would give a seq twice for the group, so it is "
                     "refused policy.blocked and the group stays moved; a group-info with no handover_seq is still answered "
                     "mailbox.unknown-group (spec-gap 128, M§12.2: (group, seq) is unique).",
                     refs + ["M§12.2"], "hub-trace", hub_ctx(), [
                         (dep("mv", BPH, BOB, "handshake", 1, commit=move), [acc(BPH, "mv", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("g1", APH, ALICE, "group-info", handover_seq=1, view=back), [err(APH, "g1", "policy.blocked")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("g2", APH, ALICE, "group-info"), [err(APH, "g2", "mailbox.unknown-group")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("g3", APH, ALICE, "group-info", handover_seq=2, view=back), [acc_nc(APH, "g3")] + gi_fan,
                          hs(4, 3, R, {ALICE: [1], BOB: [1]}, group_info=True)),
                     ]))
    out.append(trace("hub-move-back-by-a-non-member-refused",
                     "Only a member of the returning group may bring it back: a depositor whose identity is not in the "
                     "GroupInfo's roster is refused policy.blocked, as any non-member's group-info is (spec-gap 128).",
                     refs, "hub-trace", hub_ctx(), [
                         (dep("mv", BPH, BOB, "handshake", 1, commit=move), [acc(BPH, "mv", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                         (dep("gi", BPH, BOB, "group-info", handover_seq=3, view={"epoch": 4, "roster": {ALICE: [ALA, APH]}}),
                          [err(BPH, "gi", "policy.blocked")], hs(2, 2, R, {ALICE: [1], BOB: [1]}, moved_to=HUB_B)),
                     ]))

    # --- member mailboxes
    T = "mailbox-trace"
    J = {GROUP: "joined"}
    JA = {GROUP: {"hub": HUB_A, "state": "joined"}}
    mrefs = ["M§7.4", "M§6.6"]

    def hd(label, seq, frm, cls="application"):
        return hubdep(label, seq, cls=cls, frm=frm)

    def cfg(label="cfg", handover=2, hub=HUB_B):
        g = {"group": GROUP, "state": "joined", "hub": hub}
        if handover is not None:
            g["handover_seq"] = handover
        return {"config": {"id": uid(label), "device": BPH, "groups": [g]}}

    def fwd(label, to):
        return {"forward": {"id": uid(label), "device": BPH, "identity": BOB, "group": GROUP, "to": to}}

    out.append(trace("mailbox-hub-move-switches-registration",
                     "An owner device that processed the moving commit names the new hub and that commit's seq: fan-out and "
                     "forwarding now go by the new hub, and the old hub's later deposits are refused.", mrefs + ["M§5.2"], T,
                     mbx_ctx(groups=JA), [
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (hd("h2", 2, HUB_A, "handshake"), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         (cfg(), [macc(BPH, "cfg")], ms([c(1), c(2)], J)),
                         (hd("b3", 3, HUB_B), [macc(HUB_B, "b3", c(3))], ms([c(1), c(2), c(3)], J)),
                         (hd("a3", 3, HUB_A), [err(HUB_A, "a3", "mailbox.unknown-group")], ms([c(1), c(2), c(3)], J)),
                         (fwd("f1", HUB_B), [{"forward": {"to": HUB_B, "id": uid("f1")}}], ms([c(1), c(2), c(3)], J)),
                         (fwd("f2", HUB_A), [err(BPH, "f2", "mailbox.unknown-group")], ms([c(1), c(2), c(3)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-previous-hub-redelivery",
                     "The old hub retrying an item it ordered before the move (its acknowledgement was lost) gets a duplicate "
                     "acknowledgement, so its queue drains.", mrefs + ["M§6.5"], T, mbx_ctx(groups=JA), [
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (hd("h2", 2, HUB_A, "handshake"), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         (cfg(), [macc(BPH, "cfg")], ms([c(1), c(2)], J)),
                         (hd("h2-retry", 2, HUB_A, "handshake"), [macc(HUB_A, "h2-retry", c(2), dup=True)], ms([c(1), c(2)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-new-hub-waits-for-handover",
                     "The committing device can name the new hub before the old hub's fan-out of the move reaches its own mailbox: "
                     "the new hub is refused (and retries) until the old hub's items through handover_seq are stored, so the "
                     "mailbox keeps seq order.", mrefs + ["M§6.5"], T, mbx_ctx(groups=JA), [
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (cfg(), [macc(BPH, "cfg")], ms([c(1)], J)),
                         (hd("b3", 3, HUB_B), [err(HUB_B, "b3", "mailbox.unknown-group")], ms([c(1)], J)),
                         (hd("h2", 2, HUB_A, "handshake"), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         (hd("b3-retry", 3, HUB_B), [macc(HUB_B, "b3-retry", c(3))], ms([c(1), c(2), c(3)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-wait-covers-everything-from-the-new-hub",
                     "While the old hub's items are still missing, the new hub is held off whatever it sends: a GroupInfo too, and a "
                     "wrongly numbered item is told to retry (mailbox.unknown-group) before its numbering is judged (policy.blocked).",
                     mrefs + ["M§6.5"], T, mbx_ctx(groups=JA), [
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (cfg(), [macc(BPH, "cfg")], ms([c(1)], J)),
                         (hubdep("b-gi", None, cls="group-info", frm=HUB_B), [err(HUB_B, "b-gi", "mailbox.unknown-group")], ms([c(1)], J)),
                         (hd("b1", 1, HUB_B), [err(HUB_B, "b1", "mailbox.unknown-group")], ms([c(1)], J)),
                         (hd("h2", 2, HUB_A, "handshake"), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         (hd("b1-retry", 1, HUB_B), [err(HUB_B, "b1-retry", "policy.blocked")], ms([c(1), c(2)], J)),
                         (hubdep("b-gi-retry", None, cls="group-info", frm=HUB_B), [macc(HUB_B, "b-gi-retry", c(3))], ms([c(1), c(2), c(3)], J)),
                     ]))
    out.append(trace("mailbox-push-in-device-order",
                     "A stored item is pushed to the bound devices in device order, not in the order they bound.",
                     ["M§5.4"], T, mbx_ctx(groups=JA), [
                         ({"sync": {"id": uid("s1"), "device": BPH, "since": None, "live": True}},
                          [{"items": {"to": BPH, "in_reply_to": uid("s1"), "cursors": [], "next": None}}], ms([], J)),
                         ({"sync": {"id": uid("s2"), "device": BLA, "since": None, "live": True}},
                          [{"items": {"to": BLA, "in_reply_to": uid("s2"), "cursors": [], "next": None}}], ms([], J)),
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))] + [{"push": {"to": d, "cursor": c(1)}} for d in sorted([BLA, BPH])],
                          ms([c(1)], J)),
                     ]))
    def expired(missing, hub=HUB_A):
        return {"handover_expired": {"group": GROUP, "hub": hub, "missing": missing}}

    xrefs = mrefs + ["M§6.5"]
    out.append(trace("mailbox-hub-move-handover-wait-expires",
                     "The old hub never delivers the moving commit (it died after ordering it; spec-gap 71): the new hub is held "
                     "off for handover_wait after the owner's device named it, then admitted, and the seqs never stored are left "
                     "to the owner's devices as a gap (M§6.5). The numbering rule still holds afterwards.", xrefs, T,
                     mbx_ctx(groups=JA), [
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (cfg(), [macc(BPH, "cfg")], ms([c(1)], J)),
                         (hd("b3", 3, HUB_B), [err(HUB_B, "b3", "mailbox.unknown-group")], ms([c(1)], J)),
                         ({"advance": 299}, [], ms([c(1)], J)),
                         (hd("b3-r1", 3, HUB_B), [err(HUB_B, "b3-r1", "mailbox.unknown-group")], ms([c(1)], J)),
                         ({"advance": 1}, [], ms([c(1)], J)),
                         (hd("b3-r2", 3, HUB_B), [expired([2]), macc(HUB_B, "b3-r2", c(2))], ms([c(1), c(2)], J)),
                         (hd("b4", 4, HUB_B), [macc(HUB_B, "b4", c(3))], ms([c(1), c(2), c(3)], J)),
                         (hd("b2", 2, HUB_B), [err(HUB_B, "b2", "policy.blocked")], ms([c(1), c(2), c(3)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-handover-wait-expiry-announced-on-a-refused-deposit",
                     "The wait ran out and the first thing the new hub sends is a seq at or below handover_seq: the expiry is announced "
                     "then, once, and that deposit is still refused policy.blocked; what follows above handover_seq is stored with no "
                     "second announcement (spec-gap 88).", xrefs, T, mbx_ctx(groups=JA), [
                         (cfg(handover=3), [macc(BPH, "cfg")], ms([], J)),
                         ({"advance": 300}, [], ms([], J)),
                         (hd("b1", 1, HUB_B), [expired([1, 2, 3]), err(HUB_B, "b1", "policy.blocked")], ms([], J)),
                         (hd("b4", 4, HUB_B), [macc(HUB_B, "b4", c(1))], ms([c(1)], J)),
                     ]))
    out.append(trace("mailbox-hub-deposit-redelivered-after-re-registration-carries-the-retained-cursor",
                     "A group left and registered again, at another hub, is the same group with the same numbering: a redelivery of "
                     "a seq the mailbox still retains from before is a duplicate with that item's cursor (spec-gap 92).",
                     mrefs + ["M§6.6", "M§5.4"], T, mbx_ctx(groups=JA), [
                         (hd("h2", 2, HUB_A), [macc(HUB_A, "h2", c(1))], ms([c(1)], J)),
                         ({"config": {"id": uid("left"), "device": BPH, "groups": [{"group": GROUP, "state": "left"}]}},
                          [macc(BPH, "left")], ms([c(1)])),
                         (cfg("rejoin", handover=None), [macc(BPH, "rejoin")], ms([c(1)], J)),
                         (hd("b3", 3, HUB_B), [macc(HUB_B, "b3", c(2))], ms([c(1), c(2)], J)),
                         (hd("b2", 2, HUB_B), [macc(HUB_B, "b2", c(1), dup=True)], ms([c(1), c(2)], J)),
                     ]))
    out.append(trace("mailbox-hub-deposit-redelivery-cursor-is-never-an-archive-records",
                     "An archive record shares the group's seq space (its ref_seq) but is not the hub's item: a redelivery's cursor "
                     "is the stored hub item's, whatever was stored first (spec-gap 92).", mrefs + ["M§6.6", "M§12.2"], T,
                     mbx_ctx(groups=JA), [
                         ({"archive": {"id": uid("ar2"), "device": BPH, "ref_group": GROUP, "ref_seq": 2}}, [macc(BPH, "ar2", c(1))],
                          ms([c(1)], J)),
                         (hd("h2", 2, HUB_A), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         (hd("h2-r", 2, HUB_A), [macc(HUB_A, "h2-r", c(2), dup=True)], ms([c(1), c(2)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-old-hub-item-below-the-highest-stored-is-a-redelivery",
                     "The move was named with nothing missing (the highest stored is past handover_seq), so the new hub is admitted "
                     "at once and nothing was given up on: what the old hub then delivers at or below the highest stored is a "
                     "redelivery like any other (spec-gap 59) — only an expired wait makes such an item a fill to store (spec-gap 71, "
                     "spec-gap 93).", xrefs, T, mbx_ctx(groups=JA), [
                         (hd("h5", 5, HUB_A), [macc(HUB_A, "h5", c(1))], ms([c(1)], J)),
                         (cfg(handover=3), [macc(BPH, "cfg")], ms([c(1)], J)),
                         (hd("b2", 2, HUB_B), [err(HUB_B, "b2", "policy.blocked")], ms([c(1)], J)),
                         (hd("h3", 3, HUB_A), [macc(HUB_A, "h3", dup=True)], ms([c(1)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-nothing-missing-once-the-highest-stored-reaches-handover-seq",
                     "What the old hub still owes is judged by the highest seq stored — it delivers in order (M§6.5 rule 5), so a "
                     "stored seq says every lower one came before it. Once the highest stored reaches handover_seq the new hub is "
                     "admitted at once, its GroupInfo included (spec-gap 95).", xrefs, T, mbx_ctx(groups=JA), [
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (cfg(handover=3), [macc(BPH, "cfg")], ms([c(1)], J)),
                         (hd("h3", 3, HUB_A), [macc(HUB_A, "h3", c(2))], ms([c(1), c(2)], J)),
                         (hd("gi", None, HUB_B, cls="group-info"), [macc(HUB_B, "gi", c(3))], ms([c(1), c(2), c(3)], J)),
                         (hd("b4", 4, HUB_B), [macc(HUB_B, "b4", c(4))], ms([c(1), c(2), c(3), c(4)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-handover-wait-configurable",
                     "handover_wait is the mailbox's own choice (300 s RECOMMENDED); the wait starts at the config naming the new hub.",
                     xrefs, T, mbx_ctx(groups=JA, handover_wait=30), [
                         (cfg(handover=1), [macc(BPH, "cfg")], ms([], J)),
                         (hd("b2", 2, HUB_B), [err(HUB_B, "b2", "mailbox.unknown-group")], ms([], J)),
                         ({"advance": 30}, [], ms([], J)),
                         (hd("b2-r", 2, HUB_B), [expired([1]), macc(HUB_B, "b2-r", c(1))], ms([c(1)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-late-previous-items-stored",
                     "What the old hub still delivers after the wait, at or below handover_seq, is stored rather than taken for "
                     "a redelivery (the owner's devices fill their gap with it); what was stored before is a duplicate, and above "
                     "handover_seq the old hub is refused as before.", xrefs, T, mbx_ctx(groups=JA), [
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (cfg(handover=3), [macc(BPH, "cfg")], ms([c(1)], J)),
                         ({"advance": 300}, [], ms([c(1)], J)),
                         (hd("b4", 4, HUB_B), [expired([2, 3]), macc(HUB_B, "b4", c(2))], ms([c(1), c(2)], J)),
                         (hd("h2", 2, HUB_A), [macc(HUB_A, "h2", c(3))], ms([c(1), c(2), c(3)], J)),
                         (hd("h2-retry", 2, HUB_A), [macc(HUB_A, "h2-retry", c(3), dup=True)], ms([c(1), c(2), c(3)], J)),
                         (hd("h1-retry", 1, HUB_A), [macc(HUB_A, "h1-retry", c(1), dup=True)], ms([c(1), c(2), c(3)], J)),
                         (hd("h3", 3, HUB_A, "handshake"), [macc(HUB_A, "h3", c(4))], ms([c(1), c(2), c(3), c(4)], J)),
                         (hd("h4", 4, HUB_A), [err(HUB_A, "h4", "mailbox.unknown-group")], ms([c(1), c(2), c(3), c(4)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-handover-wait-survives-restart",
                     "The wait is measured from the config that named the new hub and is durable: a restart (spec-gap 59) "
                     "neither resets nor ends it.", xrefs + ["M§6.6"], T, mbx_ctx(groups=JA), [
                         (cfg(handover=1), [macc(BPH, "cfg")], ms([], J)),
                         ({"advance": 100}, [], ms([], J)),
                         ({"restart": {}}, [], ms([], J)),
                         (hd("b2", 2, HUB_B), [err(HUB_B, "b2", "mailbox.unknown-group")], ms([], J)),
                         ({"advance": 200}, [], ms([], J)),
                         (hd("b2-r", 2, HUB_B), [expired([1]), macc(HUB_B, "b2-r", c(1))], ms([c(1)], J)),
                     ]))
    out.append(trace("mailbox-hub-move-new-hub-renumbering-refused",
                     "A new hub whose numbering does not continue past handover_seq (a wrong handover) is refused policy.blocked "
                     "rather than having its items taken for redeliveries and silently dropped.", mrefs + ["M§6.5"], T,
                     mbx_ctx(groups=JA), [
                         (hd("h1", 1, HUB_A), [macc(HUB_A, "h1", c(1))], ms([c(1)], J)),
                         (hd("h2", 2, HUB_A, "handshake"), [macc(HUB_A, "h2", c(2))], ms([c(1), c(2)], J)),
                         (cfg(), [macc(BPH, "cfg")], ms([c(1), c(2)], J)),
                         (hd("b1", 1, HUB_B), [err(HUB_B, "b1", "policy.blocked")], ms([c(1), c(2)], J)),
                         (hd("b2", 2, HUB_B), [err(HUB_B, "b2", "policy.blocked")], ms([c(1), c(2)], J)),
                     ]))

    # --- a device whose deposit reaches the old hub
    ctx = {"component": "commit-retry", "max_attempts": 3}
    retry = [{"discard": {}}, {"sync": {}}]
    out.append(trace("commit-retry-unknown-group-hub-moved",
                     "A deposit refused mailbox.unknown-group by a hub the group has left: the device syncs, processes the move, "
                     "and re-proposes to the new hub.", ["M§7.4", "M§6.5"], "commit-retry-trace", ctx, [
                         ({"answer": {"reason": "mailbox.unknown-group"}}, retry, {"attempt": 1, "state": "syncing"}),
                         ({"synced": {"still_needed": True, "hub_moved": True}}, [{"repropose": {"attempt": 2}}], {"attempt": 2, "state": "pending"}),
                         ({"answer": {}}, [{"merge": {}}], {"attempt": 2, "state": "merged"}),
                     ]))
    out.append(trace("commit-retry-unknown-group-not-moved-surfaces",
                     "If the sync shows no move, mailbox.unknown-group is final and surfaced.", ["M§7.4", "M§6.6"],
                     "commit-retry-trace", ctx, [
                         ({"answer": {"reason": "mailbox.unknown-group"}}, retry, {"attempt": 1, "state": "syncing"}),
                         ({"synced": {"still_needed": True, "hub_moved": False}}, [{"surface": "mailbox.unknown-group"}],
                          {"attempt": 1, "state": "surfaced"}),
                     ]))

    # --- what the moving commit may change
    before = {"conversation": CONV, "kind": "group", "hub": {"did": HUB_A, "uri": "wss://mbx.alice.example/dsip"}, "successor_of": None}
    newhub = {"did": HUB_B, "uri": "wss://mbx.bob.example/dsip"}

    def cu(vid, desc, after, expect):
        out.append(mv(vid, desc, ["M§6.3", "M§7.4"], {"check": "conversation-update", "before": before, "after": after}, expect))
    cu("conversation-update-hub-move", "A GroupContextExtensions commit replacing the hub moves the group.",
       {**before, "hub": newhub}, accept(effective={"moves_to": HUB_B, "hub": newhub}))
    cu("conversation-update-hub-endpoint-only", "The same hub at a new endpoint is not a move; members use the new uri.",
       {**before, "hub": {"did": HUB_A, "uri": "wss://mbx2.alice.example/dsip"}},
       accept(effective={"moves_to": None, "hub": {"did": HUB_A, "uri": "wss://mbx2.alice.example/dsip"}}))
    cu("conversation-update-conversation-change-refused", "The conversation ULID is stable for the conversation's life (M§6.3).",
       {**before, "hub": newhub, "conversation": uid("other-conversation")}, reject("conversation-immutable"))
    cu("conversation-update-kind-change-refused", "A group does not change kind: a direct conversation stays direct.",
       {**before, "kind": "direct"}, reject("conversation-immutable"))
    cu("conversation-update-successor-change-refused", "successor_of is fixed when a group is created (M§7.5).",
       {**before, "successor_of": GROUP2}, reject("conversation-immutable"))

    # --- the wire fields
    def m(vid, desc, payload, expect):
        out.append(mv(vid, desc, ["M§7.4", "M§5.2"], {"check": "message", "payload": payload}, expect))
    m("deposit-group-info-handover-seq-valid", "The committer bootstraps the new hub with the latest GroupInfo and the moving commit's seq.",
      deposit(cls="group-info", handover_seq=7), accept())
    m("deposit-application-handover-seq-refused", "handover_seq belongs to a group-info deposit only.",
      deposit(handover_seq=7), reject("deposit-fields"))
    m("mailbox-config-hub-move-valid", "An owner device names the group's new hub, its endpoint and the moving commit's seq.",
      msg("mailbox-config", "cfgm", BPH, MBX_B, subject=BOB,
          groups=[{"group": GROUP, "hub": HUB_B, "hub_uri": "wss://mbx.bob.example/dsip", "handover_seq": 7, "state": "joined"}]), accept())
    m("mailbox-config-handover-seq-zero-refused", "A seq starts at 1.",
      msg("mailbox-config", "cfgz", BPH, MBX_B, subject=BOB,
          groups=[{"group": GROUP, "hub": HUB_B, "handover_seq": 0, "state": "joined"}]), reject("schema-invalid"))
    return out


# ---------------------------------------------------------------- a member arriving at the new hub first (M§7.4; spec-gap 129)

def move_arrival_vectors():
    out = []
    T = "move-arrival-trace"
    refs = ["M§7.4", "§13.2"]
    ctx = {"component": "move-arrival", "now": NOW}
    HUB_B, HUB_C = "did:web:mbx.bob.example", "did:web:mbx.carol.example"

    def snap(state, hub=None, attempt=0, waited=None):
        return {"state": state, "hub": hub, "attempt": attempt, "waited": waited}

    def moved(hub):
        return {"moved": {"hub": hub}}

    def unknown(hub):
        return {"answer": {"hub": hub, "reason": "mailbox.unknown-group"}}

    def accepted(hub):
        return {"answer": {"hub": hub}}

    out.append(trace("move-arrival-new-hub-retried-until-it-hosts",
                     "A member that processed the move can reach the new hub before the committer's group-info has set it up: "
                     "the new hub's mailbox.unknown-group is then not final. The same deposit is retried with the §13.2 backoff "
                     "until the hub accepts one. From then on the hub hosts the group, and a later mailbox.unknown-group from it "
                     "is handled as M§7.4 says (sync; final unless the group moved). A move back to a hub the group left "
                     "(spec-gap 128) is an arrival like any other.", refs + ["M§9.3"], T, ctx, [
                         (moved(HUB_B), [], snap("arriving", HUB_B, 0, 0)),
                         (unknown(HUB_B), [{"retry_in": 1}], snap("arriving", HUB_B, 1, 0)),
                         ({"advance": 1}, [], snap("arriving", HUB_B, 1, 1)),
                         (unknown(HUB_B), [{"retry_in": 2}], snap("arriving", HUB_B, 2, 1)),
                         ({"advance": 2}, [], snap("arriving", HUB_B, 2, 3)),
                         (accepted(HUB_B), [], snap("hosted", HUB_B, 2, 3)),
                         (unknown(HUB_B), [], snap("hosted", HUB_B, 2, 3)),
                         (moved(HUB_A), [], snap("arriving", HUB_A, 0, 0)),
                         (unknown(HUB_A), [{"retry_in": 1}], snap("arriving", HUB_A, 1, 0)),
                     ]))
    out.append(trace("move-arrival-wait-expires",
                     "The new hub is waited for at most arrival_wait from the move (300 s, as handover_wait). A retry scheduled "
                     "inside the wait still goes; the first mailbox.unknown-group at or past the bound ends the wait, once, and "
                     "the refusal is handled as M§7.4 says. A committer that never set the hub up leaves the group to M§7.5.",
                     refs + ["M§7.5"], T, {**ctx, "arrival_wait": 10}, [
                         (moved(HUB_B), [], snap("arriving", HUB_B, 0, 0)),
                         (unknown(HUB_B), [{"retry_in": 1}], snap("arriving", HUB_B, 1, 0)),
                         ({"advance": 1}, [], snap("arriving", HUB_B, 1, 1)),
                         (unknown(HUB_B), [{"retry_in": 2}], snap("arriving", HUB_B, 2, 1)),
                         ({"advance": 2}, [], snap("arriving", HUB_B, 2, 3)),
                         (unknown(HUB_B), [{"retry_in": 4}], snap("arriving", HUB_B, 3, 3)),
                         ({"advance": 4}, [], snap("arriving", HUB_B, 3, 7)),
                         (unknown(HUB_B), [{"retry_in": 8}], snap("arriving", HUB_B, 4, 7)),
                         ({"advance": 2}, [], snap("arriving", HUB_B, 4, 9)),
                         (unknown(HUB_B), [{"retry_in": 16}], snap("arriving", HUB_B, 5, 9)),
                         ({"advance": 16}, [], snap("arriving", HUB_B, 5, 25)),
                         (unknown(HUB_B), [{"expired": {}}], snap("expired", HUB_B, 5, 25)),
                         ({"advance": 5}, [], snap("expired", HUB_B, 5, 30)),
                         (unknown(HUB_B), [], snap("expired", HUB_B, 5, 30)),
                         (accepted(HUB_B), [], snap("expired", HUB_B, 5, 30)),
                     ]))
    out.append(trace("move-arrival-backoff-ceiling-and-default-wait",
                     "The backoff doubles to the 60 s ceiling; with the default wait of 300 s, the retry that lands at 303 s "
                     "ends it.", refs, T, ctx, [
                         (moved(HUB_B), [], snap("arriving", HUB_B, 0, 0)),
                         *[step for n, (d, w) in enumerate([(1, 0), (2, 1), (4, 3), (8, 7), (16, 15), (32, 31), (60, 63),
                                                            (60, 123), (60, 183), (60, 243)], start=1)
                           for step in ((unknown(HUB_B), [{"retry_in": d}], snap("arriving", HUB_B, n, w)),
                                        ({"advance": d}, [], snap("arriving", HUB_B, n, w + d)))],
                         (unknown(HUB_B), [{"expired": {}}], snap("expired", HUB_B, 10, 303)),
                     ]))
    out.append(trace("move-arrival-old-hub-is-not-an-arrival",
                     "mailbox.unknown-group from any hub but the one the group moved to is the ordinary M§7.4 case (a member "
                     "that missed the move): nothing to wait for. Its answers leave the wait as it was.", refs, T, ctx, [
                         (moved(HUB_B), [], snap("arriving", HUB_B, 0, 0)),
                         (unknown(HUB_A), [], snap("arriving", HUB_B, 0, 0)),
                         (accepted(HUB_A), [], snap("arriving", HUB_B, 0, 0)),
                         (unknown(HUB_B), [{"retry_in": 1}], snap("arriving", HUB_B, 1, 0)),
                     ]))
    out.append(trace("move-arrival-other-answers-keep-waiting",
                     "Only an accepted shows the new hub hosts the group. Its other refusals are handled as usual (an outage as "
                     "M§9.4, a refusal of the item as M§6.5) and leave the wait open.", refs + ["M§9.4"], T, ctx, [
                         (moved(HUB_B), [], snap("arriving", HUB_B, 0, 0)),
                         ({"answer": {"hub": HUB_B, "reason": "policy.blocked"}}, [], snap("arriving", HUB_B, 0, 0)),
                         ({"answer": {"hub": HUB_B, "reason": "mailbox.hub-unreachable"}}, [], snap("arriving", HUB_B, 0, 0)),
                         (unknown(HUB_B), [{"retry_in": 1}], snap("arriving", HUB_B, 1, 0)),
                     ]))
    out.append(trace("move-arrival-another-move-restarts",
                     "A later move replaces the wait: the hub the group moved on from is no longer waited for, and the backoff "
                     "and the bound start afresh for the new one.", refs, T, ctx, [
                         (moved(HUB_B), [], snap("arriving", HUB_B, 0, 0)),
                         (unknown(HUB_B), [{"retry_in": 1}], snap("arriving", HUB_B, 1, 0)),
                         ({"advance": 5}, [], snap("arriving", HUB_B, 1, 5)),
                         (moved(HUB_C), [], snap("arriving", HUB_C, 0, 0)),
                         (unknown(HUB_B), [], snap("arriving", HUB_C, 0, 0)),
                         (unknown(HUB_C), [{"retry_in": 1}], snap("arriving", HUB_C, 1, 0)),
                     ]))
    out.append(trace("move-arrival-no-move-no-wait",
                     "Before any move there is nothing to wait for: mailbox.unknown-group is handled as M§7.4 says.", refs, T, ctx, [
                         (unknown(HUB_A), [], snap("none")),
                         ({"advance": 10}, [], snap("none")),
                         (accepted(HUB_A), [], snap("none")),
                     ]))
    return out


# ---------------------------------------------------------------- whom a mailbox serves, and when that ends (M§4.1; spec-gap 130)

def enrolment_vectors():
    out = []
    T = "enrolment-trace"
    refs = ["M§4.1"]
    ctx = {"component": "enrolment", "now": NOW, "configured": [ALICE], "serve_any": 2}

    def snap(*enrolled, free, ending=None):
        return {"enrolled": list(enrolled), "free": free, **({"ending": ending} if ending else {})}

    WAIT = 604800  # T-Release (M§4.1, spec-gap 237)
    acc = lambda device, label: {"accepted": {"to": device, "in_reply_to": uid(label)}}

    def cancel(identity, device, label):
        return {"release_cancel": {"identity": identity, "device": device, "id": uid(label)}}

    def op(identity, device, label):
        return {"owner_op": {"identity": identity, "device": device, "id": uid(label)}}

    def release(identity, device, label):
        return {"release": {"identity": identity, "device": device, "id": uid(label)}}

    def refused(device, label, reason):
        return [{"error": {"to": device, "in_reply_to": uid(label), "reason": reason}}]

    def enrolled(identity):
        return [{"enrolled": {"identity": identity}}]

    def released(identity, cause):
        return {"released": {"identity": identity, "cause": cause}}

    # --- the bound (spec-gap 115) and the refusal at it (spec-gap 130)
    out.append(trace("enrolment-within-bound-then-not-served",
                     "A configured identity is served and does not count against the bound. Others enrol with their first "
                     "owner operation while the bound has room; once it is reached, an owner operation from an identity the "
                     "mailbox does not serve is refused mailbox.not-served (v0.16). A verified hello alone enrols nothing.",
                     refs + ["M§16"], T, ctx, [
                         (op(ALICE, APH, "e1"), [], snap(free=2)),
                         (op(BOB, BPH, "e2"), enrolled(BOB), snap(BOB, free=1)),
                         (op(BOB, BLA, "e3"), [], snap(BOB, free=1)),
                         (op(CAROL, CPH, "e4"), enrolled(CAROL), snap(BOB, CAROL, free=0)),
                         (op(MALLORY, MPH, "e5"), refused(MPH, "e5", "mailbox.not-served"), snap(BOB, CAROL, free=0)),
                         ({"hello": {"identity": MALLORY}}, [], snap(BOB, CAROL, free=0)),
                         (op(ALICE, ALA, "e6"), [], snap(BOB, CAROL, free=0)),
                     ]))
    out.append(trace("enrolment-closed-refuses",
                     "A mailbox that enrols no one (no bound) serves its configured identities only: any other identity's "
                     "owner operation is refused mailbox.not-served.", refs + ["M§16"], T,
                     {"component": "enrolment", "now": NOW, "configured": [ALICE]}, [
                         (op(BOB, BPH, "c1"), refused(BPH, "c1", "mailbox.not-served"), snap(free=0)),
                         (op(ALICE, APH, "c2"), [], snap(free=0)),
                     ]))

    # --- release
    out.append(trace("enrolment-release-frees-the-place",
                     "mailbox-config release: true is answered accepted, and the enrolment ends T-Release (604,800 s) later "
                     "(spec-gap 237; it ended at once): the place is not free meanwhile. Then everything held for the "
                     "identity is deleted (released) and its place is free for the next identity. A released identity is "
                     "not served; it enrols afresh, with nothing kept, only while the bound has room.",
                     refs + ["M§5.7"], T, {**ctx, "serve_any": 1}, [
                         (op(BOB, BPH, "r1"), enrolled(BOB), snap(BOB, free=0)),
                         (op(CAROL, CPH, "r2"), refused(CPH, "r2", "mailbox.not-served"), snap(BOB, free=0)),
                         (release(BOB, BPH, "r3"), [acc(BPH, "r3")], snap(BOB, free=0, ending={BOB: NOW + WAIT})),
                         (op(CAROL, CPH, "r3b"), refused(CPH, "r3b", "mailbox.not-served"),
                          snap(BOB, free=0, ending={BOB: NOW + WAIT})),
                         ({"advance": WAIT - 1}, [], snap(BOB, free=0, ending={BOB: NOW + WAIT})),
                         ({"advance": 1}, [released(BOB, "owner")], snap(free=1)),
                         (op(CAROL, CPH, "r4"), enrolled(CAROL), snap(CAROL, free=0)),
                         (op(BOB, BPH, "r5"), refused(BPH, "r5", "mailbox.not-served"), snap(CAROL, free=0)),
                         (release(CAROL, CPH, "r6"), [acc(CPH, "r6")], snap(CAROL, free=0, ending={CAROL: NOW + 2 * WAIT})),
                         ({"advance": WAIT}, [released(CAROL, "owner")], snap(free=1)),
                         (op(BOB, BLA, "r7"), enrolled(BOB), snap(BOB, free=0)),
                     ]))
    out.append(trace("enrolment-release-cancelled",
                     "Any device of the identity cancels a release that has not taken effect, with mailbox-config release: "
                     "false: the enrolment goes on and nothing is deleted (spec-gap 237).", refs + ["M§5.7"], T, ctx, [
                         (op(BOB, BPH, "c1"), enrolled(BOB), snap(BOB, free=1)),
                         (release(BOB, BPH, "c2"), [acc(BPH, "c2")], snap(BOB, free=1, ending={BOB: NOW + WAIT})),
                         (op(BOB, BLA, "c3"), [], snap(BOB, free=1, ending={BOB: NOW + WAIT})),
                         ({"advance": 3600}, [], snap(BOB, free=1, ending={BOB: NOW + WAIT})),
                         (cancel(BOB, BLA, "c4"), [acc(BLA, "c4"), {"release_cancelled": {"identity": BOB}}], snap(BOB, free=1)),
                         ({"advance": WAIT}, [], snap(BOB, free=1)),
                     ]))
    out.append(trace("enrolment-release-asked-twice",
                     "A second release does not move the time the first one set; a release after a cancelled one starts its "
                     "own wait.", refs + ["M§5.7"], T, ctx, [
                         (op(BOB, BPH, "t1"), enrolled(BOB), snap(BOB, free=1)),
                         (release(BOB, BPH, "t2"), [acc(BPH, "t2")], snap(BOB, free=1, ending={BOB: NOW + WAIT})),
                         ({"advance": 100}, [], snap(BOB, free=1, ending={BOB: NOW + WAIT})),
                         (release(BOB, BLA, "t3"), [acc(BLA, "t3")], snap(BOB, free=1, ending={BOB: NOW + WAIT})),
                         (cancel(BOB, BPH, "t4"), [acc(BPH, "t4"), {"release_cancelled": {"identity": BOB}}], snap(BOB, free=1)),
                         (release(BOB, BPH, "t5"), [acc(BPH, "t5")], snap(BOB, free=1, ending={BOB: NOW + 100 + WAIT})),
                         ({"advance": WAIT - 1}, [], snap(BOB, free=1, ending={BOB: NOW + 100 + WAIT})),
                         ({"advance": 1}, [released(BOB, "owner")], snap(free=2)),
                     ]))
    out.append(trace("enrolment-release-false-with-nothing-to-cancel",
                     "With no release waiting, release: false is the same as absent: an owner operation like any other. It "
                     "emits nothing for a served identity, enrols another while there is room, and is refused at the bound.",
                     refs + ["M§5.7"], T, {**ctx, "serve_any": 1}, [
                         (cancel(ALICE, APH, "f1"), [], snap(free=1)),
                         (cancel(BOB, BPH, "f2"), enrolled(BOB), snap(BOB, free=0)),
                         (cancel(BOB, BPH, "f3"), [], snap(BOB, free=0)),
                         (cancel(CAROL, CPH, "f4"), refused(CPH, "f4", "mailbox.not-served"), snap(BOB, free=0)),
                     ]))
    out.append(trace("enrolment-release-waiting-ends-otherwise",
                     "An enrolment whose release is waiting still ends by the operator, or for idleness, and then for that "
                     "cause: nothing is left waiting.", refs + ["M§4.4"], T,
                     {**ctx, "expire_idle": True, "mls_retention_s": 1000}, [
                         (op(BOB, BPH, "w1"), enrolled(BOB), snap(BOB, free=1)),
                         (op(CAROL, CPH, "w2"), enrolled(CAROL), snap(BOB, CAROL, free=0)),
                         (release(BOB, BPH, "w3"), [acc(BPH, "w3")], snap(BOB, CAROL, free=0, ending={BOB: NOW + WAIT})),
                         (release(CAROL, CPH, "w4"), [acc(CPH, "w4")],
                          snap(BOB, CAROL, free=0, ending={BOB: NOW + WAIT, CAROL: NOW + WAIT})),
                         ({"operator_release": {"identity": BOB}}, [released(BOB, "operator")],
                          snap(CAROL, free=1, ending={CAROL: NOW + WAIT})),
                         ({"advance": 1000}, [], snap(CAROL, free=1, ending={CAROL: NOW + WAIT})),
                         ({"advance": 1}, [released(CAROL, "idle")], snap(free=2)),
                         ({"advance": WAIT}, [], snap(free=2)),
                     ]))
    out.append(trace("enrolment-release-configured-refused",
                     "A configured identity cannot release itself: refused mailbox.not-enrolled, nothing changes, and it "
                     "is still served. Its operator ends it.", refs + ["M§5.7", "M§16"], T, ctx, [
                         (op(BOB, BPH, "k1"), enrolled(BOB), snap(BOB, free=1)),
                         (release(ALICE, APH, "k2"), refused(APH, "k2", "mailbox.not-enrolled"), snap(BOB, free=1)),
                         (op(ALICE, APH, "k3"), [], snap(BOB, free=1)),
                     ]))
    out.append(trace("enrolment-release-unserved-refused",
                     "A release from an identity the mailbox does not serve is refused mailbox.not-served, even with room in "
                     "the bound: a release never enrols.", refs + ["M§5.7", "M§16"], T, ctx, [
                         (release(BOB, BPH, "u1"), refused(BPH, "u1", "mailbox.not-served"), snap(free=2)),
                         (op(BOB, BPH, "u2"), enrolled(BOB), snap(BOB, free=1)),
                     ]))

    # --- by its operator (spec-gap 164)
    def ended(identity):
        return {"operator_release": {"identity": identity}}

    out.append(trace("enrolment-operator-ends-an-enrolment",
                     "The operator MAY end an enrolment (1.0, spec-gap 164), with the same effects as a release: everything "
                     "held for the identity is deleted and its place freed (released, cause operator). No message is sent: "
                     "its devices see their bindings close. A later owner operation enrols afresh while the bound has room.",
                     refs, T, {**ctx, "serve_any": 1}, [
                         (op(BOB, BPH, "x1"), enrolled(BOB), snap(BOB, free=0)),
                         (op(CAROL, CPH, "x2"), refused(CPH, "x2", "mailbox.not-served"), snap(BOB, free=0)),
                         (ended(BOB), [released(BOB, "operator")], snap(free=1)),
                         (op(CAROL, CPH, "x3"), enrolled(CAROL), snap(CAROL, free=0)),
                         (op(BOB, BLA, "x4"), refused(BLA, "x4", "mailbox.not-served"), snap(CAROL, free=0)),
                     ]))
    out.append(trace("enrolment-operator-end-spares-configured-and-unserved",
                     "Only an enrolment is ended by the operator (spec-gap 164): for a configured identity (the operator "
                     "removes it from the configuration instead) or one the mailbox does not serve, nothing is emitted and "
                     "nothing changes. Ending an enrolment twice ends it once.",
                     refs, T, ctx, [
                         (op(BOB, BPH, "y1"), enrolled(BOB), snap(BOB, free=1)),
                         (ended(ALICE), [], snap(BOB, free=1)),
                         (op(ALICE, APH, "y2"), [], snap(BOB, free=1)),
                         (ended(CAROL), [], snap(BOB, free=1)),
                         (ended(BOB), [released(BOB, "operator")], snap(free=2)),
                         (ended(BOB), [], snap(free=2)),
                     ]))

    # --- idle expiry (MAY: context.expire_idle)
    idle = {**ctx, "expire_idle": True, "mls_retention_s": 100}
    out.append(trace("enrolment-idle-expiry-at-the-bound",
                     "With idle expiry on, an enrolled identity whose last verified hello (its enrolment counts as one) is "
                     "more than mls_retention_s old has no registered device (M§4.4), and its enrolment ends. At exactly "
                     "mls_retention_s the device is still registered. The identity enrols afresh on its next owner operation.",
                     refs + ["M§4.4"], T, idle, [
                         (op(BOB, BPH, "i1"), enrolled(BOB), snap(BOB, free=1)),
                         ({"advance": 100}, [], snap(BOB, free=1)),
                         ({"advance": 1}, [released(BOB, "idle")], snap(free=2)),
                         (op(BOB, BPH, "i2"), enrolled(BOB), snap(BOB, free=1)),
                     ]))
    out.append(trace("enrolment-hello-keeps-the-enrolment",
                     "Each verified hello of a device of the identity restarts its registration (M§4.4). Two identities that "
                     "enrolled together expire apart: the one with a later hello later. Expiries at one advance are emitted "
                     "in enrolment order.",
                     refs + ["M§4.4"], T, {**idle, "serve_any": 3}, [
                         (op(BOB, BPH, "h1"), enrolled(BOB), snap(BOB, free=2)),
                         (op(CAROL, CPH, "h2"), enrolled(CAROL), snap(BOB, CAROL, free=1)),
                         (op(MALLORY, MPH, "h3"), enrolled(MALLORY), snap(BOB, CAROL, MALLORY, free=0)),
                         ({"advance": 60}, [], snap(BOB, CAROL, MALLORY, free=0)),
                         ({"hello": {"identity": BOB}}, [], snap(BOB, CAROL, MALLORY, free=0)),
                         ({"advance": 41}, [released(CAROL, "idle"), released(MALLORY, "idle")], snap(BOB, free=2)),
                         ({"advance": 59}, [], snap(BOB, free=2)),
                         ({"advance": 1}, [released(BOB, "idle")], snap(free=3)),
                     ]))
    out.append(trace("enrolment-owner-operation-is-not-a-hello",
                     "Only a verified hello registers a device again (M§4.4). An owner operation of an enrolled identity is "
                     "made on a binding whose hello already counted; on its own it does not keep the enrolment alive.",
                     refs + ["M§4.4"], T, idle, [
                         (op(BOB, BPH, "n1"), enrolled(BOB), snap(BOB, free=1)),
                         ({"advance": 90}, [], snap(BOB, free=1)),
                         (op(BOB, BPH, "n2"), [], snap(BOB, free=1)),
                         ({"advance": 11}, [released(BOB, "idle")], snap(free=2)),
                     ]))
    out.append(trace("enrolment-idle-expiry-is-the-operators-choice",
                     "Idle expiry is a MAY (context.expire_idle, default false): without it an enrolment lasts until it is "
                     "released, however long its devices stay away.", refs + ["M§4.4"], T,
                     {**ctx, "mls_retention_s": 100}, [
                         (op(BOB, BPH, "o1"), enrolled(BOB), snap(BOB, free=1)),
                         ({"advance": 100000}, [], snap(BOB, free=1)),
                     ]))
    out.append(trace("enrolment-idle-expiry-spares-configured",
                     "A configured identity never expires: only enrolled ones are released for idleness.", refs + ["M§4.4"],
                     T, idle, [
                         (op(ALICE, APH, "s1"), [], snap(free=2)),
                         (op(BOB, BPH, "s2"), enrolled(BOB), snap(BOB, free=1)),
                         ({"hello": {"identity": ALICE}}, [], snap(BOB, free=1)),
                         ({"advance": 1000}, [released(BOB, "idle")], snap(free=2)),
                         (op(ALICE, APH, "s3"), [], snap(free=2)),
                     ]))
    out.append(trace("enrolment-idle-expiry-default-retention",
                     "mls_retention_s defaults to 2,592,000 s (30 days, M§4.4 RECOMMENDED).", refs + ["M§4.4"], T,
                     {**ctx, "expire_idle": True}, [
                         (op(BOB, BPH, "d1"), enrolled(BOB), snap(BOB, free=1)),
                         ({"advance": 2592000}, [], snap(BOB, free=1)),
                         ({"advance": 1}, [released(BOB, "idle")], snap(free=2)),
                     ]))

    # --- admission codes (1.0, spec-gap 185)
    arefs = refs + ["M§16"]
    CODE_1, CODE_2, CODE_3 = "kq7J1mZt0pXy4bQe9vRn2A", "Hs8dW3cLu6TgPo1fYk5xNe", "Zr4Va9EmQ2wJb7tCy0iLhU"

    def aop(identity, device, label, code=None):
        ev = op(identity, device, label)
        if code is not None:
            ev["owner_op"]["admission"] = code
        return ev

    def asnap(*enrolled, free, codes, ending=None):
        return {"enrolled": list(enrolled), "free": free, "codes": codes, **({"ending": ending} if ending else {})}

    actx = {"component": "enrolment", "now": NOW, "configured": [ALICE], "serve_any": 2,
            "admission": [{"code": CODE_1}, {"code": CODE_2, "uses": 2}]}
    out.append(trace("enrolment-admission-required-then-enrols",
                     "A mailbox that enrols only by admission code refuses an owner operation from an identity it does "
                     "not serve and that carries no code (a sync) mailbox.admission-required. Its mailbox-config with a "
                     "code the operator issued enrols it and spends the code; its later owner operations are served. A "
                     "configured identity needs no code.", arefs, T, actx, [
                         (aop(BOB, BPH, "a1"), refused(BPH, "a1", "mailbox.admission-required"),
                          asnap(free=2, codes={CODE_1: 1, CODE_2: 2})),
                         (aop(BOB, BPH, "a2", CODE_1), enrolled(BOB), asnap(BOB, free=1, codes={CODE_1: 0, CODE_2: 2})),
                         (aop(BOB, BLA, "a3"), [], asnap(BOB, free=1, codes={CODE_1: 0, CODE_2: 2})),
                         (aop(ALICE, APH, "a4"), [], asnap(BOB, free=1, codes={CODE_1: 0, CODE_2: 2})),
                     ]))
    out.append(trace("enrolment-admission-spent-unknown-refused",
                     "A code is single-use unless issued for more: the same code from another identity is refused "
                     "mailbox.admission-refused, as is a code the operator never issued. A code issued for two uses "
                     "enrols two identities.", arefs, T, {**actx, "serve_any": 3}, [
                         (aop(BOB, BPH, "s1", CODE_1), enrolled(BOB), asnap(BOB, free=2, codes={CODE_1: 0, CODE_2: 2})),
                         (aop(CAROL, CPH, "s2", CODE_1), refused(CPH, "s2", "mailbox.admission-refused"),
                          asnap(BOB, free=2, codes={CODE_1: 0, CODE_2: 2})),
                         (aop(CAROL, CPH, "s3", CODE_3), refused(CPH, "s3", "mailbox.admission-refused"),
                          asnap(BOB, free=2, codes={CODE_1: 0, CODE_2: 2})),
                         (aop(CAROL, CPH, "s4", CODE_2), enrolled(CAROL),
                          asnap(BOB, CAROL, free=1, codes={CODE_1: 0, CODE_2: 1})),
                         (aop(MALLORY, MPH, "s5", CODE_2), enrolled(MALLORY),
                          asnap(BOB, CAROL, MALLORY, free=0, codes={CODE_1: 0, CODE_2: 0})),
                     ]))
    out.append(trace("enrolment-admission-expired-refused",
                     "A code is valid until its expiry: one second before, it enrols; at its expires_at, it is refused "
                     "mailbox.admission-refused, unspent.", arefs, T,
                     {**actx, "admission": [{"code": CODE_1, "expires_at": NOW + 10}, {"code": CODE_2, "expires_at": NOW + 10}]}, [
                         ({"advance": 9}, [], asnap(free=2, codes={CODE_1: 1, CODE_2: 1})),
                         (aop(BOB, BPH, "x1", CODE_1), enrolled(BOB), asnap(BOB, free=1, codes={CODE_1: 0, CODE_2: 1})),
                         ({"advance": 1}, [], asnap(BOB, free=1, codes={CODE_1: 0, CODE_2: 1})),
                         (aop(CAROL, CPH, "x2", CODE_2), refused(CPH, "x2", "mailbox.admission-refused"),
                          asnap(BOB, free=1, codes={CODE_1: 0, CODE_2: 1})),
                     ]))
    out.append(trace("enrolment-admission-bound-first",
                     "The bound is checked first: at a full mailbox an owner operation is refused mailbox.not-served "
                     "whether or not it carries a code, and a valid code is not spent; once a place is free, the same "
                     "code enrols.", arefs + ["M§5.7"], T, {**actx, "serve_any": 1}, [
                         (aop(BOB, BPH, "b1", CODE_1), enrolled(BOB), asnap(BOB, free=0, codes={CODE_1: 0, CODE_2: 2})),
                         (aop(CAROL, CPH, "b2"), refused(CPH, "b2", "mailbox.not-served"),
                          asnap(BOB, free=0, codes={CODE_1: 0, CODE_2: 2})),
                         (aop(CAROL, CPH, "b3", CODE_2), refused(CPH, "b3", "mailbox.not-served"),
                          asnap(BOB, free=0, codes={CODE_1: 0, CODE_2: 2})),
                         (release(BOB, BPH, "b4"), [{"accepted": {"to": BPH, "in_reply_to": uid("b4")}}],
                          asnap(BOB, free=0, codes={CODE_1: 0, CODE_2: 2}, ending={BOB: NOW + 604800})),
                         ({"advance": 604800}, [released(BOB, "owner")], asnap(free=1, codes={CODE_1: 0, CODE_2: 2})),
                         (aop(CAROL, CPH, "b5", CODE_2), enrolled(CAROL), asnap(CAROL, free=0, codes={CODE_1: 0, CODE_2: 1})),
                     ]))
    out.append(trace("enrolment-admission-served-identity-spends-nothing",
                     "A code from an identity the mailbox already serves, configured or enrolled, is ignored: nothing is "
                     "spent, nothing is refused.", arefs + ["M§5.7"], T, actx, [
                         (aop(ALICE, APH, "v1", CODE_1), [], asnap(free=2, codes={CODE_1: 1, CODE_2: 2})),
                         (aop(BOB, BPH, "v2", CODE_2), enrolled(BOB), asnap(BOB, free=1, codes={CODE_1: 1, CODE_2: 1})),
                         (aop(BOB, BLA, "v3", CODE_1), [], asnap(BOB, free=1, codes={CODE_1: 1, CODE_2: 1})),
                     ]))

    def arelease(identity, device, label, code):
        ev = release(identity, device, label)
        ev["release"]["admission"] = code
        return ev
    out.append(trace("enrolment-admission-not-applied-with-release",
                     "In a release the code is not applied: an identity the mailbox does not serve is refused "
                     "mailbox.not-served and nothing is spent (a release never enrols); an enrolled one is released, after "
                     "the wait (spec-gap 237), and nothing is spent.", arefs + ["M§5.7"], T, actx, [
                         (arelease(BOB, BPH, "n1", CODE_1), refused(BPH, "n1", "mailbox.not-served"),
                          asnap(free=2, codes={CODE_1: 1, CODE_2: 2})),
                         (aop(CAROL, CPH, "n2", CODE_2), enrolled(CAROL), asnap(CAROL, free=1, codes={CODE_1: 1, CODE_2: 1})),
                         (arelease(CAROL, CPH, "n3", CODE_1),
                          [{"accepted": {"to": CPH, "in_reply_to": uid("n3")}}],
                          asnap(CAROL, free=1, codes={CODE_1: 1, CODE_2: 1}, ending={CAROL: NOW + 604800})),
                         ({"advance": 604800}, [released(CAROL, "owner")], asnap(free=2, codes={CODE_1: 1, CODE_2: 1})),
                     ]))

    # --- the wire field (M§5.7)
    def m(vid, desc, payload, expect):
        out.append(mv(vid, desc, ["M§5.7", "M§4.1"], {"check": "message", "payload": payload}, expect))
    m("mailbox-config-release-valid", "An owner device releases its identity's enrolment (v0.16, spec-gap 130).",
      msg("mailbox-config", "cfgrel", BPH, MBX_B, subject=BOB, release=True), accept())
    m("mailbox-config-release-not-boolean-refused", "release is a boolean.",
      msg("mailbox-config", "cfgrel2", BPH, MBX_B, subject=BOB, release="yes"), reject("schema-invalid"))
    m("mailbox-config-admission-valid", "A device presents its operator's admission code (1.0, spec-gap 185).",
      msg("mailbox-config", "cfgadm", BPH, MBX_B, subject=BOB, admission="kq7J1mZt0pXy4bQe9vRn2A"), accept())
    m("mailbox-config-admission-empty-refused", "An admission code has at least one character.",
      msg("mailbox-config", "cfgadm2", BPH, MBX_B, subject=BOB, admission=""), reject("schema-invalid"))
    m("mailbox-config-admission-too-long-refused", "An admission code has at most 256 characters.",
      msg("mailbox-config", "cfgadm3", BPH, MBX_B, subject=BOB, admission="a" * 257), reject("schema-invalid"))
    m("mailbox-config-admission-not-string-refused", "An admission code is a string.",
      msg("mailbox-config", "cfgadm4", BPH, MBX_B, subject=BOB, admission=12345), reject("schema-invalid"))
    return out


# ---------------------------------------------------------------- successor groups when the hub is gone (M§7.5; spec-gap 61)

def successor_vectors():
    out = []
    T = "successor-trace"
    refs = ["M§7.5"]
    EARLY = b64url_encode(uid("successor-early", NOW).encode())
    LATE = b64url_encode(uid("successor-late", NOW + 5).encode())
    LATER = b64url_encode(uid("successor-later", NOW + 9).encode())
    ROSTER = [ALICE, BOB, CAROL]
    ctx = {"component": "successor", "groups": {GROUP: ROSTER}}
    wel = lambda g, creator=BOB, roster=ROSTER, pred=GROUP: {"welcome": {"group": g, "successor_of": pred, "creator": creator, "roster": roster}}
    st = lambda succ, cands: {GROUP: {"successor": succ, "candidates": sorted(cands)}}

    out.append(trace("successor-valid-joined", "A predecessor member's successor re-adding predecessor members is joined.", refs, T, ctx, [
        (wel(LATE), [{"join": LATE}], st(LATE, [LATE])),
    ]))
    out.append(trace("successor-invalid-is-first-contact",
                     "A successor adding an outsider, or created by one, is a new conversation under first contact, not a successor.",
                     refs + ["M§14"], T, ctx, [
                         (wel(LATE, roster=[ALICE, BOB, MALLORY]), [{"first_contact": LATE}], {}),
                         (wel(EARLY, creator=MALLORY, roster=[ALICE, MALLORY]), [{"first_contact": EARLY}], {}),
                     ]))
    out.append(trace("successor-of-unknown-group-is-first-contact",
                     "A device that was never in the named predecessor cannot check the successor: first contact.", refs + ["M§14"], T,
                     {"component": "successor", "groups": {}}, [
                         (wel(LATE), [{"first_contact": LATE}], {}),
                     ]))
    out.append(trace("successor-lower-arrives-later-switches",
                     "Concurrent successors: a lower group_id arriving after the device joined a higher one wins; the device joins it "
                     "and leaves the other.", refs, T, ctx, [
                         (wel(LATE, creator=CAROL), [{"join": LATE}], st(LATE, [LATE])),
                         (wel(EARLY), [{"join": EARLY}, {"leave": LATE}], st(EARLY, [EARLY, LATE])),
                     ]))
    out.append(trace("successor-higher-arrives-later-declined",
                     "A higher group_id arriving after the winner is declined: never joined.", refs, T, ctx, [
                         (wel(EARLY), [{"join": EARLY}], st(EARLY, [EARLY])),
                         (wel(LATER, creator=CAROL), [{"decline": LATER}], st(EARLY, [EARLY, LATER])),
                     ]))
    out.append(trace("successor-create-when-one-exists-uses-it",
                     "Asked to create a successor for a group that already has one, the device uses the existing one.", refs, T, ctx, [
                         (wel(LATE), [{"join": LATE}], st(LATE, [LATE])),
                         ({"create": {"predecessor": GROUP}}, [{"use": LATE}], st(LATE, [LATE])),
                     ]))
    out.append(trace("successor-own-loses-to-concurrent",
                     "Two members create successors at once: the creator whose group_id is higher leaves its own group for the lower.",
                     refs, T, ctx, [
                         ({"create": {"predecessor": GROUP}}, [{"create": {"successor_of": GROUP, "roster": sorted(ROSTER)}}], {}),
                         ({"created": {"group": LATE, "successor_of": GROUP}}, [], st(LATE, [LATE])),
                         (wel(EARLY), [{"join": EARLY}, {"leave": LATE}], st(EARLY, [EARLY, LATE])),
                     ]))
    out.append(trace("successor-own-created-after-joining-a-lower-one-is-left",
                     "A device that created a successor while a lower one it had already joined exists leaves its own: it stays in "
                     "only the lowest, created or not.", refs, T, ctx, [
                         (wel(EARLY), [{"join": EARLY}], st(EARLY, [EARLY])),
                         ({"created": {"group": LATE, "successor_of": GROUP}}, [{"leave": LATE}], st(EARLY, [EARLY, LATE])),
                     ]))
    out.append(trace("successor-own-wins-over-concurrent",
                     "...and the creator whose group_id is lower keeps its group and declines the other.", refs, T, ctx, [
                         ({"create": {"predecessor": GROUP}}, [{"create": {"successor_of": GROUP, "roster": sorted(ROSTER)}}], {}),
                         ({"created": {"group": EARLY, "successor_of": GROUP}}, [], st(EARLY, [EARLY])),
                         (wel(LATE, creator=CAROL), [{"decline": LATE}], st(EARLY, [EARLY, LATE])),
                     ]))
    out.append(trace("successor-create-not-a-member-refused", "Only a member of the predecessor creates its successor.", refs, T,
                     {"component": "successor", "groups": {}}, [
                         ({"create": {"predecessor": GROUP}}, [{"refuse": "not-a-member"}], {}),
                     ]))

    # the fetch that lets a creator re-add members it holds no grant from
    M = "mailbox-trace"
    fetch = lambda label, succ=None, grant_=None: {"kp_fetch": {"id": uid(label), "from": CPH, "from_identity": CAROL, "target": BOB,
                                                              "grant": grant_, **({"successor_of": succ} if succ else {})}}
    KP = {BPH: {"one_time": 2, "last_resort": False}}
    out.append(trace("mailbox-key-packages-for-successor",
                     "A KeyPackage fetch that names a predecessor is served on the same terms as any other (spec-gap 226): "
                     "`successor_of` authorizes nothing, whether or not that group is registered for the owner.",
                     refs + ["M§5.5", "M§14.2"], M,
                     mbx_ctx(key_packages=KP, groups={GROUP: {"hub": HUB_A, "state": "joined"}}), [
                         (fetch("f1"), [err(CPH, "f1", "policy.first-contact-required")],
                          ms(groups={GROUP: "joined"}, kps={BPH: {"one_time": 2, "last_resort": False}})),
                         (fetch("f2", succ=GROUP2), [err(CPH, "f2", "policy.first-contact-required")],
                          ms(groups={GROUP: "joined"}, kps={BPH: {"one_time": 2, "last_resort": False}})),
                         (fetch("f3", succ=GROUP), [err(CPH, "f3", "policy.first-contact-required")],
                          ms(groups={GROUP: "joined"}, kps={BPH: {"one_time": 2, "last_resort": False}})),
                     ]))
    out.append(mv("key-package-fetch-successor-valid", "A fetch for a successor names the dead group.", refs + ["M§5.5"],
                  {"check": "message", "payload": msg("key-package-fetch", "kps", CPH, MBX_B, target=BOB, successor_of=GROUP)}, accept()))
    return out


# ---------------------------------------------------------------- external joins (M§6.8; spec-gap 62)

def successor_introduction_vectors():
    """M§7.5 (spec-gap 226): expectations authored from the rule's text."""
    out = []
    held = {"roster": [ALICE, BOB, CAROL]}

    def si(vid, desc, expect, **inp):
        out.append(mv(f"successor-introduction-{vid}", desc, ["M§7.5", "M§14.1"],
                      {"check": "successor-introduction", "identity": CAROL, "successor_of": GROUP, **inp}, expect))
    si("member-vouched", "A member of the group this device holds re-forms it: the device answers with a grant, unasked.",
       accept(), group=held)
    si("not-a-member-refused", "Someone who was never in it gets no grant from the device: theirs is a message request "
       "like any other.", reject("successor-not-a-member"), group=held, identity=MALLORY)
    si("removed-member-refused", "Nor someone the group removed: the roster is the last the device holds.",
       reject("successor-not-a-member"), group={"roster": [ALICE, BOB]})
    si("unknown-group-refused", "A predecessor this device does not hold proves nothing.", reject("successor-unknown-group"))
    si("already-vouched-refused", "One grant per predecessor per identity: a second introduction for the same group is a "
       "request.", reject("successor-already-vouched"), group=held, vouched=[CAROL])
    si("another-identity-vouched-before", "That another member was vouched for does not count against this one.", accept(),
       group=held, vouched=[ALICE])
    si("blocked-refused", "An identity the owner blocked is given nothing, member or not.", reject("successor-blocked"),
       group=held, blocked=[CAROL])
    si("order-blocked-first", "Refusal order: the block first.", reject("successor-blocked"), blocked=[CAROL])
    si("order-group-before-member", "Then the group.", reject("successor-unknown-group"), identity=MALLORY, vouched=[MALLORY])
    si("order-member-before-vouched", "Then membership.", reject("successor-not-a-member"), group=held, identity=MALLORY,
       vouched=[MALLORY])
    return out


def member_length_vectors():
    """M§5.1 (spec-gap 258): the lengths of what a hop copies and the deposit budget does not count: 2,048 characters of a
    URI or a DID, 128 of a group id. Expectations authored from the rule's text."""
    out = []
    bad = reject("schema-invalid")

    def m(vid, desc, payload, expect):
        out.append(mv(vid, desc, ["M§5.1"], {"check": "message", "payload": payload}, expect))

    def uri(n, scheme="https", fill="a"):
        """A URI of exactly n characters."""
        head = f"{scheme}://blobs.example/"
        return head + fill * (n - len(head))
    blob = lambda u: {"uri": u, "sha256": "ab" * 32, "size": 1}
    m("deposit-blob-uri-at-limit-accepted", "A blob's URI of 2,048 characters.", deposit(blobs=[blob(uri(2048))]), accept())
    m("deposit-blob-uri-too-long-refused", "One character more.", deposit(blobs=[blob(uri(2049))]), bad)
    m("deposit-blob-uris-sixteen-at-limit-accepted", "The limit is each URI's own: sixteen of 2,048 are taken.",
      deposit(blobs=[blob(uri(2048)) for _ in range(16)]), accept())
    m("deposit-blob-uri-last-too-long-refused", "One of them too long, wherever it stands.",
      deposit(blobs=[blob(uri(100)) for _ in range(15)] + [blob(uri(2049))]), bad)
    m("deposit-blob-uri-not-ascii-refused", "A URI has only the characters of RFC 3986, so that a character is a byte: a letter "
      "outside ASCII is written percent-encoded.", deposit(blobs=[blob("https://blobs.example/\u00e9")]), bad)
    m("deposit-blob-uri-percent-encoded-accepted", "The same letter as a URI writes it.",
      deposit(blobs=[blob("https://blobs.example/%C3%A9")]), accept())
    m("deposit-blob-uri-quote-refused", "Nor a character that JSON would escape.", deposit(blobs=[blob('https://blobs.example/"')]), bad)
    m("deposit-blob-uri-every-character-accepted", "Every character RFC 3986 allows, an IPv6 host among them.",
      deposit(blobs=[blob("https://[2001:db8::1]:8443/Az09-._~!$&'()*+,;=:@/%20?q=/?#frag")]), accept())
    m("deposit-blob-uri-empty-refused", "A scheme alone names nothing.", deposit(blobs=[blob("https://")]), bad)
    hs = lambda u: deposit(cls="handshake", ratchet_tree_blob=blob(u))
    m("deposit-tree-uri-at-limit-accepted", "A ratchet tree's URI has the same limit.", hs(uri(2048)), accept())
    m("deposit-tree-uri-too-long-refused", "And one character more is refused.", hs(uri(2049)), bad)
    m("deposit-group-at-limit-accepted", "A group id of 128 characters.", deposit(group="A" * 128), accept())
    m("deposit-group-too-long-refused", "Of 129.", deposit(group="A" * 129), bad)
    m("deposit-recipient-at-limit-accepted", "A DID of 2,048 characters.",
      deposit(recipient="did:web:" + "a" * 2040), accept())
    m("deposit-recipient-too-long-refused", "Of 2,049.", deposit(recipient="did:web:" + "a" * 2041), bad)
    cfg = lambda u: msg("mailbox-config", "cfg-uri", BPH, MBX_B, subject=BOB,
                        groups=[{"group": GROUP, "hub": HUB_A, "hub_uri": u, "state": "joined"}])
    m("mailbox-config-hub-uri-at-limit-accepted", "The hub's URI a device registers a group with.", cfg(uri(2048, "wss")), accept())
    m("mailbox-config-hub-uri-too-long-refused", "One character more.", cfg(uri(2049, "wss")), bad)
    return out


def deposit_budget_vectors():
    """M§5.1, M§6.5 rule 5 (spec-gap 227): expectations authored from the rule's text and its arithmetic."""
    out = []
    big = reject("deposit-too-large", "mailbox.object-too-large")

    def b(n):
        """A base64url value of exactly n characters (n a multiple of 4: 3n/4 bytes)."""
        v = b64url_encode(b"\x00" * (n * 3 // 4))
        assert len(v) == n
        return v

    def m(vid, desc, payload, expect):
        out.append(mv(vid, desc, ["M§5.1"], {"check": "message", "payload": payload}, expect))
    hs_dep = lambda **kw: deposit(**{"class": "handshake", **kw})
    # 174,760 characters are 131,070 bytes: under MAX_MLS_BYTES, so only the budget speaks
    m("deposit-budget-one-value-at-cap", "One value at MAX_MLS_BYTES is far inside the budget.",
      hs_dep(mls=b(174760)), accept())
    m("deposit-budget-at-limit-accepted", "A commit and its Welcome whose text totals exactly 294,912 characters.",
      hs_dep(mls=b(147456), welcome=b(147456)), accept())
    m("deposit-budget-over-limit-refused", "Four characters more: each value is within MAX_MLS_BYTES, the deposit is not "
      "within its budget. It would fit this hop's frame and not the next one's.", hs_dep(mls=b(147456), welcome=b(147460)), big)
    m("deposit-budget-three-values-refused", "A commit, a Welcome and a GroupInfo, each under the per-value limit.",
      hs_dep(mls=b(120000), welcome=b(120000), group_info=b(120000)), big)
    m("deposit-budget-counts-origin", "`origin` counts: it is carried on at every hop.",
      hs_dep(mls=b(147456), welcome=b(147452), origin="o" * 8), big)
    m("deposit-budget-counts-grants", "So does each grant.",
      hs_dep(mls=b(147456), welcome=b(147452), origin="o" * 2, grants=["g" * 2, "g" * 1]), big)
    m("deposit-budget-grants-at-limit-accepted", "And to the character.",
      hs_dep(mls=b(147456), welcome=b(147452), origin="o" * 2, grants=["g" * 1, "g" * 1]), accept())
    m("deposit-budget-counts-utf8-bytes", "The measure is bytes of UTF-8: four two-byte characters are eight bytes.",
      hs_dep(mls=b(147456), welcome=b(147452), origin="\u00e9" * 4), big)
    m("deposit-budget-utf8-at-limit-accepted", "Two of them are four.",
      hs_dep(mls=b(147456), welcome=b(147452), origin="\u00e9" * 2), accept())
    m("deposit-budget-per-value-first", "Refusal order: a value over MAX_MLS_BYTES is reported as that.",
      hs_dep(mls=b(174768), welcome=b(147456)), reject("object-too-large", "mailbox.object-too-large"))
    blob = lambda i: {"uri": f"https://blobs.example/{i}", "sha256": "ab" * 32, "size": 1}
    m("deposit-blobs-sixteen-accepted", "Sixteen blob references.", deposit(blobs=[blob(i) for i in range(16)]), accept())
    m("deposit-blobs-seventeen-refused", "Seventeen is a schema failure.", deposit(blobs=[blob(i) for i in range(17)]),
      reject("schema-invalid"))
    m("deposit-grants-seventeen-refused", "So are seventeen grants.", hs_dep(welcome=b(8), origin="o", grants=["g"] * 17),
      reject("schema-invalid"))
    out += member_length_vectors()

    R = {ALICE: [ALA, APH], BOB: [BPH]}
    out.append(trace("hub-fanout-refused-too-large-is-skipped",
                     "A member's mailbox that refuses a fan-out as too large would refuse every retry of it. The hub drops "
                     "that item for that member and goes on to the next; the member's devices see a gap (M§6.6). Any other "
                     "refusal changes nothing: the item is retried. Other members are not affected.", ["M§6.5", "M§5.1"],
                     "hub-trace", hub_ctx(), [
                         (dep("m1", APH, ALICE, "application", 1), [acc(APH, "m1", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("m2", APH, ALICE, "application", 1), [acc(APH, "m2", 2)], hs(1, 3, R, {ALICE: [1, 2], BOB: [1, 2]})),
                         ({"refused": {"identity": BOB, "seq": 1, "reason": "mailbox.quota-exceeded"}}, [],
                          hs(1, 3, R, {ALICE: [1, 2], BOB: [1, 2]})),
                         ({"refused": {"identity": BOB, "seq": 2, "reason": "mailbox.object-too-large"}}, [],
                          hs(1, 3, R, {ALICE: [1, 2], BOB: [1, 2]})),
                         ({"refused": {"identity": BOB, "seq": 1, "reason": "mailbox.object-too-large"}},
                          [{"skipped": {"identity": BOB, "seq": 1, "class": "application"}}, fan(BOB, 2)],
                          hs(1, 3, R, {ALICE: [1, 2], BOB: [2]})),
                         ({"ack": {"identity": BOB, "seq": 2}}, [], hs(1, 3, R, {ALICE: [1, 2]})),  # an emptied queue is not listed
                     ]))
    return out


def standalone_proposal_vectors():
    """M§6.5, M§7.3 (spec-gap 224): expectations authored from the rule's text."""
    out = []
    me = {"identity": BOB, "device": BPH}

    def sp(vid, desc, expect, **p):
        out.append(mv(f"standalone-proposal-{vid}", desc, ["M§6.5", "M§7.3"], {"check": "standalone-proposal", "proposer": me, **p}, expect))
    no = reject("proposal-not-a-leave")
    sp("remove-own-leaf", "A device proposes the removal of its own leaf: a leave.", accept(), type="remove", target=me)
    sp("remove-sibling-leaf", "Or of another leaf of its identity: a leave is of the whole identity (M§7.3).", accept(),
       type="remove", target={"identity": BOB, "device": BLA})
    sp("remove-another-identity-refused", "A Remove of someone else's leaf does not travel on its own: whoever removes a "
       "member commits it, and is seen to.", no, type="remove", target={"identity": ALICE, "device": APH})
    sp("add-refused", "Nor an Add.", no, type="add", target={"identity": MALLORY, "device": MPH})
    sp("update-refused", "Nor an Update: a device renews its leaf by its own commit (M§6.2).", no, type="update", target=me)
    sp("group-context-extensions-refused", "Nor a change of the group's extensions.", no, type="group-context-extensions")
    sp("psk-refused", "Nor a pre-shared key.", no, type="psk")
    sp("reinit-refused", "Nor a re-initialisation.", no, type="reinit")
    sp("unknown-type-refused", "Nor a type this profile does not know.", no, type="x-future")
    sp("remove-without-target-refused", "A Remove that names no leaf of the proposer's identity is not a leave.", no, type="remove")

    R = {ALICE: [ALA, APH], BOB: [BPH]}
    L = {"type": "remove", "target": {"identity": BOB, "device": BPH}}
    out.append(trace("hub-standalone-proposal-only-a-leave",
                     "The hub sequences a standalone proposal only when it is a leave; any other is refused and nothing is "
                     "sequenced. The change itself is still open to its author, as a commit.", ["M§6.5", "M§7.3"], "hub-trace", hub_ctx(), [
                         (dep("p-add", APH, ALICE, "handshake", 1, proposal={"type": "add", "target": {"identity": MALLORY, "device": MPH}}),
                          [err(APH, "p-add", "policy.blocked")], hs(1, 1, R)),
                         (dep("p-rm", APH, ALICE, "handshake", 1, proposal={"type": "remove", "target": {"identity": BOB, "device": BPH}}),
                          [err(APH, "p-rm", "policy.blocked")], hs(1, 1, R)),
                         (dep("p-ext", APH, ALICE, "handshake", 1, proposal={"type": "group-context-extensions"}),
                          [err(APH, "p-ext", "policy.blocked")], hs(1, 1, R)),
                         (dep("p-leave", BPH, BOB, "handshake", 1, proposal=L),
                          [acc(BPH, "p-leave", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")], hs(1, 2, R, {ALICE: [1], BOB: [1]})),
                         (dep("k", APH, ALICE, "handshake", 1, commit={"adds": [], "removes": [{"identity": BOB, "device": BPH}]}),
                          [acc(APH, "k", 2)],  # each queue still has the leave at its head, unacknowledged
                          hs(2, 3, {ALICE: [ALA, APH]}, {ALICE: [1, 2], BOB: [1, 2]})),
                     ]))
    return out


def group_rule_vectors():
    """M§6.5, M§7.2, M§6.2, M§6.8 (spec-gaps 261, 263, 264, 265): expectations authored from the rules' text."""
    out = []

    def v(vid, desc, refs, inp, expect):
        out.append(mv(vid, desc, refs, inp, expect))

    # 261: what a commit carries
    def cf(vid, desc, expect, proposals, **kw):
        v(f"commit-form-{vid}", desc, ["M§6.5"], {"check": "commit-form", "proposals": proposals, **kw}, expect)
    p = lambda *types: [{"type": t} for t in types]
    typ, ext = reject("commit-proposal-type"), reject("commit-context-extension")
    cf("no-proposals", "A commit may carry none: it renews the committer's leaf.", accept(), [])
    cf("adds-and-removes", "Adds, removals and updates are what a commit is for.", accept(), p("add", "remove", "update"))
    cf("psk-refused", "A pre-shared key that some members do not hold would leave them behind.", typ, p("psk"))
    cf("psk-beside-an-add-refused", "Whatever stands beside it.", typ, p("add", "psk"))
    cf("reinit-refused", "Nor a re-initialisation: a group's successor is M§7.5's.", typ, p("reinit"))
    cf("unknown-type-refused", "Nor a type this profile does not know.", typ, p("x-future"))
    cf("external-init-in-external-commit", "An external commit has its ExternalInit, and may remove the leaf it replaces.", accept(),
       p("external-init", "remove"), external=True)
    cf("external-init-in-member-commit-refused", "A member's commit has none.", typ, p("external-init"))
    cf("psk-in-external-commit-refused", "An external commit carries no pre-shared key either.", typ, p("external-init", "psk"), external=True)
    cf("changes-dsip-conversation", "The group's extensions change in dsip_conversation (its hub, M§7.4).", accept(),
       [{"type": "group-context-extensions", "changes": ["dsip-conversation"]}])
    cf("changes-nothing", "One that changes none is harmless.", accept(), [{"type": "group-context-extensions", "changes": []}])
    cf("adds-another-extension-refused", "Another extension would stay in the group for good, its adder gone.", ext,
       [{"type": "group-context-extensions", "changes": ["external-senders"]}])
    cf("alters-required-capabilities-refused", "Nor is what the group requires of its members changed.", ext,
       [{"type": "group-context-extensions", "changes": ["dsip-conversation", "required-capabilities"]}])
    cf("order-type-before-extension", "Refusal order: every proposal's type first.", typ,
       [{"type": "group-context-extensions", "changes": ["external-senders"]}, {"type": "psk"}])

    R = {ALICE: [ALA, APH], BOB: [BPH]}
    k = lambda **c: {"adds": [], "removes": [], **c}
    out.append(trace("hub-commit-carries-only-what-the-profile-uses",
                     "The hub orders no commit with a proposal the profile has no use for, or that changes another extension of "
                     "the group. Each refusal leaves its view as it was, and the next commit for the epoch is taken.",
                     ["M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("k-psk", BPH, BOB, "handshake", 1, commit=k(proposals=p("psk"))), [err(BPH, "k-psk", "policy.blocked")], hs(1, 1, R)),
                         (dep("k-ext", BPH, BOB, "handshake", 1, commit=k(proposals=[{"type": "group-context-extensions", "changes": ["external-senders"]}])),
                          [err(BPH, "k-ext", "policy.blocked")], hs(1, 1, R)),
                         (dep("k-stale", BPH, BOB, "handshake", 0, commit=k(proposals=p("psk"))), [err(BPH, "k-stale", "mailbox.commit-conflict")], hs(1, 1, R)),
                         (dep("k-ok", APH, ALICE, "handshake", 1, commit=k(proposals=[])),
                          [acc(APH, "k-ok", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")], hs(2, 2, R, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-invalid-external-commit-of-another-epoch",
                     "The epoch is asked before the commit's validity, of an external commit as of any (M§6.5, the order of a hub's "
                     "refusals).", ["M§6.5", "M§6.8"], "hub-trace", hub_ctx(epoch=3), [
                         (dep(f"x{e}", BLA, BOB, "handshake", e, commit={"adds": [{"identity": BOB, "device": BLA}], "removes": [], "external": True, "valid": False}),
                          [err(BLA, f"x{e}", why)], hs(3, 1, R)) for e, why in
                         ((2, "mailbox.commit-conflict"), (1, "mailbox.stale-epoch"), (3, "policy.blocked"))]))
    gs = lambda contiguous, *held: {"contiguous": contiguous, "held": list(held)}
    it = lambda seq, cls: {"item": {"seq": seq, "class": cls}}
    out.append(trace("gap-unprocessable-commit-rejoins",
                     "A commit that is next in order and that MLS cannot process has moved the group on without the device. "
                     "There is no gap and nothing to wait for: it re-joins at once and every seq it has seen is passed.",
                     ["M§6.5", "M§6.8"], "gap-trace", {"component": "gap", "now": NOW, "contiguous": 3}, [
                         (it(4, "handshake"), [{"process": 4}], gs(4)),
                         ({"unprocessable": 4}, [{"rejoin": {"held": []}}], gs(4)),
                         (it(4, "handshake"), [{"duplicate": 4}], gs(4)),
                         (it(5, "application"), [{"process": 5}], gs(5)),
                     ]))
    out.append(trace("gap-unprocessable-commit-drops-what-is-held",
                     "What the device held behind a later gap is for epochs it will not reach: dropped, and passed.",
                     ["M§6.5", "M§6.8"], "gap-trace", {"component": "gap", "now": NOW, "contiguous": 3}, [
                         (it(6, "handshake"), [{"hold": 6}], gs(3, 6)),
                         (it(7, "application"), [{"hold": 7}], gs(3, 6, 7)),
                         (it(4, "handshake"), [{"process": 4}], gs(4, 6, 7)),
                         ({"unprocessable": 4}, [{"rejoin": {"held": [6, 7]}}], gs(7)),
                         ({"advance": 300}, [], gs(7)),
                         (it(5, "handshake"), [{"duplicate": 5}], gs(7)),
                         (it(8, "handshake"), [{"process": 8}], gs(8)),
                     ]))

    # 263: a direct conversation is of two
    leaf = lambda identity, device: {"identity": identity, "device": device}
    two = [leaf(ALICE, APH), leaf(ALICE, ALA), leaf(BOB, BPH)]
    third = reject("direct-third-identity")

    def dg(vid, desc, expect, **inp):
        v(f"direct-group-{vid}", desc, ["M§7.2"], {"check": "direct-group", "kind": "direct", "leaves": two, **inp}, expect)
    dg("two-identities", "A Welcome to a direct conversation of two, whatever their devices.", accept(), via="welcome")
    dg("third-identity-refused", "A third is named to nobody by a client that titles the conversation by the other one.", third,
       via="welcome", leaves=two + [leaf(MALLORY, MPH)])
    dg("group-info-third-identity-refused", "The same of a GroupInfo a device would join from.", third, via="group-info",
       leaves=two + [leaf(MALLORY, MPH)])
    dg("one-identity", "One is no third: the other has left, or was not added yet.", accept(), via="commit", leaves=two[:2])
    dg("commit-adds-a-device", "A commit adds another device of one of the two.", accept(), via="commit", adds=[leaf(BOB, BTAB)])
    dg("commit-adds-third-refused", "It adds no third identity.", third, via="commit", adds=[leaf(MALLORY, MPH)])
    dg("commit-replaces-the-other", "What counts is the group as the commit leaves it: two.", accept(), via="commit",
       adds=[leaf(MALLORY, MPH)], removes=[leaf(BOB, BPH)])
    dg("commit-removes-only-a-device-refused", "Removing one device of an identity does not remove the identity.", third, via="commit",
       adds=[leaf(MALLORY, MPH)], removes=[leaf(ALICE, ALA)])
    dg("group-kind-not-judged", "A group conversation has any number.", accept(), via="welcome", kind="group",
       leaves=two + [leaf(MALLORY, MPH)])
    out.append(trace("hub-direct-group-adds-no-third-identity",
                     "The hub of a direct conversation orders no commit that brings in a third identity, and still orders a "
                     "device of one of the two.", ["M§7.2", "M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("k3", APH, ALICE, "handshake", 1, commit=k(adds=[leaf(MALLORY, MPH)])), [err(APH, "k3", "policy.blocked")], hs(1, 1, R)),
                         (dep("k2", BPH, BOB, "handshake", 1, commit=k(removes=[leaf(ALICE, APH), leaf(ALICE, ALA)])),
                          [acc(BPH, "k2", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake")],
                          hs(2, 2, {BOB: [BPH]}, {ALICE: [1], BOB: [1]})),
                     ]))

    # 264: whose record of a group counts
    def gr(vid, desc, records, leaves, expect):
        v(f"group-records-{vid}", desc, ["M§6.8", "M§12.4"], {"check": "group-records", "leaves": leaves, "records": records}, {"record": expect})
    rec = lambda device, epoch: {"device": device, "epoch": epoch}
    gr("newest", "Of the records of a group the one at the highest epoch counts.", [rec(ALA, 7), rec(APH, 4)], [ALA, APH], rec(ALA, 7))
    gr("sender-gone", "A record of a device that has no leaf in the personal group any more does not, however new it says it is.",
       [rec(ALA, 9000), rec(APH, 4)], [APH], rec(APH, 4))
    gr("only-sender-gone", "With no other the device has no record, and waits to be added (M§12.3).", [rec(ALA, 7)], [APH], None)
    gr("none", "None at all.", [], [APH], None)

    # 265: the leaves of a Welcome
    def wl(vid, desc, expect, *delegations):
        v(f"welcome-leaves-{vid}", desc, ["M§6.2", "M§6.8"], {"check": "welcome-leaves", "leaves": [
            {**l, "delegation": d} for l, d in zip(two, delegations)]}, expect)
    wl("all-valid", "Every leaf authenticates.", accept(), "valid", "valid", "valid")
    wl("one-lapsed", "One whose delegation ran out is in the group, unauthenticated, and keeps nobody from joining.", accept(), "valid", "lapsed", "valid")
    wl("one-invalid-refused", "One its subject never signed for refuses the Welcome.", reject("welcome-unauthenticated-leaf"), "valid", "valid", "invalid")
    wl("lapsed-and-invalid-refused", "A lapsed one beside it changes nothing.", reject("welcome-unauthenticated-leaf"), "lapsed", "invalid", "valid")
    # 269: a leaf whose identity's document is not held
    wl("one-unresolved-kept", "The device has not read the document of one: it cannot say yet, and keeps the Welcome.",
       reject("welcome-leaf-unresolved"), "valid", "valid", "unresolved")
    wl("lapsed-and-unresolved-kept", "A lapsed one keeps nobody from joining, and an unresolved one does for now.",
       reject("welcome-leaf-unresolved"), "lapsed", "valid", "unresolved")
    wl("unresolved-hides-no-invalid", "One nobody signed for is refused at once, whatever else is not known yet.",
       reject("welcome-unauthenticated-leaf"), "unresolved", "valid", "invalid")

    def dw(vid, desc, then, **inp):
        v(f"document-wait-{vid}", desc, ["M§6.2"], {"check": "document-wait", "since": 1790000000, **inp}, {"then": then})
    dw("had", "The document came: what waited is processed.", "process", now=1790000040, resolved=True)
    dw("had-late", "However late.", "process", now=1790172800, resolved=True)
    dw("waits", "It did not, and the device asks again.", "wait", now=1790000040, resolved=False)
    dw("last-second", "86,399 s.", "wait", now=1790086399, resolved=False)
    dw("a-day", "At 86,400 s the leaf is judged without it.", "judge", now=1790086400, resolved=False)
    dw("own-bound", "A device may wait less.", "judge", now=1790003600, resolved=False, max_wait_s=3600)
    dw("clock-set-back", "A clock set back is no time passed.", "wait", now=1789990000, resolved=False)
    dw("resolved-absent", "Only `true` is had.", "wait", now=1790000040)
    return out


def personal_group_vectors():
    """M§7.1 (spec-gap 225): expectations authored from the rule's text."""
    out = []
    G2 = b64url_encode(uid("group-personal-2").encode())

    def leaf(identity, device):
        return {"identity": identity, "device": device}
    mine = [leaf(BOB, BPH), leaf(BOB, BLA)]

    def pg(vid, desc, expect, **inp):
        out.append(mv(f"personal-group-{vid}", desc, ["M§7.1"], {"check": "personal-group", "identity": BOB, "kind": "personal",
                                                                "group": GROUP, **inp}, expect))
    pg("welcome-own-devices", "A Welcome to a group that says personal, whose every leaf is the identity's own.", accept(),
       via="welcome", leaves=mine)
    pg("welcome-foreign-leaf-refused", "One leaf of another identity and it is not this identity's personal group, whatever "
       "it says of itself: the Welcome is refused.", reject("personal-foreign-leaf"), via="welcome", leaves=mine + [leaf(MALLORY, MPH)])
    pg("welcome-from-another-identity-refused", "A group of someone else's devices alone that says personal is not this "
       "identity's.", reject("personal-foreign-leaf"), via="welcome", leaves=[leaf(MALLORY, MPH)])
    pg("welcome-second-group-refused", "A device that holds its personal group takes no other.", reject("personal-second-group"),
       via="welcome", leaves=mine, group=G2, held=GROUP)
    pg("welcome-same-group", "A Welcome to the one it holds is that group (a duplicate, M§8.5).", accept(), via="welcome",
       leaves=mine, held=GROUP)
    pg("welcome-successor", "Its successor (M§7.5) is the personal group's continuation.", accept(), via="welcome", leaves=mine,
       group=G2, held=GROUP, successor_of=GROUP)
    pg("welcome-successor-of-another-refused", "A successor of some other group is not.", reject("personal-second-group"),
       via="welcome", leaves=mine, group=G2, held=GROUP, successor_of=b64url_encode(uid("group-other").encode()))
    pg("group-info-foreign-leaf-refused", "The same of a GroupInfo a device would join from.", reject("personal-foreign-leaf"),
       via="group-info", leaves=mine + [leaf(ALICE, APH)])
    pg("commit-adds-own-device", "A commit in the personal group adds the identity's own device.", accept(), via="commit",
       leaves=mine, adds=[leaf(BOB, BTAB)], held=GROUP)
    pg("commit-adds-foreign-device-refused", "It adds no one else's: the commit is not merged.", reject("personal-foreign-leaf"),
       via="commit", leaves=mine, adds=[leaf(MALLORY, MPH)], held=GROUP)
    pg("order-foreign-leaf-before-second-group", "Refusal order: the leaves first.", reject("personal-foreign-leaf"), via="welcome",
       leaves=[leaf(MALLORY, MPH)], group=G2, held=GROUP)
    pg("other-kind-not-judged", "A group of another kind is not this rule's.", accept(), via="welcome", kind="direct",
       leaves=[leaf(BOB, BPH), leaf(MALLORY, MPH)], group=G2, held=GROUP)

    P = {**OBJ_CTX, "conversation_kind": "personal", "leaf_identity": BOB, "self": BOB}
    ak = {"object": "archive-key", "akid": uid("akid-225"), "key": KEY32, "created_at": NOW}

    def po(vid, desc, obj, expect, ctx):
        out.append(mv(vid, desc, ["M§7.1", "M§8.1"], {"check": "object", "object": obj}, expect, ctx=ctx))
    po("personal-object-from-own-device", "An archive key in the personal group, from one of the identity's own devices.", ak,
       accept(), P)
    po("personal-object-from-another-identity-refused", "From any other leaf it is refused: nothing in a personal group is "
       "another's to send.", ak, reject("personal-foreign-sender"), {**P, "leaf_identity": MALLORY})
    po("personal-call-event-from-another-identity-refused", "Call history likewise.",
       {"object": "call-event", "session": uid("s-225"), "peer": ALICE, "direction": "inbound", "outcome": "missed", "at": NOW},
       reject("personal-foreign-sender"), {**P, "leaf_identity": MALLORY})
    po("personal-unknown-object-from-another-identity-refused", "An object this device does not know is refused there too: "
       "the rule is of the sender, not of the object.", {"object": "x-future", "n": 1}, reject("personal-foreign-sender"),
       {**P, "leaf_identity": MALLORY})
    po("personal-foreign-sender-before-schema-order", "The sender is asked after the object's schema and before anything else of "
       "it.", {**ak, "key": "short"}, reject("schema-invalid"), {**P, "leaf_identity": MALLORY})

    PR = {BOB: [BPH]}
    out.append(trace("hub-personal-group-adds-only-the-owner",
                     "The hub of a personal group orders no commit that adds another identity, and still orders the owner's own "
                     "device.", ["M§7.1", "M§6.5"], "hub-trace", hub_ctx(roster=PR, kind="personal", owner=BOB), [
                         (dep("kx", BPH, BOB, "handshake", 1, commit={"adds": [{"identity": MALLORY, "device": MPH}], "removes": []}),
                          [err(BPH, "kx", "policy.blocked")], hs(1, 1, PR)),
                         (dep("kx-stale", BPH, BOB, "handshake", 0, commit={"adds": [{"identity": MALLORY, "device": MPH}], "removes": []}),
                          [err(BPH, "kx-stale", "mailbox.commit-conflict")], hs(1, 1, PR)),
                         (dep("k", BPH, BOB, "handshake", 1, commit={"adds": [{"identity": BOB, "device": BTAB}], "removes": []}),
                          [acc(BPH, "k", 1), fan(BOB, 1, "handshake"), {"fanout": {"to": BOB, "seq": 1, "class": "welcome"}}],
                          hs(2, 2, {BOB: [BTAB, BPH]}, {BOB: [1]}, welcomes={BOB: [1]})),
                     ]))
    return out


def item_form_vectors():
    """M§6.4, M§6.5 rule 3 (spec-gap 223): expectations authored from the rules' text."""
    out = []

    def itf(vid, desc, cls, wire, content, expect, at="member"):
        inp = {"check": "item-form", "at": at, "class": cls, "wire": wire}
        if content is not None:
            inp["content"] = content
        out.append(mv(f"item-form-{vid}", desc, ["M§6.4"], inp, expect))
    for at in ("member", "hub"):
        itf(f"{at}-handshake-public-commit", "A commit is a PublicMessage under class handshake.", "handshake", "public", "commit", accept(), at)
        itf(f"{at}-handshake-public-proposal", "So is a proposal.", "handshake", "public", "proposal", accept(), at)
        itf(f"{at}-handshake-private-refused", "A handshake item that is a PrivateMessage is one nobody but the members could "
            "check.", "handshake", "private", None if at == "hub" else "commit", reject("item-wire-form"), at)
        itf(f"{at}-handshake-public-application-refused", "Application content is never public.", "handshake", "public", "application",
            reject("item-content"), at)
        itf(f"{at}-application-public-refused", "An application item is a PrivateMessage.", "application", "public", "application",
            reject("item-wire-form"), at)
    itf("hub-application-private", "The hub cannot open a PrivateMessage: it takes the form.", "application", "private", None, accept(), "hub")
    itf("member-application-private", "A member can, and finds application content.", "application", "private", "application", accept())
    itf("member-application-private-commit-refused", "A commit sent as a PrivateMessage under class application went past the "
        "hub unseen: a member does not process it.", "application", "private", "commit", reject("item-content"))
    itf("member-application-private-proposal-refused", "Nor a proposal.", "application", "private", "proposal", reject("item-content"))
    itf("member-application-private-unread-refused", "What a member cannot read as application content is not processed.",
        "application", "private", None, reject("item-content"))
    itf("hub-handshake-public-unread-refused", "A public handshake item the hub cannot read as a proposal or a commit.",
        "handshake", "public", None, reject("item-content"), "hub")
    itf("member-wire-before-content", "Refusal order: the wire form first.", "application", "public", "commit", reject("item-wire-form"))

    def leaf(identity, device):
        return {"identity": identity, "device": device}
    now_ = [leaf(ALICE, APH), leaf(MALLORY, MPH), leaf(CAROL, CPH)]          # epoch 5: index 1 was given to a new member
    before = [leaf(ALICE, APH), leaf(BOB, BPH), leaf(CAROL, CPH)]            # epoch 4

    def es(vid, desc, expect, **inp):
        out.append(mv(f"epoch-sender-{vid}", desc, ["M§6.5"], {"check": "epoch-sender", "epoch": 5, "leaves": now_, **inp}, expect))
    es("current-epoch", "A message of the current epoch is from the leaf at its index now.", accept(identity=MALLORY, device=MPH),
       message_epoch=5, sender_index=1, previous_leaves=before)
    es("previous-epoch-same-leaf", "A message of the epoch before, from a leaf that is still there.",
       accept(identity=CAROL, device=CPH), message_epoch=4, sender_index=2, previous_leaves=before)
    es("previous-epoch-index-reassigned-refused", "The index names another device now. The message is from the leaf that held "
       "it in its own epoch — never from the new one — and that device has no leaf any more: it is dropped.",
       reject("epoch-sender-removed"), message_epoch=4, sender_index=1, previous_leaves=before)
    es("previous-epoch-sender-moved-index", "The same device at another index is still a member: the message is its own.",
       accept(identity=BOB, device=BPH), message_epoch=4, sender_index=1, previous_leaves=before,
       leaves=[leaf(ALICE, APH), leaf(MALLORY, MPH), leaf(CAROL, CPH), leaf(BOB, BPH)])
    es("previous-epoch-tree-not-held-refused", "A device that no longer holds the leaves of the epoch before cannot say whose "
       "the message is, and does not guess from the tree it has.", reject("epoch-sender-tree-not-held"), message_epoch=4, sender_index=2)
    es("previous-epoch-blank-index-refused", "No leaf at that index in that epoch.", reject("epoch-sender-no-leaf"),
       message_epoch=4, sender_index=1, previous_leaves=[leaf(ALICE, APH), None, leaf(CAROL, CPH)])
    es("index-out-of-range-refused", "Nor beyond the tree.", reject("epoch-sender-no-leaf"), message_epoch=5, sender_index=7,
       previous_leaves=before)
    es("current-epoch-blank-index-refused", "A blank leaf sends nothing.", reject("epoch-sender-no-leaf"), message_epoch=5,
       sender_index=1, leaves=[leaf(ALICE, APH), None, leaf(CAROL, CPH)], previous_leaves=before)
    es("older-epoch-refused", "Two epochs back is stale (rule 3).", reject("stale-epoch"), message_epoch=3, sender_index=0,
       previous_leaves=before)
    es("later-epoch-refused", "An epoch the device has not reached is not judged by this rule's trees either.",
       reject("stale-epoch"), message_epoch=6, sender_index=0, previous_leaves=before)

    # the hub: who may deposit an application message
    RR = {ALICE: [ALA, APH], BOB: [BPH]}
    swap = {"adds": [{"identity": BOB, "device": BTAB}], "removes": [{"identity": BOB, "device": BPH}]}
    R3 = {ALICE: [ALA, APH], BOB: [BTAB]}
    q = {ALICE: [1], BOB: [1]}
    out.append(trace("hub-application-from-a-device-with-a-leaf",
                     "An application message is taken from a device that has a leaf now and had one in the epoch the message "
                     "is of (spec-gap 223). After Bob's phone is replaced by his tablet: the phone, removed, deposits nothing, "
                     "though its identity is still a member; the tablet deposits nothing of the epoch before it joined; a "
                     "device that was there in both does.", ["M§6.5"], "hub-trace", hub_ctx(roster=RR), [
                         (dep("k", BPH, BOB, "handshake", 1, commit=swap),
                          [acc(BPH, "k", 1), fan(ALICE, 1, "handshake"), fan(BOB, 1, "handshake"), {"fanout": {"to": BOB, "seq": 1, "class": "welcome"}}],
                          hs(2, 2, R3, q, welcomes={BOB: [1]})),
                         (dep("old", BPH, BOB, "application", 1), [err(BPH, "old", "policy.blocked")], hs(2, 2, R3, q, welcomes={BOB: [1]})),
                         (dep("old2", BPH, BOB, "application", 2), [err(BPH, "old2", "policy.blocked")], hs(2, 2, R3, q, welcomes={BOB: [1]})),
                         (dep("early", BTAB, BOB, "application", 1), [err(BTAB, "early", "policy.blocked")], hs(2, 2, R3, q, welcomes={BOB: [1]})),
                         (dep("old-prop", BPH, BOB, "handshake", 2), [err(BPH, "old-prop", "policy.blocked")], hs(2, 2, R3, q, welcomes={BOB: [1]})),
                         (dep("old-typ", BPH, BOB, "ephemeral", expires_at=NOW + 10), [err(BPH, "old-typ", "policy.blocked")],
                          hs(2, 2, R3, q, welcomes={BOB: [1]})),
                         (dep("old-stale", BPH, BOB, "application", 0), [err(BPH, "old-stale", "policy.blocked")],
                          hs(2, 2, R3, q, welcomes={BOB: [1]})),
                         (dep("k-again", BPH, BOB, "handshake", 1, commit=swap, digest="k"), [acc(BPH, "k-again", 1, dup=True)],
                          hs(2, 2, R3, q, welcomes={BOB: [1]})),
                         (dep("a-prev", APH, ALICE, "application", 1), [acc(APH, "a-prev", 2)],
                          hs(2, 3, R3, {ALICE: [1, 2], BOB: [1, 2]}, welcomes={BOB: [1]})),
                         (dep("t-now", BTAB, BOB, "application", 2), [acc(BTAB, "t-now", 3)],
                          hs(2, 4, R3, {ALICE: [1, 2, 3], BOB: [1, 2, 3]}, welcomes={BOB: [1]})),
                     ]))
    out.append(trace("hub-application-previous-roster-from-context",
                     "A hub that starts with the leaves of the epoch before (`context.previous_roster`) applies the same test; "
                     "one that has none (a group at its first epoch here) tests the current leaves only.", ["M§6.5"], "hub-trace",
                     {**hub_ctx(epoch=2, roster=R3), "previous_roster": RR}, [
                         (dep("early", BTAB, BOB, "application", 1), [err(BTAB, "early", "policy.blocked")], hs(2, 1, R3)),
                         (dep("a-prev", APH, ALICE, "application", 1), [acc(APH, "a-prev", 1), fan(ALICE, 1), fan(BOB, 1)],
                          hs(2, 2, R3, {ALICE: [1], BOB: [1]})),
                     ]))
    out.append(trace("hub-application-device-without-a-leaf-refused",
                     "A member identity's device that has no leaf deposits no application message.", ["M§6.5"], "hub-trace", hub_ctx(), [
                         (dep("x", BTAB, BOB, "application", 1), [err(BTAB, "x", "policy.blocked")], hs(1, 1, RR)),
                     ]))
    return out


def commit_leaves_vectors():
    """M§6.2, M§7.3 (spec-gap 222): expectations authored from the rule's text."""
    out = []
    refs = ["M§6.2", "M§7.3"]

    def leaf(identity, device, delegation="valid"):
        return {"identity": identity, "device": device, "delegation": delegation}

    def cl(vid, desc, expect, at="member", **inp):
        out.append(mv(f"commit-leaves-{vid}", desc, refs, {"check": "commit-leaves", "at": at, "sender": leaf(ALICE, APH), **inp}, expect))
    for at in ("member", "hub"):
        cl(f"{at}-plain-commit", "A commit from a live leaf that brings no leaf.", accept(), at)
        cl(f"{at}-path-leaf-renewed", "The committer's new leaf is its own device's, with a live delegation.", accept(), at,
           path=leaf(ALICE, APH))
        cl(f"{at}-add-authenticated", "An added leaf authenticates.", accept(), at, adds=[leaf(BOB, BTAB)])
        cl(f"{at}-add-invalid-refused", "An added leaf whose delegation its subject did not sign: the commit is refused, not "
           "merged with a member nobody can name.", reject("commit-add-unauthenticated"), at, adds=[leaf(BOB, BTAB), leaf(CAROL, CPH, "invalid")])
        cl(f"{at}-path-leaf-invalid-refused", "The committer's new leaf is authenticated like any leaf that enters.",
           reject("commit-leaf-unauthenticated"), at, path=leaf(ALICE, APH, "invalid"))
        cl(f"{at}-path-leaf-other-device-refused", "A leaf is replaced by a leaf of the same device.", reject("commit-leaf-replaced"), at,
           path=leaf(ALICE, ALA))
        cl(f"{at}-path-leaf-other-identity-refused", "And of the same identity.", reject("commit-leaf-replaced"), at,
           path=leaf(MALLORY, APH))
        cl(f"{at}-update-other-device-refused", "An Update proposal the commit carries is held to the same.",
           reject("commit-leaf-replaced"), at, updates=[{"before": leaf(BOB, BPH), "after": leaf(BOB, BTAB)}])
        cl(f"{at}-update-invalid-refused", "And to authentication.", reject("commit-leaf-unauthenticated"), at,
           updates=[{"before": leaf(BOB, BPH), "after": leaf(BOB, BPH, "invalid")}])
        cl(f"{at}-order-add-before-replaced", "Refusal order: adds, then replacement, then authentication.",
           reject("commit-add-unauthenticated"), at, adds=[leaf(BOB, BTAB, "invalid")], path=leaf(ALICE, ALA, "invalid"))
        cl(f"{at}-order-replaced-before-unauthenticated", "Replacement before authentication.", reject("commit-leaf-replaced"), at,
           path=leaf(ALICE, ALA, "invalid"))
    # where the two differ: what is not live
    cl("member-add-lapsed-merged", "A member has no clock the others share: a leaf whose delegation has run out was its "
       "subject's, and a commit the hub ordered with it is merged (its content is not rendered, M§6.2).", accept(),
       adds=[leaf(BOB, BTAB, "lapsed")])
    cl("hub-add-lapsed-refused", "The hub's clock is the one that orders: it refuses a leaf that is not live.",
       reject("commit-add-unauthenticated"), "hub", adds=[leaf(BOB, BTAB, "lapsed")])
    cl("member-path-leaf-lapsed-merged", "Likewise the committer's new leaf.", accept(), path=leaf(ALICE, APH, "lapsed"))
    cl("hub-path-leaf-lapsed-refused", "A new leaf carries a live delegation.", reject("commit-leaf-unauthenticated"), "hub",
       path=leaf(ALICE, APH, "lapsed"))
    lapsed = leaf(ALICE, APH, "lapsed")
    cl("member-sender-lapsed-merged", "A commit the hub ordered from a leaf that has since run out is merged.", accept(),
       sender=lapsed, adds=[leaf(BOB, BTAB)])
    cl("hub-sender-lapsed-refused", "A leaf that is not live commits nothing.", reject("commit-sender-lapsed"), "hub",
       sender=lapsed, adds=[leaf(BOB, BTAB)])
    cl("hub-sender-lapsed-plain-commit-refused", "Not even an empty commit, which would keep its leaf's old delegation.",
       reject("commit-sender-lapsed"), "hub", sender=lapsed)
    cl("hub-sender-lapsed-renewal", "But one that does nothing but replace its own leaf with a live one: the renewal M§6.2 "
       "asks for, late.", accept(), "hub", sender=lapsed, path=leaf(ALICE, APH))
    cl("hub-sender-lapsed-renewal-with-add-refused", "A renewal brings nothing else.", reject("commit-sender-lapsed"), "hub",
       sender=lapsed, path=leaf(ALICE, APH), adds=[leaf(BOB, BTAB)])
    cl("hub-sender-lapsed-renewal-with-remove-refused", "Nor removes anything.", reject("commit-sender-lapsed"), "hub",
       sender=lapsed, path=leaf(ALICE, APH), removes=[{"identity": BOB, "device": BPH}])
    cl("hub-sender-lapsed-renewal-still-lapsed-refused", "A renewal that is not live renews nothing.",
       reject("commit-leaf-unauthenticated"), "hub", sender=lapsed, path=leaf(ALICE, APH, "lapsed"))
    bad = leaf(ALICE, APH, "invalid")
    cl("member-sender-invalid-refused", "A commit from a leaf whose delegation its subject did not sign is refused by a member.",
       reject("commit-sender-unauthenticated"), sender=bad)
    cl("hub-sender-invalid-refused", "And by the hub, under the same name.", reject("commit-sender-unauthenticated"), "hub", sender=bad)
    cl("hub-sender-invalid-renewal-refused", "The renewal exception is for a leaf that has run out, not for one that never "
       "authenticated: hub and members agree.", reject("commit-sender-unauthenticated"), "hub", sender=bad, path=leaf(ALICE, APH))
    cl("member-sender-invalid-renewal-refused", "The same commit at a member.", reject("commit-sender-unauthenticated"),
       sender=bad, path=leaf(ALICE, APH))
    cl("order-every-leaf-for-replacement-first", "Rule by rule, not leaf by leaf: every new leaf is tested for replacement "
       "before any is tested for authentication.", reject("commit-leaf-replaced"),
       updates=[{"before": leaf(BOB, BPH), "after": leaf(BOB, BPH, "invalid")}, {"before": leaf(CAROL, CPH), "after": leaf(CAROL, ALA)}])
    cl("hub-renewal-with-empty-lists", "Empty lists are no adds, removes or updates.", accept(), "hub", sender=lapsed,
       path=leaf(ALICE, APH), adds=[], removes=[], updates=[])
    cl("order-leaves-before-sender", "The leaves are judged before the sender.", reject("commit-add-unauthenticated"), "hub",
       sender=bad, adds=[leaf(BOB, BTAB, "invalid")])
    # spec-gap 269: a leaf whose identity's document is not held
    lost, wait = leaf(ALICE, APH, "unresolved"), reject("commit-leaf-unresolved")
    cl("member-add-unresolved-kept", "A member has not read the added identity's document: it keeps the commit.", wait,
       adds=[leaf(BOB, BTAB, "unresolved")])
    cl("hub-add-unresolved", "The hub could not have it either, and orders nothing it has not judged.", wait, "hub",
       adds=[leaf(BOB, BTAB, "unresolved")])
    cl("member-sender-unresolved-kept", "The committer's own document is not held: nothing says who removes whom.", wait,
       sender=lost, removes=[{"identity": BOB, "device": BPH}])
    cl("hub-sender-unresolved-plain-commit", "At the hub likewise; an unresolved sender is not a lapsed one.", wait, "hub", sender=lost)
    cl("member-update-unresolved-kept", "An Update's new leaf.", wait,
       updates=[{"before": leaf(BOB, BPH), "after": leaf(BOB, BPH, "unresolved")}])
    cl("member-path-leaf-unresolved-kept", "The committer's new leaf.", wait, path=lost)
    cl("unresolved-hides-no-invalid", "An add nobody signed for refuses the commit, whatever else is not known yet.",
       reject("commit-add-unauthenticated"), adds=[leaf(BOB, BTAB, "unresolved"), leaf(CAROL, CPH, "invalid")])
    cl("unresolved-replacing-another-refused", "Whose leaf it replaces needs no document.", reject("commit-leaf-replaced"),
       path=leaf(BOB, APH, "unresolved"))
    cl("order-lapsed-sender-before-unresolved", "The hub refuses a lapsed sender's Add without the added one's document.",
       reject("commit-sender-lapsed"), "hub", sender=lapsed, adds=[leaf(BOB, BTAB, "unresolved")])

    def ll(vid, desc, state, expect, **kw):
        out.append(mv(f"lapsed-leaf-{vid}", desc, ["M§6.2"], {"check": "lapsed-leaf", "state": state, **kw}, {"propose": expect}))
    ll("revoked-removed", "A leaf whose device was revoked is proposed for removal at once.", "revoked", True)
    ll("expired-recently-kept", "A device that is a day late renewing is not removed.", "expired", False, expired_for_s=86400)
    ll("expired-just-under-seven-days-kept", "604,799 s.", "expired", False, expired_for_s=604799)
    ll("expired-seven-days-removed", "At 604,800 s it is.", "expired", True, expired_for_s=604800)
    ll("live-kept", "A live leaf is nobody's to remove.", "live", False)
    ll("expired-no-age-kept", "An expiry of unknown age is not yet seven days.", "expired", False)
    # spec-gap 228: a delegation under a key its subject retired
    ll("rotated-compromised-removed", "The subject retired the key as compromised: whoever holds it can have made the "
       "delegation, so the leaf is proposed for removal at once.", "rotated", True, reason="compromised", rotated_for_s=0)
    ll("rotated-lost-removed", "A lost key likewise.", "rotated", True, reason="lost")
    ll("rotated-scheduled-recently-kept", "A scheduled rotation is not an alarm: the device has seven days to send its "
       "re-issued delegation, as after an expiry.", "rotated", False, reason="scheduled", rotated_for_s=86400)
    ll("rotated-scheduled-just-under-seven-days-kept", "604,799 s.", "rotated", False, reason="scheduled", rotated_for_s=604799)
    ll("rotated-scheduled-seven-days-removed", "At 604,800 s it is.", "rotated", True, reason="scheduled", rotated_for_s=604800)
    ll("rotated-policy-seven-days-removed", "`policy` is counted the same way.", "rotated", True, reason="policy", rotated_for_s=604800)
    ll("rotated-no-reason-recently-kept", "A device that knows of the rotation but not its reason counts from it.", "rotated",
       False, rotated_for_s=3600)
    ll("rotated-unregistered-reason-counted", "A reason this device does not know is not `compromised` or `lost`.", "rotated",
       False, reason="x-migration", rotated_for_s=604799)
    ll("rotated-no-age-kept", "With no age given, nothing has been counted.", "rotated", False, reason="scheduled")

    def ld(vid, desc, expect, **kw):
        out.append(mv(f"leaf-delegation-{vid}", desc, ["M§6.2"], {"check": "leaf-delegation", **kw}, {"delegation": expect}))
    ld("valid", "Bound to the leaf, signed under the subject's current key, live.", "valid", binds=True, signed_by="current")
    ld("valid-explicit-false", "The same with both said.", "valid", binds=True, signed_by="current", expired=False, revoked=False)
    ld("expired-lapsed", "Run out: still the subject's.", "lapsed", binds=True, signed_by="current", expired=True)
    ld("revoked-lapsed", "Its device revoked: still the subject's.", "lapsed", binds=True, signed_by="current", revoked=True)
    ld("retired-key-lapsed", "Signed under a key the subject has since retired, which this device verified as the subject's "
       "when it was current: lapsed, as a member that processed the same commit before the rotation found it.", "lapsed",
       binds=True, signed_by="retired")
    ld("retired-key-expired-lapsed", "And expired as well.", "lapsed", binds=True, signed_by="retired", expired=True)
    ld("unknown-key-invalid", "Under no key this device holds for the subject: it cannot be told from a delegation the "
       "subject never signed.", "invalid", binds=True, signed_by="unknown")
    ld("unknown-key-expired-invalid", "Expiry does not make it the subject's.", "invalid", binds=True, signed_by="unknown", expired=True)
    ld("unresolved", "The subject's document is not held (spec-gap 269): nothing says whether it signed.", "unresolved",
       binds=True, signed_by="unresolved")
    ld("unresolved-expired", "Nor whether what ran out was the subject's.", "unresolved", binds=True, signed_by="unresolved",
       expired=True, revoked=True)
    ld("unresolved-not-bound-invalid", "One that binds another leaf is invalid with any document.", "invalid", binds=False,
       signed_by="unresolved")
    ld("not-bound-invalid", "Signed by the subject for another device or key, or without `dsip.messaging`.", "invalid",
       binds=False, signed_by="current")
    ld("order-binds-before-key", "Binding is judged first.", "invalid", binds=False, signed_by="retired")
    ld("binds-absent-invalid", "Nothing said of the binding is no binding.", "invalid", signed_by="current")
    ld("signed-by-absent-invalid", "Nothing said of the key is no key.", "invalid", binds=True)
    ld("signed-by-other-value-invalid", "Any other value is no key.", "invalid", binds=True, signed_by="previous")
    ld("expired-not-a-boolean-is-false", "Only `true` is true.", "valid", binds=True, signed_by="current", expired=1, revoked="yes")
    ld("binds-not-a-boolean-invalid", "Likewise for the binding.", "invalid", binds="true", signed_by="current")
    ld("order-retired-before-live", "A retired key is lapsed whatever else is said.", "lapsed", binds=True, signed_by="retired",
       expired=False, revoked=False)
    return out


def external_join_from_vectors():
    """M§6.8 (spec-gap 220): expectations authored from the rule's text, one refusal each and the order between them."""
    out = []
    refs = ["M§6.8"]
    CONV, OTHER_CONV = uid("xjf-conv"), uid("xjf-conv-2")
    OTHER_GROUP = b64url_encode(uid("group-xjf-2").encode())

    def leaf(identity, device, delegation="valid"):
        return {"identity": identity, "device": device, "delegation": delegation}
    held = {"group": GROUP, "conversation": CONV, "kind": "group", "hub": HUB_A, "epoch": 7, "roster": [ALICE, BOB, CAROL]}
    gi = {"group": GROUP, "conversation": CONV, "kind": "group", "hub": HUB_A, "epoch": 9, "signer": APH,
          "leaves": [leaf(ALICE, APH), leaf(BOB, BPH), leaf(CAROL, CPH)]}
    same = accept(hub=HUB_A, added=[], removed=[])

    def xf(vid, desc, expect, extra=(), **inp):
        out.append(mv(f"external-join-from-{vid}", desc, refs + list(extra),
                      {"check": "external-join-from", "identity": BOB, "group_info": gi, **inp}, expect))
    xf("held-group", "A returning device joins from a GroupInfo of the group it held, at a later epoch.", same, held=held)
    xf("same-epoch", "The epoch may be the one it held.", same, held=held, group_info={**gi, "epoch": 7})
    xf("older-epoch-refused", "A GroupInfo from before what the device held is not the latest.",
       reject("external-join-from-older-epoch"), held=held, group_info={**gi, "epoch": 6})
    xf("other-group-refused", "The GroupInfo is of the group the item names, not of another.",
       reject("external-join-from-other-group"), held=held, group_info={**gi, "group": OTHER_GROUP})
    xf("other-conversation-refused", "Same group id, another conversation.", reject("external-join-from-other-conversation"),
       held=held, group_info={**gi, "conversation": OTHER_CONV})
    xf("other-kind-refused", "Same group id and conversation, another kind.", reject("external-join-from-other-conversation"),
       held=held, group_info={**gi, "kind": "direct"})
    xf("other-hub-refused", "A hub the device does not know the group to have: the join is surfaced, not made (a sibling's "
       "record, or being added, brings the device to a group that moved while it was away, M§7.4).",
       reject("external-join-from-other-hub"), ["M§7.4"], held=held, group_info={**gi, "hub": MBX_B})
    xf("unauthenticated-leaf-refused", "A leaf whose delegation its subject did not sign: the whole join is refused, and the "
       "leaf is not a member nobody is shown.", reject("external-join-from-unauthenticated-leaf"), ["M§6.2"], held=held,
       group_info={**gi, "leaves": gi["leaves"] + [leaf(CAROL, "did:dsip:unknownleafaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "invalid")]})
    xf("lapsed-leaf-kept", "A leaf whose delegation has run out was still the subject's: it stays in the roster until a "
       "commit removes it (spec-gap 139) and does not stop the join.", same, ["M§6.2"], held=held,
       group_info={**gi, "leaves": [leaf(ALICE, APH), leaf(BOB, BPH, "lapsed"), leaf(CAROL, CPH)]})
    xf("signer-not-in-known-roster-refused", "The GroupInfo is signed by a leaf of an identity the device knew in the group.",
       reject("external-join-from-unknown-signer"), held=held,
       group_info={**gi, "signer": MPH, "leaves": gi["leaves"] + [leaf(MALLORY, MPH)]})
    xf("signer-not-a-leaf-refused", "The signer is one of the GroupInfo's own leaves.", reject("external-join-from-unknown-signer"),
       held=held, group_info={**gi, "signer": ALA})
    xf("new-identity-rendered", "An identity that joined while the device was away is told, to be rendered as any roster "
       "change (M§7.3).", accept(hub=HUB_A, added=[MALLORY], removed=[]), ["M§7.3"], held=held,
       group_info={**gi, "leaves": gi["leaves"] + [leaf(MALLORY, MPH)]})
    xf("removed-identity-rendered", "So is one that left.", accept(hub=HUB_A, added=[], removed=[CAROL]), ["M§7.3"], held=held,
       group_info={**gi, "leaves": gi["leaves"][:2]})
    xf("two-devices-one-identity", "The roster is by identity: a second device of a known member is no change.", same, held=held,
       group_info={**gi, "leaves": gi["leaves"] + [leaf(ALICE, ALA)]})
    xf("new-identity-with-two-leaves-told-once", "An identity is told once, where its first leaf is.",
       accept(hub=HUB_A, added=[MALLORY], removed=[]), ["M§7.3"], held={**held, "roster": [BOB, CAROL]},
       group_info={**gi, "leaves": [leaf(BOB, BPH), leaf(MALLORY, MPH), leaf(CAROL, CPH), leaf(MALLORY, BTAB)], "signer": CPH})
    xf("unknown-delegation-state-refused", "A leaf is valid, lapsed, or not authenticated: nothing else passes.",
       reject("external-join-from-unauthenticated-leaf"), held=held,
       group_info={**gi, "leaves": gi["leaves"][:2] + [leaf(CAROL, CPH, "unchecked")]})
    record = {**held, "epoch": 8}
    xf("from-a-siblings-record", "A device that never held the group joins from what a sibling wrote to the personal group.",
       same, record=record)
    xf("unknown-group-refused", "With no state and no record there is nothing to check a GroupInfo against: the device "
       "waits to be added (M§12.3).", reject("external-join-from-unknown-group"), ["M§12.3"])
    xf("record-newer-than-held", "The reference is the one at the higher epoch: the sibling's record knows the hub moved.",
       accept(hub=MBX_B, added=[], removed=[]), ["M§7.4"], held=held, record={**record, "hub": MBX_B},
       group_info={**gi, "hub": MBX_B})
    xf("held-newer-than-record", "And the held state when it is the later.", reject("external-join-from-other-hub"), ["M§7.4"],
       held=held, record={**record, "epoch": 5, "hub": MBX_B}, group_info={**gi, "hub": MBX_B})
    xf("held-wins-a-tie", "At the same epoch the device's own state is the reference.", reject("external-join-from-other-hub"),
       held=held, record={**record, "epoch": 7, "hub": MBX_B}, group_info={**gi, "hub": MBX_B})
    xf("record-older-epoch-refused", "The epoch test is against the reference chosen.", reject("external-join-from-older-epoch"),
       held=held, record={**record, "epoch": 12})
    PCONV = uid("xjf-personal")
    pgi = {"group": GROUP, "conversation": PCONV, "kind": "personal", "hub": MBX_B, "epoch": 4, "signer": BPH,
           "leaves": [leaf(BOB, BPH), leaf(BOB, BLA, "lapsed")]}
    xf("personal-group-with-no-reference", "A first device back joins its identity's personal group with nothing to compare: "
       "every leaf is its own identity's, which only the identity can delegate.", accept(hub=MBX_B, added=[], removed=[]),
       ["M§7.1"], group_info=pgi)
    xf("personal-group-foreign-leaf-refused", "A personal group holds one identity.", reject("external-join-from-not-personal"),
       ["M§7.1"], group_info={**pgi, "leaves": pgi["leaves"] + [leaf(MALLORY, MPH)]})
    xf("personal-group-foreign-signer-refused", "Its GroupInfo is signed by one of the identity's own leaves.",
       reject("external-join-from-unknown-signer"), ["M§7.1"], group_info={**pgi, "signer": MPH})
    xf("order-group-before-epoch", "Refusal order: the group id is tested before the epoch.",
       reject("external-join-from-other-group"), held=held, group_info={**gi, "group": OTHER_GROUP, "epoch": 1})
    xf("order-hub-before-epoch", "The hub before the epoch.", reject("external-join-from-other-hub"), held=held,
       group_info={**gi, "hub": MBX_B, "epoch": 1})
    xf("order-epoch-before-leaves", "The epoch before the leaves.", reject("external-join-from-older-epoch"), held=held,
       group_info={**gi, "epoch": 1, "leaves": [leaf(ALICE, APH, "invalid")]})
    xf("order-leaves-before-signer", "The leaves before the signer.", reject("external-join-from-unauthenticated-leaf"), held=held,
       group_info={**gi, "signer": MPH, "leaves": gi["leaves"] + [leaf(MALLORY, MPH, "invalid")]})
    # spec-gap 269: a leaf whose identity's document is not held
    xf("unresolved-leaf-not-yet", "The device has not read the document of one member: it joins from this GroupInfo when it "
       "has.", reject("external-join-from-unresolved-leaf"), ["M§6.2"], held=held,
       group_info={**gi, "leaves": [leaf(ALICE, APH), leaf(BOB, BPH), leaf(CAROL, CPH, "unresolved")]})
    xf("unresolved-hides-no-invalid", "One nobody signed for refuses the GroupInfo at once.",
       reject("external-join-from-unauthenticated-leaf"), ["M§6.2"], held=held,
       group_info={**gi, "leaves": [leaf(ALICE, APH, "unresolved"), leaf(BOB, BPH), leaf(CAROL, CPH, "invalid")]})
    xf("order-signer-before-unresolved", "What needs no document is judged first.", reject("external-join-from-unknown-signer"),
       ["M§6.2"], held=held, group_info={**gi, "signer": MPH, "leaves": gi["leaves"] + [leaf(MALLORY, MPH, "unresolved")]})
    return out


def external_join_vectors():
    out = []
    refs = ["M§6.8"]
    BTAB2 = "did:dsip:bobtablettwotwotwotwotwotwotwotwotwotwotwoaaaaaaaaaa"
    base = {"kind": "direct", "roster": [ALICE, BOB]}

    def xj(vid, desc, inp, expect, extra=()):
        out.append(mv(vid, desc, refs + list(extra), {"check": "external-join", **inp}, expect))
    xj("external-join-new-device-of-member", "A new device of a member identity joins with no removal (its siblings may be alive).",
       {**base, "joiner": {"identity": BOB, "device": BTAB}, "adds": [{"identity": BOB, "device": BTAB}], "removes": []}, accept())
    xj("external-join-returning-device-replaces-own-leaf",
       "A device that lost its group state rejoins and removes its own stale leaf (same device, MLS resync).",
       {**base, "joiner": {"identity": BOB, "device": BPH}, "adds": [{"identity": BOB, "device": BPH}],
        "removes": [{"identity": BOB, "device": BPH}]}, accept())
    xj("external-join-removes-own-identity-stale-device", "It may remove another stale leaf of its own identity.",
       {**base, "joiner": {"identity": BOB, "device": BTAB}, "adds": [{"identity": BOB, "device": BTAB}],
        "removes": [{"identity": BOB, "device": BPH}]}, accept())
    xj("external-join-stranger-refused", "An identity with no leaf in the group may not join by external commit.",
       {**base, "joiner": {"identity": CAROL, "device": CPH}, "adds": [{"identity": CAROL, "device": CPH}], "removes": []},
       reject("external-join-not-member"))
    xj("external-join-removes-other-identity-refused", "An external joiner may not remove another identity's leaf.",
       {**base, "joiner": {"identity": BOB, "device": BTAB}, "adds": [{"identity": BOB, "device": BTAB}],
        "removes": [{"identity": ALICE, "device": APH}]}, reject("external-join-removes-other"), ["M§7.3"])
    xj("external-join-adds-another-device-refused", "An external commit adds exactly the joiner's own device.",
       {**base, "joiner": {"identity": BOB, "device": BTAB}, "adds": [{"identity": BOB, "device": BTAB}, {"identity": BOB, "device": BTAB2}],
        "removes": []}, reject("external-join-adds"))
    xj("external-join-leaf-other-than-sender-refused", "The added leaf must be the joiner's: a device cannot join another in.",
       {**base, "joiner": {"identity": BOB, "device": BTAB}, "adds": [{"identity": ALICE, "device": ALA}], "removes": []},
       reject("external-join-adds"))
    xj("external-join-personal-group-owner", "The owner re-joins its own personal group even with no surviving leaf.",
       {"kind": "personal", "owner": BOB, "roster": [], "joiner": {"identity": BOB, "device": BTAB},
        "adds": [{"identity": BOB, "device": BTAB}], "removes": []}, accept(), ["M§7.1"])
    xj("external-join-personal-group-other-identity-refused", "No one else joins a personal group.",
       {"kind": "personal", "owner": BOB, "roster": [], "joiner": {"identity": ALICE, "device": APH},
        "adds": [{"identity": ALICE, "device": APH}], "removes": []}, reject("external-join-not-member"), ["M§7.1"])

    R = {ALICE: [ALA, APH], BOB: [BPH]}
    out.append(trace("hub-external-commit-removing-other-identity-refused",
                     "The hub refuses an external commit that removes another identity's leaf.", refs + ["M§7.3"], "hub-trace", hub_ctx(), [
                         (dep("ext-rm", BTAB, BOB, "handshake", 1,
                              commit={"external": True, "adds": [{"identity": BOB, "device": BTAB}],
                                      "removes": [{"identity": ALICE, "device": APH}]}),
                          [err(BTAB, "ext-rm", "policy.blocked")], hs(1, 1, R)),
                     ]))
    out.append(trace("hub-external-commit-new-identity-leaf-refused",
                     "A member's device cannot use an external commit to bring in a leaf of an identity outside the group.",
                     refs + ["M§7.3"], "hub-trace", hub_ctx(), [
                         (dep("ext-add", BTAB, BOB, "handshake", 1,
                              commit={"external": True, "adds": [{"identity": CAROL, "device": CPH}], "removes": []}),
                          [err(BTAB, "ext-add", "policy.blocked")], hs(1, 1, R)),
                     ]))
    return out


# ---------------------------------------------------------------- call history and receipt archiving (M§13.3, M§12.2; spec-gaps 63, 64)

def call_history_vectors():
    out = []
    refs = ["M§13.3"]

    def ce(vid, desc, inp, expect, extra=()):
        out.append(mv(vid, desc, refs + list(extra), {"check": "call-event", **inp}, expect))
    ce("call-event-missed-after-caller-cancel", "An alerted leg the caller cancelled (gave up) is a missed call.",
       {"alerted": True, "answered_here": False, "ended_by": "remote", "reason": "session.cancelled"}, {"send": True, "outcome": "missed"})
    ce("call-event-missed-after-ring-timeout", "An alerted leg that rang out is a missed call.",
       {"alerted": True, "answered_here": False, "ended_by": "local", "reason": "session.timeout"}, {"send": True, "outcome": "missed"}, ["§12.10"])
    ce("call-event-answered-elsewhere-none", "A leg cancelled because another device answered sends nothing.",
       {"alerted": True, "answered_here": False, "ended_by": "remote", "reason": "session.answered-elsewhere"}, {"send": False}, ["§12.7"])
    ce("call-event-answered-here-none", "A call answered on this device is not missed.",
       {"alerted": True, "answered_here": True, "ended_by": "remote", "reason": "session.ended"}, {"send": False})
    ce("call-event-not-alerted-none", "A leg that never alerted (refused before ringing) is not shown as a call.",
       {"alerted": False, "answered_here": False, "ended_by": "local", "reason": "endpoint.busy"}, {"send": False})
    ce("call-event-declined-here", "A leg the user declined on this device is recorded as declined, not missed.",
       {"alerted": True, "answered_here": False, "ended_by": "local", "reason": "user.declined"}, {"send": True, "outcome": "declined"})
    ce("call-event-declined-elsewhere-missed", "A decline that arrives from elsewhere (another leg, the caller's cancel carrying it) is missed here.",
       {"alerted": True, "answered_here": False, "ended_by": "remote", "reason": "user.declined"}, {"send": True, "outcome": "missed"})

    S1, S2, S3 = uid("call-1"), uid("call-2"), uid("call-3")

    def pt(vid, desc, inp, expect):
        out.append(mv(vid, desc, refs + ["M§8.5"], {"check": "peer-timeline", **inp}, expect))
    pt("peer-timeline-collapses-call-events-per-session",
       "Each alerted device of the identity may report the same missed call; the timeline shows it once.",
       {"content": [], "calls": [{"session": S1, "at": NOW, "outcome": "missed"}, {"session": S1, "at": NOW + 1, "outcome": "missed"}]},
       {"timeline": ["call:" + S1], "collapsed": [S1]})
    pt("peer-timeline-interleaves-by-time",
       "Calls are placed among the peer's messages by time.",
       {"content": [{"id": "m1", "at": NOW}, {"id": "m2", "at": NOW + 100}],
        "calls": [{"session": S1, "at": NOW + 50, "outcome": "missed"}, {"session": S2, "at": NOW + 200, "outcome": "declined"}]},
       {"timeline": ["content:m1", "call:" + S1, "content:m2", "call:" + S2], "collapsed": []})
    pt("peer-timeline-content-order-is-seq-order",
       "A backdated message does not move before earlier messages; only calls are placed by time around it.",
       {"content": [{"id": "m1", "at": NOW + 100}, {"id": "m2", "at": NOW}],
        "calls": [{"session": S3, "at": NOW + 50, "outcome": "missed"}]},
       {"timeline": ["call:" + S3, "content:m1", "content:m2"], "collapsed": []})

    # receipts that change rendering are archived; archived receipts restore rendering
    T = "client-trace"
    m1, m2 = uid("m1"), uid("m2")
    out.append(trace("client-receipt-archived-when-rendering-changes",
                     "A receipt that changes what is rendered is archived (spec-gap 64); one that changes nothing — a repeat, an "
                     "older watermark, a receipt about unknown content — is not.", ["M§12.2", "M§10"], T, cl_ctx(me=ALICE, delivered=False), [
                         (sync(item(1, ct("m1")), item(2, ct("m2")), item(3, rc("delivered", BOB, targets=[m1, m2])),
                               item(4, rc("read", BOB, through=m2))),
                          [{"archive": {"seq": 3}}, {"archive": {"seq": 4}}],
                          cs([m1, m2], delivered={m1: {BOB: NOW}, m2: {BOB: NOW}}, read_through={BOB: m2})),
                         (sync(item(5, rc("delivered", BOB, targets=[m1])), item(6, rc("read", BOB, through=m1)),
                               item(7, rc("delivered", BOB, targets=[uid("unknown")]))),
                          [], cs([m1, m2], delivered={m1: {BOB: NOW}, m2: {BOB: NOW}}, read_through={BOB: m2})),
                     ]))
    out.append(trace("client-restore-from-archive-sends-nothing",
                     "A device restoring history from archive applies content and receipts to its rendering state without sending "
                     "delivered receipts or archiving again; live items afterwards behave as usual.", ["M§12.2", "M§12.3", "M§10.2"], T,
                     cl_ctx(me=ALICE), [
                         ({"restore": {"items": [item(1, ct("m1", sender=BOB)), item(2, rc("delivered", ALICE, targets=[m1])),
                                                 item(3, rc("read", CAROL, through=m1))]}},
                          [], cs([m1], delivered={m1: {ALICE: NOW}}, read_through={CAROL: m1})),
                         (sync(item(4, ct("m2", sender=BOB))), [send("conversation", "delivered", targets=[m2])],
                          cs([m1, m2], delivered={m1: {ALICE: NOW}}, read_through={CAROL: m1})),
                     ]))
    H = "history-trace"
    K1 = uid("akid-1")
    hst = lambda timeline=(), held=(), current=None: {"timeline": list(timeline), "held": [c(n) for n in held], "current_akid": current}
    out.append(trace("history-archived-receipt-applied-not-shown",
                     "A restored device applies an archived receipt to its receipt state; it is not a timeline entry, and a second "
                     "copy is a duplicate.", ["M§12.2", "M§12.3"], H, {"component": "history", "keys": [], "joined": {}}, [
                         ({"archive": {"cursor": c(1), "akid": K1, "group": GROUP, "seq": 1, "id": "m1"}}, [{"hold": c(1)}], hst(held=[1])),
                         ({"archive": {"cursor": c(2), "akid": K1, "group": GROUP, "seq": 2, "id": "r2", "object": "receipt"}},
                          [{"hold": c(2)}], hst(held=[1, 2])),
                         ({"archive_key": {"akid": K1, "created_at": NOW}}, [{"show": "m1"}, {"apply": c(2)}], hst(["m1"], current=K1)),
                         ({"archive": {"cursor": c(3), "akid": K1, "group": GROUP, "seq": 2, "id": "r2", "object": "receipt"}},
                          [{"duplicate": "r2"}], hst(["m1"], current=K1)),
                     ]))
    out.append(trace("history-own-read-receipt-archived",
                     "A device archives the read watermark it sends (spec-gap 68), so a device added later knows where its user "
                     "had read; it is state, not a timeline entry, and it is archived once.", ["M§12.2", "M§10.5", "M§10.3"], H,
                     {"component": "history", "keys": [{"akid": K1, "created_at": NOW}], "joined": {}}, [
                         ({"sent": {"group": GROUP, "seq": 7, "id": "r7", "object": "receipt"}},
                          [{"archive": {"group": GROUP, "seq": 7, "akid": K1}}], hst(current=K1)),
                         ({"sent": {"group": GROUP, "seq": 7, "id": "r7", "object": "receipt"}}, [{"duplicate": "r7"}], hst(current=K1)),
                         ({"sent": {"group": GROUP, "seq": 8, "id": "m8"}},
                          [{"show": "m8"}, {"archive": {"group": GROUP, "seq": 8, "akid": K1}}], hst(["m8"], current=K1)),
                     ]))
    out.append(trace("history-profile-card-is-state",
                     "A profile card sent in a conversation (spec-gap 193) is state, not a timeline entry: received or sent it "
                     "is archived and applied once, and a restored one is applied in its place among the others.",
                     ["M§8.6", "M§12.2", "M§12.3"], H, {"component": "history", "keys": [{"akid": K1, "created_at": NOW}], "joined": {}}, [
                         ({"mls": {"group": GROUP, "seq": 3, "epoch": 1, "id": "p3", "object": "profile-card"}},
                          [{"archive": {"group": GROUP, "seq": 3, "akid": K1}}], hst(current=K1)),
                         ({"mls": {"group": GROUP, "seq": 3, "epoch": 1, "id": "p3", "object": "profile-card"}},
                          [{"duplicate": "p3"}], hst(current=K1)),
                         ({"sent": {"group": GROUP, "seq": 4, "id": "p4", "object": "profile-card"}},
                          [{"archive": {"group": GROUP, "seq": 4, "akid": K1}}], hst(current=K1)),
                         ({"archive": {"cursor": c(1), "akid": K1, "group": GROUP, "seq": 5, "id": "p5", "object": "profile-card"}},
                          [{"apply": c(1)}], hst(current=K1)),
                         ({"archive": {"cursor": c(2), "akid": K1, "group": GROUP, "seq": 3, "id": "p3", "object": "profile-card"}},
                          [{"duplicate": "p3"}], hst(current=K1)),
                     ]))
    out.append(trace("history-archived-call-event-applied",
                     "Call events are archived too (spec-gap 63), so a device added later has the identity's call history; like a "
                     "receipt, a restored call event goes to the call log, once.", ["M§13.3", "M§12.2", "M§12.3"], H,
                     {"component": "history", "keys": [{"akid": K1, "created_at": NOW}], "joined": {}}, [
                         ({"archive": {"cursor": c(1), "akid": K1, "group": GROUP, "seq": 4, "id": "call|s1", "object": "call-event"}},
                          [{"apply": c(1)}], hst(current=K1)),
                         ({"archive": {"cursor": c(2), "akid": K1, "group": GROUP, "seq": 4, "id": "call|s1", "object": "call-event"}},
                          [{"duplicate": "call|s1"}], hst(current=K1)),
                     ]))
    out.append(trace("history-group-record-state",
                     "A group record is archived (spec-gap 220): it is what a device added later, with no sibling to tell it, "
                     "checks a GroupInfo against. It is state, never a timeline entry, applied once.", ["M§6.8", "M§12.2", "M§12.3"], H,
                     {"component": "history", "keys": [{"akid": K1, "created_at": NOW}], "joined": {GROUP: 1}}, [
                         ({"sent": {"group": GROUP, "seq": 3, "id": "group|g1|7", "object": "group-record"}},
                          [{"archive": {"group": GROUP, "seq": 3, "akid": K1}}], hst(current=K1)),
                         ({"archive": {"cursor": c(1), "akid": K1, "group": GROUP, "seq": 3, "id": "group|g1|7", "object": "group-record"}},
                          [{"duplicate": "group|g1|7"}], hst(current=K1)),
                         ({"archive": {"cursor": c(2), "akid": K1, "group": GROUP, "seq": 9, "id": "group|g1|8", "object": "group-record"}},
                          [{"apply": c(2)}], hst(current=K1)),
                     ]))
    out.append(trace("history-received-call-event-state",
                     "A call event received from MLS is state, as a sent or archived one is (spec-gap 63): archived once, never a "
                     "timeline entry; a sibling's report of the same session and its archived copy are duplicates, and one from "
                     "before this device joined is not its own.", ["M§13.3", "M§12.2", "M§12.3", "M§8.5"], H,
                     {"component": "history", "keys": [{"akid": K1, "created_at": NOW}], "joined": {GROUP: 1}}, [
                         ({"mls": {"group": GROUP, "seq": 4, "epoch": 1, "id": "call|s1", "object": "call-event"}},
                          [{"archive": {"group": GROUP, "seq": 4, "akid": K1}}], hst(current=K1)),
                         ({"mls": {"group": GROUP, "seq": 5, "epoch": 1, "id": "call|s1", "object": "call-event"}},
                          [{"duplicate": "call|s1"}], hst(current=K1)),
                         ({"archive": {"cursor": c(1), "akid": K1, "group": GROUP, "seq": 4, "id": "call|s1", "object": "call-event"}},
                          [{"duplicate": "call|s1"}], hst(current=K1)),
                         ({"mls": {"group": GROUP, "seq": 2, "epoch": 0, "id": "call|s0", "object": "call-event"}},
                          [{"prejoin": 2}], hst(current=K1)),
                     ]))
    out.append(trace("history-content-object-is-timeline",
                     "`object` names what was shown; `content`, like no `object` at all, is a timeline entry whether it was "
                     "received, sent or opened from the archive.", ["M§12.2", "M§12.3"], H,
                     {"component": "history", "keys": [{"akid": K1, "created_at": NOW}], "joined": {}}, [
                         ({"mls": {"group": GROUP, "seq": 1, "epoch": 1, "id": "m1", "object": "content"}},
                          [{"show": "m1"}, {"archive": {"group": GROUP, "seq": 1, "akid": K1}}], hst(["m1"], current=K1)),
                         ({"sent": {"group": GROUP, "seq": 2, "id": "m2", "object": "content"}},
                          [{"show": "m2"}, {"archive": {"group": GROUP, "seq": 2, "akid": K1}}], hst(["m1", "m2"], current=K1)),
                         ({"archive": {"cursor": c(1), "akid": K1, "group": GROUP, "seq": 3, "id": "m3", "object": "content"}},
                          [{"show": "m3"}], hst(["m1", "m2", "m3"], current=K1)),
                     ]))
    out.append(trace("history-other-object-ignored",
                     "An object that is neither content nor state history keeps (spec-gap 194) is ignored: one the profile "
                     "handles elsewhere and one no device knows, received, sent or restored, are not shown, archived or "
                     "applied; content or state that later carries the same id is no duplicate of it, and it is none of theirs.", ["M§12.2", "M§8.1", "M§8.5"], H,
                     {"component": "history", "keys": [{"akid": K1, "created_at": NOW}], "joined": {}}, [
                         ({"mls": {"group": GROUP, "seq": 1, "epoch": 1, "id": "x1", "object": "call-record"}}, [], hst(current=K1)),
                         ({"mls": {"group": GROUP, "seq": 2, "epoch": 1, "id": "x2", "object": "sticker"}}, [], hst(current=K1)),
                         ({"sent": {"group": GROUP, "seq": 3, "id": "x3", "object": "recording-acceptance"}}, [], hst(current=K1)),
                         ({"archive": {"cursor": c(1), "akid": K1, "group": GROUP, "seq": 4, "id": "x4", "object": "sticker"}},
                          [], hst(current=K1)),
                         ({"mls": {"group": GROUP, "seq": 2, "epoch": 1, "id": "x2", "object": "sticker"}}, [], hst(current=K1)),
                         ({"mls": {"group": GROUP, "seq": 5, "epoch": 1, "id": "x2"}},
                          [{"show": "x2"}, {"archive": {"group": GROUP, "seq": 5, "akid": K1}}], hst(["x2"], current=K1)),
                         ({"archive": {"cursor": c(2), "akid": K1, "group": GROUP, "seq": 6, "id": "x4", "object": "receipt"}},
                          [{"apply": c(2)}], hst(["x2"], current=K1)),
                         ({"mls": {"group": GROUP, "seq": 7, "epoch": 1, "id": "x2", "object": "sticker"}}, [], hst(["x2"], current=K1)),
                         ({"archive": {"cursor": c(3), "akid": K1, "group": GROUP, "seq": 8, "id": "x4", "object": "sticker"}},
                          [], hst(["x2"], current=K1)),
                     ]))
    out.append(trace("history-other-object-held-then-skipped",
                     "What an item carries is known only once it is read (spec-gap 194): an archive record under a key not "
                     "held is held whatever it carries and skipped when the key arrives, beside the content released with "
                     "it; an MLS item from before the join epoch is skipped as any other.", ["M§12.2", "M§12.3", "M§8.1"], H,
                     {"component": "history", "keys": [], "joined": {GROUP: 2}}, [
                         ({"archive": {"cursor": c(1), "akid": K1, "group": GROUP, "seq": 1, "id": "x1", "object": "sticker"}},
                          [{"hold": c(1)}], hst(held=[1])),
                         ({"archive": {"cursor": c(2), "akid": K1, "group": GROUP, "seq": 2, "id": "m2"}},
                          [{"hold": c(2)}], hst(held=[1, 2])),
                         ({"mls": {"group": GROUP, "seq": 3, "epoch": 1, "id": "x3", "object": "sticker"}}, [{"prejoin": 3}],
                          hst(held=[1, 2])),
                         ({"mls": {"group": GROUP, "seq": 4, "epoch": 2, "id": "x4", "object": "sticker"}}, [], hst(held=[1, 2])),
                         ({"archive_key": {"akid": K1, "created_at": NOW}}, [{"show": "m2"}], hst(["m2"], current=K1)),
                     ]))
    return out


# ---------------------------------------------------------------- blob replication (M§8.4 rule 6; spec-gap 65)

def blob_replication_vectors():
    out = []
    refs = ["M§8.4"]
    ORIGIN = f"https://mbx.alice.example/blobs/{SHA}"
    OWN = "https://mbx.bob.example/blobs"
    entry = {"uri": ORIGIN, "sha256": SHA, "size": 482220}
    base = {"mode": "sync", "max_blob_bytes": 16777216, "stored": [], "entry": entry}

    def br(vid, desc, over, expect, extra=()):
        out.append(mv(vid, desc, refs + list(extra), {"check": "blob-replicate", **base, **over}, expect))
    br("blob-replicate-fetch", "A sync-mode member mailbox fetches a manifest blob it does not hold.", {}, {"action": "fetch"})
    br("blob-replicate-queue-mode-skips", "Replication is for sync-mode owners only (M§4.4: queue mode keeps no history).",
       {"mode": "queue"}, {"action": "skip", "reason": "mode"}, ["M§4.4"])
    br("blob-replicate-already-stored", "A blob already held (the sender's own mailbox, or an earlier copy) is not fetched.",
       {"stored": [SHA]}, {"action": "skip", "reason": "stored"})
    br("blob-replicate-too-large-skips", "A blob over this mailbox's max_blob_bytes is not replicated; devices use the original.",
       {"max_blob_bytes": 482219}, {"action": "skip", "reason": "too-large"}, ["M§4.3"])
    br("blob-replicate-non-https-skips", "Only an https capability URL is fetched.",
       {"entry": {**entry, "uri": f"http://mbx.alice.example/blobs/{SHA}"}}, {"action": "skip", "reason": "not-https"}, ["M§5.6"])
    br("blob-replicate-store-verified", "A 200 whose body matches the manifest hash and size is stored.",
       {"fetched": {"status": 200, "sha256": SHA, "size": 482220}}, {"action": "store"})
    br("blob-replicate-mismatch-discarded",
       "A body that does not match the manifest is discarded and not tried again: the origin would serve the same bytes (spec-gap 67).",
       {"fetched": {"status": 200, "sha256": "0" * 64, "size": 482220}}, {"action": "discard", "reason": "mismatch", "retry": False})
    br("blob-replicate-size-mismatch-discarded", "The size must match too.",
       {"fetched": {"status": 200, "sha256": SHA, "size": 482221}}, {"action": "discard", "reason": "mismatch", "retry": False})
    # spec-gap 106: the device's side — what it does after trying the sources in order
    OWN, ORIG = "https://mbx-b.example/blobs/" + SHA, "https://mbx-a.example/blobs/" + SHA
    BLOB = {"sha256": SHA, "size": 482220}

    def bf(vid, desc, tried, expect, **kw):
        out.append(mv(vid, desc, refs, {"check": "blob-fetch", "blob": BLOB, "tried": tried, **kw}, expect))
    bf("blob-fetch-own-copy-plays", "The device's own mailbox's copy matches: played from it.",
       [{"uri": OWN, "status": 200, "sha256": SHA, "size": 482220}], {"action": "play", "source": OWN})
    bf("blob-fetch-falls-back-to-origin", "The own copy is damaged, the origin's matches: played from the origin.",
       [{"uri": OWN, "status": 200, "sha256": "00" * 32, "size": 482220}, {"uri": ORIG, "status": 200, "sha256": SHA, "size": 482220}],
       {"action": "play", "source": ORIG})
    bf("blob-fetch-nothing-served-retried", "No source had it yet (the replication not done, the origin down): tried again.",
       [{"uri": OWN, "status": 404}, {"uri": ORIG, "status": 0}], {"action": "retry", "reason": "unavailable"})
    bf("blob-fetch-unavailable-bounded", "On the last attempt a fetch that found nothing is given up.",
       [{"uri": ORIG, "status": 404}], {"action": "give-up", "reason": "unavailable"}, attempt=5)
    bf("blob-fetch-mismatch-and-unavailable-retried", "One source served the wrong bytes, another had nothing yet: the second may "
       "still have it, so it is tried again.",
       [{"uri": OWN, "status": 200, "sha256": "00" * 32, "size": 482220}, {"uri": ORIG, "status": 503}], {"action": "retry", "reason": "unavailable"})
    bf("blob-fetch-all-mismatch-given-up", "Every source served the wrong bytes: given up at once, they would serve them again.",
       [{"uri": OWN, "status": 200, "sha256": "00" * 32, "size": 482220}, {"uri": ORIG, "status": 200, "sha256": SHA, "size": 1}],
       {"action": "give-up", "reason": "mismatch"})
    bf("blob-fetch-no-source-tried", "No source could be tried at all: counts as nothing served.", [], {"action": "retry", "reason": "unavailable"})
    br("blob-replicate-unavailable-retried",
       "A fetch that found nothing to serve — the origin mailbox down at that moment — stores nothing and is tried again "
       "(spec-gap 67); until it succeeds the item keeps the original uri.",
       {"fetched": {"status": 404}}, {"action": "discard", "reason": "unavailable", "retry": True})
    br("blob-replicate-unavailable-bounded", "Attempts are bounded: after the last one the blob stays at its origin.",
       {"fetched": {"status": 0}, "attempt": 5}, {"action": "discard", "reason": "unavailable", "retry": False})
    br("blob-replicate-unavailable-attempt-below-bound", "Before the last attempt it is still retried.",
       {"fetched": {"status": 0}, "attempt": 4}, {"action": "discard", "reason": "unavailable", "retry": True})

    other = {"uri": "https://mbx.alice.example/blobs/" + "1" * 64, "sha256": "1" * 64, "size": 10}
    out.append(mv("items-blobs-rewrites-held-blobs",
                  "In items, a blob the mailbox holds is named at its own blob endpoint; one it does not hold keeps its uri.",
                  refs + ["M§5.4"], {"check": "items-blobs", "blob_endpoint": OWN, "stored": [SHA], "manifest": [entry, other]},
                  {"blobs": [{**entry, "uri": f"{OWN}/{SHA}"}, other]}))

    # spec-gap 210: the ratchet tree a welcome or group-info names is replicated and renamed as a manifest blob is
    tree = {"uri": ORIGIN, "sha256": SHA, "size": 172985}
    out.append(mv("blob-replicate-ratchet-tree-fetch",
                  "A sync-mode member mailbox fetches the ratchet tree a welcome it stored names: entry is the item's ratchet_tree_blob (spec-gap 210).",
                  refs + ["M§6.4"], {"check": "blob-replicate", **base, "entry": tree}, {"action": "fetch"}))
    out.append(mv("items-blobs-ratchet-tree-held-rewritten",
                  "In items, a ratchet_tree_blob the mailbox holds is named at its own blob endpoint: manifest is that one reference (spec-gap 210).",
                  refs + ["M§5.4", "M§6.4"], {"check": "items-blobs", "blob_endpoint": OWN, "stored": [SHA], "manifest": [tree]},
                  {"blobs": [{**tree, "uri": f"{OWN}/{SHA}"}]}))
    out.append(mv("items-blobs-ratchet-tree-not-held-unchanged",
                  "A ratchet_tree_blob the mailbox has not replicated keeps the committer's uri (spec-gap 210).",
                  refs + ["M§5.4", "M§6.4"], {"check": "items-blobs", "blob_endpoint": OWN, "stored": [], "manifest": [tree]},
                  {"blobs": [tree]}))

    # spec-gap 211: how long a mailbox keeps a ratchet tree
    def tr(vid, desc, inp, keep):
        out.append(mv(vid, desc, refs + ["M§6.4"], {"check": "tree-retain", **inp}, {"keep": keep}))
    T0 = 1790000000
    tr("tree-retain-named-by-stored-item-kept", "A tree a stored item names is kept however old: a quiet group's latest group-info may be older than blob_retention_s.",
       {"now": T0 + 9000000, "named_at": T0, "named_by_item": True}, True)
    tr("tree-retain-within-retention-kept", "A tree no stored item names is kept until blob_retention_s after it was last named.",
       {"now": T0 + 2591999, "named_at": T0, "named_by_item": False}, True)
    tr("tree-retain-at-retention-may-go", "At exactly blob_retention_s since it was last named, the mailbox has kept it long enough.",
       {"now": T0 + 2592000, "named_at": T0, "named_by_item": False}, False)
    tr("tree-retain-operator-retention", "The operator's blob_retention_s is the bound when it sets one.",
       {"now": T0 + 86400, "named_at": T0, "named_by_item": False, "blob_retention_s": 86400}, False)
    tr("tree-retain-named-again-kept", "The bound runs from the last deposit or item that named the tree, not from its upload.",
       {"now": T0 + 3000000, "named_at": T0 + 1000000, "named_by_item": False}, True)

    blob = {"uri": ORIGIN, "sha256": SHA, "size": 482220, "key": "k" * 43, "alg": "A256GCM", "content_type": "audio/ogg"}

    def bs(vid, desc, manifest, expect):
        out.append(mv(vid, desc, refs, {"check": "blob-sources", "blob": blob, "manifest": manifest}, {"sources": expect}))
    bs("blob-sources-own-mailbox-first", "The device tries its own mailbox's copy first, then the original.",
       [{"uri": f"{OWN}/{SHA}", "sha256": SHA, "size": 482220}], [f"{OWN}/{SHA}", ORIGIN])
    bs("blob-sources-not-replicated", "Without a rewritten manifest entry, only the original.", [entry], [ORIGIN])
    bs("blob-sources-manifest-other-hash-ignored",
       "A manifest entry for a different hash or size is not a source for this blob (the manifest is not encrypted; the content is).",
       [{"uri": f"{OWN}/{'2' * 64}", "sha256": "2" * 64, "size": 482220}, {"uri": f"{OWN}/{SHA}", "sha256": SHA, "size": 1}], [ORIGIN])
    bs("blob-sources-no-manifest", "An item with no manifest: the original.", None, [ORIGIN])
    return out


# ---------------------------------------------------------------- leaving (M§7.3; spec-gap 125)

def leave_vectors():
    """M§7.3 "Leaving": what a member's device does with an identity's pending Remove proposals. By hand."""
    out = []
    A1, A2 = "did:dsip:alicephoneleaveleaveleaveleaveleavexaaaaaaaaaaaaaaaa", "did:dsip:alicelaptopleaveleaveleaveleaveleave2aaaaaaaaaaaaaaa"
    B1, C1 = "did:dsip:bobphoneleaveleaveleaveleaveleaveleaveaaaaaaaaaaaaaa", "did:dsip:carolphoneleaveleaveleaveleaveleaveaaaaaaaaaaaaaaaaa"
    roster = [{"identity": ALICE, "device": A1}, {"identity": ALICE, "device": A2}, {"identity": BOB, "device": B1},
              {"identity": CAROL, "device": C1}]

    def lv(vid, desc, want, me=BOB, proposer=(ALICE, A1), removes=((ALICE, A1), (ALICE, A2)), others=0):
        out.append(mv(f"leave-{vid}", desc, ["M§7.3"], {"check": "leave-proposals", "me": me,
                      "proposer": {"identity": proposer[0], "device": proposer[1]},
                      "removes": [{"identity": i, "device": d} for i, d in removes], "others": others, "roster": roster}, want))
    lv("commit-all-leaves", "Every leaf of the proposer's identity is proposed for removal: another member commits.", {"action": "commit"})
    lv("commit-single-device", "An identity with one device leaves with one proposal.", {"action": "commit"},
       proposer=(CAROL, C1), removes=((CAROL, C1),))
    lv("commit-proposed-by-the-other-device", "Any device of the identity may propose all of its leaves.", {"action": "commit"},
       proposer=(ALICE, A2))
    lv("commit-duplicate-proposal", "A leaf proposed twice is still one leaf: all are covered.", {"action": "commit"},
       removes=((ALICE, A1), (ALICE, A1), (ALICE, A2)))
    lv("wait-first-of-two", "One proposal of two has arrived: wait for the rest.", {"action": "wait"}, removes=((ALICE, A1),))
    lv("wait-other-first", "The other leaf's proposal arrived first: wait.", {"action": "wait"}, removes=((ALICE, A2),))
    lv("left-sibling", "A device of the leaving identity itself: the conversation is left, nothing is committed.", {"action": "left"},
       me=ALICE, proposer=(ALICE, A2))
    lv("wait-before-left", "A sibling waits for all the proposals too.", {"action": "wait"}, me=ALICE, removes=((ALICE, A1),))
    lv("not-own-leaves-other-identity", "Proposing another identity's removal is not leaving.", {"action": "ignore", "reason": "not-own-leaves"},
       removes=((BOB, B1),))
    lv("not-own-leaves-mixed", "A leave that also removes another identity's leaf is not a leave.",
       {"action": "ignore", "reason": "not-own-leaves"}, me=CAROL, removes=((ALICE, A1), (ALICE, A2), (BOB, B1)))
    lv("not-own-leaves-unknown-device", "A removal naming a device that is not a leaf of the identity.",
       {"action": "ignore", "reason": "not-own-leaves"}, removes=((ALICE, A1), (ALICE, "did:dsip:aliceoldleaveleaveleaveleaveleaveaaaaaaaaaaaaaaaaaaa")))
    lv("not-own-leaves-before-left", "Not own leaves is checked before a sibling would treat it as left.",
       {"action": "ignore", "reason": "not-own-leaves"}, me=ALICE, removes=((BOB, B1),))
    lv("not-a-leave", "A proposal of another kind pending beside the removals: not a leave.", {"action": "ignore", "reason": "not-a-leave"},
       others=1)
    lv("not-a-leave-first", "Another kind of proposal is checked first.", {"action": "ignore", "reason": "not-a-leave"}, others=2,
       removes=((BOB, B1),))
    return out


# ---------------------------------------------------------------- member enforcement of M§7.3 (spec-gap 126)

def roster_change_vectors():
    """M§7.3: the roster rules every member checks on a commit the hub ordered, as the hub does. By hand."""
    out = []
    A1, A2 = "did:dsip:alicephonerosterrosterrosterrosterroxaaaaaaaaaaaaaaa", "did:dsip:alicelaptoprosterrosterrosterroster2aaaaaaaaaaaaaaaa"
    B1, B2 = "did:dsip:bobphonerosterrosterrosterrosterrostxaaaaaaaaaaaaaaa", "did:dsip:bobtabletrosterrosterrosterrosterro2aaaaaaaaaaaaaaaa"
    C1, C2 = "did:dsip:carolphonerosterrosterrosterrosterrxaaaaaaaaaaaaaaaa", "did:dsip:carollaptoprosterrosterrosterroste2aaaaaaaaaaaaaaaaa"
    B3 = "did:dsip:bobdeskrosterrosterrosterrosterroste3aaaaaaaaaaaaaaa"
    DAVE = "did:web:dave.example"
    roster = [(ALICE, A1), (ALICE, A2), (BOB, B1), (BOB, B2), (CAROL, C1)]

    def leaf(i, d, lapsed=False):
        return {"identity": i, "device": d, **({"delegation_valid": False} if lapsed else {})}

    def rc(vid, desc, want, adds=(), removes=(), committer=ALICE, ros=roster):
        out.append(mv(f"roster-change-{vid}", desc, ["M§7.3"], {"check": "roster-change", "committer": committer,
                      "roster": [leaf(i, d) for i, d in ros], "adds": [leaf(i, d) for i, d in adds],
                      "removes": [leaf(*r) for r in removes]}, want))
    blocked = lambda code: reject(code)
    rc("add-new-identity", "Any member identity may add another identity, all of its devices.", accept(),
       adds=[(DAVE, "did:dsip:davephonerosterrosterrosterrosterrostxaaaaaaaaaaaaaa")], ros=roster[:4])
    rc("add-own-device", "A member adds a new device of its own identity.", accept(),
       adds=[(ALICE, "did:dsip:alicedeskrosterrosterrosterrosterros3aaaaaaaaaaaaaaa")])
    rc("add-other-identitys-device-refused", "Adding a device of another member identity is that identity's own business.",
       blocked("roster-adds-other-devices"), adds=[(BOB, B3)])
    rc("add-other-identitys-device-refused-beside-new", "One device of another member identity among new ones is refused too.",
       blocked("roster-adds-other-devices"), adds=[(DAVE, "did:dsip:davephonerosterrosterrosterrosterrostxaaaaaaaaaaaaaa"), (CAROL, C2)])
    rc("remove-whole-identity", "Any member identity may remove another identity: every leaf of it.", accept(),
       removes=[(BOB, B1), (BOB, B2)])
    rc("remove-single-device-identity", "Removing an identity with one device is removing all of it.", accept(),
       removes=[(CAROL, C1)])
    rc("remove-part-of-identity-refused", "Removing some devices of another identity is refused while their delegations verify.",
       blocked("roster-removes-part-of-identity"), removes=[(BOB, B1)])
    rc("remove-part-duplicate-refused", "A leaf named twice is still one leaf: the identity's other device stays, refused.",
       blocked("roster-removes-part-of-identity"), removes=[(BOB, B1), (BOB, B1)])
    rc("remove-lapsed-leaf", "Any member may remove a leaf whose delegation no longer verifies (M§6.2).", accept(),
       removes=[(BOB, B2, True)])
    rc("remove-lapsed-and-valid-part-refused", "A lapsed leaf removed beside a valid one of the same identity, the identity not whole: refused.",
       blocked("roster-removes-part-of-identity"), ros=roster + [(BOB, B3)], removes=[(BOB, B2, True), (BOB, B1)])
    rc("remove-own-device", "A member removes a device of its own identity.", accept(), removes=[(ALICE, A2)])
    rc("commit-anothers-leave", "Committing a leaver's proposals removes its whole identity.", accept(), committer=CAROL,
       removes=[(ALICE, A1), (ALICE, A2)])
    rc("add-and-remove", "Adding an identity and removing another whole one in one commit.", accept(),
       adds=[(DAVE, "did:dsip:davephonerosterrosterrosterrosterrostxaaaaaaaaaaaaaa")], removes=[(CAROL, C1)])
    rc("adds-checked-before-removes", "An add of another identity's device is reported before a partial removal.",
       blocked("roster-adds-other-devices"), adds=[(CAROL, C2)], removes=[(BOB, B1)])
    rc("unauthenticated-committer-adds-refused", "A committer whose leaf no longer authenticates has no identity: adding a member's device is refused.",
       blocked("roster-adds-other-devices"), committer="", adds=[(ALICE, "did:dsip:alicedeskrosterrosterrosterrosterros3aaaaaaaaaaaaaaa")])
    rc("no-change", "A commit that adds and removes nothing (a path update) changes no roster.", accept())
    return out
