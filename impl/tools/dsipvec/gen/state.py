"""State-trace vectors (spec §12.4–§12.12, §14.4; plan §5.2 trace table).

Expectations below are authored from the spec tables, not recorded from an
engine. Emission ordering convention (vectors/README.md): timer stops →
sends → media → ui → timer starts; `end()` emits media stop before ui ended.
"""
from __future__ import annotations

from .. import fixtures as F
from .common import NOW, vector, uid

APH, ALA = F.did("alice-phone"), F.did("alice-laptop")
BPH, BLA = F.did("bob-phone"), F.did("bob-laptop")
ALICE, BOB, BOB_WEB = F.did("alice"), F.did("bob"), F.BOB_WEB

IDENTITIES = {APH: ALICE, ALA: ALICE, BPH: BOB, BLA: BOB, F.did("carol-phone"): F.did("carol")}
ALICE_SELF = {"device": APH, "identity": ALICE}
BOBPH_SELF = {"device": BPH, "identity": BOB}
BOBLA_SELF = {"device": BLA, "identity": BOB}


# ---------------------------------------------------------------- tiny DSL

def S(**f):
    return {"send": {k: v for k, v in f.items() if v is not None}}


def TS(name, secs):
    return {"timer": "start", "name": name, "seconds": secs}


def TP(name):
    return {"timer": "stop", "name": name}


def TF(name):
    return {"timer": "fire", "name": name}


def UI(kind, **f):
    return {"ui": kind, **f}


def MEDIA(x):
    return {"media": x}


def sess(role, state, outstanding=None, hold=None):
    return {"role": role, "state": state,
            "renegotiating": outstanding is not None and outstanding["direction"] == "outbound",
            "outstanding_update": outstanding, **({"hold": hold} if hold else {})}


def step(event, emit, **sessions):
    return {"event": event, "expect": {"emit": emit, "sessions": sessions}}


def rstep(event, emit, **attempts):
    return {"event": event, "expect": {"emit": emit, "attempts": attempts}}


def trace(vid, desc, refs, self_, steps, timers=None, component="endpoint", relay=None):
    ctx = {"component": component, "start": NOW}
    if component == "endpoint":
        ctx["self"] = self_
        ctx["identities"] = IDENTITIES
        if relay:
            ctx["relay"] = relay
        if timers:
            ctx["timers"] = timers
    return vector(f"state/{vid}", "state", desc, refs, ctx, {"steps": steps}, {})


def msg(t, label, frm, session=None, at=NOW, **f):
    m = {"type": t, "id": uid(label, at), "from": frm}
    if session is not None:
        m["session"] = session
    m.update(f)
    return m


# ---------------------------------------------------------------- shared prefixes

def initiator_to_active(sid, to=BOB, answerer=BPH):
    """place_call → ringing → answer; returns steps ending ACTIVE (with the answered-elsewhere cancel when forked)."""
    steps = [
        step({"local": "place_call", "session": sid, "to": to},
             [S(type="invite", to=to, session=sid), TS("T-Establish", 15)], **{sid: sess("initiator", "INVITING")}),
        step({"advance": 2}, [], **{sid: sess("initiator", "INVITING")}),
        step({"recv": msg("progress", "p1", answerer, sid, NOW + 2, status="ringing", ring_timeout=120)},
             [TP("T-Establish"), UI("progress", status="ringing"), TS("T-Ring", 120)], **{sid: sess("initiator", "PROCEEDING")}),
        step({"advance": 5}, [], **{sid: sess("initiator", "PROCEEDING")}),
    ]
    emit = [TP("T-Ring"), MEDIA("start"), UI("answered", answered_by="user")]
    if answerer != to:
        emit.append(S(type="cancel", to=to, session=sid, reason="session.answered-elsewhere"))
    steps.append(step({"recv": msg("answer", "a1", answerer, sid, NOW + 7, answered_by="user")}, emit,
                      **{sid: sess("initiator", "ACTIVE")}))
    return steps


def responder_to_active(sid, caller=APH, answered_by="user"):
    steps = [
        step({"recv": msg("invite", "inv", caller, None, NOW, to=BOB, expires_at=NOW + 30) | {"id": sid}},
             [UI("offered")], **{sid: sess("responder", "OFFERED")}),
        step({"local": "alert", "session": sid, "ring_timeout": 120},
             [S(type="progress", to=caller, session=sid, status="ringing", ring_timeout=120), TS("T-Ring-Local", 120)],
             **{sid: sess("responder", "ALERTING")}),
        step({"advance": 3}, [], **{sid: sess("responder", "ALERTING")}),
        step({"local": "accept", "session": sid, "answered_by": answered_by},
             [TP("T-Ring-Local"), S(type="answer", to=caller, session=sid, answered_by=answered_by), MEDIA("start")],
             **{sid: sess("responder", "ACTIVE")}),
    ]
    return steps


# ---------------------------------------------------------------- traces

def vectors() -> list[dict]:
    out = []
    sid = uid("sess")

    # §12.4 happy paths
    out.append(trace("initiator-happy-path", "invite → ringing → answer → ACTIVE → local hangup, initiator role.", ["§12.4"], ALICE_SELF,
                     initiator_to_active(sid) + [
                         step({"advance": 60}, [], **{sid: sess("initiator", "ACTIVE")}),
                         step({"local": "hangup", "session": sid},
                              [S(type="bye", to=BPH, session=sid, reason="user.hangup"), MEDIA("stop")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("responder-happy-path", "invite → OFFERED → alert → accept → ACTIVE → remote bye, responder role.", ["§12.4"], BOBPH_SELF,
                     responder_to_active(sid) + [
                         step({"recv": msg("bye", "bye", APH, sid, NOW + 300, reason="user.hangup")},
                              [MEDIA("stop"), UI("ended", reason="user.hangup")], **{sid: sess("responder", "ENDED")}),
                     ]))
    out.append(trace("initiator-remote-bye", "Responder hangs up first.", ["§12.4"], ALICE_SELF,
                     initiator_to_active(sid) + [
                         step({"recv": msg("bye", "bye", BPH, sid, NOW + 60, reason="user.hangup")},
                              [MEDIA("stop"), UI("ended", reason="user.hangup")], **{sid: sess("initiator", "ENDED")}),
                         step({"recv": msg("bye", "bye2", BPH, sid, NOW + 61, reason="user.hangup")},
                              [{"drop": "ended-session"}], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("responder-declines", "User declines while alerting → reject user.declined.", ["§12.4"], BOBPH_SELF,
                     responder_to_active(sid)[:3] + [
                         step({"local": "decline", "session": sid},
                              [TP("T-Ring-Local"), S(type="reject", to=APH, session=sid, reason="user.declined")],
                              **{sid: sess("responder", "ENDED")}),
                     ]))
    out.append(trace("responder-declines-with-reason", "A decline may name its reason: declining to be recorded (Recording "
                     "Profile C§4) sends reject policy.recording-declined.", ["§12.4", "C§4"], BOBPH_SELF,
                     responder_to_active(sid)[:3] + [
                         step({"local": "decline", "session": sid, "reason": "policy.recording-declined"},
                              [TP("T-Ring-Local"), S(type="reject", to=APH, session=sid, reason="policy.recording-declined")],
                              **{sid: sess("responder", "ENDED")}),
                     ]))
    out.append(trace("responder-auto-reject-policy", "Policy rejects at OFFERED without alerting.", ["§12.4", "§19"], BOBPH_SELF, [
        responder_to_active(sid)[0],
        step({"local": "auto_reject", "session": sid, "reason": "policy.first-contact-required"},
             [S(type="reject", to=APH, session=sid, reason="policy.first-contact-required")], **{sid: sess("responder", "ENDED")}),
    ]))
    out.append(trace("responder-cancel-at-offered", "Cancel arrives before alerting: discard, no missed call surfaced.", ["§12.4"], BOBPH_SELF, [
        responder_to_active(sid)[0],
        step({"recv": msg("cancel", "c", APH, sid, NOW + 1, reason="user.cancelled")},
             [UI("ended", reason="user.cancelled")], **{sid: sess("responder", "ENDED")}),
    ]))
    out.append(trace("initiator-rejected-while-proceeding", "Attempt outcome reject ends the session; a late answer gets bye (Impl: session.failed).",
                     ["§12.4", "§12.7"], ALICE_SELF, initiator_to_active(sid)[:4] + [
                         step({"recv": msg("reject", "r", BPH, sid, NOW + 7, reason="user.declined")},
                              [TP("T-Ring"), UI("ended", reason="user.declined")], **{sid: sess("initiator", "ENDED")}),
                         step({"recv": msg("answer", "late", BLA, sid, NOW + 8, answered_by="user")},
                              [S(type="bye", to=BLA, session=sid, reason="session.failed")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("initiator-rejected-while-inviting", "Reject before any progress.", ["§12.4"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("reject", "r", BPH, sid, NOW + 1, reason="endpoint.busy")},
             [TP("T-Establish"), UI("ended", reason="endpoint.busy")], **{sid: sess("initiator", "ENDED")}),
    ]))
    out.append(trace("place-call-on-a-held-session-is-refused",
                     "A session id is used once (§12.9: ids are ULIDs the replay check remembers): a local place_call naming a session "
                     "this endpoint already holds, live or ended, is refused invalid-state and changes nothing (spec-gap 90).",
                     ["§12.4", "§12.9"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"local": "place_call", "session": sid, "to": BOB}, [{"refused": "invalid-state"}], **{sid: sess("initiator", "INVITING")}),
        step({"recv": msg("reject", "r", BPH, sid, NOW + 1, reason="endpoint.busy")},
             [TP("T-Establish"), UI("ended", reason="endpoint.busy")], **{sid: sess("initiator", "ENDED")}),
        step({"local": "place_call", "session": sid, "to": BOB}, [{"refused": "invalid-state"}], **{sid: sess("initiator", "ENDED")}),
    ]))
    out.append(trace("unknown-session-rejected", "Message for a session this endpoint does not know → error session.unknown-session.",
                     ["§12.2"], ALICE_SELF, [
                         step({"recv": msg("bye", "b", BPH, uid("nope"), NOW, reason="user.hangup")},
                              [S(type="error", to=BPH, session=uid("nope"), reason="session.unknown-session", in_reply_to=uid("b"))]),
                     ]))
    # --- found by impl/tools/fuzz.py: behaviour every implementation must share and no vector exercised
    ghost = uid("no-such-session", NOW)
    out.append(trace("local-request-for-an-unknown-session-is-refused",
                     "A local request about a session the endpoint does not hold is refused as such, whatever the request.",
                     ["§12.4"], ALICE_SELF, [
                         step({"local": "hangup", "session": ghost}, [{"refused": "unknown-session"}]),
                         step({"local": "accept", "session": ghost, "answered_by": "user"}, [{"refused": "unknown-session"}]),
                         step({"local": "update", "session": ghost, "id": uid("u-ghost", NOW)}, [{"refused": "unknown-session"}]),
                     ]))
    out.append(trace("update-reply-before-active-is-invalid-state",
                     "An answer or reject that names an update (in_reply_to) is an update reply, never the attempt's outcome: before "
                     "ACTIVE there is no update, so it is session.invalid-state and the attempt goes on.", ["§12.8", "§12.4"],
                     ALICE_SELF, initiator_to_active(sid)[:1] + [
                         step({"recv": msg("answer", "a-upd", BPH, sid, NOW + 1, answered_by="user", in_reply_to=uid("u-none", NOW))},
                              [S(type="error", to=BPH, session=sid, reason="session.invalid-state", in_reply_to=uid("a-upd", NOW + 1))],
                              **{sid: sess("initiator", "INVITING")}),
                         step({"recv": msg("reject", "r-upd", BPH, sid, NOW + 1, reason="media.unsupported", in_reply_to=uid("u-none", NOW))},
                              [S(type="error", to=BPH, session=sid, reason="session.invalid-state", in_reply_to=uid("r-upd", NOW + 1))],
                              **{sid: sess("initiator", "INVITING")}),
                     ]))
    out.append(trace("unknown-category-reason-is-surfaced-as-session-failed",
                     "What is surfaced is the effective reason (§15.1): a reject whose category this endpoint does not recognize ends "
                     "the attempt as session.failed.", ["§15.1", "§12.4"], ALICE_SELF, initiator_to_active(sid)[:1] + [
                         step({"recv": msg("reject", "r-x", BPH, sid, NOW + 1, reason="x-contactcenter.queue-full")},
                              [TP("T-Establish"), UI("ended", reason="session.failed")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    held = uid("inv-held", NOW)
    out.append(trace("invite-for-a-session-already-held-is-invalid-state",
                     "An invite names a new session. One for a session the endpoint already holds is invalid for its state — and "
                     "ignored once that session has ended.", ["§12.4"], ALICE_SELF, [
                         step({"recv": msg("invite", "inv-held", BPH, None, NOW, to=ALICE, expires_at=NOW + 30)}, [UI("offered")],
                              **{held: sess("responder", "OFFERED")}),
                         step({"recv": msg("invite", "inv-held", BPH, None, NOW, to=ALICE, expires_at=NOW + 30)},
                              [S(type="error", to=BPH, session=held, reason="session.invalid-state", in_reply_to=held)],
                              **{held: sess("responder", "OFFERED")}),
                         step({"recv": msg("cancel", "c-held", BPH, held, NOW + 1, reason="user.cancelled")}, [UI("ended", reason="user.cancelled")],
                              **{held: sess("responder", "ENDED")}),
                         step({"recv": msg("invite", "inv-held", BPH, None, NOW, to=ALICE, expires_at=NOW + 30)}, [{"drop": "ended-session"}],
                              **{held: sess("responder", "ENDED")}),
                     ]))
    ours_held, call_id = uid("held-ours", NOW), uid("held-call", NOW + 1)
    out.append(trace("invite-for-a-session-already-held-while-another-call-rings",
                     "An invite for a session this endpoint holds, one it placed to another identity, is invalid for that session's "
                     "state, also while an earlier call of ours to the invite's sender rings (no glare: the invite names no new "
                     "session). Neither call changes.", ["§12.4", "§12.6"], ALICE_SELF, [
                         step({"local": "place_call", "session": ours_held, "to": BOB}, [S(type="invite", to=BOB, session=ours_held), TS("T-Establish", 15)],
                              **{ours_held: sess("initiator", "INVITING")}),
                         step({"local": "place_call", "session": call_id, "to": F.did("carol")}, [S(type="invite", to=F.did("carol"), session=call_id), TS("T-Establish", 15)],
                              **{ours_held: sess("initiator", "INVITING"), call_id: sess("initiator", "INVITING")}),
                         step({"recv": msg("invite", "held-call", BPH, None, NOW + 1, to=ALICE, expires_at=NOW + 31)},
                              [S(type="error", to=BPH, session=call_id, reason="session.invalid-state", in_reply_to=call_id)],
                              **{ours_held: sess("initiator", "INVITING"), call_id: sess("initiator", "INVITING")}),
                     ]))
    out.append(trace("invalid-state-messages", "bye/update/info before ACTIVE and answer at a responder → error session.invalid-state.",
                     ["§12.4", "§12.8", "§12.12"], ALICE_SELF, initiator_to_active(sid)[:3] + [
                         step({"recv": msg("bye", "b", BPH, sid, NOW + 3, reason="user.hangup")},
                              [S(type="error", to=BPH, session=sid, reason="session.invalid-state", in_reply_to=uid("b", NOW + 3))],
                              **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("update", "u", BPH, sid, NOW + 3)},
                              [S(type="error", to=BPH, session=sid, reason="session.invalid-state", in_reply_to=uid("u", NOW + 3))],
                              **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("info", "i", BPH, sid, NOW + 3, about="transport:webrtc")},
                              [S(type="error", to=BPH, session=sid, reason="session.invalid-state", in_reply_to=uid("i", NOW + 3))],
                              **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("cancel", "c", BPH, sid, NOW + 3, reason="user.cancelled")},
                              [S(type="error", to=BPH, session=sid, reason="session.invalid-state", in_reply_to=uid("c", NOW + 3))],
                              **{sid: sess("initiator", "PROCEEDING")}),
                     ]))

    # §12.9 timers
    out.append(trace("timer-t-establish", "No progress or answer within T-Establish → cancel session.timeout.", ["§12.9"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"advance": 14}, [], **{sid: sess("initiator", "INVITING")}),
        step({"advance": 1}, [TF("T-Establish"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                              UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
    ]))
    out.append(trace("timer-t-establish-configured", "T-Establish configured to 40 s (within 5–60 bounds).", ["§12.9"], ALICE_SELF, [
        step({"local": "place_call", "session": sid, "to": BOB},
             [S(type="invite", to=BOB, session=sid), TS("T-Establish", 40)], **{sid: sess("initiator", "INVITING")}),
        step({"advance": 40}, [TF("T-Establish"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                              UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
    ], timers={"t_establish": 40}))
    out.append(trace("timer-t-ring-default", "Ringing without ring_timeout: T-Ring 120 s then cancel session.timeout.", ["§12.9"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("progress", "p", BPH, sid, NOW, status="ringing")},
             [TP("T-Establish"), UI("progress", status="ringing"), TS("T-Ring", 120)], **{sid: sess("initiator", "PROCEEDING")}),
        step({"advance": 119}, [], **{sid: sess("initiator", "PROCEEDING")}),
        step({"advance": 1}, [TF("T-Ring"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                              UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
    ]))
    out.append(trace("timer-t-ring-extension-honored", "ring_timeout 240 extends T-Ring; a later ringing with 300 restarts at the upper bound.",
                     ["§12.9", "§12.10"], ALICE_SELF, [
                         initiator_to_active(sid)[0],
                         step({"recv": msg("progress", "p", BPH, sid, NOW, status="ringing", ring_timeout=240)},
                              [TP("T-Establish"), UI("progress", status="ringing"), TS("T-Ring", 240)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"advance": 200}, [], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "p2", BPH, sid, NOW + 200, status="ringing", ring_timeout=300)},
                              [UI("progress", status="ringing"), TS("T-Ring", 300)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"advance": 299}, [], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"advance": 1}, [TF("T-Ring"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                                               UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("timer-repeat-ringing-no-restart", "A second ringing progress without ring_timeout does not restart T-Ring (Impl, spec-gap 4).",
                     ["§12.9"], ALICE_SELF, [
                         initiator_to_active(sid)[0],
                         step({"recv": msg("progress", "p", BPH, sid, NOW, status="ringing")},
                              [TP("T-Establish"), UI("progress", status="ringing"), TS("T-Ring", 120)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"advance": 100}, [], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "p2", BLA, sid, NOW + 100, status="ringing")},
                              [UI("progress", status="ringing")], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"advance": 20}, [TF("T-Ring"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                                                UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("timer-t-queue", "queued replaces T-Ring with T-Queue; ringing cancels T-Queue; re-queue is capped at 1800 s.",
                     ["§12.9", "§12.10"], ALICE_SELF, [
                         initiator_to_active(sid)[0],
                         step({"recv": msg("progress", "q1", BPH, sid, NOW, status="queued", queue_timeout=600)},
                              [TP("T-Establish"), UI("progress", status="queued"), TS("T-Queue", 600)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"advance": 300}, [], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "r1", BPH, sid, NOW + 300, status="ringing")},
                              [UI("progress", status="ringing"), TP("T-Queue"), TS("T-Ring", 120)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "q2", BPH, sid, NOW + 300, status="queued", queue_timeout=2400)},
                              [UI("progress", status="queued"), TP("T-Ring"), TS("T-Queue", 1800)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"advance": 1799}, [], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"advance": 1}, [TF("T-Queue"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                                               UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("timer-t-queue-requeue-limit", "Three consecutive re-queues are honored; the fourth is treated as T-Queue expiry (Impl, spec-gap 11).",
                     ["§12.10"], ALICE_SELF, [
                         initiator_to_active(sid)[0],
                         step({"recv": msg("progress", "q1", BPH, sid, NOW, status="queued", queue_timeout=60)},
                              [TP("T-Establish"), UI("progress", status="queued"), TS("T-Queue", 60)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "q2", BPH, sid, NOW, status="queued", queue_timeout=60)},
                              [UI("progress", status="queued"), TS("T-Queue", 60)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "q3", BPH, sid, NOW, status="queued", queue_timeout=60)},
                              [UI("progress", status="queued"), TS("T-Queue", 60)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "q4", BPH, sid, NOW, status="queued", queue_timeout=60)},
                              [UI("progress", status="queued"), TP("T-Queue"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                               UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("timer-queued-user-abandons", "The initiating user can abandon a queued session via cancel user.cancelled.", ["§12.10"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("progress", "q1", BPH, sid, NOW, status="queued", queue_timeout=900)},
             [TP("T-Establish"), UI("progress", status="queued"), TS("T-Queue", 900)], **{sid: sess("initiator", "PROCEEDING")}),
        step({"local": "cancel", "session": sid}, [TP("T-Queue"), S(type="cancel", to=BOB, session=sid, reason="user.cancelled")],
             **{sid: sess("initiator", "ENDED")}),
    ]))
    out.append(trace("timer-trying-backstop", "A trying progress stops T-Establish; T-Ring is started as the backstop (Impl, spec-gap 4); unknown status = trying.",
                     ["§12.9", "§12.10"], ALICE_SELF, [
                         initiator_to_active(sid)[0],
                         step({"recv": msg("progress", "t", BPH, sid, NOW, status="trying")},
                              [TP("T-Establish"), UI("progress", status="trying"), TS("T-Ring", 120)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "x", BPH, sid, NOW, status="pondering")},
                              [UI("progress", status="trying")], **{sid: sess("initiator", "PROCEEDING")}),
                     ]))
    out.append(trace("timer-t-ring-local", "Responder's local ring timer expires → reject user.no-answer.", ["§12.9"], BOBPH_SELF,
                     responder_to_active(sid)[:2] + [
                         step({"advance": 119}, [], **{sid: sess("responder", "ALERTING")}),
                         step({"advance": 1}, [TF("T-Ring-Local"), S(type="reject", to=APH, session=sid, reason="user.no-answer"),
                                               UI("ended", reason="user.no-answer")], **{sid: sess("responder", "ENDED")}),
                     ]))
    out.append(trace("timer-t-ring-local-follows-advertised", "T-Ring-Local follows the advertised ring_timeout (45 s).", ["§12.9"], BOBPH_SELF, [
        responder_to_active(sid)[0],
        step({"local": "alert", "session": sid, "ring_timeout": 45},
             [S(type="progress", to=APH, session=sid, status="ringing", ring_timeout=45), TS("T-Ring-Local", 45)],
             **{sid: sess("responder", "ALERTING")}),
        step({"advance": 45}, [TF("T-Ring-Local"), S(type="reject", to=APH, session=sid, reason="user.no-answer"),
                               UI("ended", reason="user.no-answer")], **{sid: sess("responder", "ENDED")}),
    ]))
    out.append(trace("invite-expires-before-alerting", "Invite validity lapses before alerting begins → reject session.expired.", ["§12.9"], BOBPH_SELF, [
        responder_to_active(sid)[0],
        step({"advance": 31}, [], **{sid: sess("responder", "OFFERED")}),
        step({"local": "alert", "session": sid}, [S(type="reject", to=APH, session=sid, reason="session.expired")],
             **{sid: sess("responder", "ENDED")}),
    ]))
    # spec-gap 141 (a): the invite has expired from its expires_at (§12.9)
    out.append(trace("invite-at-expiry-before-alerting", "Alerting begins at exactly the invite's expires_at: the invite has "
                     "expired (§12.9, spec-gap 141) → reject session.expired.", ["§12.9"], BOBPH_SELF, [
        responder_to_active(sid)[0],
        step({"advance": 30}, [], **{sid: sess("responder", "OFFERED")}),
        step({"local": "alert", "session": sid}, [S(type="reject", to=APH, session=sid, reason="session.expired")],
             **{sid: sess("responder", "ENDED")}),
    ]))
    out.append(trace("invite-alerting-a-second-before-expiry", "Alerting begins one second before the invite's expires_at: "
                     "the invite is still valid, so it rings.", ["§12.9"], BOBPH_SELF, [
        responder_to_active(sid)[0],
        step({"advance": 29}, [], **{sid: sess("responder", "OFFERED")}),
        step({"local": "alert", "session": sid}, [S(type="progress", to=APH, session=sid, status="ringing"), TS("T-Ring-Local", 120)],
             **{sid: sess("responder", "ALERTING")}),
    ]))
    out.append(trace("invite-expiry-irrelevant-once-alerting", "Once ALERTING, T-Ring-Local governs, not expires_at.", ["§12.9"], BOBPH_SELF, [
        responder_to_active(sid)[0],
        step({"local": "alert", "session": sid}, [S(type="progress", to=APH, session=sid, status="ringing"), TS("T-Ring-Local", 120)],
             **{sid: sess("responder", "ALERTING")}),
        step({"advance": 60}, [], **{sid: sess("responder", "ALERTING")}),
        step({"local": "accept", "session": sid, "answered_by": "user"},
             [TP("T-Ring-Local"), S(type="answer", to=APH, session=sid, answered_by="user"), MEDIA("start")], **{sid: sess("responder", "ACTIVE")}),
    ]))

    # §12.5 cancel/answer race
    out.append(trace("race-initiator-cancel-then-answer", "Initiator cancels; a crossing answer arrives → bye session.cancelled; session not resurrected.",
                     ["§12.5"], ALICE_SELF, initiator_to_active(sid)[:3] + [
                         step({"local": "cancel", "session": sid}, [TP("T-Ring"), S(type="cancel", to=BOB, session=sid, reason="user.cancelled")],
                              **{sid: sess("initiator", "ENDED")}),
                         step({"recv": msg("answer", "a", BPH, sid, NOW + 3, answered_by="user")},
                              [S(type="bye", to=BPH, session=sid, reason="session.cancelled")], **{sid: sess("initiator", "ENDED")}),
                         step({"recv": msg("progress", "p9", BLA, sid, NOW + 3, status="ringing")},
                              [{"drop": "ended-session"}], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("race-responder-crossed-cancel", "Responder answered; a crossing cancel arrives before any post-answer message → teardown, no error.",
                     ["§12.5"], BOBPH_SELF, responder_to_active(sid) + [
                         step({"recv": msg("cancel", "c", APH, sid, NOW + 3, reason="user.cancelled")},
                              [MEDIA("stop"), UI("ended", reason="user.cancelled")], **{sid: sess("responder", "ENDED")}),
                     ]))
    out.append(trace("race-responder-cancel-after-post-answer-traffic", "Cancel for an ACTIVE session after the initiator has spoken post-answer → error session.invalid-state (Impl, spec-gap 1).",
                     ["§12.4", "§12.11"], BOBPH_SELF, responder_to_active(sid) + [
                         step({"recv": msg("info", "i", APH, sid, NOW + 3, about="transport:webrtc")},
                              [{"info": {"about": "transport:webrtc"}}], **{sid: sess("responder", "ACTIVE")}),
                         step({"recv": msg("cancel", "c", APH, sid, NOW + 4, reason="user.cancelled")},
                              [S(type="error", to=APH, session=sid, reason="session.invalid-state", in_reply_to=uid("c", NOW + 4))],
                              **{sid: sess("responder", "ACTIVE")}),
                     ]))
    out.append(trace("race-responder-answered-elsewhere-at-answering-leg",
                     "A per-leg cancel session.answered-elsewhere that reaches the leg which answered is misrouted, not crossed: "
                     "error session.invalid-state, session stays ACTIVE (Impl, spec-gap 1).", ["§12.5", "§12.7"], BOBPH_SELF,
                     responder_to_active(sid) + [
                         step({"recv": msg("cancel", "c", APH, sid, NOW + 3, reason="session.answered-elsewhere")},
                              [S(type="error", to=APH, session=sid, reason="session.invalid-state", in_reply_to=uid("c", NOW + 3))],
                              **{sid: sess("responder", "ACTIVE")}),
                     ]))
    out.append(trace("race-timeout-cancel-then-answer", "T-Ring expiry cancels; a late answer still gets bye session.cancelled.", ["§12.5", "§12.9"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("progress", "p", BPH, sid, NOW, status="ringing")},
             [TP("T-Establish"), UI("progress", status="ringing"), TS("T-Ring", 120)], **{sid: sess("initiator", "PROCEEDING")}),
        step({"advance": 120}, [TF("T-Ring"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                                UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
        step({"recv": msg("answer", "a", BPH, sid, NOW + 120, answered_by="user")},
             [S(type="bye", to=BPH, session=sid, reason="session.cancelled")], **{sid: sess("initiator", "ENDED")}),
    ]))

    # §12.6 glare
    ours, theirs_later, theirs_earlier = uid("g-ours", NOW), uid("g-theirs", NOW + 1), uid("g-theirs", NOW - 1)
    out.append(trace("glare-we-win", "Our invite has the smaller ULID: reject the inbound with session.glare and continue as initiator.", ["§12.6"], ALICE_SELF, [
        step({"local": "place_call", "session": ours, "to": BOB}, [S(type="invite", to=BOB, session=ours), TS("T-Establish", 15)],
             **{ours: sess("initiator", "INVITING")}),
        step({"recv": msg("invite", "g-theirs", BPH, None, NOW + 1, to=ALICE, expires_at=NOW + 31)},
             [S(type="reject", to=BPH, session=theirs_later, reason="session.glare")],
             **{ours: sess("initiator", "INVITING"), theirs_later: sess("responder", "ENDED")}),
        step({"recv": msg("progress", "p", BPH, ours, NOW + 2, status="ringing")},
             [TP("T-Establish"), UI("progress", status="ringing"), TS("T-Ring", 120)], **{ours: sess("initiator", "PROCEEDING")}),
    ]))
    out.append(trace("glare-we-lose", "Inbound invite has the smaller ULID: withdraw ours with session.glare (Impl, spec-gap 2) and proceed as responder.", ["§12.6"], ALICE_SELF, [
        step({"local": "place_call", "session": ours, "to": BOB}, [S(type="invite", to=BOB, session=ours), TS("T-Establish", 15)],
             **{ours: sess("initiator", "INVITING")}),
        step({"recv": msg("invite", "g-theirs", BPH, None, NOW - 1, to=ALICE, expires_at=NOW + 29)},
             [TP("T-Establish"), S(type="cancel", to=BOB, session=ours, reason="session.glare"), UI("ended", reason="session.glare"), UI("offered")],
             **{ours: sess("initiator", "ENDED"), theirs_earlier: sess("responder", "OFFERED")}),
        step({"local": "alert", "session": theirs_earlier},
             [S(type="progress", to=BPH, session=theirs_earlier, status="ringing"), TS("T-Ring-Local", 120)],
             **{theirs_earlier: sess("responder", "ALERTING")}),
        step({"recv": msg("reject", "r", BPH, ours, NOW, reason="session.glare")}, [{"drop": "ended-session"}],
             **{ours: sess("initiator", "ENDED")}),
    ]))
    ours2 = uid("g-ours2", NOW + 2)
    two_calls = [
        step({"local": "place_call", "session": ours, "to": BOB}, [S(type="invite", to=BOB, session=ours), TS("T-Establish", 15)],
             **{ours: sess("initiator", "INVITING")}),
        step({"local": "place_call", "session": ours2, "to": BPH}, [S(type="invite", to=BPH, session=ours2), TS("T-Establish", 15)],
             **{ours2: sess("initiator", "INVITING")}),
    ]
    out.append(trace("glare-every-losing-attempt-is-withdrawn",
                     "Two attempts of ours to the same identity (one identity-addressed, one to a device) and an inbound invite older "
                     "than both: each of our invites lost, so each is withdrawn, in id order (found by fuzz.py: the implementations "
                     "withdrew one, and not the same one).", ["§12.6"], ALICE_SELF, two_calls + [
        step({"recv": msg("invite", "g-theirs", BPH, None, NOW - 1, to=ALICE, expires_at=NOW + 29)},
             [TP("T-Establish"), S(type="cancel", to=BOB, session=ours, reason="session.glare"), UI("ended", reason="session.glare"),
              TP("T-Establish"), S(type="cancel", to=BPH, session=ours2, reason="session.glare"), UI("ended", reason="session.glare"),
              UI("offered")],
             **{ours: sess("initiator", "ENDED"), ours2: sess("initiator", "ENDED"), theirs_earlier: sess("responder", "OFFERED")}),
    ]))
    out.append(trace("glare-lowest-id-of-all-decides",
                     "The smallest id among all the invites between the two identities wins: with one of ours older than the inbound "
                     "invite, theirs is rejected and our later attempt is left alone.", ["§12.6"], ALICE_SELF, two_calls + [
        step({"recv": msg("invite", "g-theirs", BPH, None, NOW + 1, to=ALICE, expires_at=NOW + 31)},
             [S(type="reject", to=BPH, session=theirs_later, reason="session.glare")],
             **{ours: sess("initiator", "INVITING"), ours2: sess("initiator", "INVITING"), theirs_later: sess("responder", "ENDED")}),
    ]))
    out.append(trace("glare-equal-to-a-later-attempt-of-ours",
                     "An inbound invite whose id equals that of our later attempt to the same identity: our earlier attempt has the "
                     "smallest id of all and wins, so theirs is rejected and both of ours go on.", ["§12.4", "§12.6"], ALICE_SELF, two_calls + [
        step({"recv": msg("invite", "g-ours2", BPH, None, NOW + 2, to=ALICE, expires_at=NOW + 32)},
             [S(type="reject", to=BPH, session=ours2, reason="session.glare")],
             **{ours: sess("initiator", "INVITING"), ours2: sess("initiator", "INVITING")}),
    ]))
    out.append(trace("glare-equal-ids", "Pathological equal ids: both invites rejected with session.glare; retry hint surfaced.", ["§12.6"], ALICE_SELF, [
        step({"local": "place_call", "session": ours, "to": BOB}, [S(type="invite", to=BOB, session=ours), TS("T-Establish", 15)],
             **{ours: sess("initiator", "INVITING")}),
        step({"recv": msg("invite", "g-ours", BPH, None, NOW, to=ALICE, expires_at=NOW + 30)},
             [TP("T-Establish"), S(type="cancel", to=BOB, session=ours, reason="session.glare"), UI("ended", reason="session.glare"),
              S(type="reject", to=BPH, session=ours, reason="session.glare"), UI("glare_retry")],
             **{ours: sess("initiator", "ENDED")}),
    ]))
    out.append(trace("glare-not-triggered-different-identity", "An inbound invite from an unrelated identity while we are inviting bob is not glare.", ["§12.6"], ALICE_SELF, [
        step({"local": "place_call", "session": ours, "to": BOB}, [S(type="invite", to=BOB, session=ours), TS("T-Establish", 15)],
             **{ours: sess("initiator", "INVITING")}),
        step({"recv": msg("invite", "carol", F.did("carol-phone"), None, NOW, to=ALICE, expires_at=NOW + 30)}, [UI("offered")],
             **{ours: sess("initiator", "INVITING"), uid("carol"): sess("responder", "OFFERED")}),
    ]))

    # §12.7 forking (initiator side)
    out.append(trace("fork-first-answer-wins", "Two legs ring; phone answers → cancel answered-elsewhere; laptop's late answer → bye already-answered; late progress → invalid-state.",
                     ["§12.7", "§12.4"], ALICE_SELF, [
                         initiator_to_active(sid)[0],
                         step({"recv": msg("progress", "p1", BPH, sid, NOW, status="ringing")},
                              [TP("T-Establish"), UI("progress", status="ringing"), TS("T-Ring", 120)], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("progress", "p2", BLA, sid, NOW, status="ringing")},
                              [UI("progress", status="ringing")], **{sid: sess("initiator", "PROCEEDING")}),
                         step({"recv": msg("answer", "a1", BPH, sid, NOW + 5, answered_by="user")},
                              [TP("T-Ring"), MEDIA("start"), UI("answered", answered_by="user"),
                               S(type="cancel", to=BOB, session=sid, reason="session.answered-elsewhere")], **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("answer", "a2", BLA, sid, NOW + 6, answered_by="user")},
                              [S(type="bye", to=BLA, session=sid, reason="session.already-answered")], **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("progress", "p3", BLA, sid, NOW + 6, status="ringing")},
                              [S(type="error", to=BLA, session=sid, reason="session.invalid-state", in_reply_to=uid("p3", NOW + 6))],
                              **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("answer", "a3", BPH, sid, NOW + 7, answered_by="user")},
                              [S(type="error", to=BPH, session=sid, reason="session.invalid-state", in_reply_to=uid("a3", NOW + 7))],
                              **{sid: sess("initiator", "ACTIVE")}),
                     ]))
    out.append(trace("fork-late-answer-after-the-call-ended",
                     "Phone answered; the call ended with its bye; the laptop's answer arrives after that. The invite was answered, "
                     "so the late leg gets bye session.already-answered (§12.7 rule 4 names the invite, not the state; spec-gap 85).",
                     ["§12.7", "§12.4"], ALICE_SELF, initiator_to_active(sid) + [
                         step({"recv": msg("bye", "b", BPH, sid, NOW + 60, reason="user.hangup")},
                              [MEDIA("stop"), UI("ended", reason="user.hangup")], **{sid: sess("initiator", "ENDED")}),
                         step({"recv": msg("answer", "late", BLA, sid, NOW + 61, answered_by="user")},
                              [S(type="bye", to=BLA, session=sid, reason="session.already-answered")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("fork-late-answer-after-our-hangup",
                     "As above, but we hung up: still session.already-answered — session.failed is only for an attempt that was never answered "
                     "(§12.4), session.cancelled only for one we withdrew (§12.5 rule 3).",
                     ["§12.7", "§12.4", "§12.5"], ALICE_SELF, initiator_to_active(sid) + [
                         step({"local": "hangup", "session": sid},
                              [S(type="bye", to=BPH, session=sid, reason="user.hangup"), MEDIA("stop")], **{sid: sess("initiator", "ENDED")}),
                         step({"recv": msg("answer", "late", BLA, sid, NOW + 8, answered_by="user")},
                              [S(type="bye", to=BLA, session=sid, reason="session.already-answered")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("direct-device-call-no-fork-cancel", "Invite addressed to a device DID: its answer produces no answered-elsewhere cancel (Impl, spec-gap 5).",
                     ["§12.7"], ALICE_SELF, initiator_to_active(sid, to=BPH, answerer=BPH)))
    out.append(trace("fork-answer-before-progress", "Answer straight from INVITING (no progress) is valid.", ["§12.4"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("answer", "a", BPH, sid, NOW + 1, answered_by="service")},
             [TP("T-Establish"), MEDIA("start"), UI("answered", answered_by="service"),
              S(type="cancel", to=BOB, session=sid, reason="session.answered-elsewhere")], **{sid: sess("initiator", "ACTIVE")}),
    ]))
    out.append(trace("fork-responder-answered-elsewhere", "Laptop leg receives cancel session.answered-elsewhere: stops alerting, no missed call.", ["§12.7", "§12.11"], BOBLA_SELF,
                     responder_to_active(sid)[:2] + [
                         step({"recv": msg("cancel", "c", APH, sid, NOW + 5, reason="session.answered-elsewhere")},
                              [TP("T-Ring-Local"), UI("ended", reason="session.answered-elsewhere")], **{sid: sess("responder", "ENDED")}),
                     ]))
    out.append(trace("responder-missed-call-on-user-cancel", "Alerting leg receives cancel user.cancelled: missed call surfaced.", ["§12.4", "§12.11"], BOBPH_SELF,
                     responder_to_active(sid)[:2] + [
                         step({"recv": msg("cancel", "c", APH, sid, NOW + 5, reason="user.cancelled")},
                              [TP("T-Ring-Local"), UI("missed_call"), UI("ended", reason="user.cancelled")], **{sid: sess("responder", "ENDED")}),
                     ]))
    out.append(trace("responder-missed-call-on-timeout-cancel", "Alerting leg receives cancel session.timeout: missed call surfaced.", ["§12.4"], BOBPH_SELF,
                     responder_to_active(sid)[:2] + [
                         step({"recv": msg("cancel", "c", APH, sid, NOW + 5, reason="session.timeout")},
                              [TP("T-Ring-Local"), UI("missed_call"), UI("ended", reason="session.timeout")], **{sid: sess("responder", "ENDED")}),
                     ]))

    # §12.8 renegotiation
    u1, u2, u3, u4 = (uid(f"u{i}", NOW + 100 + i) for i in range(1, 5))
    out.append(trace("renegotiation-update-answer-reject", "update answered via in_reply_to; a second update rejected keeps prior state; third blocked while outstanding; bye wins.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step({"local": "update", "session": sid, "id": u1}, [S(type="update", to=BPH, session=sid, id=u1)],
                              **{sid: sess("initiator", "ACTIVE", {"id": u1, "direction": "outbound"})}),
                         step({"recv": msg("answer", "ua1", BPH, sid, NOW + 102, answered_by="user", in_reply_to=u1)},
                              [MEDIA("apply_update")], **{sid: sess("initiator", "ACTIVE")}),
                         step({"local": "update", "session": sid, "id": u2}, [S(type="update", to=BPH, session=sid, id=u2)],
                              **{sid: sess("initiator", "ACTIVE", {"id": u2, "direction": "outbound"})}),
                         step({"recv": msg("reject", "ur2", BPH, sid, NOW + 103, reason="media.unsupported", in_reply_to=u2)},
                              [UI("update_rejected", reason="media.unsupported")], **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("reject", "ur2b", BPH, sid, NOW + 103, reason="media.unsupported", in_reply_to=u2)},
                              [{"drop": "stale-update-reply"}], **{sid: sess("initiator", "ACTIVE")}),
                         step({"local": "update", "session": sid, "id": u3}, [S(type="update", to=BPH, session=sid, id=u3)],
                              **{sid: sess("initiator", "ACTIVE", {"id": u3, "direction": "outbound"})}),
                         step({"local": "update", "session": sid, "id": u4}, [{"refused": "update-pending"}],
                              **{sid: sess("initiator", "ACTIVE", {"id": u3, "direction": "outbound"})}),
                         step({"recv": msg("bye", "bye", BPH, sid, NOW + 110, reason="user.hangup")},
                              [MEDIA("stop"), UI("ended", reason="user.hangup")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("renegotiation-inbound-update-answered", "Receiver of an update answers it; a local update is refused while the inbound one is pending.",
                     ["§12.8"], BOBPH_SELF, responder_to_active(sid) + [
                         step({"recv": msg("update", "u1", APH, sid, NOW + 101)}, [UI("update_offered")],
                              **{sid: sess("responder", "ACTIVE", {"id": u1, "direction": "inbound"})}),
                         step({"local": "update", "session": sid, "id": u2}, [{"refused": "update-pending"}],
                              **{sid: sess("responder", "ACTIVE", {"id": u1, "direction": "inbound"})}),
                         step({"local": "answer_update", "session": sid, "in_reply_to": u1},
                              [S(type="answer", to=APH, session=sid, answered_by="user", in_reply_to=u1), MEDIA("apply_update")],
                              **{sid: sess("responder", "ACTIVE")}),
                         step({"recv": msg("update", "u2", APH, sid, NOW + 102)}, [UI("update_offered")],
                              **{sid: sess("responder", "ACTIVE", {"id": u2, "direction": "inbound"})}),
                         step({"local": "reject_update", "session": sid, "in_reply_to": u2, "reason": "media.unsupported"},
                              [S(type="reject", to=APH, session=sid, reason="media.unsupported", in_reply_to=u2)],
                              **{sid: sess("responder", "ACTIVE")}),
                     ]))
    out.append(trace("renegotiation-second-update-same-direction", "Second update from the same sender while its first is pending → error session.update-pending; neither processed (Impl, spec-gap 3).",
                     ["§12.8"], BOBPH_SELF, responder_to_active(sid) + [
                         step({"recv": msg("update", "u1", APH, sid, NOW + 101)}, [UI("update_offered")],
                              **{sid: sess("responder", "ACTIVE", {"id": u1, "direction": "inbound"})}),
                         step({"recv": msg("update", "u2", APH, sid, NOW + 102)},
                              [S(type="error", to=APH, session=sid, reason="session.update-pending", in_reply_to=u2)],
                              **{sid: sess("responder", "ACTIVE")}),
                         step({"local": "answer_update", "session": sid, "in_reply_to": u1}, [{"refused": "no-pending-update"}],
                              **{sid: sess("responder", "ACTIVE")}),
                     ]))
    uo, ui_earlier, ui_later = uid("uo", NOW + 100), uid("ui", NOW + 99), uid("ui", NOW + 101)
    out.append(trace("renegotiation-update-glare-inbound-wins", "Both sides sent updates; the inbound has the smaller id → ours is dropped, theirs is offered.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step({"local": "update", "session": sid, "id": uo}, [S(type="update", to=BPH, session=sid, id=uo)],
                              **{sid: sess("initiator", "ACTIVE", {"id": uo, "direction": "outbound"})}),
                         step({"recv": msg("update", "ui", BPH, sid, NOW + 99)},
                              [UI("update_rejected", reason="session.glare"), UI("update_offered")],
                              **{sid: sess("initiator", "ACTIVE", {"id": ui_earlier, "direction": "inbound"})}),
                         step({"recv": msg("reject", "r", BPH, sid, NOW + 100, reason="session.glare", in_reply_to=uo)},
                              [{"drop": "stale-update-reply"}], **{sid: sess("initiator", "ACTIVE", {"id": ui_earlier, "direction": "inbound"})}),
                         step({"local": "answer_update", "session": sid, "in_reply_to": ui_earlier},
                              [S(type="answer", to=BPH, session=sid, answered_by="user", in_reply_to=ui_earlier), MEDIA("apply_update")],
                              **{sid: sess("initiator", "ACTIVE")}),
                     ]))
    out.append(trace("renegotiation-update-glare-ours-wins", "Both sides sent updates; ours has the smaller id → reject theirs with session.glare, keep ours.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step({"local": "update", "session": sid, "id": uo}, [S(type="update", to=BPH, session=sid, id=uo)],
                              **{sid: sess("initiator", "ACTIVE", {"id": uo, "direction": "outbound"})}),
                         step({"recv": msg("update", "ui", BPH, sid, NOW + 101)},
                              [S(type="reject", to=BPH, session=sid, reason="session.glare", in_reply_to=ui_later)],
                              **{sid: sess("initiator", "ACTIVE", {"id": uo, "direction": "outbound"})}),
                         step({"recv": msg("answer", "ua", BPH, sid, NOW + 102, answered_by="user", in_reply_to=uo)},
                              [MEDIA("apply_update")], **{sid: sess("initiator", "ACTIVE")}),
                     ]))
    out.append(trace("renegotiation-bye-discards-pending-update", "bye while our update is outstanding: bye wins, update discarded.", ["§12.8"], ALICE_SELF,
                     initiator_to_active(sid) + [
                         step({"local": "update", "session": sid, "id": u1}, [S(type="update", to=BPH, session=sid, id=u1)],
                              **{sid: sess("initiator", "ACTIVE", {"id": u1, "direction": "outbound"})}),
                         step({"local": "hangup", "session": sid}, [S(type="bye", to=BPH, session=sid, reason="user.hangup"), MEDIA("stop")],
                              **{sid: sess("initiator", "ENDED")}),
                     ]))

    # §12.8 rule 7 (spec-gap 191): an update is outstanding only while it is valid; unanswered at its expires_at, it lapses
    A_ACT, B_ACT = NOW + 7, NOW + 3  # the clock when initiator_to_active / responder_to_active end
    ob = lambda u: {"id": u, "direction": "outbound"}
    ib = lambda u: {"id": u, "direction": "inbound"}
    out.append(trace("renegotiation-update-lapses-unanswered",
                     "Our update, unanswered at its expires_at (30 s by default), lapses: treated as rejected session.expired, a late answer is dropped, and we may offer again. A validity we chose bounds the next one; an answered update does not lapse.",
                     ["§12.8", "§12.9"], ALICE_SELF, initiator_to_active(sid) + [
                         step({"local": "update", "session": sid, "id": u1}, [S(type="update", to=BPH, session=sid, id=u1)],
                              **{sid: sess("initiator", "ACTIVE", ob(u1))}),
                         step({"advance": 29}, [], **{sid: sess("initiator", "ACTIVE", ob(u1))}),
                         step({"advance": 1}, [UI("update_rejected", reason="session.expired")], **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("answer", "ua1", BPH, sid, A_ACT + 29, answered_by="user", in_reply_to=u1)},
                              [{"drop": "stale-update-reply"}], **{sid: sess("initiator", "ACTIVE")}),
                         step({"local": "update", "session": sid, "id": u2, "validity": 120},
                              [S(type="update", to=BPH, session=sid, id=u2)], **{sid: sess("initiator", "ACTIVE", ob(u2))}),
                         step({"advance": 119}, [], **{sid: sess("initiator", "ACTIVE", ob(u2))}),
                         step({"recv": msg("answer", "ua2", BPH, sid, A_ACT + 149, answered_by="user", in_reply_to=u2)},
                              [MEDIA("apply_update")], **{sid: sess("initiator", "ACTIVE")}),
                         step({"advance": 300}, [], **{sid: sess("initiator", "ACTIVE")}),
                     ]))
    # §12.8 "Hold" (spec-gap 270). `hold` of an update or answer: every media descriptor in it carries the mark.
    A, B = lambda *a: {sid: sess("initiator", "ACTIVE", *a)}, lambda *a: {sid: sess("responder", "ACTIVE", *a)}
    OFF, ON, PLAY, QUIET = MEDIA("devices_off"), MEDIA("devices_on"), MEDIA("hold_audio_start"), MEDIA("hold_audio_stop")
    APPLY, HELD, UNHELD = MEDIA("apply_update"), UI("held"), UI("held_end")
    upd = lambda to, u, hold=None: S(type="update", to=to, session=sid, id=u, hold=hold)
    ans = lambda to, u, hold=None: S(type="answer", to=to, session=sid, answered_by="user", in_reply_to=u, hold=hold)
    def do_upd(u, **f): return {"local": "update", "session": sid, "id": u, **f}
    def do_ans(u): return {"local": "answer_update", "session": sid, "in_reply_to": u}
    def got_ans(label, frm, at, u, **f): return {"recv": msg("answer", label, frm, sid, at, answered_by="user", in_reply_to=u, **f)}

    out.append(trace("hold-and-resume",
                     "We hold: our devices send nothing from the moment the update goes, before any answer. We resume: they send again once that update is answered, not before.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1, hold=True), [upd(BPH, u1, True), OFF], **A(ob(u1), "self")),
                         step(got_ans("ua1", BPH, NOW + 102, u1), [APPLY], **A(None, "self")),
                         step(do_upd(u2), [upd(BPH, u2)], **A(ob(u2), "self")),
                         step(got_ans("ua2", BPH, NOW + 103, u2), [APPLY, ON], **A()),
                     ]))
    out.append(trace("hold-with-audio",
                     "We hold and play something: it starts once the hold is answered, never before, and ends when we resume.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1, hold=True, hold_audio=True), [upd(BPH, u1, True), OFF], **A(ob(u1), "self")),
                         step(got_ans("ua1", BPH, NOW + 102, u1), [APPLY, PLAY], **A(None, "self")),
                         step(do_upd(u2), [upd(BPH, u2)], **A(ob(u2), "self")),
                         step(got_ans("ua2", BPH, NOW + 103, u2), [APPLY, QUIET, ON], **A()),
                     ]))
    out.append(trace("hold-by-the-peer",
                     "The peer holds: we stop sending and are on hold when we answer, not when its update comes; its update without the mark ends it. Our own answers carry no mark.",
                     ["§12.8"], BOBPH_SELF, responder_to_active(sid) + [
                         step({"recv": msg("update", "u1", APH, sid, NOW + 101, hold=True)}, [UI("update_offered")], **B(ib(u1))),
                         step(do_ans(u1), [ans(APH, u1), APPLY, OFF, HELD], **B(None, "peer")),
                         step({"recv": msg("update", "u2", APH, sid, NOW + 102)}, [UI("update_offered")], **B(ib(u2), "peer")),
                         step(do_ans(u2), [ans(APH, u2), APPLY, ON, UNHELD], **B()),
                     ]))
    out.append(trace("hold-by-both-peer-resumes-first",
                     "Both hold: what we played stops. The peer resumes first: we answer with our own mark, are no longer held, still hold, and play again. Our devices stay off until we resume.",
                     ["§12.8"], BOBPH_SELF, responder_to_active(sid) + [
                         step(do_upd(u1, hold=True, hold_audio=True), [upd(APH, u1, True), OFF], **B(ob(u1), "self")),
                         step(got_ans("ua1", APH, NOW + 101, u1), [APPLY, PLAY], **B(None, "self")),
                         step({"recv": msg("update", "u2", APH, sid, NOW + 102, hold=True)}, [UI("update_offered")], **B(ib(u2), "self")),
                         step(do_ans(u2), [ans(APH, u2, True), APPLY, QUIET, HELD], **B(None, "both")),
                         step({"recv": msg("update", "u3", APH, sid, NOW + 103)}, [UI("update_offered")], **B(ib(u3), "both")),
                         step(do_ans(u3), [ans(APH, u3, True), APPLY, PLAY, UNHELD], **B(None, "self")),
                         step(do_upd(u4), [upd(APH, u4)], **B(ob(u4), "self")),
                         step(got_ans("ua4", APH, NOW + 105, u4), [APPLY, QUIET, ON], **B()),
                     ]))
    out.append(trace("hold-by-both-we-resume-first",
                     "Both hold and we resume first: the peer's answer carries its mark, so we stay on hold and our devices stay off until the peer resumes.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1, hold=True), [upd(BPH, u1, True), OFF], **A(ob(u1), "self")),
                         step(got_ans("ua1", BPH, NOW + 102, u1), [APPLY], **A(None, "self")),
                         step({"recv": msg("update", "u2", BPH, sid, NOW + 102, hold=True)}, [UI("update_offered")], **A(ib(u2), "self")),
                         step(do_ans(u2), [ans(BPH, u2, True), APPLY, HELD], **A(None, "both")),
                         step(do_upd(u3), [upd(BPH, u3)], **A(ob(u3), "both")),
                         step(got_ans("ua3", BPH, NOW + 104, u3, hold=True), [APPLY], **A(None, "peer")),
                         step({"recv": msg("update", "u4", BPH, sid, NOW + 104)}, [UI("update_offered")], **A(ib(u4), "peer")),
                         step(do_ans(u4), [ans(BPH, u4), APPLY, ON, UNHELD], **A()),
                     ]))
    out.append(trace("hold-rejected-and-lapsed",
                     "A hold does not depend on the peer: rejected, and offered again and lapsed, our devices stay off and nothing is played. A resume that is rejected leaves the call held.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1, hold=True, hold_audio=True), [upd(BPH, u1, True), OFF], **A(ob(u1), "self")),
                         step({"recv": msg("reject", "ur1", BPH, sid, NOW + 102, reason="media.unsupported", in_reply_to=u1)},
                              [UI("update_rejected", reason="media.unsupported")], **A(None, "self")),
                         step(do_upd(u2, hold=True, hold_audio=True), [upd(BPH, u2, True)], **A(ob(u2), "self")),
                         step({"advance": 30}, [UI("update_rejected", reason="session.expired")], **A(None, "self")),
                         step(do_upd(u3), [upd(BPH, u3)], **A(ob(u3), "self")),
                         step({"recv": msg("reject", "ur3", BPH, sid, A_ACT + 31, reason="media.unsupported", in_reply_to=u3)},
                              [UI("update_rejected", reason="media.unsupported")], **A(None, "self")),
                     ]))
    out.append(trace("hold-loses-glare-the-answer-says-it",
                     "Our hold loses a glare: our devices stay off, and our answer to the winning update carries the mark, which tells the peer that we hold. What we play may start with it.",
                     ["§12.8", "§12.6"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(uo, hold=True, hold_audio=True), [upd(BPH, uo, True), OFF], **A(ob(uo), "self")),
                         step({"recv": msg("update", "ui", BPH, sid, NOW + 99)},
                              [UI("update_rejected", reason="session.glare"), UI("update_offered")], **A(ib(ui_earlier), "self")),
                         step(do_ans(ui_earlier), [ans(BPH, ui_earlier, True), APPLY, PLAY], **A(None, "self")),
                     ]))
    out.append(trace("hold-by-the-peer-lapses-or-is-rejected",
                     "The peer's hold that we did not answer changes nothing here: neither one that lapsed nor one we rejected.",
                     ["§12.8"], BOBPH_SELF, responder_to_active(sid) + [
                         step({"recv": msg("update", "u1", APH, sid, NOW + 101, hold=True)}, [UI("update_offered")], **B(ib(u1))),
                         step({"advance": 30}, [UI("update_lapsed")], **B()),
                         step({"recv": msg("update", "u2", APH, sid, NOW + 102, hold=True)}, [UI("update_offered")], **B(ib(u2))),
                         step({"local": "reject_update", "session": sid, "in_reply_to": u2, "reason": "media.unsupported"},
                              [S(type="reject", to=APH, session=sid, reason="media.unsupported", in_reply_to=u2)], **B()),
                     ]))
    out.append(trace("hold-the-held-side-offers",
                     "The held side changes the media: its update carries no mark, our answer carries ours, and we go on holding.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1, hold=True), [upd(BPH, u1, True), OFF], **A(ob(u1), "self")),
                         step(got_ans("ua1", BPH, NOW + 102, u1), [APPLY], **A(None, "self")),
                         step({"recv": msg("update", "u2", BPH, sid, NOW + 102)}, [UI("update_offered")], **A(ib(u2), "self")),
                         step(do_ans(u2), [ans(BPH, u2, True), APPLY], **A(None, "self")),
                     ]))
    out.append(trace("hold-ends-with-the-call", "A held call is ACTIVE, has no time limit, and ends with bye.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1, hold=True, hold_audio=True), [upd(BPH, u1, True), OFF], **A(ob(u1), "self")),
                         step(got_ans("ua1", BPH, NOW + 102, u1), [APPLY, PLAY], **A(None, "self")),
                         step({"advance": 86400}, [], **A(None, "self")),
                         step({"recv": msg("bye", "bye", BPH, sid, NOW + 86510, reason="user.hangup")},
                              [MEDIA("stop"), UI("ended", reason="user.hangup")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("hold-ends-when-we-hang-up", "Ending a held call ourselves is no different: media stop covers what was played, and nothing of the hold is left.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1, hold=True, hold_audio=True), [upd(BPH, u1, True), OFF], **A(ob(u1), "self")),
                         step(got_ans("ua1", BPH, NOW + 102, u1), [APPLY, PLAY], **A(None, "self")),
                         step({"local": "hangup", "session": sid},
                              [{"send": {"type": "bye", "to": BPH, "session": sid, "reason": "user.hangup"}}, MEDIA("stop")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("hold-again-with-other-audio",
                     "We hold and play; a further hold that plays something too changes nothing we send; one that plays nothing offers inactive, so what we play stops when it goes out, not when it is answered.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1, hold=True, hold_audio=True), [upd(BPH, u1, True), OFF], **A(ob(u1), "self")),
                         step(got_ans("ua1", BPH, NOW + 102, u1), [APPLY, PLAY], **A(None, "self")),
                         step(do_upd(u2, hold=True, hold_audio=True), [upd(BPH, u2, True)], **A(ob(u2), "self")),
                         step(got_ans("ua2", BPH, NOW + 103, u2), [APPLY], **A(None, "self")),
                         step(do_upd(u3, hold=True), [upd(BPH, u3, True), QUIET], **A(ob(u3), "self")),
                         step({"recv": msg("reject", "r3", BPH, sid, NOW + 104, reason="media.unsupported", in_reply_to=u3)},
                              [UI("update_rejected", reason="media.unsupported")], **A(None, "self")),
                         step(do_upd(u4, hold=True, hold_audio=True), [upd(BPH, u4, True)], **A(ob(u4), "self")),
                         step(got_ans("ua4", BPH, NOW + 105, u4), [APPLY, PLAY], **A(None, "self")),
                     ]))
    out.append(trace("hold-by-the-peer-ends-with-an-answer",
                     "A holder's answer has the mark. An answer of the peer's without it says that the peer holds no more, as an update of its would.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step({"recv": msg("update", "u1", BPH, sid, NOW + 101, hold=True)}, [UI("update_offered")], **A(ib(u1))),
                         step(do_ans(u1), [ans(BPH, u1), APPLY, OFF, HELD], **A(None, "peer")),
                         step(do_upd(u2), [upd(BPH, u2)], **A(ob(u2), "peer")),
                         step(got_ans("ua2", BPH, NOW + 103, u2, hold=True), [APPLY], **A(None, "peer")),
                         step(do_upd(u3), [upd(BPH, u3)], **A(ob(u3), "peer")),
                         step(got_ans("ua3", BPH, NOW + 104, u3), [APPLY, ON, UNHELD], **A()),
                     ]))
    out.append(trace("hold-refused-while-an-update-is-outstanding",
                     "One update at a time: a hold asked for while another update is outstanding is refused here, and the call is not held; the client asks again.",
                     ["§12.8"], ALICE_SELF, initiator_to_active(sid) + [
                         step(do_upd(u1), [upd(BPH, u1)], **A(ob(u1))),
                         step(do_upd(u2, hold=True), [{"refused": "update-pending"}], **A(ob(u1))),
                         step(got_ans("ua1", BPH, NOW + 102, u1), [APPLY], **A()),
                         step(do_upd(u2, hold=True), [upd(BPH, u2, True), OFF], **A(ob(u2), "self")),
                     ]))
    out.append(trace("renegotiation-inbound-update-lapses",
                     "The peer's update, not answered by its expires_at, lapses: it may no longer be answered, and our own update may go. Without expires_at in the trace it lapses 30 s after its receipt; one rejected in time does not lapse.",
                     ["§12.8", "§12.9"], BOBPH_SELF, responder_to_active(sid) + [
                         step({"recv": msg("update", "u1", APH, sid, NOW + 101, expires_at=B_ACT + 60)}, [UI("update_offered")],
                              **{sid: sess("responder", "ACTIVE", ib(u1))}),
                         step({"advance": 59}, [], **{sid: sess("responder", "ACTIVE", ib(u1))}),
                         step({"advance": 1}, [UI("update_lapsed")], **{sid: sess("responder", "ACTIVE")}),
                         step({"local": "answer_update", "session": sid, "in_reply_to": u1}, [{"refused": "no-pending-update"}],
                              **{sid: sess("responder", "ACTIVE")}),
                         step({"local": "reject_update", "session": sid, "in_reply_to": u1, "reason": "media.unsupported"},
                              [{"refused": "no-pending-update"}], **{sid: sess("responder", "ACTIVE")}),
                         step({"recv": msg("update", "u2", APH, sid, NOW + 102)}, [UI("update_offered")],
                              **{sid: sess("responder", "ACTIVE", ib(u2))}),
                         step({"advance": 30}, [UI("update_lapsed")], **{sid: sess("responder", "ACTIVE")}),
                         step({"recv": msg("update", "u3", APH, sid, NOW + 103, expires_at=B_ACT + 120)}, [UI("update_offered")],
                              **{sid: sess("responder", "ACTIVE", ib(u3))}),
                         step({"local": "reject_update", "session": sid, "in_reply_to": u3, "reason": "media.unsupported"},
                              [S(type="reject", to=APH, session=sid, reason="media.unsupported", in_reply_to=u3)],
                              **{sid: sess("responder", "ACTIVE")}),
                         step({"advance": 300}, [], **{sid: sess("responder", "ACTIVE")}),
                         step({"local": "update", "session": sid, "id": u4}, [S(type="update", to=APH, session=sid, id=u4)],
                              **{sid: sess("responder", "ACTIVE", ob(u4))}),
                     ]))
    out.append(trace("renegotiation-ended-session-update-does-not-lapse",
                     "bye discards the outstanding update (rule 6): nothing lapses afterwards.", ["§12.8"], ALICE_SELF,
                     initiator_to_active(sid) + [
                         step({"local": "update", "session": sid, "id": u1}, [S(type="update", to=BPH, session=sid, id=u1)],
                              **{sid: sess("initiator", "ACTIVE", ob(u1))}),
                         step({"advance": 10}, [], **{sid: sess("initiator", "ACTIVE", ob(u1))}),
                         step({"local": "hangup", "session": sid}, [S(type="bye", to=BPH, session=sid, reason="user.hangup"), MEDIA("stop")],
                              **{sid: sess("initiator", "ENDED")}),
                         step({"advance": 60}, [], **{sid: sess("initiator", "ENDED")}),
                     ]))

    # bye with a caller-supplied reason (B§8: a failed media path ends the leg with media.failed)
    out.append(trace("hangup-with-reason-media-failed", "A local hangup may name the reason; the media layer ends a failed path with bye media.failed (B§8) instead of user.hangup.",
                     ["§12.4", "B§8"], ALICE_SELF, initiator_to_active(sid) + [
                         step({"local": "hangup", "session": sid, "reason": "media.failed"},
                              [S(type="bye", to=BPH, session=sid, reason="media.failed"), MEDIA("stop")], **{sid: sess("initiator", "ENDED")}),
                     ]))

    # §12.12 info
    out.append(trace("info-active-only", "info in ACTIVE is delivered; unknown about is ignored; info after ENDED is dropped.", ["§12.12"], ALICE_SELF,
                     initiator_to_active(sid) + [
                         step({"recv": msg("info", "i1", BPH, sid, NOW + 8, about="transport:webrtc")}, [{"info": {"about": "transport:webrtc"}}],
                              **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("info", "i2", BPH, sid, NOW + 8, about="x-future:thing")}, [{"drop": "unknown-about"}],
                              **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("info", "i-dtmf", BPH, sid, NOW + 8, about="media:dtmf")}, [{"info": {"about": "media:dtmf"}}],
                              **{sid: sess("initiator", "ACTIVE")}),
                         step({"local": "info", "session": sid}, [S(type="info", to=BPH, session=sid)], **{sid: sess("initiator", "ACTIVE")}),
                         step({"local": "hangup", "session": sid}, [S(type="bye", to=BPH, session=sid, reason="user.hangup"), MEDIA("stop")],
                              **{sid: sess("initiator", "ENDED")}),
                         step({"recv": msg("info", "i3", BPH, sid, NOW + 9, about="transport:webrtc")}, [{"drop": "ended-session"}],
                              **{sid: sess("initiator", "ENDED")}),
                     ]))

    # §14.3–14.4 screening
    su = uid("screen-up", NOW + 20)
    out.append(trace("screening-responder", "Callee answers in screening mode, then escalates with update answered_by user.", ["§14.4"], BOBPH_SELF,
                     responder_to_active(sid, answered_by="screening") + [
                         step({"local": "update", "session": sid, "id": su, "answered_by": "user"},
                              [S(type="update", to=APH, session=sid, id=su, answered_by="user")],
                              **{sid: sess("responder", "ACTIVE", {"id": su, "direction": "outbound"})}),
                         step({"recv": msg("answer", "sa", APH, sid, NOW + 21, answered_by="user", in_reply_to=su)},
                              [MEDIA("apply_update")], **{sid: sess("responder", "ACTIVE")}),
                     ]))
    out.append(trace("screening-initiator", "Caller sees screening mode, then the escalation update carrying answered_by user.", ["§14.3", "§14.4"], ALICE_SELF,
                     initiator_to_active(sid)[:4] + [
                         step({"recv": msg("answer", "a1", BPH, sid, NOW + 7, answered_by="screening")},
                              [TP("T-Ring"), MEDIA("start"), UI("answered", answered_by="screening"),
                               S(type="cancel", to=BOB, session=sid, reason="session.answered-elsewhere")], **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("update", "screen-up", BPH, sid, NOW + 20, answered_by="user")},
                              [UI("update_offered"), UI("answered", answered_by="user")],
                              **{sid: sess("initiator", "ACTIVE", {"id": su, "direction": "inbound"})}),
                         step({"local": "answer_update", "session": sid, "in_reply_to": su},
                              [S(type="answer", to=BPH, session=sid, answered_by="user", in_reply_to=su), MEDIA("apply_update")],
                              **{sid: sess("initiator", "ACTIVE")}),
                     ]))
    out.append(trace("screening-declined-with-bye", "Screening ends with bye user.declined.", ["§14.4"], ALICE_SELF,
                     initiator_to_active(sid)[:4] + [
                         step({"recv": msg("answer", "a1", BPH, sid, NOW + 7, answered_by="screening")},
                              [TP("T-Ring"), MEDIA("start"), UI("answered", answered_by="screening"),
                               S(type="cancel", to=BOB, session=sid, reason="session.answered-elsewhere")], **{sid: sess("initiator", "ACTIVE")}),
                         step({"recv": msg("bye", "b", BPH, sid, NOW + 15, reason="user.declined")},
                              [MEDIA("stop"), UI("ended", reason="user.declined")], **{sid: sess("initiator", "ENDED")}),
                     ]))
    out.append(trace("unknown-answered-by-renders-service", "Unknown answered_by value surfaces as service at the caller.", ["§14.3"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("answer", "a", BPH, sid, NOW + 1, answered_by="butler")},
             [TP("T-Establish"), MEDIA("start"), UI("answered", answered_by="service"),
              S(type="cancel", to=BOB, session=sid, reason="session.answered-elsewhere")], **{sid: sess("initiator", "ACTIVE")}),
    ]))

    # received error surfaces
    out.append(trace("received-error-surfaced", "A received error is surfaced and changes no state.", ["§12.4"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("error", "e", BPH, sid, NOW + 1, reason="policy.rate-limited")}, [UI("error", reason="policy.rate-limited")],
             **{sid: sess("initiator", "INVITING")}),
    ]))

    RELAY = F.did("relay")
    out.append(trace("initiator-relay-no-response-ends-attempt",
                     "The relay's own error transport.no-response is the attempt outcome when every leg stayed silent (spec-gap 76): the "
                     "initiator ends the attempt at once and sends no cancel — the relay has closed every leg; a late answer is not resurrected.",
                     ["§12.7", "§12.4"], ALICE_SELF, [
        step({"local": "place_call", "session": sid, "to": BOB},
             [S(type="invite", to=BOB, session=sid), TS("T-Establish", 15)], **{sid: sess("initiator", "INVITING")}),
        step({"recv": msg("progress", "p1", BPH, sid, NOW + 2, status="ringing")},
             [TP("T-Establish"), UI("progress", status="ringing"), TS("T-Ring", 120)], **{sid: sess("initiator", "PROCEEDING")}),
        step({"recv": msg("error", "e-nr", RELAY, sid, NOW + 30, reason="transport.no-response")},
             [TP("T-Ring"), UI("ended", reason="transport.no-response")], **{sid: sess("initiator", "ENDED")}),
        step({"recv": msg("answer", "late", BPH, sid, NOW + 31, answered_by="user")},
             [S(type="bye", to=BPH, session=sid, reason="session.failed")], **{sid: sess("initiator", "ENDED")}),
    ], relay=RELAY))
    out.append(trace("relay-no-response-after-answer-only-surfaced",
                     "Once ACTIVE the attempt is over: a transport.no-response arriving then is an error like any other — surfaced, no state change.",
                     ["§12.7", "§12.4"], ALICE_SELF, [
        *initiator_to_active(sid),
        step({"recv": msg("error", "e-nr", RELAY, sid, NOW + 30, reason="transport.no-response")},
             [UI("error", reason="transport.no-response")], **{sid: sess("initiator", "ACTIVE")}),
    ], relay=RELAY))

    # ---------------------------------------------------------------- §12.2 who may send (spec-gap 217)
    STR = F.did("carol-phone")          # a device of an identity that is no party to the session
    OTHER_RELAY = F.did("dave")         # a relay the invite did not go through

    def unknown(m):
        return S(type="error", to=m["from"], session=m["session"], reason="session.unknown-session", in_reply_to=m["id"])

    def invalid(m):
        return S(type="error", to=m["from"], session=m["session"], reason="session.invalid-state", in_reply_to=m["id"])

    inviting = {sid: sess("initiator", "INVITING")}
    proceeding = {sid: sess("initiator", "PROCEEDING")}
    active_i = {sid: sess("initiator", "ACTIVE")}
    active_r = {sid: sess("responder", "ACTIVE")}

    m1 = msg("answer", "x-a", STR, sid, NOW + 1, answered_by="user")
    out.append(trace("party-answer-from-another-identity-while-inviting",
                     "§12.2: an answer from a device of an identity the invite did not name is answered as an unknown session and changes "
                     "nothing: no media, no cancel to the invited identity, T-Establish still running; the invited identity's own answer "
                     "then establishes the session.", ["§12.2", "§12.7", "§14.3"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": m1}, [unknown(m1)], **inviting),
        step({"recv": msg("answer", "a1", BPH, sid, NOW + 2, answered_by="user")},
             [TP("T-Establish"), MEDIA("start"), UI("answered", answered_by="user"),
              S(type="cancel", to=BOB, session=sid, reason="session.answered-elsewhere")], **active_i),
    ]))
    m1 = msg("answer", "x-a", STR, sid, NOW + 3, answered_by="user")
    out.append(trace("party-answer-from-another-identity-while-proceeding",
                     "§12.2: the same while PROCEEDING: T-Ring keeps running and the attempt goes on.", ["§12.2", "§12.7"], ALICE_SELF,
                     initiator_to_active(sid)[:3] + [
        step({"recv": m1}, [unknown(m1)], **proceeding),
        step({"advance": 120}, [TF("T-Ring"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                                UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
    ]))
    m1 = msg("progress", "x-p", STR, sid, NOW + 1, status="ringing")
    m2 = msg("reject", "x-r", STR, sid, NOW + 1, reason="user.declined")
    out.append(trace("party-progress-and-reject-from-another-identity",
                     "§12.2: progress and reject from a device of another identity neither move the attempt nor end it.",
                     ["§12.2", "§12.7"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": m1}, [unknown(m1)], **inviting),
        step({"recv": m2}, [unknown(m2)], **inviting),
    ]))
    m1 = msg("answer", "x-a", BLA, sid, NOW + 1, answered_by="user")
    out.append(trace("party-device-addressed-invite-answered-by-a-sibling",
                     "§12.2: an invite addressed to a device is answered by that device only; its sibling's answer is no party's.",
                     ["§12.2", "§12.7"], ALICE_SELF, [
        step({"local": "place_call", "session": sid, "to": BPH},
             [S(type="invite", to=BPH, session=sid), TS("T-Establish", 15)], **inviting),
        step({"recv": m1}, [unknown(m1)], **inviting),
    ]))
    m1 = msg("bye", "x-b", STR, sid, NOW + 8, reason="user.hangup")
    m2 = msg("update", "x-u", STR, sid, NOW + 8)
    m3 = msg("info", "x-i", STR, sid, NOW + 8, about="media:dtmf")
    out.append(trace("party-initiator-active-messages-from-another-identity",
                     "§12.2: bye, update and info from a device of another identity leave an ACTIVE session as it is: no teardown, no "
                     "update offered, nothing delivered.", ["§12.2", "§12.8", "§12.12"], ALICE_SELF, initiator_to_active(sid) + [
        step({"recv": m1}, [unknown(m1)], **active_i),
        step({"recv": m2}, [unknown(m2)], **active_i),
        step({"recv": m3}, [unknown(m3)], **active_i),
    ]))
    m1 = msg("bye", "s-b", BLA, sid, NOW + 8, reason="user.hangup")
    m2 = msg("update", "s-u", BLA, sid, NOW + 8)
    m3 = msg("progress", "s-p", BLA, sid, NOW + 8, status="ringing")
    out.append(trace("party-initiator-active-sibling-of-the-answering-device",
                     "§12.2: once an answer is applied the responder is the answering device. Its sibling's bye and update are no "
                     "party's; its sibling's progress is a leg's, late, and the state decides (§12.7).",
                     ["§12.2", "§12.7"], ALICE_SELF, initiator_to_active(sid) + [
        step({"recv": m1}, [unknown(m1)], **active_i),
        step({"recv": m2}, [unknown(m2)], **active_i),
        step({"recv": m3}, [invalid(m3)], **active_i),
    ]))
    m1 = msg("bye", "x-b", STR, sid, NOW + 8, reason="user.hangup")
    m2 = msg("update", "s-u", ALA, sid, NOW + 8)
    m3 = msg("bye", "s-b", ALA, sid, NOW + 8, reason="user.hangup")
    out.append(trace("party-responder-active-messages-not-from-the-initiating-device",
                     "§12.2: at the responder, bye from another identity, and update and bye from a sibling of the initiating device, "
                     "leave the session ACTIVE; the initiating device's bye ends it.", ["§12.2"], BOBPH_SELF, responder_to_active(sid) + [
        step({"recv": m1}, [unknown(m1)], **active_r),
        step({"recv": m2}, [unknown(m2)], **active_r),
        step({"recv": m3}, [unknown(m3)], **active_r),
        step({"recv": msg("bye", "b", APH, sid, NOW + 9, reason="user.hangup")},
             [MEDIA("stop"), UI("ended", reason="user.hangup")], **{sid: sess("responder", "ENDED")}),
    ]))
    m1 = msg("cancel", "x-c", STR, sid, NOW + 4, reason="user.cancelled")
    out.append(trace("party-cancel-from-another-identity-while-alerting",
                     "§12.11: a cancel signed for another identity than the invite's does not stop the alerting; one from a sibling of "
                     "the initiating device is the initiator's and does.", ["§12.2", "§12.11"], BOBPH_SELF, responder_to_active(sid)[:2] + [
        step({"recv": m1}, [unknown(m1)], **{sid: sess("responder", "ALERTING")}),
        step({"recv": msg("cancel", "c", ALA, sid, NOW + 5, reason="user.cancelled")},
             [TP("T-Ring-Local"), UI("missed_call"), UI("ended", reason="user.cancelled")], **{sid: sess("responder", "ENDED")}),
    ]))
    m1 = msg("answer", "x-a", STR, sid, NOW + 3, answered_by="user")
    out.append(trace("party-late-answer-from-another-identity-after-the-end",
                     "§12.2: after the attempt ended, a late answer of the invited identity is ended with bye (§12.5); one from another "
                     "identity is answered as an unknown session.", ["§12.2", "§12.5"], ALICE_SELF, initiator_to_active(sid)[:3] + [
        step({"local": "cancel", "session": sid}, [TP("T-Ring"), S(type="cancel", to=BOB, session=sid, reason="user.cancelled")],
             **{sid: sess("initiator", "ENDED")}),
        step({"recv": m1}, [unknown(m1)], **{sid: sess("initiator", "ENDED")}),
        step({"recv": msg("answer", "a", BPH, sid, NOW + 3, answered_by="user")},
             [S(type="bye", to=BPH, session=sid, reason="session.cancelled")], **{sid: sess("initiator", "ENDED")}),
    ]))
    out.append(trace("party-session-errors-by-sender",
                     "§12.2: a session-scoped error is the other party's, or the relay's the invite went through with a transport.* "
                     "reason. transport.no-response from another relay, or from a device of another identity, does not end the attempt; "
                     "the relay's own session.* reason is not its to give; the invited identity's error is surfaced; the relay's "
                     "transport.no-response then ends the attempt.", ["§12.2", "§12.7"], ALICE_SELF, initiator_to_active(sid)[:3] + [
        step({"recv": msg("error", "e1", OTHER_RELAY, sid, NOW + 3, reason="transport.no-response")}, [{"drop": "not-a-party"}], **proceeding),
        step({"recv": msg("error", "e2", STR, sid, NOW + 3, reason="transport.no-response")}, [{"drop": "not-a-party"}], **proceeding),
        step({"recv": msg("error", "e3", RELAY, sid, NOW + 3, reason="session.failed")}, [{"drop": "not-a-party"}], **proceeding),
        step({"recv": msg("error", "e4", BPH, sid, NOW + 3, reason="policy.rate-limited")}, [UI("error", reason="policy.rate-limited")], **proceeding),
        step({"recv": msg("error", "e5", RELAY, sid, NOW + 30, reason="transport.no-response")},
             [TP("T-Ring"), UI("ended", reason="transport.no-response")], **{sid: sess("initiator", "ENDED")}),
    ], relay=RELAY))
    # ---------------------------------------------------------------- §10.4 a refused seal (spec-gap 218)
    sid2 = uid("sess-2", NOW + 20)
    UCE = "session.unsupported-critical-extension"
    out.append(trace("sealed-body-refusal-ends-the-attempt",
                     "§10.4: a reject session.unsupported-critical-extension ends the attempt like any reject. Nothing is sent "
                     "again in its place, and the next call is placed as any other.", ["§10.4", "§11.3", "§12.4"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("reject", "r", BPH, sid, NOW + 1, reason=UCE)},
             [TP("T-Establish"), UI("ended", reason=UCE)], **{sid: sess("initiator", "ENDED")}),
        step({"advance": 20}, [], **{sid: sess("initiator", "ENDED")}),
        step({"local": "place_call", "session": sid2, "to": BOB},
             [S(type="invite", to=BOB, session=sid2), TS("T-Establish", 15)],
             **{sid: sess("initiator", "ENDED"), sid2: sess("initiator", "INVITING")}),
    ]))
    out.append(trace("sealed-body-refusal-by-error-is-only-surfaced",
                     "§10.4, §12.2: an error session.unsupported-critical-extension from the invited side is an error like any "
                     "other: surfaced, the attempt goes on to its timer, and nothing is sent again in its place.",
                     ["§10.4", "§12.2"], ALICE_SELF, [
        initiator_to_active(sid)[0],
        step({"recv": msg("error", "e", BPH, sid, NOW + 1, reason=UCE)}, [UI("error", reason=UCE)], **inviting),
        step({"advance": 15}, [TF("T-Establish"), S(type="cancel", to=BOB, session=sid, reason="session.timeout"),
                               UI("ended", reason="session.timeout")], **{sid: sess("initiator", "ENDED")}),
    ]))
    out.append(trace("party-relay-error-with-no-relay-named",
                     "§12.2: an endpoint whose invite went through no relay takes transport.no-response from nobody.",
                     ["§12.2", "§12.7"], ALICE_SELF, initiator_to_active(sid)[:3] + [
        step({"recv": msg("error", "e1", RELAY, sid, NOW + 30, reason="transport.no-response")}, [{"drop": "not-a-party"}], **proceeding),
    ]))

    # ---------------------------------------------------------------- §19.4 first contact (Phase 2)
    CAR = F.did("carol-phone")
    CAROL = F.did("carol")
    FC = {"first_contact_required": True}
    year = NOW + 31_536_000
    I1, I2, I9 = uid("intro-1", NOW), uid("intro-2", NOW + 1), uid("intro-9", NOW + 9)
    G1 = uid("grant-1", NOW + 5)

    def contacts(**k):
        base = {"allow": [], "grants_issued": [], "grants_held": [], "requests": [], "pending_sent": []}
        base.update(k)
        return base

    def fcstep(event, emit, sessions=None, contacts_=None):
        st = {"event": event, "expect": {"emit": emit, "sessions": sessions or {}}}
        if contacts_ is not None:
            st["expect"]["contacts"] = contacts_
        return st

    def fctrace(vid, desc, self_, steps, policy=FC):
        v = trace(vid, desc, ["§19.4"], self_, steps)
        v["context"]["policy"] = policy
        return v

    intro1 = {"type": "introduction", "id": I1, "from": CAR, "to": BOB, "purpose": "Met at the meetup."}
    out.append(fctrace("first-contact-responder-grant",
                       "Ungranted invite → policy.first-contact-required (no alerting); introduction lands in the requests surface; "
                       "the grant admits its grantee's invites, naming it or not; revocation closes the door again.", BOBPH_SELF, [
        fcstep({"recv": msg("invite", "inv-a", CAR, None, NOW, to=BOB, expires_at=NOW + 30)},
               [S(type="reject", to=CAR, session=uid("inv-a"), reason="policy.first-contact-required")],
               {uid("inv-a"): sess("responder", "ENDED")}, contacts()),
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})], {}, contacts(requests=[I1])),
        fcstep({"recv": intro1}, [{"drop": "duplicate-introduction"}], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite"], "valid_until": year},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=year)], {}, contacts(grants_issued=[G1])),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40, grant=G1)},
               [UI("offered")], {uid("inv-b", NOW + 10): sess("responder", "OFFERED")}),
        fcstep({"recv": msg("invite", "inv-c", CAR, None, NOW + 11, to=BOB, expires_at=NOW + 41)},
               [UI("offered")], {uid("inv-c", NOW + 11): sess("responder", "OFFERED")}),
        fcstep({"local": "revoke", "grant": G1}, [{"revoke": [G1]}], {}, contacts()),
        fcstep({"recv": msg("invite", "inv-d", CAR, None, NOW + 12, to=BOB, expires_at=NOW + 42, grant=G1)},
               [S(type="reject", to=CAR, session=uid("inv-d", NOW + 12), reason="policy.first-contact-required")],
               {uid("inv-d", NOW + 12): sess("responder", "ENDED")}),
        fcstep({"local": "revoke", "grant": G1}, [{"refused": "unknown-grant"}]),
    ]))
    out.append(fctrace("first-contact-grant-expired", "A grant past valid_until no longer admits invites.", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite"], "valid_until": NOW + 100},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=NOW + 100)]),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40)}, [UI("offered")],
               {uid("inv-b", NOW + 10): sess("responder", "OFFERED")}),
        fcstep({"advance": 101}, []),
        fcstep({"recv": msg("invite", "inv-c", CAR, None, NOW + 101, to=BOB, expires_at=NOW + 131)},
               [S(type="reject", to=CAR, session=uid("inv-c", NOW + 101), reason="policy.first-contact-required")],
               {uid("inv-c", NOW + 101): sess("responder", "ENDED")}),
    ]))
    out.append(fctrace("first-contact-grant-scope", "A grant scoped only to dsip.subscribe does not admit invites.", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.subscribe"], "valid_until": year},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.subscribe"], valid_until=year)]),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40, grant=G1)},
               [S(type="reject", to=CAR, session=uid("inv-b", NOW + 10), reason="policy.first-contact-required")],
               {uid("inv-b", NOW + 10): sess("responder", "ENDED")}),
    ]))
    out.append(fctrace("first-contact-grant-presence-audience",
                       "A grant may name the presence audience it admits to (P§6, spec-gap 145): presence_audience rides in "
                       "the grant sent, a 64-character token ending in a hyphen included; one that is not a token (upper case, "
                       "empty, a leading digit or hyphen, an underscore, 65 characters) is refused, nothing is sent, and the "
                       "request stays pending.", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.subscribe"], "valid_until": NOW + 3600,
                "presence_audience": 'Family'}, [{"refused": "invalid-audience"}], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.subscribe"], "valid_until": NOW + 3600,
                "presence_audience": ''}, [{"refused": "invalid-audience"}], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.subscribe"], "valid_until": NOW + 3600,
                "presence_audience": '1family'}, [{"refused": "invalid-audience"}], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.subscribe"], "valid_until": NOW + 3600,
                "presence_audience": '-work'}, [{"refused": "invalid-audience"}], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.subscribe"], "valid_until": NOW + 3600,
                "presence_audience": 'work_mates'}, [{"refused": "invalid-audience"}], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.subscribe"], "valid_until": NOW + 3600,
                "presence_audience": 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}, [{"refused": "invalid-audience"}], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite", "dsip.subscribe"], "valid_until": NOW + 3600,
                "presence_audience": "f" + "a" * 62 + "-"},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite", "dsip.subscribe"], valid_until=NOW + 3600,
                  presence_audience="f" + "a" * 62 + "-")], {}, contacts(grants_issued=[G1])),
    ]))
    G2, G3, G9 = uid("grant-2", NOW + 20), uid("grant-3", NOW + 30), uid("grant-9", NOW + 9)
    out.append(fctrace("first-contact-regrant",
                       "A grant may follow a live grant without an introduction (spec-gap 150): the new grant's session names "
                       "the grant it replaces, which is withdrawn here. It narrows (calls only, ending a presence share) and "
                       "widens again (an audience, a length). An unknown or already replaced grant is refused unknown-grant; "
                       "an audience that is not a token is refused invalid-audience, nothing sent and the old grant kept.",
                       BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite", "dsip.subscribe"], "valid_until": year},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite", "dsip.subscribe"], valid_until=year)],
               {}, contacts(grants_issued=[G1])),
        fcstep({"local": "regrant", "grant": G9, "id": G2, "scope": ["dsip.invite"], "valid_until": year},
               [{"refused": "unknown-grant"}], {}, contacts(grants_issued=[G1])),
        fcstep({"local": "regrant", "grant": G1, "id": G2, "scope": ["dsip.subscribe"], "valid_until": year, "presence_audience": "Family"},
               [{"refused": "invalid-audience"}], {}, contacts(grants_issued=[G1])),
        fcstep({"local": "regrant", "grant": G1, "id": G2, "scope": ["dsip.invite"], "valid_until": year},
               [{"revoke": [G1]}, S(type="grant", to=CAROL, session=G1, id=G2, scope=["dsip.invite"], valid_until=year)], {},
               contacts(grants_issued=[G2])),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40)},
               [UI("offered")], {uid("inv-b", NOW + 10): sess("responder", "OFFERED")}),
        fcstep({"local": "regrant", "grant": G1, "id": G3, "scope": ["dsip.invite"], "valid_until": year},
               [{"refused": "unknown-grant"}], {}, contacts(grants_issued=[G2])),
        fcstep({"local": "regrant", "grant": G2, "id": G3, "scope": ["dsip.invite", "dsip.subscribe"], "valid_until": NOW + 3600,
                "presence_audience": "family"},
               [{"revoke": [G2]}, S(type="grant", to=CAROL, session=G2, id=G3, scope=["dsip.invite", "dsip.subscribe"],
                                    valid_until=NOW + 3600, presence_audience="family")], {}, contacts(grants_issued=[G3])),
    ]))
    C1, C2, C3 = uid("card-1", NOW + 21), uid("card-2", NOW + 22), uid("card-3", NOW + 23)
    out.append(fctrace("first-contact-card-regrant",
                       "A grant that follows a grant only to carry a changed profile card (§19.4, spec-gap 192) has the "
                       "followed grant's scope, valid_until and audience, and its session names the followed grant, which is "
                       "not revoked at the authority: it permits nothing new, and a revocation would end the presence "
                       "subscription the followed grant admitted. The followed grant is withdrawn here and heads the new "
                       "grant's chain, so ending the share later revokes both, newest first. A grant we did not issue, or one "
                       "already followed, is refused unknown-grant.", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite", "dsip.subscribe"], "valid_until": year,
                "presence_audience": "family"},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite", "dsip.subscribe"], valid_until=year,
                  presence_audience="family")], {}, contacts(grants_issued=[G1])),
        fcstep({"local": "regrant_card", "grant": G9, "id": C1}, [{"refused": "unknown-grant"}], {}, contacts(grants_issued=[G1])),
        fcstep({"local": "regrant_card", "grant": G1, "id": C1},
               [S(type="grant", to=CAROL, session=G1, id=C1, scope=["dsip.invite", "dsip.subscribe"], valid_until=year,
                  presence_audience="family")], {}, contacts(grants_issued=[C1])),
        fcstep({"local": "regrant_card", "grant": G1, "id": C2}, [{"refused": "unknown-grant"}], {}, contacts(grants_issued=[C1])),
        fcstep({"local": "regrant_card", "grant": C1, "id": C2},
               [S(type="grant", to=CAROL, session=C1, id=C2, scope=["dsip.invite", "dsip.subscribe"], valid_until=year,
                  presence_audience="family")], {}, contacts(grants_issued=[C2])),
        fcstep({"local": "revoke", "grant": C2}, [{"revoke": [C2, C1, G1]}], {}, contacts()),
        fcstep({"local": "regrant_card", "grant": C2, "id": C3}, [{"refused": "unknown-grant"}], {}, contacts()),
    ]))
    out.append(fctrace("first-contact-card-regrant-then-changed",
                       "A grant that followed another for a card (spec-gap 192) is one of a chain: a later grant that changes "
                       "the share (spec-gap 150) revokes it and the grants it followed, and only a live grant can be followed "
                       "for a card.", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite", "dsip.subscribe"], "valid_until": NOW + 100},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite", "dsip.subscribe"], valid_until=NOW + 100)],
               {}, contacts(grants_issued=[G1])),
        fcstep({"local": "regrant_card", "grant": G1, "id": C1},
               [S(type="grant", to=CAROL, session=G1, id=C1, scope=["dsip.invite", "dsip.subscribe"], valid_until=NOW + 100)],
               {}, contacts(grants_issued=[C1])),
        fcstep({"local": "regrant", "grant": C1, "id": C2, "scope": ["dsip.invite"], "valid_until": NOW + 100},
               [{"revoke": [C1, G1]}, S(type="grant", to=CAROL, session=C1, id=C2, scope=["dsip.invite"], valid_until=NOW + 100)],
               {}, contacts(grants_issued=[C2])),
        fcstep({"advance": 100}, []),
        fcstep({"local": "regrant_card", "grant": C2, "id": C3}, [{"refused": "unknown-grant"}]),
    ]))
    N1, N2, N3 = uid("renew-1", NOW + 31), uid("renew-2", NOW + 32), uid("renew-3", NOW + 33)
    out.append(fctrace("first-contact-renew",
                       "A grant that follows a grant only to last longer (§19.4, spec-gap 213) has the followed grant's scope "
                       "and audience and a later valid_until, and its session names the followed grant, which is not revoked "
                       "at the authority: it permits nothing new, and a revocation would end the presence subscription the "
                       "followed grant admitted. The followed grant is withdrawn here and heads the new grant's chain, so "
                       "ending the share later revokes both, newest first. A valid_until that is not later is refused "
                       "not-a-renewal and changes nothing; a grant we did not issue, or one already followed, is refused "
                       "unknown-grant.", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite", "dsip.subscribe"], "valid_until": NOW + 1000,
                "presence_audience": "family"},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite", "dsip.subscribe"], valid_until=NOW + 1000,
                  presence_audience="family")], {}, contacts(grants_issued=[G1])),
        fcstep({"local": "renew_grant", "grant": G9, "id": N1, "valid_until": NOW + 2000}, [{"refused": "unknown-grant"}], {},
               contacts(grants_issued=[G1])),
        fcstep({"local": "renew_grant", "grant": G1, "id": N1, "valid_until": NOW + 1000}, [{"refused": "not-a-renewal"}], {},
               contacts(grants_issued=[G1])),
        fcstep({"local": "renew_grant", "grant": G1, "id": N1, "valid_until": NOW + 999}, [{"refused": "not-a-renewal"}], {},
               contacts(grants_issued=[G1])),
        fcstep({"local": "renew_grant", "grant": G1, "id": N1, "valid_until": NOW + 2000},
               [S(type="grant", to=CAROL, session=G1, id=N1, scope=["dsip.invite", "dsip.subscribe"], valid_until=NOW + 2000,
                  presence_audience="family")], {}, contacts(grants_issued=[N1])),
        fcstep({"local": "renew_grant", "grant": G1, "id": N2, "valid_until": NOW + 3000}, [{"refused": "unknown-grant"}], {},
               contacts(grants_issued=[N1])),
        fcstep({"local": "renew_grant", "grant": N1, "id": N2, "valid_until": NOW + 3000},
               [S(type="grant", to=CAROL, session=N1, id=N2, scope=["dsip.invite", "dsip.subscribe"], valid_until=NOW + 3000,
                  presence_audience="family")], {}, contacts(grants_issued=[N2])),
        fcstep({"local": "revoke", "grant": N2}, [{"revoke": [N2, N1, G1]}], {}, contacts()),
        fcstep({"local": "renew_grant", "grant": N2, "id": N3, "valid_until": NOW + 4000}, [{"refused": "unknown-grant"}], {}, contacts()),
    ]))
    out.append(fctrace("first-contact-renew-admits-past-the-first-end",
                       "A renewed grant admits until its own valid_until (§19.4, spec-gap 213): an invite from its grantee "
                       "after the followed grant's valid_until is offered, not refused, and one after the renewal's "
                       "valid_until is rejected policy.first-contact-required. Only a live grant can be renewed: once its "
                       "valid_until has passed a renewal is refused unknown-grant, and the contact introduces itself again.",
                       BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite"], "valid_until": NOW + 100},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=NOW + 100)], {},
               contacts(grants_issued=[G1])),
        fcstep({"local": "renew_grant", "grant": G1, "id": N1, "valid_until": NOW + 200},
               [S(type="grant", to=CAROL, session=G1, id=N1, scope=["dsip.invite"], valid_until=NOW + 200)], {},
               contacts(grants_issued=[N1])),
        fcstep({"advance": 150}, []),
        fcstep({"recv": msg("invite", "inv-renewed", CAR, None, NOW + 150, to=BOB, expires_at=NOW + 180)},
               [UI("offered")], {uid("inv-renewed", NOW + 150): sess("responder", "OFFERED")}),
        fcstep({"advance": 50}, []),
        fcstep({"recv": msg("invite", "inv-late", CAR, None, NOW + 200, to=BOB, expires_at=NOW + 230)},
               [S(type="reject", to=CAR, session=uid("inv-late", NOW + 200), reason="policy.first-contact-required")]),
        fcstep({"local": "renew_grant", "grant": N1, "id": N2, "valid_until": NOW + 300}, [{"refused": "unknown-grant"}]),
    ]))
    out.append(fctrace("first-contact-regrant-expired",
                       "Only a live grant can be followed: once its valid_until has passed, a regrant is refused unknown-grant "
                       "and the contact must introduce again (spec-gap 150, §12.9).", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite"], "valid_until": NOW + 100},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=NOW + 100)]),
        fcstep({"advance": 99}, []),
        fcstep({"local": "regrant", "grant": G1, "id": G2, "scope": ["dsip.invite"], "valid_until": NOW + 200},
               [{"revoke": [G1]}, S(type="grant", to=CAROL, session=G1, id=G2, scope=["dsip.invite"], valid_until=NOW + 200)], {},
               contacts(grants_issued=[G2])),
        fcstep({"advance": 101}, []),
        fcstep({"local": "regrant", "grant": G2, "id": G3, "scope": ["dsip.invite"], "valid_until": NOW + 300},
               [{"refused": "unknown-grant"}]),
    ]))
    A1, A2, A3 = uid("again-1", NOW + 41), uid("again-2", NOW + 42), uid("again-3", NOW + 43)
    out.append(fctrace("first-contact-grant-again",
                       "A grant may follow a grant this device revoked, until the revoked grant's valid_until (§19.4, "
                       "spec-gap 216): its session names the revoked grant, which the grantee still holds, and nothing is "
                       "revoked for it. The revoked grant admits nothing meanwhile and the new one admits at once. An audience "
                       "that is not a token is refused invalid-audience and the revoked grant can still be followed; it is "
                       "followed once, then refused unknown-grant. The new grant, revoked in its turn, can be followed too.",
                       BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite", "dsip.subscribe"], "valid_until": year},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite", "dsip.subscribe"], valid_until=year)],
               {}, contacts(grants_issued=[G1])),
        fcstep({"local": "revoke", "grant": G1}, [{"revoke": [G1]}], {}, contacts()),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40)},
               [S(type="reject", to=CAR, session=uid("inv-b", NOW + 10), reason="policy.first-contact-required")],
               {uid("inv-b", NOW + 10): sess("responder", "ENDED")}),
        fcstep({"local": "regrant", "grant": G9, "id": A1, "scope": ["dsip.invite"], "valid_until": NOW + 3600},
               [{"refused": "unknown-grant"}], {}, contacts()),
        fcstep({"local": "regrant", "grant": G1, "id": A1, "scope": ["dsip.subscribe"], "valid_until": year, "presence_audience": "Family"},
               [{"refused": "invalid-audience"}], {}, contacts()),
        fcstep({"local": "regrant", "grant": G1, "id": A1, "scope": ["dsip.invite"], "valid_until": NOW + 3600},
               [S(type="grant", to=CAROL, session=G1, id=A1, scope=["dsip.invite"], valid_until=NOW + 3600)], {},
               contacts(grants_issued=[A1])),
        fcstep({"recv": msg("invite", "inv-c", CAR, None, NOW + 11, to=BOB, expires_at=NOW + 41)},
               [UI("offered")], {uid("inv-c", NOW + 11): sess("responder", "OFFERED")}),
        fcstep({"local": "regrant", "grant": G1, "id": A2, "scope": ["dsip.invite"], "valid_until": NOW + 3600},
               [{"refused": "unknown-grant"}], {}, contacts(grants_issued=[A1])),
        fcstep({"local": "revoke", "grant": A1}, [{"revoke": [A1]}], {}, contacts()),
        fcstep({"local": "regrant", "grant": A1, "id": A2, "scope": ["dsip.invite", "dsip.subscribe"], "valid_until": year,
                "presence_audience": "family"},
               [S(type="grant", to=CAROL, session=A1, id=A2, scope=["dsip.invite", "dsip.subscribe"], valid_until=year,
                  presence_audience="family")], {}, contacts(grants_issued=[A2])),
    ]))
    out.append(fctrace("first-contact-grant-again-only-what-was-revoked",
                       "Granting again follows the grant the revocation named and nothing else (§19.4, spec-gap 216). A grant "
                       "withdrawn because another followed it was not revoked by the user and its grantee no longer holds it: "
                       "a regrant of it is refused unknown-grant, before and after its follower is revoked, as is one of a "
                       "grant that heads a revoked renewal's chain. A revoked grant whose valid_until has passed is not "
                       "followed either: that contact introduces itself again. regrant_card and renew_grant follow only a "
                       "live grant.", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite"], "valid_until": NOW + 100},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=NOW + 100)], {},
               contacts(grants_issued=[G1])),
        fcstep({"local": "renew_grant", "grant": G1, "id": N1, "valid_until": NOW + 200},
               [S(type="grant", to=CAROL, session=G1, id=N1, scope=["dsip.invite"], valid_until=NOW + 200)], {},
               contacts(grants_issued=[N1])),
        fcstep({"local": "regrant", "grant": G1, "id": A1, "scope": ["dsip.invite"], "valid_until": NOW + 200},
               [{"refused": "unknown-grant"}], {}, contacts(grants_issued=[N1])),
        fcstep({"local": "revoke", "grant": N1}, [{"revoke": [N1, G1]}], {}, contacts()),
        fcstep({"local": "regrant", "grant": G1, "id": A1, "scope": ["dsip.invite"], "valid_until": NOW + 200},
               [{"refused": "unknown-grant"}], {}, contacts()),
        fcstep({"local": "regrant_card", "grant": N1, "id": A1}, [{"refused": "unknown-grant"}], {}, contacts()),
        fcstep({"local": "renew_grant", "grant": N1, "id": A1, "valid_until": NOW + 300}, [{"refused": "unknown-grant"}], {},
               contacts()),
        fcstep({"advance": 199}, []),
        fcstep({"local": "regrant", "grant": N1, "id": A1, "scope": ["dsip.invite"], "valid_until": NOW + 250},
               [S(type="grant", to=CAROL, session=N1, id=A1, scope=["dsip.invite"], valid_until=NOW + 250)], {},
               contacts(grants_issued=[A1])),
        fcstep({"local": "revoke", "grant": A1}, [{"revoke": [A1]}], {}, contacts()),
        fcstep({"advance": 51}, []),
        fcstep({"local": "regrant", "grant": A1, "id": A2, "scope": ["dsip.invite"], "valid_until": NOW + 900},
               [{"refused": "unknown-grant"}], {}, contacts()),
    ]))
    out.append(fctrace("first-contact-grant-reference-is-a-hint",
                       "An invite is admitted when its identity is the grantee of a live dsip.invite grant; the invite's grant "
                       "field never admits and never refuses (spec-gap 151). Carol's invites naming the grant her live one "
                       "replaced, or a grant that does not exist, are offered; Alice, granted nothing, is refused though her "
                       "invite names Carol's live grant.", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})]),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite"], "valid_until": year},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=year)], {}, contacts(grants_issued=[G1])),
        fcstep({"local": "regrant", "grant": G1, "id": G2, "scope": ["dsip.invite"], "valid_until": year},
               [{"revoke": [G1]}, S(type="grant", to=CAROL, session=G1, id=G2, scope=["dsip.invite"], valid_until=year)], {},
               contacts(grants_issued=[G2])),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40, grant=G1)},
               [UI("offered")], {uid("inv-b", NOW + 10): sess("responder", "OFFERED")}),
        fcstep({"recv": msg("invite", "inv-c", CAR, None, NOW + 11, to=BOB, expires_at=NOW + 41, grant=G9)},
               [UI("offered")], {uid("inv-c", NOW + 11): sess("responder", "OFFERED")}),
        fcstep({"recv": msg("invite", "inv-d", APH, None, NOW + 12, to=BOB, expires_at=NOW + 42, grant=G2)},
               [S(type="reject", to=APH, session=uid("inv-d", NOW + 12), reason="policy.first-contact-required")],
               {uid("inv-d", NOW + 12): sess("responder", "ENDED")}),
        fcstep({"recv": msg("invite", "inv-e", APH, None, NOW + 13, to=BOB, expires_at=NOW + 43, grant=G9)},
               [S(type="reject", to=APH, session=uid("inv-e", NOW + 13), reason="policy.first-contact-required")],
               {uid("inv-e", NOW + 13): sess("responder", "ENDED")}, contacts(grants_issued=[G2])),
    ]))
    ours_fc = uid("inv-ours")
    out.append(fctrace("first-contact-invite-for-a-session-already-held",
                       "An identity that holds no grant sends an invite for a session this endpoint holds. It opens no session that "
                       "first contact could refuse: it is invalid for the state of the one held, which does not change, and is "
                       "ignored once that session has ended.", BOBPH_SELF, [
        fcstep({"local": "place_call", "session": ours_fc, "to": ALICE}, [S(type="invite", to=ALICE, session=ours_fc), TS("T-Establish", 15)],
               {ours_fc: sess("initiator", "INVITING")}),
        fcstep({"recv": msg("invite", "inv-ours", CAR, None, NOW, to=BOB, expires_at=NOW + 30)},
               [S(type="error", to=CAR, session=ours_fc, reason="session.invalid-state", in_reply_to=ours_fc)],
               {ours_fc: sess("initiator", "INVITING")}),
        fcstep({"local": "cancel", "session": ours_fc}, [TP("T-Establish"), S(type="cancel", to=ALICE, session=ours_fc, reason="user.cancelled")],
               {ours_fc: sess("initiator", "ENDED")}),
        fcstep({"recv": msg("invite", "inv-ours", CAR, None, NOW, to=BOB, expires_at=NOW + 30)}, [{"drop": "ended-session"}],
               {ours_fc: sess("initiator", "ENDED")}),
    ]))
    out.append(fctrace("first-contact-refuses-before-equal-ids-are-glare",
                       "An identity we are calling, that holds no grant of ours, sends an invite with the id of our own: first contact "
                       "refuses it, as it would any invite of theirs, and our attempt goes on.", BOBPH_SELF, [
        fcstep({"local": "place_call", "session": ours_fc, "to": CAROL}, [S(type="invite", to=CAROL, session=ours_fc), TS("T-Establish", 15)],
               {ours_fc: sess("initiator", "INVITING")}),
        fcstep({"recv": msg("invite", "inv-ours", CAR, None, NOW, to=BOB, expires_at=NOW + 30)},
               [S(type="reject", to=CAR, session=ours_fc, reason="policy.first-contact-required")],
               {ours_fc: sess("initiator", "INVITING")}),
    ]))
    out.append(fctrace("first-contact-reject-and-silence",
                       "Rejecting an introduction is a policy choice naming the introduction id and addressed, like a grant, to the "
                       "introducing identity (spec-gap 74); ignoring it is the default; granting an unknown introduction is refused.",
                       BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})], {}, contacts(requests=[I1])),
        fcstep({"local": "reject_introduction", "introduction": I1, "reason": "user.declined"},
               [S(type="reject", to=CAROL, session=I1, reason="user.declined")], {}, contacts()),
        fcstep({"recv": {**intro1, "id": I2}}, [UI("introduction_received", **{"from": CAROL})], {}, contacts(requests=[I2])),
        fcstep({"advance": 604800}, [], {}, contacts(requests=[I2])),
        fcstep({"local": "grant", "introduction": I9, "id": G1, "scope": ["dsip.invite"], "valid_until": year},
               [{"refused": "unknown-introduction"}], {}, contacts(requests=[I2])),
    ]))
    def linked(v, until):
        v["context"]["delegation_until"] = until
        v["spec_ref"] = ["§7.4", "§19.4"]
        return v
    granted = [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite"], "valid_until": year},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=year)], {}, contacts(grants_issued=[G1])),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40, grant=G1)},
               [UI("offered")], {uid("inv-b", NOW + 10): sess("responder", "OFFERED")}),
    ]
    refused = lambda label, at: fcstep({"recv": msg("invite", label, CAR, None, at, to=BOB, expires_at=at + 30, grant=G1)},
                                       [S(type="reject", to=CAR, session=uid(label, at), reason="policy.first-contact-required")],
                                       {uid(label, at): sess("responder", "ENDED")})
    out.append(linked(fctrace("first-contact-link-ends-with-the-delegation",
                              "Bob granted Carol's identity. Her phone acts for her as long as the delegation Bob's device "
                              "verified (`context.delegation_until`): a second before its end her invite is offered, at it "
                              "the phone is a device with no identity and no grant, and a delegation that verifies makes it "
                              "hers again (§7.4, spec-gap 234).", BOBPH_SELF, granted + [
        fcstep({"advance": 999}, [], {}),
        fcstep({"recv": msg("invite", "inv-c", CAR, None, NOW + 999, to=BOB, expires_at=NOW + 1029, grant=G1)},
               [UI("offered")], {uid("inv-c", NOW + 999): sess("responder", "OFFERED")}),
        fcstep({"advance": 1}, [], {}),
        refused("inv-d", NOW + 1000),
        fcstep({"local": "delegation", "device": CAR, "identity": CAROL, "until": NOW + 5000}, []),
        fcstep({"recv": msg("invite", "inv-e", CAR, None, NOW + 1000, to=BOB, expires_at=NOW + 1030, grant=G1)},
               [UI("offered")], {uid("inv-e", NOW + 1000): sess("responder", "OFFERED")}),
    ]), {CAR: NOW + 1000}))
    out.append(linked(fctrace("first-contact-link-ends-at-a-revocation",
                              "The same when Bob's device comes to hold a revocation covering the phone's delegation: the "
                              "link ends at once, long before the delegation's own end.", BOBPH_SELF, granted + [
        fcstep({"local": "revocation", "device": CAR}, []),
        refused("inv-d", NOW + 20),
    ]), {CAR: NOW + 1000}))
    sid_b, sid_c = uid("inv-b", NOW + 10), uid("inv-c", NOW + 20)
    out.append(fctrace("first-contact-restart-keeps-the-contact-store",
                       "A restart ends the sessions an endpoint held and nothing of its contact store: the request, the id of "
                       "the introduction (a second copy is still a duplicate), the grant it issued (the grantee's invite is "
                       "still offered) and, once revoked, the revocation (§12.9, spec-gap 235).", BOBPH_SELF, [
        fcstep({"recv": intro1}, [UI("introduction_received", **{"from": CAROL})], {}, contacts(requests=[I1])),
        fcstep({"restart": True}, [], {}, contacts(requests=[I1])),
        fcstep({"recv": intro1}, [{"drop": "duplicate-introduction"}], {}, contacts(requests=[I1])),
        fcstep({"local": "grant", "introduction": I1, "id": G1, "scope": ["dsip.invite"], "valid_until": year},
               [S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=year)], {}, contacts(grants_issued=[G1])),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40, grant=G1)},
               [UI("offered")], {sid_b: sess("responder", "OFFERED")}),
        fcstep({"restart": True}, [], {sid_b: None}, contacts(grants_issued=[G1])),
        fcstep({"recv": msg("invite", "inv-c", CAR, None, NOW + 20, to=BOB, expires_at=NOW + 50, grant=G1)},
               [UI("offered")], {sid_c: sess("responder", "OFFERED")}),
        fcstep({"local": "revoke", "grant": G1}, [{"revoke": [G1]}], {}, contacts()),
        fcstep({"restart": True}, [], {sid_c: None}, contacts()),
        fcstep({"recv": msg("invite", "inv-d", CAR, None, NOW + 30, to=BOB, expires_at=NOW + 60, grant=G1)},
               [S(type="reject", to=CAR, session=uid("inv-d", NOW + 30), reason="policy.first-contact-required")],
               {uid("inv-d", NOW + 30): sess("responder", "ENDED")}),
    ]))
    out.append(fctrace("first-contact-restart-initiator",
                       "Sender side: the introduction still pending after a restart is answered by its grant, and the grant "
                       "held is used by the next invite after another.", ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.")], {}, contacts(pending_sent=[I1])),
        fcstep({"restart": True}, [], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-1", BPH, I1, NOW + 5, scope=["dsip.invite"], valid_until=year)},
               [UI("granted", by=BOB)], {}, contacts(grants_held=[G1])),
        fcstep({"restart": True}, [], {}, contacts(grants_held=[G1])),
        fcstep({"local": "place_call", "session": sid, "to": BOB},
               [S(type="invite", to=BOB, session=sid, grant=G1), TS("T-Establish", 15)], {sid: sess("initiator", "INVITING")}),
    ], policy={}))
    out.append(fctrace("first-contact-contact-token",
                       "An introduction bearing a locally issued contact token is auto-granted; the token is single-use.", BOBPH_SELF, [
        fcstep({"local": "issue_token", "token": "tok-meetup-2026", "grant_id": G1}, []),
        fcstep({"recv": {**intro1, "contact_token": "tok-meetup-2026"}},
               [UI("introduction_received", **{"from": CAROL, "token": True}),
                S(type="grant", to=CAROL, session=I1, id=G1, scope=["dsip.invite"], valid_until=year)], {}, contacts(grants_issued=[G1])),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW + 10, to=BOB, expires_at=NOW + 40, grant=G1)}, [UI("offered")],
               {uid("inv-b", NOW + 10): sess("responder", "OFFERED")}),
        fcstep({"recv": {**intro1, "id": I2, "contact_token": "tok-meetup-2026"}},
               [UI("introduction_received", **{"from": CAROL})], {}, contacts(grants_issued=[G1], requests=[I2])),
    ]))
    out.append(fctrace("first-contact-allowlist", "An allow policy admits listed identities without a grant.", BOBPH_SELF, [
        fcstep({"recv": msg("invite", "inv-a", APH, None, NOW, to=BOB, expires_at=NOW + 30)}, [UI("offered")],
               {uid("inv-a"): sess("responder", "OFFERED")}),
        fcstep({"recv": msg("invite", "inv-b", CAR, None, NOW, to=BOB, expires_at=NOW + 30)},
               [S(type="reject", to=CAR, session=uid("inv-b"), reason="policy.first-contact-required")],
               {uid("inv-b"): sess("responder", "ENDED")}),
    ], policy={"first_contact_required": True, "allow": [ALICE]}))
    out.append(fctrace("first-contact-initiator",
                       "Sender side: introduce, receive the grant, then the next invite references the held grant.", ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.")], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-x", BPH, I9, NOW + 5, scope=["dsip.invite"], valid_until=year)},
               [{"drop": "unknown-introduction"}], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-1", BPH, I1, NOW + 5, scope=["dsip.invite"], valid_until=year)},
               [UI("granted", by=BOB)], {}, contacts(grants_held=[G1])),
        fcstep({"local": "place_call", "session": sid, "to": BOB},
               [S(type="invite", to=BOB, session=sid, grant=G1), TS("T-Establish", 15)], {sid: sess("initiator", "INVITING")}),
    ], policy={}))
    out.append(fctrace("first-contact-initiator-answer-from-another-identity",
                       "Sender side: a grant that names the introduction we sent to Bob, signed by a device of Carol's, is no "
                       "answer to it: it is dropped as one that names nothing, the request stays pending, and Bob's own "
                       "grant is then held (§19.4, spec-gap 239).", ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.")], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-c", CAR, I1, NOW + 3, scope=["dsip.invite"], valid_until=year)},
               [{"drop": "unknown-introduction"}], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-1", BPH, I1, NOW + 5, scope=["dsip.invite"], valid_until=year)},
               [UI("granted", by=BOB)], {}, contacts(grants_held=[G1])),
    ], policy={}))
    out.append(fctrace("first-contact-initiator-answer-from-another-device",
                       "Sender side: the introduction went to Bob's identity; a grant from any device that acts for Bob "
                       "answers it, here his laptop (§19.4, spec-gap 239).", ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.")], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-1", BLA, I1, NOW + 5, scope=["dsip.invite"], valid_until=year)},
               [UI("granted", by=BOB)], {}, contacts(grants_held=[G1])),
    ], policy={}))
    out.append(fctrace("first-contact-initiator-regranted",
                       "Sender side: a grant that follows the grant we hold replaces it (spec-gap 150); one naming a grant we do "
                       "not hold, or a grant held from another identity, is dropped as unknown-introduction; the next invite "
                       "references the grant held now.", ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.")], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-1", BPH, I1, NOW + 5, scope=["dsip.invite", "dsip.subscribe"], valid_until=year)},
               [UI("granted", by=BOB)], {}, contacts(grants_held=[G1])),
        fcstep({"recv": msg("grant", "grant-x", BPH, G9, NOW + 20, scope=["dsip.invite"], valid_until=year)},
               [{"drop": "unknown-introduction"}], {}, contacts(grants_held=[G1])),
        fcstep({"recv": msg("grant", "grant-y", CAR, G1, NOW + 20, scope=["dsip.invite"], valid_until=year)},
               [{"drop": "unknown-introduction"}], {}, contacts(grants_held=[G1])),
        fcstep({"recv": msg("grant", "grant-2", BPH, G1, NOW + 20, scope=["dsip.invite"], valid_until=year)},
               [UI("granted", by=BOB)], {}, contacts(grants_held=[G2])),
        fcstep({"local": "place_call", "session": sid, "to": BOB},
               [S(type="invite", to=BOB, session=sid, grant=G2), TS("T-Establish", 15)], {sid: sess("initiator", "INVITING")}),
    ], policy={}))
    out.append(fctrace("first-contact-initiator-regrant-of-expired",
                       "Sender side: a grant can only follow a live grant; one naming a held grant past its valid_until is "
                       "dropped as unknown-introduction (spec-gap 150, §12.9).", ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.")], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-1", BPH, I1, NOW + 5, scope=["dsip.invite"], valid_until=NOW + 100)},
               [UI("granted", by=BOB)], {}, contacts(grants_held=[G1])),
        fcstep({"advance": 100}, []),
        fcstep({"recv": msg("grant", "grant-2", BPH, G1, NOW + 100, scope=["dsip.invite"], valid_until=year)},
               [{"drop": "unknown-introduction"}], {}, contacts(grants_held=[G1])),
    ], policy={}))
    SID2 = uid("sess-2", NOW + 100)
    out.append(fctrace("first-contact-initiator-references-only-a-live-invite-grant",
                       "Sender side: an invite names only a live grant with dsip.invite held from the callee (spec-gap 151). "
                       "A calls grant past its valid_until is not named, and neither is a live grant for presence only.",
                       ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.")], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("grant", "grant-1", BPH, I1, NOW + 5, scope=["dsip.invite"], valid_until=NOW + 100)},
               [UI("granted", by=BOB)], {}, contacts(grants_held=[G1])),
        fcstep({"advance": 100}, []),
        fcstep({"local": "place_call", "session": sid, "to": BOB},
               [S(type="invite", to=BOB, session=sid), TS("T-Establish", 15)], {sid: sess("initiator", "INVITING")}),
        fcstep({"local": "introduce", "id": I2, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I2, purpose="Met at the meetup.")]),
        fcstep({"recv": msg("grant", "grant-p", BPH, I2, NOW + 100, scope=["dsip.subscribe"], valid_until=year)},
               [UI("granted", by=BOB)]),
        fcstep({"local": "place_call", "session": SID2, "to": BOB},
               [S(type="invite", to=BOB, session=SID2), TS("T-Establish", 15)], {SID2: sess("initiator", "INVITING")}),
    ], policy={}))
    mx = msg("reject", "rej-x", CAR, I1, NOW + 4, reason="user.declined")
    out.append(fctrace("first-contact-initiator-rejected-by-another-identity",
                       "§19.4, §12.2: a reject naming a pending introduction counts only from the identity the introduction was sent "
                       "to; another identity's is answered as an unknown session and the introduction stays pending.", ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup."},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.")], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": mx}, [S(type="error", to=CAR, session=I1, reason="session.unknown-session", in_reply_to=mx["id"])], {},
               contacts(pending_sent=[I1])),
        fcstep({"recv": msg("reject", "rej-1", BPH, I1, NOW + 5, reason="user.declined")},
               [UI("introduction_rejected", reason="user.declined")], {}, contacts()),
    ]))
    out.append(fctrace("first-contact-initiator-rejected", "Sender side: the introduction is declined.", ALICE_SELF, [
        fcstep({"local": "introduce", "id": I1, "to": BOB, "purpose": "Met at the meetup.", "contact_token": "tok-1"},
               [S(type="introduction", to=BOB, id=I1, purpose="Met at the meetup.", contact_token="tok-1")], {}, contacts(pending_sent=[I1])),
        fcstep({"recv": msg("reject", "rej-1", BPH, I1, NOW + 5, reason="user.declined")},
               [UI("introduction_rejected", reason="user.declined")], {}, contacts()),
        fcstep({"local": "place_call", "session": sid, "to": BOB},
               [S(type="invite", to=BOB, session=sid), TS("T-Establish", 15)], {sid: sess("initiator", "INVITING")}),
    ], policy={}))

    # ---------------------------------------------------------------- relay (§12.7 rules 3 and 6)
    def legs(**st):
        return st

    out.append(trace("relay-fork-answer-cancels-other-leg", "Relay forks to two legs; phone answers; initiator's cancel is delivered only to the laptop.",
                     ["§12.7"], None, [
                         rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
                               [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
                               **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
                         rstep({"recv": msg("progress", "p1", BPH, sid, NOW + 1, status="ringing")},
                               [{"forward": {"type": "progress", "status": "ringing", "from": BPH}}],
                               **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
                         rstep({"recv": msg("answer", "a1", BPH, sid, NOW + 5, answered_by="user")},
                               [{"forward": {"type": "answer", "from": BPH}}],
                               **{sid: {"legs": {BPH: "answered", BLA: "delivered"}, "outcome": "answered"}}),
                         rstep({"recv": msg("cancel", "c", APH, sid, NOW + 5, reason="session.answered-elsewhere")},
                               [{"deliver": {"leg": BLA, "type": "cancel", "reason": "session.answered-elsewhere"}}],
                               **{sid: {"legs": {BPH: "answered", BLA: "cancelled"}, "outcome": "answered"}}),
                         rstep({"recv": msg("progress", "p2", BLA, sid, NOW + 6, status="ringing")}, [{"drop": "leg-terminated"}],
                               **{sid: {"legs": {BPH: "answered", BLA: "cancelled"}, "outcome": "answered"}}),
                     ], component="relay"))
    out.append(trace("relay-attempt-outcome-most-informative", "Both legs reject; the relay forwards the most informative reason (user.declined over user.no-answer).",
                     ["§12.7"], None, [
                         rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
                               [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
                               **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
                         rstep({"recv": msg("reject", "r1", BPH, sid, NOW + 120, reason="user.no-answer")}, [],
                               **{sid: {"legs": {BPH: "rejected", BLA: "delivered"}, "outcome": None}}),
                         rstep({"recv": msg("reject", "r2", BLA, sid, NOW + 121, reason="user.declined")},
                               [{"forward": {"type": "reject", "reason": "user.declined", "from": BLA}}],
                               **{sid: {"legs": {BPH: "rejected", BLA: "rejected"}, "outcome": "rejected"}}),
                     ], component="relay"))
    out.append(trace("relay-attempt-outcome-busy-over-expired", "One leg busy, the other expires at the relay → endpoint.busy forwarded.", ["§12.7"], None, [
        rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
              [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
              **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("reject", "r1", BPH, sid, NOW + 1, reason="endpoint.busy")}, [],
              **{sid: {"legs": {BPH: "rejected", BLA: "delivered"}, "outcome": None}}),
        rstep({"relay": "leg_expired", "session": sid, "leg": BLA},
              [{"forward": {"type": "reject", "reason": "endpoint.busy", "from": BPH}}],
              **{sid: {"legs": {BPH: "rejected", BLA: "expired"}, "outcome": "rejected"}}),
    ], component="relay"))
    out.append(trace("relay-all-legs-expired", "Every leg expires and none said anything: there is no reject to forward, so the relay "
                     "speaks for itself — its own error transport.no-response to the initiator (spec-gap 76).", ["§12.7", "§15.2"], None, [
        rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
              [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
              **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        rstep({"relay": "leg_expired", "session": sid, "leg": BPH}, [],
              **{sid: {"legs": {BPH: "expired", BLA: "delivered"}, "outcome": None}}),
        rstep({"relay": "leg_expired", "session": sid, "leg": BLA},
              [{"send": {"type": "error", "to": APH, "session": sid, "reason": "transport.no-response", "in_reply_to": sid}}],
              **{sid: {"legs": {BPH: "expired", BLA: "expired"}, "outcome": "no-response"}}),
    ], component="relay"))
    out.append(trace("relay-user-cancel-all-legs", "Initiator abandons: cancel delivered per-leg to every live leg. The phone's answer that crossed "
                     "the cancel is still forwarded — only the initiator ends an answered leg (bye session.cancelled, §12.5 rule 3); the "
                     "leg stays recorded as cancelled (spec-gap 86).", ["§12.7", "§12.5"], None, [
        rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
              [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
              **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("reject", "r1", BLA, sid, NOW + 1, reason="endpoint.busy")}, [],
              **{sid: {"legs": {BPH: "delivered", BLA: "rejected"}, "outcome": None}}),
        rstep({"recv": msg("cancel", "c", APH, sid, NOW + 2, reason="user.cancelled")},
              [{"deliver": {"leg": BPH, "type": "cancel", "reason": "user.cancelled"}}],
              **{sid: {"legs": {BPH: "cancelled", BLA: "rejected"}, "outcome": "cancelled"}}),
        rstep({"recv": msg("answer", "a", BPH, sid, NOW + 2, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}],
              **{sid: {"legs": {BPH: "cancelled", BLA: "rejected"}, "outcome": "cancelled"}}),
    ], component="relay"))
    out.append(trace("relay-answer-from-an-expired-leg-is-forwarded",
                     "The relay expired the phone's leg; the phone (alerted before expiry) answers after it. The answer is forwarded — the "
                     "initiator ends it (bye session.failed, §12.4) — and nothing else changes: the leg stays expired, its later progress "
                     "is still dropped, and the attempt's outcome is still decided by the other leg (spec-gap 86).",
                     ["§12.7", "§12.4"], None, [
        rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
              [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
              **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        rstep({"relay": "leg_expired", "session": sid, "leg": BPH}, [],
              **{sid: {"legs": {BPH: "expired", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("answer", "a", BPH, sid, NOW + 31, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}],
              **{sid: {"legs": {BPH: "expired", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("progress", "p", BPH, sid, NOW + 31, status="ringing")}, [{"drop": "leg-terminated"}],
              **{sid: {"legs": {BPH: "expired", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("reject", "r", BLA, sid, NOW + 32, reason="user.declined")},
              [{"forward": {"type": "reject", "reason": "user.declined", "from": BLA}}],
              **{sid: {"legs": {BPH: "expired", BLA: "rejected"}, "outcome": "rejected"}}),
    ], component="relay"))
    out.append(trace("relay-answer-from-a-rejected-leg-is-forwarded",
                     "A leg that rejected and then answers is not the relay's to judge: the answer is forwarded, the leg stays rejected, "
                     "and a second reject from it is still dropped (spec-gap 86).",
                     ["§12.7"], None, [
        rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
              [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
              **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("reject", "r1", BPH, sid, NOW + 1, reason="endpoint.busy")}, [],
              **{sid: {"legs": {BPH: "rejected", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("answer", "a", BPH, sid, NOW + 2, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}],
              **{sid: {"legs": {BPH: "rejected", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("reject", "r2", BPH, sid, NOW + 3, reason="user.declined")}, [{"drop": "leg-terminated"}],
              **{sid: {"legs": {BPH: "rejected", BLA: "delivered"}, "outcome": None}}),
    ], component="relay"))
    out.append(trace("relay-late-answer-forwarded", "A second leg's answer after the first is forwarded; the initiator decides (bye already-answered).", ["§12.7"], None, [
        rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
              [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
              **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("answer", "a1", BPH, sid, NOW + 5, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}],
              **{sid: {"legs": {BPH: "answered", BLA: "delivered"}, "outcome": "answered"}}),
        rstep({"recv": msg("answer", "a2", BLA, sid, NOW + 5, answered_by="user")}, [{"forward": {"type": "answer", "from": BLA}}],
              **{sid: {"legs": {BPH: "answered", BLA: "answered"}, "outcome": "answered"}}),
        rstep({"recv": msg("cancel", "c", APH, sid, NOW + 5, reason="session.answered-elsewhere")}, [],
              **{sid: {"legs": {BPH: "answered", BLA: "answered"}, "outcome": "answered"}}),
    ], component="relay"))

    # ---------------------------------------------------------------- §13.3 store-and-forward (Phase 2)
    def sf(event, emit, inbox, **attempts):
        st = rstep(event, emit, **attempts)
        st["expect"]["inbox"] = inbox
        return st
    INV = lambda label, at=NOW, ttl=30, to=BOB: msg("invite", label, APH, None, at, to=to, expires_at=at + ttl)
    sid_q = uid("queued-inv")
    out.append(trace("relay-store-and-forward-known-offline",
                     "A known identity is offline: the invite is queued (no error); binding flushes it as a tracked leg; the call proceeds.",
                     ["§13.3", "§13.2", "§12.7"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("queued-inv")}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"advance": 5}, [], {BOB: 1}),
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [{"deliver": {"leg": BPH, "type": "invite", "id": sid_q}}], {},
           **{sid_q: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"recv": msg("answer", "a", BPH, sid_q, NOW + 8, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}], {},
           **{sid_q: {"legs": {BPH: "answered"}, "outcome": "answered"}}),
    ], component="relay"))
    sid_d = uid("after-end", NOW + 100)
    ended = lambda why: {"unbound": {"device": BPH, "identity": BOB, "why": why}}
    out.append(trace("relay-binding-ends-with-its-delegation",
                     "A binding lasts as long as the delegation the hello presented (`until`): one second before its end nothing "
                     "happens; at it the binding ends as an unbind does, an invite for the identity is queued, and a new hello "
                     "with a delegation that verifies binds again and is handed it (§7.4, §13.2, spec-gap 234).",
                     ["§7.4", "§13.2", "§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB, "until": NOW + 100}, [], {}),
        sf({"advance": 99}, [], {}),
        sf({"advance": 1}, [ended("delegation-expired")], {}),
        sf({"recv": INV("after-end", at=NOW + 100)}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"advance": 5}, [], {BOB: 1}),
        sf({"relay": "bind", "device": BPH, "identity": BOB, "until": NOW + 2592000},
           [{"deliver": {"leg": BPH, "type": "invite", "id": sid_d}}], {}, **{sid_d: {"legs": {BPH: "delivered"}, "outcome": None}}),
    ], component="relay"))
    out.append(trace("relay-binding-renewed-before-it-ends",
                     "A hello on the established connection replaces the binding and its end: past the first delegation's end "
                     "the device is still bound, and its laptop, bound without a delegation's end in this trace, never ends.",
                     ["§7.4", "§13.2"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB, "until": NOW + 100}, [], {}),
        sf({"relay": "bind", "device": BLA, "identity": BOB}, [], {}),
        sf({"advance": 50}, [], {}),
        sf({"relay": "bind", "device": BPH, "identity": BOB, "until": NOW + 1000}, [], {}),
        sf({"advance": 60}, [], {}),
        sf({"advance": 890}, [ended("delegation-expired")], {}),
        sf({"advance": 5000000}, [], {}),
    ], component="relay"))
    out.append(trace("relay-binding-ends-at-a-revocation",
                     "The relay is handed a revocation that covers a bound device: that binding ends at once, the other device "
                     "of the identity stays, and a revocation for a device not bound changes nothing.", ["§7.4", "§13.2"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB, "until": NOW + 1000}, [], {}),
        sf({"relay": "bind", "device": BLA, "identity": BOB, "until": NOW + 1000}, [], {}),
        sf({"relay": "revoked", "device": BPH}, [ended("delegation-revoked")], {}),
        sf({"relay": "revoked", "device": BPH}, [], {}),
        sf({"advance": 1000}, [{"unbound": {"device": BLA, "identity": BOB, "why": "delegation-expired"}}], {}),
    ], component="relay"))
    out.append(trace("relay-queued-invite-expires",
                     "A queued invite is held only until its expires_at; after that it is dequeued silently and a late binding gets nothing.",
                     ["§13.3", "§12.9"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("queued-inv")}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"advance": 30}, [{"dequeue": {"to": BOB, "type": "invite", "why": "expired"}}], {}),
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
    ], component="relay"))
    out.append(trace("relay-cancel-drops-queued-invite", "The initiator cancels while the invite is still queued: the queued invite is dropped.",
                     ["§13.3", "§12.11"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("queued-inv")}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"recv": msg("cancel", "c", APH, sid_q, NOW + 3, to=BOB, reason="user.cancelled")},
           [{"dequeue": {"to": BOB, "type": "invite", "why": "cancelled"}}], {}),
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
    ], component="relay"))
    out.append(trace("relay-leg-added-mid-attempt",
                     "A second device binds while the attempt is live: it becomes a leg (§12.7 rule 3 'legs added mid-attempt'); per-leg cancel reaches it.",
                     ["§12.7", "§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"relay": "bind", "device": BLA, "identity": BOB}, [{"deliver": {"leg": BLA, "type": "invite", "id": sid}}], {},
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"recv": msg("answer", "a1", BPH, sid, NOW + 5, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}], {},
           **{sid: {"legs": {BPH: "answered", BLA: "delivered"}, "outcome": "answered"}}),
        sf({"recv": msg("cancel", "c", APH, sid, NOW + 5, reason="session.answered-elsewhere")},
           [{"deliver": {"leg": BLA, "type": "cancel", "reason": "session.answered-elsewhere"}}], {},
           **{sid: {"legs": {BPH: "answered", BLA: "cancelled"}, "outcome": "answered"}}),
        sf({"relay": "bind", "device": "did:dsip:bobtabletxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxaaaaaaaaaaaaa", "identity": BOB}, [], {},
           **{sid: {"legs": {BPH: "answered", BLA: "cancelled"}, "outcome": "answered"}}),
    ], component="relay"))
    out.append(trace("relay-bye-queued-for-reconnecting-device",
                     "A bye addressed to a device that dropped its connection is held within the boundary and delivered on its fresh hello.",
                     ["§13.2", "§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": msg("bye", "b", APH, sid, NOW, to=BPH, reason="user.hangup", expires_at=NOW + 30)},
           [{"queue": {"to": BPH, "type": "bye"}}], {BPH: 1}),
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [{"deliver": {"leg": BPH, "type": "bye", "id": uid("b")}}], {}),
    ], component="relay"))
    out.append(trace("relay-retention-cap", "The relay's offline_retention_s caps how long an envelope is held even if expires_at is later.",
                     ["§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": {"type": "introduction", "id": uid("intro-long"), "from": F.did("carol-phone"), "to": BOB, "purpose": "hi", "expires_at": NOW + 604800}},
           [{"queue": {"to": BOB, "type": "introduction"}}], {BOB: 1}),
        sf({"advance": 3600}, [{"dequeue": {"to": BOB, "type": "introduction", "why": "expired"}}], {}),
    ], component="relay"))
    out[-1]["context"]["offline_retention_s"] = 3600

    # §12.9, §13.3 (spec-gap 235): what a relay holds outlasts a restart
    CARD, CARI = F.did("carol-phone"), F.did("carol")
    refused = lambda reason, label, at=NOW: {"send": {"type": "error", "to": APH, "reason": reason, "in_reply_to": uid(label, at)}}
    out.append(trace("relay-restart-keeps-what-it-holds",
                     "The relay restarts while it holds an invite for an identity and a bye for its device: both are still held, "
                     "and the next hello is handed them in the order they arrived, the invite as a tracked leg.",
                     ["§13.3", "§12.9"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": msg("bye", "b", APH, sid, NOW, to=BPH, reason="user.hangup", expires_at=NOW + 30)},
           [{"queue": {"to": BPH, "type": "bye"}}], {BPH: 1}),
        sf({"recv": INV("queued-inv")}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1, BPH: 1}),
        sf({"restart": True}, [], {BOB: 1, BPH: 1}),
        sf({"advance": 5}, [], {BOB: 1, BPH: 1}),
        sf({"relay": "bind", "device": BPH, "identity": BOB},
           [{"deliver": {"leg": BPH, "type": "bye", "id": uid("b")}}, {"deliver": {"leg": BPH, "type": "invite", "id": sid_q}}], {},
           **{sid_q: {"legs": {BPH: "delivered"}, "outcome": None}}),
    ], component="relay"))
    out.append(trace("relay-restart-ends-bindings-and-attempts",
                     "A restart ends every binding and every attempt, with nothing emitted. The recipients stay known: an invite "
                     "is held for the identity, not refused, and the answer of the leg from before is routed by `to`.",
                     ["§13.3", "§12.9", "§12.7"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": APH, "identity": ALICE}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"restart": True}, [], {}, **{sid: None}),
        sf({"recv": INV("queued-inv")}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}, **{sid: None}),
        sf({"relay": "bind", "device": APH, "identity": ALICE}, [], {BOB: 1}),
        sf({"recv": msg("answer", "a", BPH, sid, NOW, to=APH, answered_by="user")},
           [{"deliver": {"leg": APH, "type": "answer", "id": uid("a")}}], {BOB: 1}, **{sid: None}),
    ], component="relay"))
    out.append(trace("relay-restart-holds-no-longer",
                     "A restart gives no held envelope more time: an invite with 30 s to live, held 10 s before the restart, is "
                     "dropped 20 s after it.", ["§13.3", "§12.9"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("queued-inv")}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"advance": 10}, [], {BOB: 1}),
        sf({"restart": True}, [], {BOB: 1}),
        sf({"advance": 19}, [], {BOB: 1}),
        sf({"advance": 1}, [{"dequeue": {"to": BOB, "type": "invite", "why": "expired"}}], {}),
    ], component="relay"))
    out.append(trace("relay-restart-retention-window",
                     "How long a recipient stays known runs from the end of its last binding: for Bob, unbound 1000 s before the "
                     "restart, from then, the restart changing nothing; for Carol, bound when the relay stopped, from the restart. "
                     "3601 s after Bob's binding ended he is never-seen here, and Carol is still known.",
                     ["§13.3", "§12.9"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": CARD, "identity": CARI}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"advance": 1000}, [], {}),
        sf({"restart": True}, [], {}),
        sf({"advance": 2601}, [], {}),
        sf({"recv": INV("to-bob", NOW + 3601)}, [refused("transport.unknown-recipient", "to-bob", NOW + 3601)], {}),
        sf({"recv": INV("to-carol", NOW + 3601, to=CARI)}, [{"queue": {"to": CARI, "type": "invite"}}], {CARI: 1}),
    ], component="relay"))
    out[-1]["context"]["offline_retention_s"] = 3600
    out.append(trace("relay-that-holds-nothing-says-so",
                     "A relay with nowhere durable to keep envelopes advertises `offline_retention_s: 0`: what comes for a known "
                     "recipient that is offline is refused at once, by identity and by device, and an introduction is dropped "
                     "with nothing said. A second later the recipient is not known here at all.", ["§13.3", "§19.4"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("queued-inv")}, [refused("transport.routing-refused", "queued-inv")], {}),
        sf({"recv": msg("bye", "b", APH, sid, NOW, to=BPH, reason="user.hangup", expires_at=NOW + 30)},
           [refused("transport.routing-refused", "b")], {}),
        sf({"recv": {"type": "introduction", "id": uid("intro-0"), "from": CARD, "to": BOB, "purpose": "hi", "expires_at": NOW + 604800}},
           [], {}),
        sf({"advance": 1}, [], {}),
        sf({"recv": INV("late", NOW + 1)}, [refused("transport.unknown-recipient", "late", NOW + 1)], {}),
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
    ], component="relay"))
    out[-1]["context"]["offline_retention_s"] = 0

    # §13.2 (spec-gap 250): one binding per device; a newer connection's replaces it, for another identity too
    out.append(trace("relay-newer-binding-replaces-another-identitys",
                     "A device bound for Bob says hello again for Carol: Bob's binding ends then, with nothing emitted. An invite "
                     "for Bob is held as for any known identity that is offline; one for Carol, and a bye for the device "
                     "itself, are delivered. The replaced connection closing later changes nothing, and Bob is forgotten "
                     "once more than offline_retention_s (3600) have passed since the replacement.",
                     ["§13.2", "§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"advance": 100}, [], {}),
        sf({"relay": "bind", "device": BPH, "identity": CARI, "until": NOW + 5000}, [], {}),
        sf({"recv": INV("to-bob", NOW + 100)}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"recv": INV("to-carol", NOW + 100, to=CARI)}, [{"deliver": {"leg": BPH, "type": "invite"}}], {BOB: 1}),
        sf({"recv": msg("bye", "b", APH, sid, NOW + 100, to=BPH, reason="user.hangup", expires_at=NOW + 130)},
           [{"deliver": {"leg": BPH, "type": "bye", "id": uid("b", NOW + 100)}}], {BOB: 1}),
        sf({"advance": 30}, [{"dequeue": {"to": BOB, "type": "invite", "why": "expired"}},
                             {"send": {"type": "error", "to": APH, "session": uid("to-carol", NOW + 100),
                                       "reason": "transport.no-response", "in_reply_to": uid("to-carol", NOW + 100)}}], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"advance": 3571}, [], {}),
        sf({"recv": INV("bob-late", NOW + 3701)}, [refused("transport.unknown-recipient", "bob-late", NOW + 3701)], {}),
        sf({"advance": 1299}, [{"unbound": {"device": BPH, "identity": CARI, "why": "delegation-expired"}}], {}),
    ], component="relay"))
    out[-1]["context"]["offline_retention_s"] = 3600

    out.append(trace("relay-leg-that-rebinds-stays-a-leg",
                     "A ringing device binds for another identity while Bob's attempt is live: it stays a leg of the attempt "
                     "it was forked to, and its answer is forwarded (§13.2, §12.7, spec-gap 250).", ["§13.2", "§12.7"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"relay": "bind", "device": BPH, "identity": CARI}, [], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"recv": msg("answer", "a", BPH, sid, NOW, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}], {},
           **{sid: {"legs": {BPH: "answered"}, "outcome": "answered"}}),
    ], component="relay"))

    # §13.3 (v0.16, spec-gap 131): what a relay forgets. (a) An attempt is held until more than 1800 s (the T-Queue cap, §12.9)
    # pass with no message for it; after that its session is routed by `to`, as after a restart (§13.3, spec-gap 82).
    # (b) An identity or device is known while bound and for offline_retention_s after its last binding ended; past that,
    # with nothing held for it, it is never-seen again (§13.3 "within the relay's retention window").
    tab = "did:dsip:bobtabletxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxaaaaaaaaaaaaa"
    out.append(trace("relay-attempt-forgotten-after-the-queue-cap",
                     "The attempt is held until more than 1800 s (the T-Queue cap) pass with no message for it (spec-gap 131): a "
                     "queued progress restarts the count; once forgotten, a late answer is routed by `to`, not forwarded, and a "
                     "device that binds becomes no leg.",
                     ["§12.7", "§12.9", "§12.10", "§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": BLA, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": APH, "identity": ALICE}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": d, "type": "invite"}} for d in sorted([BPH, BLA])], {},  # device order (spec-gap 89)
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        # both legs ring at once, so neither is a silent leg when the invite expires (spec-gap 132)
        sf({"recv": msg("progress", "r1", BPH, sid, NOW, status="ringing")}, [{"forward": {"type": "progress", "status": "ringing", "from": BPH}}], {}),
        sf({"recv": msg("progress", "r2", BLA, sid, NOW, status="ringing")}, [{"forward": {"type": "progress", "status": "ringing", "from": BLA}}], {}),
        sf({"advance": 1000}, [], {}, **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"recv": msg("progress", "pq", BPH, sid, NOW + 1000, status="queued", queue_timeout=1800)},
           [{"forward": {"type": "progress", "status": "queued", "from": BPH}}], {},
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        # 2800 s after the invite, but exactly 1800 s after the queued progress: still held, and the answer is forwarded
        sf({"advance": 1800}, [], {}, **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"recv": msg("answer", "a1", BPH, sid, NOW + 2800, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}], {},
           **{sid: {"legs": {BPH: "answered", BLA: "delivered"}, "outcome": "answered"}}),
        sf({"advance": 1800}, [], {}, **{sid: {"legs": {BPH: "answered", BLA: "delivered"}, "outcome": "answered"}}),
        sf({"advance": 1}, [], {}, **{sid: None}),
        sf({"recv": msg("answer", "a2", BLA, sid, NOW + 4601, to=APH, answered_by="user")},
           [{"deliver": {"leg": APH, "type": "answer", "id": uid("a2", NOW + 4601)}}], {}, **{sid: None}),
        sf({"relay": "bind", "device": tab, "identity": BOB}, [], {}, **{sid: None}),
    ], component="relay"))
    out.append(trace("relay-known-identity-forgotten-after-retention",
                     "An identity is known while bound and for offline_retention_s after its last binding ended, and while anything "
                     "is held for it (spec-gap 131); past that it is never-seen again: transport.unknown-recipient, by identity and by device.",
                     ["§13.3", "§13.2"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"advance": 7200}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"advance": 3600}, [], {}),
        sf({"recv": INV("late-inv", NOW + 10800)}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"advance": 30}, [{"dequeue": {"to": BOB, "type": "invite", "why": "expired"}}], {}),
        sf({"recv": INV("later-inv", NOW + 10830)},
           [{"send": {"type": "error", "to": APH, "reason": "transport.unknown-recipient", "in_reply_to": uid("later-inv", NOW + 10830)}}], {}),
        sf({"recv": msg("bye", "b-dev", APH, sid, NOW + 10830, to=BPH, reason="user.hangup")},
           [{"send": {"type": "error", "to": APH, "reason": "transport.unknown-recipient", "in_reply_to": uid("b-dev", NOW + 10830)}}], {}),
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("again-inv", NOW + 10830)}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
    ], component="relay"))
    out[-1]["context"]["offline_retention_s"] = 3600
    # §12.7 rule 3 (v0.16, spec-gap 132): a leg that has sent nothing once the invite has expired is expired.
    NORESP = {"send": {"type": "error", "to": APH, "session": sid, "reason": "transport.no-response", "in_reply_to": sid}}
    out.append(trace("relay-silent-legs-expire-with-the-invite",
                     "Legs that have sent nothing are expired once the invite has expired (from expires_at; spec-gaps 132, 141): "
                     "still outstanding a second before expires_at, expired at it, and with none rejected the relay says "
                     "transport.no-response to the initiator in its own voice (§12.7 rule 6).", ["§12.7", "§12.9", "§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": BLA, "identity": BOB}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": d, "type": "invite"}} for d in sorted([BPH, BLA])], {},
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"advance": 29}, [], {}, **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"advance": 1}, [NORESP], {}, **{sid: {"legs": {BPH: "expired", BLA: "expired"}, "outcome": "no-response"}}),
        sf({"advance": 60}, [], {}, **{sid: {"legs": {BPH: "expired", BLA: "expired"}, "outcome": "no-response"}}),
    ], component="relay"))
    out.append(trace("relay-ringing-leg-outlives-the-invite",
                     "A leg that has rung is not expired with the invite: it ends itself at T-Ring-Local with reject "
                     "user.no-answer, which the relay forwards as the outcome; the silent leg beside it expires (spec-gap 132).",
                     ["§12.7", "§12.9"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": BLA, "identity": BOB}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": d, "type": "invite"}} for d in sorted([BPH, BLA])], {},
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"recv": msg("progress", "ring", BPH, sid, NOW + 1, status="ringing")},
           [{"forward": {"type": "progress", "status": "ringing", "from": BPH}}], {},
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"advance": 31}, [], {}, **{sid: {"legs": {BPH: "delivered", BLA: "expired"}, "outcome": None}}),
        sf({"advance": 89}, [], {}, **{sid: {"legs": {BPH: "delivered", BLA: "expired"}, "outcome": None}}),
        sf({"recv": msg("reject", "nr", BPH, sid, NOW + 120, reason="user.no-answer")},
           [{"forward": {"type": "reject", "reason": "user.no-answer", "from": BPH}}], {},
           **{sid: {"legs": {BPH: "rejected", BLA: "expired"}, "outcome": "rejected"}}),
    ], component="relay"))
    out.append(trace("relay-silent-leg-expires-after-an-answer",
                     "After an answer, a leg still silent when the invite expires is expired with nothing said: the outcome "
                     "stays answered, and the initiator's answered-elsewhere cancel finds no leg left to reach (spec-gap 132).",
                     ["§12.7"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": BLA, "identity": BOB}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": d, "type": "invite"}} for d in sorted([BPH, BLA])], {},
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"recv": msg("answer", "a1", BPH, sid, NOW + 2, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}], {},
           **{sid: {"legs": {BPH: "answered", BLA: "delivered"}, "outcome": "answered"}}),
        sf({"advance": 31}, [], {}, **{sid: {"legs": {BPH: "answered", BLA: "expired"}, "outcome": "answered"}}),
        sf({"recv": msg("cancel", "c", APH, sid, NOW + 31, reason="session.answered-elsewhere")}, [], {},
           **{sid: {"legs": {BPH: "answered", BLA: "expired"}, "outcome": "answered"}}),
    ], component="relay"))
    out.append(trace("relay-known-identity-default-retention",
                     "With no offline_retention_s in the context the relay uses the §13.3 RECOMMENDED 86,400 s: still known at "
                     "exactly 86,400 s after its binding ended, never-seen one second later (spec-gap 131).",
                     ["§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"advance": 86400}, [], {}),
        sf({"recv": INV("day-inv", NOW + 86400)}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"advance": 30}, [{"dequeue": {"to": BOB, "type": "invite", "why": "expired"}}], {}),
        sf({"recv": INV("day-later-inv", NOW + 86430)},
           [{"send": {"type": "error", "to": APH, "reason": "transport.unknown-recipient", "in_reply_to": uid("day-later-inv", NOW + 86430)}}], {}),
    ], component="relay"))

    upd_id = uid("sf-upd", NOW + 10)
    out.append(trace("relay-post-answer-traffic-routed-by-to",
                     "After the answer, update/info/bye and update replies are not attempt-scoped: the relay routes them by `to` "
                     "(device-addressed), queueing for a device that has dropped its connection.", ["§13.2", "§12.8", "§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": APH, "identity": ALICE}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"recv": msg("answer", "a1", BPH, sid, NOW + 5, answered_by="user")}, [{"forward": {"type": "answer", "from": BPH}}], {},
           **{sid: {"legs": {BPH: "answered"}, "outcome": "answered"}}),
        sf({"recv": msg("update", "sf-upd", BPH, sid, NOW + 10, to=APH)}, [{"deliver": {"leg": APH, "type": "update", "id": upd_id}}], {}),
        sf({"recv": msg("answer", "ua", APH, sid, NOW + 11, to=BPH, answered_by="user", in_reply_to=upd_id)},
           [{"deliver": {"leg": BPH, "type": "answer", "id": uid("ua", NOW + 11)}}], {}),
        sf({"recv": msg("info", "i", APH, sid, NOW + 12, to=BPH, about="transport:webrtc")},
           [{"deliver": {"leg": BPH, "type": "info", "id": uid("i", NOW + 12)}}], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": msg("bye", "b", APH, sid, NOW + 20, to=BPH, reason="user.hangup", expires_at=NOW + 50)},
           [{"queue": {"to": BPH, "type": "bye"}}], {BPH: 1}),
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [{"deliver": {"leg": BPH, "type": "bye", "id": uid("b", NOW + 20)}}], {}),
    ], component="relay"))

    # --- spec-gap 82: session traffic for a session this relay holds no attempt for (a relay that restarted mid-call)
    lost = uid("sess-before-restart", NOW - 600)
    gone = "did:dsip:nobodyhereatallxxxxxxxxxxxxxxxxxxxxxxxxxxaaaaaaaaaaa"
    refs82 = ["§13.2", "§13.3", "§12.7"]
    out.append(trace("relay-unknown-session-routed-by-to",
                     "A relay that holds no attempt for a session (it restarted mid-call) still routes that session's traffic like "
                     "any envelope: to the bound device it is addressed to — a leg's late answer goes to the initiator it names.",
                     refs82, None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": APH, "identity": ALICE}, [], {}),
        sf({"recv": msg("bye", "b82", APH, lost, NOW, to=BPH, reason="user.hangup")},
           [{"deliver": {"leg": BPH, "type": "bye", "id": uid("b82", NOW)}}], {}),
        sf({"recv": msg("info", "i82", BPH, lost, NOW, to=APH, about="transport:webrtc")},
           [{"deliver": {"leg": APH, "type": "info", "id": uid("i82", NOW)}}], {}),
        sf({"recv": msg("answer", "a82", BPH, lost, NOW, to=APH, answered_by="user")},
           [{"deliver": {"leg": APH, "type": "answer", "id": uid("a82", NOW)}}], {}),
    ], component="relay"))
    out.append(trace("relay-unknown-session-identity-addressed-reaches-every-bound-device",
                     "With no attempt there are no legs to choose among: identity-addressed traffic goes to every device bound for "
                     "it, in device order (the suite's order wherever a relay or mailbox fans out).",
                     refs82, None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": BLA, "identity": BOB}, [], {}),
        sf({"recv": msg("cancel", "c82", APH, lost, NOW, to=BOB, reason="user.cancelled")},
           [{"deliver": {"leg": leg, "type": "cancel", "id": uid("c82", NOW)}} for leg in sorted([BLA, BPH])], {}),
    ], component="relay"))
    out.append(trace("relay-unknown-session-held-for-known-offline",
                     "…held for a recipient that is known and offline (§13.3), and flushed when it binds again.", refs82, None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": msg("bye", "b82", APH, lost, NOW, to=BPH, reason="user.hangup", expires_at=NOW + 30)},
           [{"queue": {"to": BPH, "type": "bye"}}], {BPH: 1}),
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [{"deliver": {"leg": BPH, "type": "bye", "id": uid("b82", NOW)}}], {}),
    ], component="relay"))
    fork2 = rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
                  [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
                  **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}})
    out.append(trace("relay-device-addressed-cancel-reaches-one-leg",
                     "A cancel addressed to a device is a targeted cancel of that leg (§12.11); the other legs go on ringing and "
                     "the attempt is still open. Found by fuzz.py: two implementations cancelled every leg.", ["§12.11", "§12.7"], None, [
        fork2,
        rstep({"recv": msg("cancel", "c-one", APH, sid, NOW + 3, to=BPH, reason="user.cancelled")},
              [{"deliver": {"leg": BPH, "type": "cancel", "reason": "user.cancelled"}}],
              **{sid: {"legs": {BPH: "cancelled", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("cancel", "c-all", APH, sid, NOW + 4, to=BOB, reason="user.cancelled")},
              [{"deliver": {"leg": BLA, "type": "cancel", "reason": "user.cancelled"}}],
              **{sid: {"legs": {BPH: "cancelled", BLA: "cancelled"}, "outcome": "cancelled"}}),
    ], component="relay"))
    # spec-gap 187: a cancel the attempt does not act on (addressed to a device that is no leg of it) is routed by `to` and
    # does not restart the count after which the attempt is forgotten (§13.3). Found by fuzz.py, seed 1164.
    held = {sid: {"legs": {BPH: "delivered"}, "outcome": None}}
    out.append(trace("relay-cancel-to-no-leg-does-not-keep-the-attempt",
                     "A cancel from the initiator addressed to a device that is no leg of the attempt is routed by `to` and is "
                     "not attempt-scoped: it does not restart the 1800 s after which the attempt is forgotten (spec-gap 187). "
                     "Found by fuzz.py: two implementations held the attempt 1800 s from the cancel.",
                     ["§13.3", "§12.11", "§12.7"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "bind", "device": APH, "identity": ALICE}, [], {}),
        sf({"recv": INV("sess")}, [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **held),
        sf({"recv": msg("progress", "r1", BPH, sid, NOW, status="ringing")}, [{"forward": {"type": "progress", "status": "ringing", "from": BPH}}], {},
           **held),
        sf({"advance": 1000}, [], {}, **held),
        # to a device this relay has never seen: no leg, so not the attempt's; the sender is told there is no route (spec-gap 82)
        sf({"recv": msg("cancel", "c-stray", APH, sid, NOW + 1000, to=BLA, reason="user.cancelled")},
           [{"send": {"type": "error", "to": APH, "reason": "transport.unknown-recipient", "in_reply_to": uid("c-stray", NOW + 1000)}}], {}, **held),
        # exactly 1800 s after the progress, the last message of the attempt: still held
        sf({"advance": 800}, [], {}, **held),
        # one second more and it is forgotten, 801 s after the cancel
        sf({"advance": 1}, [], {}, **{sid: None}),
    ], component="relay"))
    intro = lambda label, to: msg("introduction", label, F.did("carol-phone"), None, NOW, to=to, purpose="hi", expires_at=NOW + 600)
    out.append(trace("relay-device-addressed-cancel-leaves-the-identitys-queued-invite",
                     "A held invite is withdrawn by a cancel addressed as it was. A cancel to one device (§12.11: one leg) does not "
                     "withdraw what is held for the identity — it is routed by `to`, here to a device this relay has never seen.",
                     ["§12.11", "§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("sess")}, [{"queue": {"to": BOB, "type": "invite"}}], {BOB: 1}),
        sf({"recv": msg("cancel", "c-dev", APH, sid, NOW + 1, to=BLA, reason="user.cancelled")},
           [{"send": {"type": "error", "to": APH, "reason": "transport.unknown-recipient", "in_reply_to": uid("c-dev", NOW + 1)}}], {BOB: 1}),
        sf({"recv": msg("cancel", "c-id", APH, sid, NOW + 2, to=BOB, reason="user.cancelled")},
           [{"dequeue": {"to": BOB, "type": "invite", "why": "cancelled"}}], {}),
    ], component="relay"))
    out.append(trace("relay-leg-added-at-the-invites-last-second",
                     "A device that binds while an attempt is live becomes a leg if the invite is unexpired — as the envelope "
                     "pipeline means it: expired from expires_at (spec-gap 141), so a second before expires_at it still is one; "
                     "at expires_at it is not.",
                     ["§12.7", "§12.9"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("sess", ttl=5)}, [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        # the legs ring, as a leg that processes the invite does at once: only a silent leg expires (spec-gap 132)
        sf({"recv": msg("progress", "lp1", BPH, sid, NOW, status="ringing")}, [{"forward": {"type": "progress", "status": "ringing", "from": BPH}}], {}),
        sf({"advance": 4}, [], {}),
        sf({"relay": "bind", "device": BLA, "identity": BOB}, [{"deliver": {"leg": BLA, "type": "invite", "id": sid}}], {},
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        sf({"recv": msg("progress", "lp2", BLA, sid, NOW + 4, status="ringing")}, [{"forward": {"type": "progress", "status": "ringing", "from": BLA}}], {}),
        sf({"advance": 1}, [], {}),
        sf({"relay": "bind", "device": "did:dsip:bobtabletxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxaaaaaaaaaaaaa", "identity": BOB}, [], {},
           **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
    ], component="relay"))
    out.append(trace("relay-cancel-reaches-live-legs-in-device-order",
                     "A cancel to the identity goes to every live leg in device (DID) order, whatever order the legs were delivered in — "
                     "the suite's order wherever a relay fans out (spec-gap 89).", ["§12.7", "§12.11"], None, [
        rstep({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH, BLA]},
              [{"deliver": {"leg": BPH, "type": "invite"}}, {"deliver": {"leg": BLA, "type": "invite"}}],
              **{sid: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
        rstep({"recv": msg("cancel", "c", APH, sid, NOW + 2, reason="user.cancelled")},
              [{"deliver": {"leg": leg, "type": "cancel", "reason": "user.cancelled"}} for leg in sorted([BLA, BPH])],
              **{sid: {"legs": {BPH: "cancelled", BLA: "cancelled"}, "outcome": "cancelled"}}),
    ], component="relay"))
    # spec-gap 98 (fuzz seed 274): one device's store-and-forward flush is in arrival order, whether each envelope
    # was addressed to the device or to its identity — not the identity's queue first.
    s_a, s_b, s_c = uid("flush-a"), uid("flush-b"), uid("flush-c")
    c_dev1 = msg("cancel", "flush-dev-1", APH, s_a, NOW + 2, to=BPH, reason="user.cancelled")
    c_ident = msg("cancel", "flush-ident", APH, s_b, NOW + 3, to=BOB, reason="user.cancelled")
    c_dev2 = msg("cancel", "flush-dev-2", APH, s_c, NOW + 4, to=BPH, reason="user.cancelled")
    out.append(trace("relay-bind-flushes-device-and-identity-queues-in-arrival-order",
                     "Bob's phone is offline. A cancel for the phone, one for Bob's identity, then another for the phone are queued; "
                     "when the phone binds they are delivered in the order they arrived, device- and identity-addressed alike "
                     "(spec-gap 98).", ["§13.3"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"relay": "unbind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": c_dev1}, [{"queue": {"to": BPH, "type": "cancel"}}], {BPH: 1}),
        sf({"recv": c_ident}, [{"queue": {"to": BOB, "type": "cancel"}}], {BPH: 1, BOB: 1}),
        sf({"recv": c_dev2}, [{"queue": {"to": BPH, "type": "cancel"}}], {BPH: 2, BOB: 1}),
        sf({"relay": "bind", "device": BPH, "identity": BOB},
           [{"deliver": {"leg": BPH, "type": "cancel", "id": c_dev1["id"]}},
            {"deliver": {"leg": BPH, "type": "cancel", "id": c_ident["id"]}},
            {"deliver": {"leg": BPH, "type": "cancel", "id": c_dev2["id"]}}], {}),
    ], component="relay"))
    later, earlier = uid("later-invite", NOW + 1), uid("earlier-invite", NOW)
    out.append(trace("relay-late-binder-gets-live-invites-in-id-order",
                     "A device that binds while two attempts to its identity are live becomes a leg of both and receives their invites "
                     "in id order, whatever order they arrived in (spec-gap 89).", ["§12.7"], None, [
        sf({"relay": "bind", "device": BPH, "identity": BOB}, [], {}),
        sf({"recv": INV("later-invite", at=NOW + 1)}, [{"deliver": {"leg": BPH, "type": "invite"}}], {},
           **{later: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"recv": INV("earlier-invite", at=NOW)}, [{"deliver": {"leg": BPH, "type": "invite"}}], {},
           **{later: {"legs": {BPH: "delivered"}, "outcome": None}, earlier: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"relay": "bind", "device": BLA, "identity": BOB},
           [{"deliver": {"leg": BLA, "type": "invite", "id": earlier}}, {"deliver": {"leg": BLA, "type": "invite", "id": later}}], {},
           **{later: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None},
              earlier: {"legs": {BPH: "delivered", BLA: "delivered"}, "outcome": None}}),
    ], component="relay"))
    out.append(trace("relay-expiry-reports-in-recipient-order",
                     "Held envelopes that expire together are dropped in recipient order, whatever order they were queued in.",
                     ["§13.3"], None, [
        sf({"recv": intro("i-z", "did:web:zed.example")}, [{"queue": {"to": "did:web:zed.example", "type": "introduction"}}],
           {"did:web:zed.example": 1}),
        sf({"recv": intro("i-a", "did:web:abe.example")}, [{"queue": {"to": "did:web:abe.example", "type": "introduction"}}],
           {"did:web:abe.example": 1, "did:web:zed.example": 1}),
        sf({"advance": 601}, [{"dequeue": {"to": "did:web:abe.example", "type": "introduction", "why": "expired"}},
                              {"dequeue": {"to": "did:web:zed.example", "type": "introduction", "why": "expired"}}], {}),
    ], component="relay"))
    out.append(trace("relay-cancel-addressed-to-a-device-that-is-not-a-leg",
                     "A cancel addressed to a device the relay never forked this attempt to cancels no leg of it: it is routed by "
                     "`to` like any envelope, and with no route the initiator is told so (§13.2).", ["§12.11", "§13.2"], None, [
        sf({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH]},
           [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"recv": msg("cancel", "c-stray", APH, sid, NOW + 3, to=BLA, reason="user.cancelled")},
           [{"send": {"type": "error", "to": APH, "reason": "transport.unknown-recipient", "in_reply_to": uid("c-stray", NOW + 3)}}], {},
           **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
    ], component="relay"))
    out.append(trace("relay-traffic-from-a-device-that-is-not-a-leg-is-routed",
                     "A device the relay did not fork to answers for a session the relay knows: not a leg, so not the attempt's "
                     "business — routed by `to` like any envelope, never dropped silently (spec-gap 82). The initiator decides what "
                     "an answer from that device is worth (§12.7 rule 2).", refs82, None, [
        sf({"relay": "bind", "device": APH, "identity": ALICE}, [], {}),
        sf({"relay": "invite", "session": sid, "from": APH, "to": BOB, "legs": [BPH]},
           [{"deliver": {"leg": BPH, "type": "invite"}}], {}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        sf({"recv": msg("answer", "a-other", BLA, sid, NOW + 5, to=APH, answered_by="user")},
           [{"deliver": {"leg": APH, "type": "answer", "id": uid("a-other", NOW + 5)}}], {},
           **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
    ], component="relay"))
    out.append(trace("relay-unknown-session-no-route-is-said-so",
                     "…and refused out loud when there is no route: a relay never drops an envelope silently on a live connection "
                     "(§13.2). Before spec-gap 82 this was a silent drop.", refs82, None, [
        sf({"recv": msg("bye", "b82", APH, lost, NOW, to=gone, reason="user.hangup")},
           [{"send": {"type": "error", "to": APH, "reason": "transport.unknown-recipient", "in_reply_to": uid("b82", NOW)}}], {}),
    ], component="relay"))

    # ---------------------------------------------------------------- §22 / §9.3 broadcast (Phase 3)
    STREAM = BOB + ":radio:main"
    AUTH = "did:dsip:authorityrelayxxxxxxxxxxxxxxxxxxxxxxxxxxaaaaaaaaaaaa"
    VARS = [{"id": "main-opus", "media": ["audio"], "codec": "codec:audio/opus", "transport": "transport:webrtc", "uri": "wss://live.example/main"},
            {"id": "main-aac-hls", "media": ["audio"], "codec": "codec:audio/aac", "transport": "transport:hls", "uri": "https://live.example/main.m3u8"}]
    PUB1, PUB2 = uid("pub-1", NOW), uid("pub-2", NOW + 100)
    SUB1, SUB2, SUB3 = uid("sub-1", NOW + 1), uid("sub-2", NOW + 2), uid("sub-3", NOW + 3)

    def bstep(event, emit, **snaps):
        return {"event": event, "expect": {"emit": emit, **snaps}}

    def btrace(vid, desc, refs, steps, component="authority"):
        v = trace(vid, desc, refs, None, steps, component=component)
        v["context"]["identities"] = IDENTITIES
        return v

    def publish(label, at=NOW, state="live", ttl=300, publisher=BOB, frm=BPH, stream=STREAM, policy=None):
        m = {"type": "publish", "id": uid(label, at), "from": frm, "publisher": publisher, "stream_id": stream, "state": state,
             "variants": VARS, "expires_at": at + ttl}
        if policy is not None:
            m["policy"] = policy
        return m

    def subscribe(label, frm, target, events, expires_in, at=NOW, capability=None):
        m = {"type": "subscribe", "id": uid(label, at), "from": frm, "to": AUTH, "target": target, "events": events, "expires_in": expires_in}
        if capability:
            m["capability"] = capability
        return m

    def notify(to, sub, seq, state, body, reason=None):
        d = {"type": "notify", "to": to, "subscription": sub, "seq": seq, "state": state}
        if reason:
            d["reason"] = reason
        d["body"] = body
        return {"send": d}

    live = {"event": "publication", "state": "live", "publication": PUB1}
    subsnap = lambda sid, who, target, events, seq, exp: {sid: {"subscriber": who, "target": target, "events": events, "seq": seq, "expires_at": exp}}
    pubsnap = lambda state, pid=PUB1: {STREAM: {"publication": pid, "publisher": BOB, "state": state}}

    out.append(btrace("broadcast-authority-publish-subscribe-notify",
                      "Publisher's relay holds the signed record; a subscriber's first notify carries current state; state changes, "
                      "unpublish and subscription expiry are seq-ordered notifies; lapse ends with session.expired.", ["§22.1", "§9.3"], [
        bstep({"local": "policy", "target": STREAM, "mode": "public"}, []),
        bstep({"recv": publish("pub-1")}, [{"publication": {"stream": STREAM, "state": "live"}}], publications=pubsnap("live")),
        bstep({"recv": subscribe("sub-1", APH, STREAM, ["publication"], 600, NOW + 1)},
              [notify(APH, SUB1, 1, "active", live)], subscriptions=subsnap(SUB1, ALICE, STREAM, ["publication"], 1, NOW + 600)),
        bstep({"recv": publish("pub-2", NOW + 100, state="ended")},
              [{"publication": {"stream": STREAM, "state": "ended"}}, notify(APH, SUB1, 2, "active", {"event": "publication", "state": "ended", "publication": PUB2})],
              publications=pubsnap("ended", PUB2)),
        bstep({"recv": {"type": "unpublish", "id": uid("unpub"), "from": BPH, "publisher": BOB, "stream_id": STREAM, "publication": PUB2}},
              [{"publication": {"stream": STREAM, "state": "withdrawn"}}, notify(APH, SUB1, 3, "active", {"event": "publication", "state": "withdrawn", "publication": PUB2})],
              publications=pubsnap("withdrawn", PUB2)),
        bstep({"advance": 600}, [notify(APH, SUB1, 4, "terminated", {"event": "publication", "state": "withdrawn", "publication": PUB2}, "session.expired")],
              subscriptions={}),
    ]))
    out.append(btrace("broadcast-authority-unserved-class",
                      "A public stream: a subscribe naming publication and a class this authority does not serve is admitted as "
                      "a publication subscription, `events` kept as sent; one naming only the unserved class is refused like "
                      "any target not seen (§9.3, spec-gap 238).", ["§9.3", "§22.1"], [
        bstep({"local": "policy", "target": STREAM, "mode": "public"}, []),
        bstep({"recv": publish("pub-1")}, [{"publication": {"stream": STREAM, "state": "live"}}]),
        bstep({"recv": subscribe("sub-1", APH, STREAM, ["publication", "telemetry"], 600, NOW + 1)},
              [notify(APH, SUB1, 1, "active", live)],
              subscriptions=subsnap(SUB1, ALICE, STREAM, ["publication", "telemetry"], 1, NOW + 600)),
        bstep({"recv": subscribe("sub-2", APH, STREAM, ["telemetry"], 600, NOW + 2)},
              [S(type="reject", to=APH, session=SUB2, reason="policy.blocked")]),
    ]))
    out.append(btrace("broadcast-authority-both-classes-one-body",
                      "A public stream the authority holds a policy for is a target both rules know. A subscribe naming presence "
                      "and publication is admitted by each, gets one first notify with the publication body, and follows the "
                      "publication (§9.3, spec-gap 238).", ["§9.3", "§22.1"], [
        bstep({"local": "policy", "target": STREAM, "mode": "public"}, []),
        bstep({"recv": publish("pub-1")}, [{"publication": {"stream": STREAM, "state": "live"}}]),
        bstep({"recv": subscribe("sub-1", APH, STREAM, ["presence", "publication"], 600, NOW + 1)},
              [notify(APH, SUB1, 1, "active", live)],
              subscriptions=subsnap(SUB1, ALICE, STREAM, ["presence", "publication"], 1, NOW + 600)),
        bstep({"recv": publish("pub-2", NOW + 100, state="ended")},
              [{"publication": {"stream": STREAM, "state": "ended"}}, notify(APH, SUB1, 2, "active", {"event": "publication", "state": "ended", "publication": PUB2})]),
        bstep({"advance": 600}, [notify(APH, SUB1, 3, "terminated", {"event": "publication", "state": "ended", "publication": PUB2}, "session.expired")],
              subscriptions={}),
    ]))
    out.append(btrace("broadcast-authority-anti-enumeration",
                      "Unauthorized and nonexistent targets get the identical reject policy.blocked; an allowlisted subscriber and a capability token get in.",
                      ["§9.3"], [
        bstep({"local": "policy", "target": STREAM, "mode": "allow", "allow": [ALICE]}, []),
        bstep({"recv": publish("pub-1")}, [{"publication": {"stream": STREAM, "state": "live"}}]),
        bstep({"recv": subscribe("sub-1", F.did("carol-phone"), STREAM, ["publication"], 600, NOW + 1)},
              [S(type="reject", to=F.did("carol-phone"), session=SUB1, reason="policy.blocked")], subscriptions={}),
        bstep({"recv": subscribe("sub-2", APH, BOB + ":radio:nope", ["publication"], 600, NOW + 2)},
              [S(type="reject", to=APH, session=SUB2, reason="policy.blocked")], subscriptions={}),
        bstep({"recv": subscribe("sub-3", APH, STREAM, ["publication"], 600, NOW + 3)},
              [notify(APH, SUB3, 1, "active", live)], subscriptions=subsnap(SUB3, ALICE, STREAM, ["publication"], 1, NOW + 600)),
        bstep({"local": "issue_capability", "token": "follow-7f3a", "target": STREAM}, []),
        bstep({"recv": subscribe("sub-4", F.did("carol-phone"), STREAM, ["publication"], 600, NOW + 4, capability="follow-7f3a")},
              [notify(F.did("carol-phone"), uid("sub-4", NOW + 4), 1, "active", live)]),
        bstep({"recv": subscribe("sub-5", F.did("carol-phone"), STREAM, ["publication"], 600, NOW + 5, capability="wrong")},
              [S(type="reject", to=F.did("carol-phone"), session=uid("sub-5", NOW + 5), reason="policy.blocked")]),
    ]))
    out.append(btrace("broadcast-authority-caps-renewal-terminate",
                      "Lifetimes never exceed the per-event cap (an over-cap request is refused earlier by the stateless check, semantic/subscribe-presence-over-cap); renewal replaces the prior subscription; expires_in 0 terminates.",
                      ["§9.3"], [
        bstep({"local": "policy", "target": BOB, "mode": "public"}, []),
        bstep({"local": "policy", "target": STREAM, "mode": "public"}, []),
        bstep({"recv": publish("pub-1")}, [{"publication": {"stream": STREAM, "state": "live"}}]),
        bstep({"recv": subscribe("sub-1", APH, BOB, ["presence"], 3600, NOW + 1)},
              [notify(APH, SUB1, 1, "active", {"event": "presence", "state": "offline"})],
              subscriptions=subsnap(SUB1, ALICE, BOB, ["presence"], 1, NOW + 3600)),
        bstep({"recv": subscribe("sub-2", APH, STREAM, ["publication"], 86400, NOW + 2)},
              [notify(APH, SUB2, 1, "active", live)],
              subscriptions={**subsnap(SUB1, ALICE, BOB, ["presence"], 1, NOW + 3600), **subsnap(SUB2, ALICE, STREAM, ["publication"], 1, NOW + 86400)}),
        bstep({"recv": subscribe("sub-3", APH, STREAM, ["publication"], 600, NOW + 3)},
              [{"subscription": {"id": SUB2, "state": "replaced"}}, notify(APH, SUB3, 1, "active", live)],
              subscriptions={**subsnap(SUB1, ALICE, BOB, ["presence"], 1, NOW + 3600), **subsnap(SUB3, ALICE, STREAM, ["publication"], 1, NOW + 600)}),
        bstep({"recv": subscribe("sub-4", APH, STREAM, ["publication"], 0, NOW + 4)},
              [{"subscription": {"id": SUB3, "state": "terminated"}}], subscriptions=subsnap(SUB1, ALICE, BOB, ["presence"], 1, NOW + 3600)),
        bstep({"recv": subscribe("sub-5", APH, STREAM, ["publication"], 0, NOW + 5)}, [{"drop": "no-matching-subscription"}]),
    ]))
    SUB4, SUB5 = uid("sub-4", NOW + 4), uid("sub-5", NOW + 5)
    out.append(btrace("broadcast-authority-renewal-per-device",
                      "A subscription is the subscribing device's (spec-gap 177): two devices of one identity each hold one for the same "
                      "target and events, both are notified, and a renewal or expires_in 0 from one leaves the other's in place.",
                      ["§9.3"], [
        bstep({"local": "policy", "target": BOB, "mode": "public"}, []),
        bstep({"recv": subscribe("sub-1", APH, BOB, ["presence"], 3600, NOW + 1)},
              [notify(APH, SUB1, 1, "active", {"event": "presence", "state": "offline"})],
              subscriptions=subsnap(SUB1, ALICE, BOB, ["presence"], 1, NOW + 3600)),
        bstep({"recv": subscribe("sub-2", ALA, BOB, ["presence"], 3600, NOW + 2)},
              [notify(ALA, SUB2, 1, "active", {"event": "presence", "state": "offline"})],
              subscriptions={**subsnap(SUB1, ALICE, BOB, ["presence"], 1, NOW + 3600), **subsnap(SUB2, ALICE, BOB, ["presence"], 1, NOW + 3600)}),
        bstep({"relay": "bind", "device": BPH, "identity": BOB},
              [notify(APH, SUB1, 2, "active", {"event": "presence", "state": "available"}),
               notify(ALA, SUB2, 2, "active", {"event": "presence", "state": "available"})]),
        bstep({"recv": subscribe("sub-3", ALA, BOB, ["presence"], 600, NOW + 3)},
              [{"subscription": {"id": SUB2, "state": "replaced"}}, notify(ALA, SUB3, 1, "active", {"event": "presence", "state": "available"})],
              subscriptions={**subsnap(SUB1, ALICE, BOB, ["presence"], 2, NOW + 3600), **subsnap(SUB3, ALICE, BOB, ["presence"], 1, NOW + 600)}),
        bstep({"recv": subscribe("sub-4", APH, BOB, ["presence"], 0, NOW + 4)},
              [{"subscription": {"id": SUB1, "state": "terminated"}}], subscriptions=subsnap(SUB3, ALICE, BOB, ["presence"], 1, NOW + 600)),
        bstep({"recv": subscribe("sub-5", APH, BOB, ["presence"], 0, NOW + 5)}, [{"drop": "no-matching-subscription"}],
              subscriptions=subsnap(SUB3, ALICE, BOB, ["presence"], 1, NOW + 600)),
        bstep({"relay": "unbind", "device": BPH, "identity": BOB}, [notify(ALA, SUB3, 2, "active", {"event": "presence", "state": "offline"})]),
    ]))
    out.append(btrace("broadcast-authority-publisher-binding",
                      "Only the verified publisher (or its delegate) may publish or withdraw its streams; stream_id is namespaced under the publisher; older records never replace newer ones.",
                      ["§22.1", "§8.1", "§8.3"], [
        bstep({"recv": publish("pub-x", publisher=ALICE, stream=ALICE + ":radio")}, [{"drop": "publisher-mismatch"}], publications={}),
        bstep({"recv": publish("pub-y", stream="did:web:wxyz.com:radio")}, [{"drop": "stream-id-namespace"}], publications={}),
        bstep({"recv": publish("pub-2", NOW + 100)}, [{"publication": {"stream": STREAM, "state": "live"}}], publications=pubsnap("live", PUB2)),
        bstep({"recv": publish("pub-1")}, [{"drop": "stale-publication"}], publications=pubsnap("live", PUB2)),
        bstep({"recv": {"type": "unpublish", "id": uid("unpub"), "from": F.did("carol-phone"), "publisher": BOB, "stream_id": STREAM, "publication": PUB2}},
              [{"drop": "publisher-mismatch"}], publications=pubsnap("live", PUB2)),
        bstep({"recv": {"type": "unpublish", "id": uid("unpub2"), "from": BPH, "publisher": BOB, "stream_id": STREAM, "publication": PUB1}},
              [{"drop": "unknown-publication"}], publications=pubsnap("live", PUB2)),
        bstep({"recv": {"type": "unpublish", "id": uid("unpub3"), "from": F.did("bob-laptop"), "publisher": BOB, "stream_id": STREAM, "publication": PUB2}},
              [{"publication": {"stream": STREAM, "state": "withdrawn"}}], publications=pubsnap("withdrawn", PUB2)),
    ]))
    prov = lambda label, processor=CAROL, frm=F.did("carol-phone"), pub=PUB1, inp="main-opus", op="transcode": {
        "type": "provenance", "id": uid(label, NOW + 10), "from": frm, "original_stream": STREAM, "original_publication": pub,
        "processor": processor, "operation": op, "input_variant": inp, "output_variant": "main-aac-hls"}
    out.append(btrace("broadcast-authority-provenance",
                      "A processor's statement is attached to the record (never replacing the publisher) and subscribers are notified; mismatched statements are dropped; a replacing record starts with no statements.",
                      ["§22.3"], [
        bstep({"local": "policy", "target": STREAM, "mode": "public"}, []),
        bstep({"recv": publish("pub-1")}, [{"publication": {"stream": STREAM, "state": "live"}}]),
        bstep({"recv": subscribe("sub-1", APH, STREAM, ["publication"], 600, NOW + 1)}, [notify(APH, SUB1, 1, "active", live)]),
        bstep({"recv": prov("prov-1")}, [{"provenance": {"stream": STREAM, "processor": CAROL}},
                                         notify(APH, SUB1, 2, "active", {**live, "provenance": [CAROL]})]),
        bstep({"recv": prov("prov-2", pub=PUB2)}, [{"drop": "provenance-unknown-publication"}]),
        bstep({"recv": prov("prov-3", processor=ALICE)}, [{"drop": "provenance-processor-mismatch"}]),
        bstep({"recv": prov("prov-4", inp="nope")}, [{"drop": "provenance-variant-unknown"}]),
        bstep({"recv": publish("pub-2", NOW + 100, state="ended")},
              [{"publication": {"stream": STREAM, "state": "ended"}},
               notify(APH, SUB1, 3, "active", {"event": "publication", "state": "ended", "publication": PUB2})]),
    ]))
    out.append(btrace("broadcast-authority-presence",
                      "Presence subscriptions (§9.3 event class) follow the target's device bindings; unknown targets get the uniform reject.",
                      ["§9.3", "§9.2"], [
        bstep({"local": "policy", "target": BOB, "mode": "public"}, []),
        bstep({"recv": subscribe("sub-1", APH, BOB, ["presence"], 600, NOW + 1)},
              [notify(APH, SUB1, 1, "active", {"event": "presence", "state": "offline"})]),
        bstep({"relay": "bind", "device": BPH, "identity": BOB}, [notify(APH, SUB1, 2, "active", {"event": "presence", "state": "available"})]),
        bstep({"relay": "unbind", "device": BPH, "identity": BOB}, [notify(APH, SUB1, 3, "active", {"event": "presence", "state": "offline"})]),
        bstep({"recv": subscribe("sub-2", APH, "did:dsip:nobodyhereatallxxxxxxxxxxxxxxxxxxxxxxxxxxaaaaaaaaaaa", ["presence"], 600, NOW + 2)},
              [S(type="reject", to=APH, session=SUB2, reason="policy.blocked")]),
    ]))
    out.append(btrace("broadcast-authority-publication-expiry",
                      "A live record past its expires_at is marked expired and subscribers are told.", ["§22.1", "§8.3"], [
        bstep({"local": "policy", "target": STREAM, "mode": "public"}, []),
        bstep({"recv": publish("pub-1")}, [{"publication": {"stream": STREAM, "state": "live"}}]),
        bstep({"recv": subscribe("sub-1", APH, STREAM, ["publication"], 600, NOW + 1)}, [notify(APH, SUB1, 1, "active", live)]),
        bstep({"advance": 300}, [{"publication": {"stream": STREAM, "state": "expired"}},
                                 notify(APH, SUB1, 2, "active", {"event": "publication", "state": "expired", "publication": PUB1})],
              publications=pubsnap("expired")),
    ]))
    # subscriber side
    ntf = lambda sub, seq, state, body=None, reason=None: {k: v for k, v in {"type": "notify", "id": uid(f"n{seq}{sub[-4:]}", NOW + seq), "from": AUTH,
                                                                            "subscription": sub, "seq": seq, "state": state, "reason": reason,
                                                                            "body": body or {"event": "publication", "state": "live"}}.items() if v is not None}
    out.append(btrace("broadcast-subscriber-seq-and-terminal",
                      "Subscriber discards lower-than-seen seq, treats terminated as final, ignores unknown subscriptions.", ["§9.3"], [
        bstep({"local": "subscribe", "id": SUB1, "to": AUTH, "target": STREAM, "events": ["publication"], "expires_in": 600},
              [{"send": {"type": "subscribe", "to": AUTH, "id": SUB1, "target": STREAM, "events": ["publication"], "expires_in": 600}}],
              subscriptions={SUB1: {"target": STREAM, "state": "pending", "seq": 0}}),
        bstep({"recv": ntf(SUB1, 1, "active")}, [UI("notify", event="publication", state="live")],
              subscriptions={SUB1: {"target": STREAM, "state": "active", "seq": 1}}),
        bstep({"recv": ntf(SUB1, 1, "active")}, [{"drop": "stale-seq"}]),
        bstep({"recv": ntf(SUB1, 3, "active", {"event": "publication", "state": "ended"})}, [UI("notify", event="publication", state="ended")],
              subscriptions={SUB1: {"target": STREAM, "state": "active", "seq": 3}}),
        bstep({"recv": ntf(SUB1, 2, "active")}, [{"drop": "stale-seq"}]),
        bstep({"recv": ntf(SUB1, 4, "terminated", reason="session.expired")}, [UI("subscription_terminated", reason="session.expired")],
              subscriptions={SUB1: {"target": STREAM, "state": "terminated", "seq": 4}}),
        bstep({"recv": ntf(SUB1, 5, "active")}, [{"drop": "terminated-subscription"}]),
        bstep({"recv": ntf(SUB2, 1, "active")}, [{"drop": "unknown-subscription"}]),
    ], component="subscriber"))
    out.append(btrace("broadcast-subscriber-rejected-and-lapse",
                      "A rejected subscription surfaces its reason; an active one that is not renewed lapses locally.", ["§9.3"], [
        bstep({"local": "subscribe", "id": SUB1, "to": AUTH, "target": STREAM, "events": ["publication"], "expires_in": 600},
              [{"send": {"type": "subscribe", "to": AUTH, "id": SUB1, "target": STREAM, "events": ["publication"], "expires_in": 600}}]),
        bstep({"recv": {"type": "reject", "id": uid("rj"), "from": AUTH, "session": SUB1, "reason": "policy.blocked"}},
              [UI("subscription_rejected", reason="policy.blocked")], subscriptions={SUB1: {"target": STREAM, "state": "rejected", "seq": 0}}),
        bstep({"local": "subscribe", "id": SUB2, "to": AUTH, "target": BOB, "events": ["presence"], "expires_in": 60},
              [{"send": {"type": "subscribe", "to": AUTH, "id": SUB2, "target": BOB, "events": ["presence"], "expires_in": 60}}]),
        bstep({"recv": ntf(SUB2, 1, "active", {"event": "presence", "state": "available"})}, [UI("notify", event="presence", state="available")]),
        bstep({"advance": 60}, [UI("subscription_lapsed", subscription=SUB2)],
              subscriptions={SUB1: {"target": STREAM, "state": "rejected", "seq": 0}, SUB2: {"target": BOB, "state": "lapsed", "seq": 1}}),
    ], component="subscriber"))

    UNKNOWN = "did:dsip:nobodyhereatallxxxxxxxxxxxxxxxxxxxxxxxxxxaaaaaaaaaaa"
    def rinbox(event, emit, inbox, **attempts):
        st = rstep(event, emit, **attempts)
        st["expect"]["inbox"] = inbox
        return st
    out.append(trace("relay-introduction-anti-enumeration",
                     "Introductions to an unknown identity and to an offline identity are treated identically (queued, no error); "
                     "session traffic to an unknown identity still gets transport.unknown-recipient; binding flushes the inbox.",
                     ["§19.4", "§13.2", "§13.3"], None, [
        rinbox({"recv": {"type": "introduction", "id": I1, "from": CAR, "to": UNKNOWN, "purpose": "hi"}},
               [{"queue": {"to": UNKNOWN, "type": "introduction"}}], {UNKNOWN: 1}),
        rinbox({"recv": {"type": "introduction", "id": I2, "from": CAR, "to": BOB, "purpose": "hi"}},
               [{"queue": {"to": BOB, "type": "introduction"}}], {BOB: 1, UNKNOWN: 1}),
        rinbox({"relay": "bind", "device": BPH, "identity": BOB}, [{"deliver": {"leg": BPH, "type": "introduction", "id": I2}}], {UNKNOWN: 1}),
        rinbox({"recv": {"type": "introduction", "id": I9, "from": CAR, "to": BOB, "purpose": "hi again"}},
               [{"deliver": {"leg": BPH, "type": "introduction"}}], {UNKNOWN: 1}),
        rinbox({"recv": msg("invite", "inv-u", APH, None, NOW, to=UNKNOWN)},
               [{"send": {"type": "error", "to": APH, "reason": "transport.unknown-recipient", "in_reply_to": uid("inv-u")}}], {UNKNOWN: 1}),
        rinbox({"recv": msg("invite", "sess", APH, None, NOW, to=BOB)},
               [{"deliver": {"leg": BPH, "type": "invite"}}], {UNKNOWN: 1}, **{sid: {"legs": {BPH: "delivered"}, "outcome": None}}),
        rinbox({"relay": "unbind", "device": BPH, "identity": BOB}, [], {UNKNOWN: 1}),
        rinbox({"recv": {"type": "introduction", "id": uid("intro-3"), "from": CAR, "to": BOB, "purpose": "offline again"}},
               [{"queue": {"to": BOB, "type": "introduction"}}], {BOB: 1, UNKNOWN: 1}),
    ], component="relay"))
    from .presence_vectors import state_vectors
    from . import presence_sealed
    out.extend(state_vectors())
    out.extend(presence_sealed.state_vectors())
    from . import presence_keys
    out.extend(presence_keys.vectors())
    return out
