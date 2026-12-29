/**
 * The endpoint session engine: per-session initiator and responder state machines, timers,
 * races, glare, renegotiation and first contact.
 *
 * Spec: §12.2 (who may send a session's messages), §12.4 (state machine), §12.5 (cancel/answer race), §12.6 (glare), §12.7 (forking, as the
 * initiator sees it), §12.8 (renegotiation, hold), §12.9 (timers), §12.10 (progress), §12.12 (info),
 * §19.4 (first contact), P§12.3–P§12.5 (presence keys in the grants issued and held, rotation, re-granting).
 *
 * Every message reaching this engine has already passed signature, replay and shape checks
 * (`envelope.ts`); the engine never verifies anything.
 * Impl: ENDING is collapsed into ENDED — local teardown is synchronous here (§12.4 allows it).
 */
import type { Json, JsonObject } from "./did.js";
import { effectiveAnsweredBy, effectiveReason, effectiveStatus } from "./registry.js";
import { Timers } from "./timers.js";

/** Spec: §12.9 timer defaults and bounds, seconds. */
const T_ESTABLISH = 15;
const T_RING = 120;
const T_RING_BOUNDS: [number, number] = [30, 300];
/** Spec: §12.10 — T-Queue hard cap and the RECOMMENDED consecutive re-queue limit. */
const T_QUEUE_CAP = 1800;
const MAX_REQUEUES = 3;
/** Spec: §12.12 — `about` values this endpoint hands to a binding. */
const KNOWN_ABOUT = ["transport:webrtc", "media:dtmf"];

type State = "INVITING" | "PROCEEDING" | "OFFERED" | "ALERTING" | "ACTIVE" | "ENDED";

interface Session {
  role: "initiator" | "responder";
  state: State;
  /** Initiator: the invite's `to`. Responder: the inviting device. */
  to: string;
  /** The device on the other side once known (answering leg, or the inviter). */
  peer?: string;
  /** Responder: the invite's `expires_at`. */
  inviteExpires?: number;
  outstanding: { id: string; direction: "outbound" | "inbound" } | null;
  /** The outstanding update says that its sender holds the call: every descriptor in it is marked (§12.8 "Hold"). */
  updateHolds?: boolean;
  /** The outstanding update's `expires_at`: unanswered then, it lapses (§12.8 rule 7). */
  updateExpires?: number;
  hold: Hold;
  media: boolean;
  /** Consecutive `queued` progresses (§12.10). */
  requeues: number;
  /** Initiator: why the attempt ended, which decides the `bye` a late answer gets (§12.4, §12.5). */
  endedBy?: "cancel" | "other";
  /** Initiator: an answer was applied (the session reached ACTIVE), so any later one is `session.already-answered` (§12.7 rule 4). */
  answered?: boolean;
  /** Responder: a message from the initiator has arrived since our answer (§12.5 rule 2). */
  initiatorSpoke: boolean;
}

/**
 * Who holds a call, and what we play while we do.
 *
 * Spec: §12.8 "Hold" (2.0, spec-gap 270) — each party's hold is its own (rule 5)
 */
interface Hold {
  /** We hold: from the sending of our `update` that holds until one of ours without the mark is answered (rule 2). */
  self: boolean;
  /** The peer holds, as it said in the last answered exchange (rule 3). */
  peer: boolean;
  /** We asked to play something while we hold (rule 4). */
  audioWanted: boolean;
  /** An exchange was answered since we asked: the direction is negotiated, so it may play (rule 4). */
  audioAgreed: boolean;
}

const NO_HOLD: Hold = { self: false, peer: false, audioWanted: false, audioAgreed: false };

/** While either side holds, neither microphone, camera nor screen is sent. Spec: §12.8 "Hold" rules 2 and 3 */
function devicesOff(h: Hold): boolean {
  return h.self || h.peer;
}

/** What we play is on the wire. Spec: §12.8 "Hold" rules 4 and 5 ("While both hold, neither plays anything") */
function audioPlays(h: Hold): boolean {
  return h.self && !h.peer && h.audioWanted && h.audioAgreed;
}

interface Grant {
  id: string;
  grantee: string;
  scope: string[];
  valid_until: number;
  presence_audience?: string;
  /** P§12.3: the scopes it carried keys for. */
  keyScopes: string[];
  /** P§12.5 (spec-gap 159): the grants it follows by re-granting, newest first. */
  chain: string[];
  /** P§12.5: it has ended; a grant ends once. */
  ended: boolean;
}

/** Spec: P§8 — T-Presence-Rotate default and bounds, seconds. */
const T_PRESENCE_ROTATE = 60;
const T_PRESENCE_ROTATE_BOUNDS: [number, number] = [0, 3600];

/** A sealed audience's tag: `k-` and the 16 characters of 10 bytes in lower-case base32. Spec: P§12.1 */
const AUDIENCE_TAG = /^k-[a-z2-7]{16}$/;

/** P§12.1: a key id's scope and epoch, or undefined when it is not `scope.digits`. */
function parseKid(kid: unknown): [string, number] | undefined {
  if (typeof kid !== "string") return undefined;
  const m = /^(.*)\.([0-9]+)$/.exec(kid);
  return m ? [m[1]!, Number(m[2])] : undefined;
}

/** Trace context for an endpoint (vectors README, kind `state`). */
export interface EndpointContext {
  self: { device: string; identity: string };
  /** Device DID → identity DID, standing in for verified delegations. */
  identities?: Record<string, string>;
  /**
   * Device DID → the `expires_at` of the delegation its link in `identities` came from; a device not listed has no
   * end in the trace.
   * Spec: §7.4 (2.0, spec-gap 234)
   */
  delegation_until?: Record<string, number>;
  /** The relay this endpoint's invites go through; without it a relay's `error` is taken from nobody (§12.2). */
  relay?: string;
  start: number;
  timers?: { t_establish?: number; t_ring?: number; t_ring_local?: number };
  policy?: { first_contact_required?: boolean; allow?: string[] };
  /** P§12.3, P§12.5: presence keys (vectors README "Endpoint presence keys"). */
  presence_keys?: { sealed?: string[]; t_rotate?: number; grant_ids?: string[] };
}

function clamp(v: number, [lo, hi]: [number, number]): number {
  return Math.min(hi, Math.max(lo, v));
}

/** One endpoint holding any number of sessions. */
export class Endpoint {
  private readonly sessions = new Map<string, Session>();
  private readonly timers: Timers;
  private emit: Json[] = [];
  private readonly requests = new Map<string, { device: string; identity: string }>(); // by introduction id
  /** Introductions sent and not yet answered: id → the DID each was sent to (§19.4). */
  private readonly pendingSent = new Map<string, string>();
  private readonly grantsIssued = new Map<string, Grant>();
  /**
   * Grants a `revoke` named (the grant named, not its chain), by id, with the grantee and `valid_until`: a `regrant`
   * may follow one, once, until its `valid_until`. In no snapshot.
   *
   * Spec: §19.4 "Granting again after a revocation" (spec-gap 216)
   */
  private readonly grantsRevoked = new Map<string, { grantee: string; valid_until: number }>();
  private readonly grantsHeld = new Map<string, { by: string; valid_until: number; scope: string[] }>(); // grant id → granting identity, life, scope
  private readonly tokens = new Map<string, string>(); // contact token → grant id to issue
  // P§12.4, P§12.5: presence keys
  private readonly sealed: Set<string>;
  private readonly tRotate: number;
  private readonly grantIds: string[];
  private readonly epochs = new Map<string, number>();
  private readonly lastRotated = new Map<string, number>();
  private readonly due = new Map<string, number>();
  /** Tags a new key agreement key replaced or dropped. Spec: P§12.5 (2.0, spec-gap 236) */
  private readonly retiredTags = new Set<string>();
  private readonly heldKeys = new Map<string, Map<string, Set<number>>>(); // grantor → scope → epochs
  /**
   * Whose device each known device is: the identity, and the instant the link ends — the `expires_at` of the
   * delegation it came from (absent: no end in the trace), or `-Infinity` once a held revocation covers it.
   * Spec: §7.4 (2.0, spec-gap 234) — an endpoint's record of whose device a peer is keeps, with the link, the
   * `expires_at` of the delegation it verified.
   * Spec: §7.4 (2.0, spec-gap 234) — a device whose link ended is still a device (an invite's `to` naming it names a
   * device, not an identity), and one a `delegation` step introduces is a device from then on (vectors README, "How
   * long a device acts for its identity").
   */
  private readonly links = new Map<string, { identity: string; until?: number }>();

  constructor(private readonly ctx: EndpointContext) {
    this.timers = new Timers(ctx.start);
    for (const [device, identity] of Object.entries(ctx.identities ?? {})) {
      const until = ctx.delegation_until?.[device];
      this.links.set(device, { identity, ...(until !== undefined ? { until } : {}) });
    }
    const pk = ctx.presence_keys;
    this.sealed = new Set(pk?.sealed ?? []);
    this.tRotate = clamp(pk?.t_rotate ?? T_PRESENCE_ROTATE, T_PRESENCE_ROTATE_BOUNDS);
    this.grantIds = [...(pk?.grant_ids ?? [])];
    if (pk) for (const scope of ["main", ...this.sealed]) this.epochs.set(scope, 0);
  }

  /** Apply one trace event; returns the ordered emissions. */
  step(event: JsonObject): Json[] {
    this.emit = [];
    if ("advance" in event) {
      this.timers.advance(event["advance"] as number, (name, session) => this.fire(name, session),
        () => [
          ...[...this.grantsIssued.values()].filter((g) => g.keyScopes.length > 0 && !g.ended).map((g) => g.valid_until),
          ...this.due.values(),
          ...[...this.sessions.values()].filter((s) => s.outstanding).map((s) => s.updateExpires!),
        ],
        () => {
          // §12.8 rule 7: an update unanswered at its expires_at is no longer outstanding, in session id order. Its
          // sender treats it as rejected, `session.expired`; its receiver may no longer answer it.
          for (const id of [...this.sessions.keys()].sort()) {
            const s = this.sessions.get(id)!;
            if (!s.outstanding || s.updateExpires! > this.now) continue;
            this.emit.push(s.outstanding.direction === "outbound"
              ? { ui: "update_rejected", reason: "session.expired" } : { ui: "update_lapsed" });
            s.outstanding = null;
          }
          // P§12.5: shares reaching their valid_until end at that instant (spec-gap 141), in id order; then rotation
          for (const id of [...this.grantsIssued.keys()].sort()) {
            const g = this.grantsIssued.get(id)!;
            if (g.keyScopes.length > 0 && !g.ended && g.valid_until <= this.now) this.endGrant(g, []);
          }
          this.rotateDue();
        });
    } else if ("recv" in event) {
      this.recv(event["recv"] as JsonObject);
    } else if (event["restart"] === true) {
      this.restart();
    } else {
      this.local(event);
    }
    return this.emit;
  }

  /**
   * The endpoint stops and starts again: every session and every session timer is gone, nothing is emitted (no
   * `timer stop`, no message to a peer), the clock is not changed, and everything else is kept — the policy, grants
   * issued, held and revoked, requests, the ids of introductions seen and sent, contact tokens, the links of
   * `context.identities` with their ends, and presence keys with their epochs and the times their rotations are due
   * (vectors README, "Restart"). The trace models neither the first-contact rate window nor the replay ids.
   * Spec: §12.9 (2.0, spec-gap 235) — "What this specification tells a component to hold in order to refuse
   * something later, it holds across a restart, for as long as it would have held it"; "sessions, attempts,
   * bindings and subscriptions end with the process".
   */
  private restart(): void {
    this.sessions.clear();
    this.timers.clear();
  }

  /** The snapshot members a step's `expect` names. */
  snapshot(expect: JsonObject): JsonObject {
    const out: JsonObject = {};
    if ("sessions" in expect) {
      const sessions: JsonObject = {};
      for (const id of Object.keys(expect["sessions"] as JsonObject)) {
        const s = this.sessions.get(id);
        if (s) {
          sessions[id] = { role: s.role, state: s.state, renegotiating: s.outstanding?.direction === "outbound", outstanding_update: s.outstanding };
          // vectors README: a session on hold says whose hold it is, one that is not has no such member (§12.8 "Hold")
          if (devicesOff(s.hold)) (sessions[id] as JsonObject)["hold"] = !s.hold.peer ? "self" : s.hold.self ? "both" : "peer";
        } else {
          // vectors README, "Restart" (§12.9, 2.0, spec-gap 235): a session id it does not hold snapshots as `null`,
          // whether a restart ended it, now or earlier, or it never held it
          sessions[id] = null;
        }
      }
      out["sessions"] = sessions;
    }
    if ("contacts" in expect) {
      out["contacts"] = {
        allow: [...(this.ctx.policy?.allow ?? [])].sort(),
        grants_issued: [...this.grantsIssued.keys()].sort(),
        grants_held: [...this.grantsHeld.keys()].sort(),
        requests: [...this.requests.keys()].sort(),
        pending_sent: [...this.pendingSent.keys()].sort(),
      };
    }
    if ("presence_keys" in expect) {
      const chains: JsonObject = {};
      for (const id of [...this.grantsIssued.keys()].sort()) {
        const g = this.grantsIssued.get(id)!;
        if (g.chain.length > 0) chains[id] = [...g.chain];
      }
      const held: JsonObject = {};
      for (const by of [...this.heldKeys.keys()].sort()) {
        const scopes = this.heldKeys.get(by)!;
        held[by] = [...scopes.keys()].sort().flatMap((sc) => [...scopes.get(sc)!].sort((a, b) => a - b).map((e) => `${sc}.${e}`));
      }
      out["presence_keys"] = {
        epochs: Object.fromEntries(this.epochs),
        due: Object.fromEntries(this.due),
        chains,
        held,
      };
    }
    return out;
  }

  // ---- helpers

  private get now(): number {
    return this.timers.now;
  }

  /**
   * The identity a device acts for: its link's identity while the link lasts, else the device itself — for every
   * rule (parties, grants, policy lists).
   * Spec: §7.4 (2.0, spec-gap 234) — the link ends at the delegation's `expires_at` (at it, not after it) and when a
   * revocation covers it; "from then the device is a device that acts for no identity, until it presents a
   * delegation that verifies".
   */
  private identityOf(did: string): string {
    const link = this.links.get(did);
    if (link === undefined || (link.until !== undefined && this.now >= link.until)) return did;
    return link.identity;
  }

  private send(type: string, to: string, fields: JsonObject = {}): void {
    this.emit.push({ send: { type, to, ...fields } });
  }

  private stop(name: string, session: string): void {
    if (this.timers.stop(name, session)) this.emit.push({ timer: "stop", name });
  }

  private start(name: string, session: string, seconds: number): void {
    this.timers.start(name, session, seconds);
    this.emit.push({ timer: "start", name, seconds });
  }

  private stopAll(session: string): void {
    for (const name of ["T-Establish", "T-Ring", "T-Queue", "T-Ring-Local"]) this.stop(name, session);
  }

  /**
   * Who holds changes, or what we may play: emit what that changes here, in the order of the vectors README
   * (`hold_audio_stop`, `devices_off` / `devices_on`, `hold_audio_start`, `ui held` / `held_end`).
   *
   * Spec: §12.8 "Hold" rules 2–5
   */
  private setHold(s: Session, change: Partial<Hold>): void {
    const was = s.hold;
    const is = { ...was, ...change };
    // a hold of ours that has ended takes what we wanted to play with it; the next one asks again
    if (!is.self) is.audioWanted = false;
    if (!is.audioWanted) is.audioAgreed = false;
    s.hold = is;
    if (audioPlays(was) && !audioPlays(is)) this.emit.push({ media: "hold_audio_stop" });
    if (devicesOff(was) !== devicesOff(is)) this.emit.push({ media: devicesOff(is) ? "devices_off" : "devices_on" });
    if (!audioPlays(was) && audioPlays(is)) this.emit.push({ media: "hold_audio_start" });
    if (was.peer !== is.peer) this.emit.push({ ui: is.peer ? "held" : "held_end" });
  }

  /** End a session: media stops (when running) before the end is surfaced. */
  private end(id: string, s: Session, surface?: string): void {
    s.state = "ENDED";
    s.outstanding = null; // §12.8 rule 6: bye discards a pending update
    s.hold = NO_HOLD; // §12.8 "Hold" rule 6: the end of the call ends it; `media stop` covers the devices and what we play
    if (s.media) {
      s.media = false;
      this.emit.push({ media: "stop" });
    }
    if (surface !== undefined) this.emit.push({ ui: "ended", reason: surface });
  }

  private invalidState(msg: JsonObject): void {
    this.send("error", msg["from"] as string, {
      session: msg["session"] ?? msg["id"]!,
      reason: "session.invalid-state",
      in_reply_to: msg["id"]!,
    });
  }

  // ---- timers

  private fire(name: string, id: string): void {
    const s = this.sessions.get(id)!;
    this.emit.push({ timer: "fire", name });
    if (name === "T-Ring-Local") {
      // §12.9: local ring timeout → reject user.no-answer
      this.send("reject", s.to, { session: id, reason: "user.no-answer" });
      this.end(id, s, "user.no-answer");
    } else {
      this.timeoutCancel(id, s);
    }
  }

  /** §12.4: T-Establish / T-Ring / T-Queue expiry → cancel session.timeout. */
  private timeoutCancel(id: string, s: Session): void {
    this.send("cancel", s.to, { session: id, reason: "session.timeout" });
    s.endedBy = "cancel";
    this.end(id, s, "session.timeout");
  }

  // ---- local events

  private local(e: JsonObject): void {
    const verb = e["local"] as string;
    const id = e["session"] as string;
    const s = this.sessions.get(id);
    // a local request about a session this endpoint does not hold is refused as such
    const SESSION_VERBS = ["cancel", "hangup", "alert", "auto_reject", "accept", "decline", "update", "answer_update", "reject_update", "info"];
    if (!s && SESSION_VERBS.includes(verb)) return void this.emit.push({ refused: "unknown-session" });
    switch (verb) {
      case "place_call": {
        // a session id is used once (§12.9): a session this endpoint holds, live or ended, is never overwritten
        if (s) return void this.emit.push({ refused: "invalid-state" });
        const to = e["to"] as string;
        this.sessions.set(id, { role: "initiator", state: "INVITING", to, outstanding: null, hold: NO_HOLD, media: false, requeues: 0, initiatorSpoke: false });
        // §19.4: the grantee MAY reference a held grant in the invite's `grant` field: only one that admits the
        // invite, i.e. live and carrying `dsip.invite` (spec-gap 151)
        const held = [...this.grantsHeld.entries()].find(
          ([, g]) => g.by === this.identityOf(to) && g.valid_until > this.now && g.scope.includes("dsip.invite"),
        )?.[0];
        this.send("invite", to, { session: id, ...(held !== undefined ? { grant: held } : {}) });
        this.start("T-Establish", id, this.ctx.timers?.t_establish ?? T_ESTABLISH);
        return;
      }
      case "cancel":
        if (!s || (s.state !== "INVITING" && s.state !== "PROCEEDING")) return void this.emit.push({ refused: "invalid-state" });
        this.stopAll(id);
        this.send("cancel", s.to, { session: id, reason: "user.cancelled" });
        s.endedBy = "cancel";
        return this.end(id, s);
      case "hangup":
        if (!s || s.state !== "ACTIVE") return void this.emit.push({ refused: "invalid-state" });
        this.send("bye", s.peer!, { session: id, reason: (e["reason"] as string) ?? "user.hangup" });
        return this.end(id, s);
      case "alert": {
        if (!s || s.state !== "OFFERED") return void this.emit.push({ refused: "invalid-state" });
        if (s.inviteExpires !== undefined && s.inviteExpires <= this.now) {
          // §12.9: expires_at bounds pre-alerting delivery; exclusive, expired at expires_at (spec-gap 141)
          this.send("reject", s.to, { session: id, reason: "session.expired" });
          return this.end(id, s);
        }
        const advertised = e["ring_timeout"] as number | undefined;
        s.state = "ALERTING";
        this.send("progress", s.to, { session: id, status: "ringing", ...(advertised !== undefined ? { ring_timeout: advertised } : {}) });
        // §12.9: T-Ring-Local SHOULD be ≤ the advertised ring_timeout
        this.start("T-Ring-Local", id, advertised ?? this.ctx.timers?.t_ring_local ?? T_RING);
        return;
      }
      case "auto_reject":
        if (!s || s.state !== "OFFERED") return void this.emit.push({ refused: "invalid-state" });
        this.send("reject", s.to, { session: id, reason: e["reason"]! });
        return this.end(id, s);
      case "accept":
        if (!s || s.state !== "ALERTING") return void this.emit.push({ refused: "invalid-state" });
        this.stop("T-Ring-Local", id);
        this.send("answer", s.to, { session: id, answered_by: e["answered_by"]! });
        s.state = "ACTIVE";
        s.peer = s.to;
        s.media = true;
        this.emit.push({ media: "start" });
        return;
      case "decline":
        if (!s || s.state !== "ALERTING") return void this.emit.push({ refused: "invalid-state" });
        this.stop("T-Ring-Local", id);
        // §12.4: the user's decline; a caller-named reason (e.g. Recording Profile C§4's
        // `policy.recording-declined`) is carried as given, `user.declined` otherwise
        this.send("reject", s.to, { session: id, reason: typeof e["reason"] === "string" ? e["reason"] : "user.declined" });
        return this.end(id, s);
      case "update":
        if (!s || s.state !== "ACTIVE") return void this.emit.push({ refused: "invalid-state" });
        // §12.8 rule 2: one outstanding update per session, across both directions
        if (s.outstanding) return void this.emit.push({ refused: "update-pending" });
        s.outstanding = { id: e["id"] as string, direction: "outbound" };
        // §12.9: the update's validity, 30 s unless the trace names one
        s.updateExpires = this.now + (typeof e["validity"] === "number" ? e["validity"] : 30);
        s.updateHolds = e["hold"] === true;
        this.send("update", s.peer!, {
          session: id, id: e["id"]!, ...("answered_by" in e ? { answered_by: e["answered_by"]! } : {}), ...(s.updateHolds ? { hold: true } : {}),
        });
        if (s.updateHolds) {
          // §12.8 "Hold" rule 2: we hold from the moment it is sent, whatever becomes of it
          // Impl: each update that holds says anew whether we want to play something. One that asks again while we
          // already do keeps what was agreed; one that does not ask (its audio is `inactive`) stops it as it is sent.
          // `hold_audio` without `hold` means nothing, and a resume leaves the wish as it was until it is answered.
          const audioWanted = e["hold_audio"] === true;
          this.setHold(s, { self: true, audioWanted, audioAgreed: audioWanted && s.hold.audioWanted && s.hold.audioAgreed });
        }
        return;
      case "answer_update":
      case "reject_update": {
        if (!s || s.outstanding?.direction !== "inbound" || s.outstanding.id !== e["in_reply_to"]) {
          return void this.emit.push({ refused: "no-pending-update" });
        }
        s.outstanding = null;
        if (verb === "answer_update") {
          // Impl: `answer` requires `answered_by`; a renegotiation answer is the user's unless the event says otherwise
          this.send("answer", s.peer!, { session: id, answered_by: e["answered_by"] ?? "user", in_reply_to: e["in_reply_to"]!, ...(s.hold.self ? { hold: true } : {}) });
          this.emit.push({ media: "apply_update" });
          // §12.8 "Hold" rule 3: what the peer's update says of its hold counts now that we answer it. Rule 5: our own
          // answer carries our mark, and selects the direction for what we play
          this.setHold(s, { peer: s.updateHolds === true, audioAgreed: true });
        } else {
          // §12.8 rule 5: a rejected update leaves the session as it was
          this.send("reject", s.peer!, { session: id, reason: e["reason"]!, in_reply_to: e["in_reply_to"]! });
        }
        return;
      }
      case "info":
        if (!s || s.state !== "ACTIVE") return void this.emit.push({ refused: "invalid-state" });
        return this.send("info", s.peer!, { session: id });
      case "introduce": {
        const intro = e["id"] as string;
        this.pendingSent.set(intro, e["to"] as string);
        const extra: JsonObject = {};
        for (const k of ["purpose", "contact_token"]) if (k in e) extra[k] = e[k]!;
        return this.send("introduction", e["to"] as string, { id: intro, ...extra });
      }
      case "grant": {
        const intro = e["introduction"] as string;
        const grantee = this.requests.get(intro)?.identity;
        if (grantee === undefined) return void this.emit.push({ refused: "unknown-introduction" });
        const audience = e["presence_audience"];
        // P§6 (spec-gap 145): an audience token; a malformed one sends nothing and keeps the request pending
        if (audience !== undefined && !(typeof audience === "string" && /^[a-z][a-z0-9-]{0,63}$/.test(audience))) {
          return void this.emit.push({ refused: "invalid-audience" });
        }
        this.requests.delete(intro);
        return this.issueGrant(intro, grantee, e["id"] as string, e["scope"] as string[], e["valid_until"] as number,
          audience as string | undefined);
      }
      case "regrant": {
        // §19.4 (spec-gap 150): a grant may follow a live grant we issued, without an introduction
        const followed = e["grant"] as string;
        const old = this.grantsIssued.get(followed);
        // §19.4 "Granting again after a revocation" (spec-gap 216): a grant we revoked may be followed until its
        // valid_until; a grant in grants_issued takes precedence over a revoked grant of the same id
        const revoked = old === undefined ? this.grantsRevoked.get(followed) : undefined;
        if ((old ?? revoked) === undefined || (old ?? revoked)!.valid_until <= this.now) {
          return void this.emit.push({ refused: "unknown-grant" });
        }
        const audience = e["presence_audience"];
        if (audience !== undefined && !(typeof audience === "string" && /^[a-z][a-z0-9-]{0,63}$/.test(audience))) {
          // P§6; nothing sent, the followed grant kept (a revoked grant stays remembered, spec-gap 216)
          return void this.emit.push({ refused: "invalid-audience" });
        }
        if (old === undefined) {
          // §19.4 "Granting again after a revocation" (spec-gap 216): the revocation stands and there is nothing more
          // to revoke (no `revoke`); that grant ended when it was revoked, so nothing is due and nothing rotates; the
          // new grant goes to the same grantee, its session the revoked grant, with an empty chain
          this.grantsRevoked.delete(followed); // a revoked grant is followed once
          return this.issueGrant(followed, revoked!.grantee, e["id"] as string, e["scope"] as string[],
            e["valid_until"] as number, audience as string | undefined);
        }
        // P§7 (spec-gap 159): the followed grant and its rotation chain are revoked at the authority
        this.emit.push({ revoke: [followed, ...old.chain] });
        this.grantsIssued.delete(followed); // the new grant withdraws the one it follows
        const id = e["id"] as string;
        this.issueGrant(followed, old.grantee, id, e["scope"] as string[], e["valid_until"] as number,
          audience as string | undefined);
        // P§12.5 (spec-gap 161): a scope the new grant still carries is not lost, so not rotated
        this.endGrant(old, this.grantsIssued.get(id)!.keyScopes);
        return this.rotateDue();
      }
      case "regrant_card": {
        // §19.4 "A changed card" (spec-gap 192): a grant that follows a live grant we issued only to carry a changed
        // profile card; one we did not issue, already followed or revoked, or past its valid_until is unknown
        const followed = e["grant"] as string;
        const old = this.grantsIssued.get(followed);
        if (old === undefined || old.valid_until <= this.now) return void this.emit.push({ refused: "unknown-grant" });
        // §19.4 (spec-gap 192): it permits exactly what the followed grant did, so the followed grant MUST NOT be
        // revoked at the authority (no `revoke`). P§12.5: nor is this an ending, so nothing is due and nothing rotates
        this.grantsIssued.delete(followed); // withdrawn at the granting side
        // Same scope, valid_until and audience, the keys of its scopes at their current epochs (P§12.3); the followed
        // grant heads the new grant's chain, before its own, as when re-granting for a rotation (P§12.5, spec-gap 159)
        return this.issueGrant(followed, old.grantee, e["id"] as string, old.scope, old.valid_until,
          old.presence_audience, [followed, ...old.chain]);
      }
      case "renew_grant": {
        // §19.4 "Renewing a grant" (spec-gap 213): a grant that follows a live grant we issued only to last longer;
        // one we did not issue, already followed or revoked, or past its valid_until is unknown
        const followed = e["grant"] as string;
        const old = this.grantsIssued.get(followed);
        if (old === undefined || old.valid_until <= this.now) return void this.emit.push({ refused: "unknown-grant" });
        const until = e["valid_until"] as number;
        // §19.4 (spec-gap 213): a following grant whose valid_until is not later is not a renewal (one that ends
        // sooner changes the share, and is issued and revoked as a changed share is); nothing sent, the followed kept
        if (until <= old.valid_until) return void this.emit.push({ refused: "not-a-renewal" });
        // §19.4 (spec-gap 213): it permits exactly what the followed grant did, for longer, so the followed grant
        // MUST NOT be revoked at the authority (no `revoke`). P§12.5: nor is this an ending, so nothing rotates
        this.grantsIssued.delete(followed); // withdrawn at the granting side
        // Same scope and audience, the later valid_until, the keys of its scopes at their current epochs (P§12.3);
        // the followed grant heads the new grant's chain, before its own (P§12.5, spec-gap 159), so the share ends,
        // and its scopes rotate, at the new valid_until
        return this.issueGrant(followed, old.grantee, e["id"] as string, old.scope, until,
          old.presence_audience, [followed, ...old.chain]);
      }
      case "reject_introduction": {
        const intro = e["introduction"] as string;
        const from = this.requests.get(intro);
        if (from === undefined) return void this.emit.push({ refused: "unknown-introduction" });
        this.requests.delete(intro);
        // §19.4 (spec-gap 74): an introduction's outcome — grant or reject — is addressed to the introducing identity
        return this.send("reject", from.identity, { session: intro, reason: e["reason"]! });
      }
      case "revoke": {
        const id = e["grant"] as string;
        const g = this.grantsIssued.get(id);
        if (g === undefined) return void this.emit.push({ refused: "unknown-grant" });
        this.grantsIssued.delete(id);
        this.emit.push({ revoke: [id, ...g.chain] }); // P§7 (spec-gap 159): the grant and its rotation chain
        // §19.4 "Granting again after a revocation" (spec-gap 216): keep the id, the grantee and the valid_until of
        // the grant revoked (not of its chain), which a `regrant` may follow until that valid_until
        this.grantsRevoked.set(id, { grantee: g.grantee, valid_until: g.valid_until });
        this.endGrant(g, []);
        return this.rotateDue();
      }
      case "new_key_agreement_key":
        return this.newKeyAgreementKey(e["tags"] as Record<string, string>);
      case "issue_token":
        this.tokens.set(e["token"] as string, e["grant_id"] as string);
        return;
      case "delegation": {
        // §7.4 (spec-gap 234): a delegation that verified makes or renews the link, to its expires_at; nothing is
        // emitted and no session that exists is touched
        const until = e["until"] as number | undefined;
        this.links.set(e["device"] as string, { identity: e["identity"] as string, ...(until !== undefined ? { until } : {}) });
        return;
      }
      case "revocation": {
        // §7.4 (spec-gap 234): a held revocation that covers the delegation ends the link now, until a later
        // `delegation`; nothing is emitted and no session that exists is touched
        const link = this.links.get(e["device"] as string);
        if (link) link.until = -Infinity;
        return;
      }
      default:
        throw new Error(`unknown local event ${verb}`);
    }
  }

  /**
   * `session` is the introduction answered, or the grant followed (spec-gap 150). P§12.3: a grant admitting presence
   * carries the keys of `main` and its audience at their current epochs, when either is sealed. P§12.5 (spec-gap 236):
   * never a key for a tag a new key agreement key replaced or dropped.
   */
  private issueGrant(intro: string, grantee: string, id: string, scope: string[], valid_until: number,
    presence_audience?: string, chain: string[] = []): void {
    const keyed = this.ctx.presence_keys !== undefined && scope.includes("dsip.subscribe")
      && (this.sealed.has("main") || (presence_audience !== undefined && this.sealed.has(presence_audience)));
    const keyScopes = keyed ? ["main", ...(presence_audience !== undefined && !this.retiredTags.has(presence_audience) ? [presence_audience] : [])] : [];
    for (const sc of keyScopes) if (!this.epochs.has(sc)) this.epochs.set(sc, 0);
    this.grantsIssued.set(id, { id, grantee, scope, valid_until, presence_audience, keyScopes, chain, ended: false });
    this.send("grant", grantee, {
      session: intro, id, scope, valid_until,
      ...(presence_audience !== undefined ? { presence_audience } : {}),
      ...(keyScopes.length > 0 ? { presence_keys: keyScopes.map((sc) => `${sc}.${this.epochs.get(sc)}`) } : {}),
    });
  }

  /** P§12.5: an ending grant makes the scopes it carried keys for due, but those in `keep`; a grant ends once. */
  private endGrant(g: Grant, keep: string[]): void {
    if (g.ended) return;
    g.ended = true;
    for (const sc of g.keyScopes) {
      if (keep.includes(sc) || this.due.has(sc)) continue;
      const last = this.lastRotated.get(sc);
      this.due.set(sc, last === undefined || this.now >= last + this.tRotate ? this.now : last + this.tRotate);
    }
  }

  /** P§12.5: the scopes due now rotate together, `main` first; then the live grants carrying them are re-granted. */
  private rotateDue(): void {
    const scopes = [...this.due].filter(([, t]) => t <= this.now).map(([sc]) => sc)
      .sort((a, b) => (a === "main" ? -1 : b === "main" ? 1 : a < b ? -1 : a > b ? 1 : 0));
    for (const sc of scopes) {
      this.due.delete(sc);
      this.epochs.set(sc, (this.epochs.get(sc) ?? 0) + 1);
      this.lastRotated.set(sc, this.now);
      this.emit.push({ keys: "rotated", scope: sc, epoch: this.epochs.get(sc)! });
    }
    this.regrant(new Set(scopes));
  }

  /**
   * The identity has a new key agreement key: every scope rotates now, whatever T-Presence-Rotate says, an audience's
   * under the tag its label has under the new secret. `tags` maps old tag to new for each label the device holds.
   *
   * Spec: P§12.5 "A new key agreement key" (2.0, spec-gaps 215, 236) — each epoch rises by one; `main` and an
   * audience named in plain keep their names; a tag whose label the device does not hold is dropped, and a grant that
   * names it keeps it and carries no key for it; a rotation that was waiting is done by this one; the followed grants
   * are not revoked.
   */
  private newKeyAgreementKey(tags: Record<string, string>): void {
    if (this.ctx.presence_keys === undefined) return;
    const renamed = new Map(Object.entries(tags));
    const rename = (scope: string): string => renamed.get(scope) ?? scope;
    const kept = (scope: string): boolean => !AUDIENCE_TAG.test(scope) || renamed.has(scope);
    const audiences = [...this.grantsIssued.values()].flatMap((g) => g.presence_audience ?? []);
    for (const sc of [...renamed.keys(), ...this.epochs.keys(), ...this.sealed, ...audiences]) {
      if (AUDIENCE_TAG.test(sc)) this.retiredTags.add(sc);
    }
    for (const tag of renamed.values()) this.retiredTags.delete(tag); // in use again

    const epochs = [...this.epochs].filter(([sc]) => kept(sc));
    this.epochs.clear();
    this.lastRotated.clear();
    this.due.clear();
    for (const [sc, epoch] of epochs) {
      this.epochs.set(rename(sc), epoch);
      this.due.set(rename(sc), this.now);
    }
    const sealed = [...this.sealed].filter(kept).map(rename);
    this.sealed.clear();
    for (const sc of sealed) this.sealed.add(sc);
    for (const g of this.grantsIssued.values()) {
      g.keyScopes = g.keyScopes.filter(kept).map(rename);
      if (g.presence_audience !== undefined) g.presence_audience = rename(g.presence_audience);
    }
    this.rotateDue();
  }

  /** P§12.5: each live grant carrying a key of `scopes` is followed by one with the current keys; the old heads its chain. */
  private regrant(scopes: Set<string>): void {
    if (scopes.size === 0) return;
    for (const id of [...this.grantsIssued.keys()].sort()) {
      const g = this.grantsIssued.get(id)!;
      if (g.valid_until <= this.now || !g.keyScopes.some((sc) => scopes.has(sc))) continue;
      const next = this.grantIds.shift();
      if (next === undefined) throw new Error("context.presence_keys.grant_ids exhausted");
      this.grantsIssued.delete(id);
      this.issueGrant(id, g.grantee, next, g.scope, g.valid_until, g.presence_audience, [id, ...g.chain]);
    }
  }

  /**
   * P§12.5: a record of our own identity from a sibling, seen through our own watch: an epoch above ours is adopted and
   * the live grants carrying its scope re-granted. Anything else is ignored.
   */
  private recvOwnRecord(m: JsonObject): void {
    if (this.ctx.presence_keys === undefined || m["subject"] !== this.ctx.self.identity) return;
    const kid = parseKid(m["kid"]);
    if (kid === undefined) return;
    const [scope, epoch] = kid;
    if (this.retiredTags.has(scope)) return; // P§12.5 (spec-gap 236): a tag our new key replaced or dropped
    const ours = this.epochs.get(scope);
    if (ours !== undefined && epoch <= ours) return;
    this.epochs.set(scope, epoch);
    this.emit.push({ keys: "seen", scope, epoch });
    this.regrant(new Set([scope]));
  }

  // ---- received messages

  private recv(m: JsonObject): void {
    const type = m["type"] as string;
    if (type === "invite") return this.recvInvite(m);
    if (type === "introduction") return this.recvIntroduction(m);
    if (type === "error") return this.recvError(m);
    if (type === "presence") return this.recvOwnRecord(m);
    const id = m["session"] as string;
    const unknownSession = (): void =>
      this.send("error", m["from"] as string, { session: id, reason: "session.unknown-session", in_reply_to: m["id"]! });
    if (type === "reject" && this.pendingSent.has(id)
      && this.identityOf(m["from"] as string) !== this.identityOf(this.pendingSent.get(id)!)) {
      // §12.2 / §19.4: a reject of a pending introduction counts only from the identity it was sent to; from anyone
      // else it names no session, and the introduction stays pending
      return unknownSession();
    }
    if (type === "grant" || (type === "reject" && this.pendingSent.has(id))) return this.recvIntroductionOutcome(m);

    const s = this.sessions.get(id);
    if (!s) return unknownSession();
    // §12.2 "Who may send a session's messages": the sender is tested before the session's state, ENDED included; a
    // message from a sender the list does not admit changes nothing and is answered as for an unknown session
    if (!this.maySend(s, m)) return unknownSession();
    if (s.state === "ENDED") {
      if (type === "answer" && s.role === "initiator" && !("in_reply_to" in m)) {
        // §12.5 rule 3 (after our cancel) / §12.7 rule 4 (the invite was answered, however the call then ended) /
        // §12.4 (an attempt that was never answered): never resurrect
        const reason = s.endedBy === "cancel" ? "session.cancelled" : s.answered ? "session.already-answered" : "session.failed";
        return this.send("bye", m["from"] as string, { session: id, reason });
      }
      return void this.emit.push({ drop: "ended-session" });
    }
    if (s.role === "initiator") this.recvAsInitiator(id, s, m);
    else this.recvAsResponder(id, s, m);
  }

  /**
   * Whether the device is on the invited side of a session we initiated: the invite's `to` when that names a device,
   * else every device acting for the identity it names.
   *
   * Spec: §12.2 "Who may send a session's messages" (the invited side), §7.4
   */
  private invitedSide(s: Session, from: string): boolean {
    const isDevice = this.links.has(s.to);
    return isDevice ? from === s.to : this.identityOf(from) === s.to;
  }

  /**
   * The sender test for a message, other than an `error`, that names a session this endpoint holds.
   *
   * Spec: §12.2 "Who may send a session's messages" — `progress` and an `answer`/`reject` replying to the invite: any
   * device of the invited side; `cancel`: any device acting for the initiator; `update`, `info`, `bye` and update
   * replies: the initiating device and, once an answer has been applied, the answering device, each to the other.
   */
  private maySend(s: Session, m: JsonObject): boolean {
    const type = m["type"] as string;
    const from = m["from"] as string;
    if (s.role === "responder") {
      // `s.to` is the device that sent the invite; a cancel may come from any device of its identity (§12.11)
      if (type === "cancel") return this.identityOf(from) === this.identityOf(s.to);
      return from === s.to;
    }
    if (!this.invitedSide(s, from)) return false;
    // a leg's messages always pass: the session's state decides what becomes of one (§12.7 rules 4 and 5)
    if (type === "progress" || ((type === "answer" || type === "reject") && !("in_reply_to" in m))) return true;
    // before an answer is applied the invited side has no answering device, and the state rules meet the message
    // (§12.4); afterwards only the answering device may send
    return !s.answered || from === s.peer;
  }

  /**
   * The sender test for a session-scoped `error`.
   *
   * Spec: §12.2 "Who may send a session's messages" — the other party (the invited side before an answer is applied,
   * the answering device after it; at the responder, the initiating device), or the relay the receiver's invite went
   * through, and from that relay only with a `transport.*` reason.
   */
  private maySendError(s: Session, m: JsonObject): boolean {
    const from = m["from"] as string;
    if (this.fromRelay(m)) return true;
    if (s.role === "responder") return from === s.to;
    return s.answered ? from === s.peer : this.invitedSide(s, from);
  }

  /** Spec: §12.2 — an `error` from the relay our invites go through, with a reason whose category is `transport`. */
  private fromRelay(m: JsonObject): boolean {
    return this.ctx.relay !== undefined && m["from"] === this.ctx.relay
      && typeof m["reason"] === "string" && m["reason"].split(".")[0] === "transport";
  }

  /**
   * A received `error` is surfaced and changes nothing — except the relay's own
   * `transport.no-response`, which is the attempt outcome when every leg stayed silent.
   * Spec: §12.7 rule 6 (spec-gap 76) — no `cancel` follows: the relay has closed every leg.
   */
  private recvError(m: JsonObject): void {
    const id = m["session"] as string | undefined;
    const s = id !== undefined ? this.sessions.get(id) : undefined;
    // §12.2: an error naming a held session from a sender that is no party to it is dropped and changes nothing
    if (s && !this.maySendError(s, m)) return void this.emit.push({ drop: "not-a-party" });
    const attempt = s?.role === "initiator" && (s.state === "INVITING" || s.state === "PROCEEDING");
    // §12.7 rule 6: `transport.no-response` ends an attempt only from the relay the invite went through (§12.2)
    if (m["reason"] !== "transport.no-response" || !s || !attempt || !this.fromRelay(m)) return void this.emit.push({ ui: "error", reason: m["reason"]! });
    this.stopAll(id!);
    s.endedBy = "other";
    this.end(id!, s, "transport.no-response");
  }

  /** Spec: §15.1 — what is surfaced is the effective reason: an unrecognized category reads as `session.failed`. */
  private reasonOf(m: JsonObject): string {
    return effectiveReason(m["reason"] as string, m["type"] as string).reason;
  }

  private recvAsInitiator(id: string, s: Session, m: JsonObject): void {
    const type = m["type"] as string;
    const pre = s.state === "INVITING" || s.state === "PROCEEDING";
    if (type === "progress" && pre) return this.recvProgress(id, s, m);
    if (type === "answer" && pre && !("in_reply_to" in m)) { // an answer naming an update is an update reply (§12.8), invalid before ACTIVE
      this.stopAll(id);
      s.state = "ACTIVE";
      s.answered = true;
      s.peer = m["from"] as string;
      s.media = true;
      this.emit.push({ media: "start" });
      this.emit.push({ ui: "answered", answered_by: effectiveAnsweredBy(m["answered_by"] as string) });
      // §12.7 rule 3: identity-addressed invite → cancel answered-elsewhere to the invite's `to`
      if (s.peer !== s.to) this.send("cancel", s.to, { session: id, reason: "session.answered-elsewhere" });
      return;
    }
    if (type === "reject" && pre && !("in_reply_to" in m)) { // likewise: a reject naming an update is an update reply
      this.stopAll(id);
      s.endedBy = "other";
      return this.end(id, s, this.reasonOf(m));
    }
    if (s.state === "ACTIVE") {
      if (type === "answer" && !("in_reply_to" in m) && m["from"] !== s.peer) {
        // §12.7 rule 4: exactly one answer is ever applied
        return this.send("bye", m["from"] as string, { session: id, reason: "session.already-answered" });
      }
      if (this.recvActive(id, s, m)) return;
    }
    this.invalidState(m);
  }

  /** §12.9 / §12.10 timer adjustments on `progress`. */
  private recvProgress(id: string, s: Session, m: JsonObject): void {
    const status = effectiveStatus(m["status"] as string);
    s.state = "PROCEEDING";
    this.stop("T-Establish", id);
    this.emit.push({ ui: "progress", status });
    if (status === "queued") {
      s.requeues += 1;
      if (s.requeues > MAX_REQUEUES) {
        // §12.10: a queued beyond the limit is treated as T-Queue expiry
        this.stopAll(id);
        return this.timeoutCancel(id, s);
      }
      this.stop("T-Ring", id);
      this.timers.stop("T-Queue", id); // a restart emits only `start`
      return this.start("T-Queue", id, Math.min(m["queue_timeout"] as number, T_QUEUE_CAP));
    }
    const ringRunning = this.timers.running("T-Ring", id);
    const queueRunning = this.timers.running("T-Queue", id);
    if (status === "ringing") {
      s.requeues = 0;
      this.stop("T-Queue", id);
      const restart = typeof m["ring_timeout"] === "number";
      if (restart) this.timers.stop("T-Ring", id);
      if (restart) this.start("T-Ring", id, clamp(m["ring_timeout"] as number, T_RING_BOUNDS));
      else if (!ringRunning) this.start("T-Ring", id, this.ctx.timers?.t_ring ?? T_RING);
      return;
    }
    // §12.9: trying/forwarded start T-Ring when nothing bounds PROCEEDING yet
    if (!ringRunning && !queueRunning) this.start("T-Ring", id, this.ctx.timers?.t_ring ?? T_RING);
  }

  private recvAsResponder(id: string, s: Session, m: JsonObject): void {
    const type = m["type"] as string;
    if (type === "cancel") {
      const reason = this.reasonOf(m);
      if (s.state === "OFFERED") return this.end(id, s, reason);
      if (s.state === "ALERTING") {
        this.stop("T-Ring-Local", id);
        // §12.11: answered-elsewhere MUST NOT surface as a missed call
        if (reason !== "session.answered-elsewhere") this.emit.push({ ui: "missed_call" });
        return this.end(id, s, reason);
      }
      // §12.5 rule 2: crossed if the initiator has not spoken since our answer; otherwise late
      // Impl: `session.answered-elsewhere` is for the legs that did not answer (§12.7 rule 3); at the
      // answering leg it is never a crossed withdrawal, so it is invalid for the state.
      if (s.state === "ACTIVE" && !s.initiatorSpoke && reason !== "session.answered-elsewhere") return this.end(id, s, reason);
      return this.invalidState(m);
    }
    if (s.state === "ACTIVE") {
      s.initiatorSpoke = true;
      if (this.recvActive(id, s, m)) return;
    }
    this.invalidState(m);
  }

  /** Messages valid in ACTIVE for either role: bye, update and its replies, info. */
  private recvActive(id: string, s: Session, m: JsonObject): boolean {
    const type = m["type"] as string;
    if (type === "bye") {
      this.end(id, s, this.reasonOf(m));
      return true;
    }
    if (type === "info") {
      // §12.12: an unrecognized `about` is ignored silently
      this.emit.push(KNOWN_ABOUT.includes(m["about"] as string) ? { info: { about: m["about"]! } } : { drop: "unknown-about" });
      return true;
    }
    if (type === "update") {
      const theirs = m["id"] as string;
      if (s.outstanding?.direction === "inbound") {
        // §12.8 rule 4: second update before the first resolves — process neither
        s.outstanding = null;
        this.send("error", m["from"] as string, { session: id, reason: "session.update-pending", in_reply_to: theirs });
      } else if (s.outstanding && s.outstanding.id < theirs) {
        // §12.8 rule 3: glare — the smaller id proceeds
        this.send("reject", m["from"] as string, { session: id, reason: "session.glare", in_reply_to: theirs });
      } else {
        if (s.outstanding) this.emit.push({ ui: "update_rejected", reason: "session.glare" });
        s.outstanding = { id: theirs, direction: "inbound" };
        s.updateHolds = m["hold"] === true; // counts once we answer it (§12.8 "Hold" rule 3)
        // vectors README, "Update expiry": the trace's expires_at, or 30 s after its receipt
        s.updateExpires = typeof m["expires_at"] === "number" ? m["expires_at"] : this.now + 30;
        this.emit.push({ ui: "update_offered" });
        // §14.4: an update may escalate a screening answer; the new `answered_by` is surfaced
        if (typeof m["answered_by"] === "string") this.emit.push({ ui: "answered", answered_by: effectiveAnsweredBy(m["answered_by"]) });
      }
      return true;
    }
    if ((type === "answer" || type === "reject") && "in_reply_to" in m) {
      if (s.outstanding?.direction !== "outbound" || s.outstanding.id !== m["in_reply_to"]) {
        this.emit.push({ drop: "stale-update-reply" });
      } else {
        s.outstanding = null;
        if (type === "reject") {
          // §12.8 rule 5, and "Hold" rule 2: whoever held before still does, and we do if this update was our hold
          this.emit.push({ ui: "update_rejected", reason: this.reasonOf(m) });
        } else {
          this.emit.push({ media: "apply_update" });
          // §12.8 "Hold" rule 2: our update without the mark, answered, ends our hold. Rule 3: the answer says whether
          // the peer holds
          // Impl: an answer without the mark from a peer that held says that it no longer does. Rule 2 has a hold end
          // with an `update`, but rule 3 takes a party at its last word, and rule 5 has a party that holds mark its answer.
          this.setHold(s, { self: s.updateHolds === true, peer: m["hold"] === true, audioAgreed: true });
        }
      }
      return true;
    }
    return false;
  }

  /**
   * An inbound `invite`: a new session, or none.
   *
   * Spec: §12.4 "An `invite` for a session already held" (2.0, spec-gap 259), which is judged first; then §12.9 (expiry),
   * §19.4 (first contact), §12.6 (glare)
   */
  private recvInvite(m: JsonObject): void {
    const id = m["id"] as string;
    const from = m["from"] as string;
    const fresh = (state: State): Session => ({
      role: "responder", state, to: from, peer: from, inviteExpires: m["expires_at"] as number | undefined,
      outstanding: null, hold: NO_HOLD, media: false, requeues: 0, initiatorSpoke: false,
    });
    const existing = this.sessions.get(id);
    const inviter = this.identityOf(from);
    const outstandingToInviter = (s: Session): boolean =>
      s.role === "initiator" && (s.state === "INVITING" || s.state === "PROCEEDING") && this.identityOf(s.to) === inviter;
    if (existing && !outstandingToInviter(existing)) {
      // §12.4 (spec-gap 259): judged before anything that would refuse the invite, whoever sent it; the session held
      // does not change. Only an attempt of ours to the sender's own identity under the same id is glare (§12.6).
      if (existing.state === "ENDED") return void this.emit.push({ drop: "ended-session" });
      return this.invalidState(m);
    }
    // The invite is refused as it comes, in the order that holds for any glare: expiry, first contact, glare.
    // When it has the id of our own attempt, a refusal leaves that attempt as it is (§12.4, spec-gap 259).
    const refuse = (reason: string): void => {
      if (!existing) this.sessions.set(id, fresh("ENDED"));
      this.send("reject", from, { session: id, reason });
    };
    // §12.9 (spec-gap 141): an invite is expired when now >= expires_at
    if (typeof m["expires_at"] === "number" && m["expires_at"] <= this.now) {
      return refuse("session.expired");
    }
    if (this.ctx.policy?.first_contact_required && !this.admitted(m)) return refuse("policy.first-contact-required");
    // §12.6: glare with our own outstanding invites to the same identity. Every live attempt of ours to it is a
    // rival, and the smallest id among all the invites wins.
    const rivals = [...this.sessions.entries()]
      .filter(([, s]) => outstandingToInviter(s))
      .sort(([a], [b]) => (a < b ? -1 : 1));
    if (rivals.length > 0) {
      const first = rivals[0]![0];
      if (first < id) {
        // ours wins: theirs is rejected, and we carry on as initiator.
        // Also when theirs has the id of a later attempt of ours (§12.4, spec-gap 259), which goes on as any later attempt does
        // when an earlier one of ours wins; the session under that id stays ours.
        return refuse("session.glare");
      }
      // each of our invites lost, so each is withdrawn, in id order
      for (const [ours, s] of rivals) {
        this.stopAll(ours);
        this.send("cancel", s.to, { session: ours, reason: "session.glare" });
        s.endedBy = "cancel";
        this.end(ours, s, "session.glare");
      }
      if (first === id) {
        // Impl: equal ids share one session key; the outbound session is the one kept
        this.send("reject", from, { session: id, reason: "session.glare" });
        return void this.emit.push({ ui: "glare_retry" });
      }
    }
    this.sessions.set(id, fresh("OFFERED"));
    this.emit.push({ ui: "offered" });
  }

  /** §19.4: a live grant with `dsip.invite` issued to the inviting identity admits the invite. The invite's `grant`
   *  reference only helps find it: it never admits and never refuses on its own (spec-gap 151). */
  private admitted(invite: JsonObject): boolean {
    const identity = this.identityOf(invite["from"] as string);
    if ((this.ctx.policy?.allow ?? []).includes(identity)) return true;
    return [...this.grantsIssued.values()].some(
      (g) => g.grantee === identity && g.valid_until > this.now && g.scope.includes("dsip.invite"),
    );
  }

  private recvIntroduction(m: JsonObject): void {
    const id = m["id"] as string;
    const identity = this.identityOf(m["from"] as string);
    if (this.answered.has(id)) return void this.emit.push({ drop: "duplicate-introduction" });
    const token = m["contact_token"];
    const grantId = typeof token === "string" ? this.tokens.get(token) : undefined;
    if (grantId !== undefined) {
      // §19.4: tokens are single-use; the first introduction carrying one is auto-granted
      this.tokens.delete(token as string);
      this.answered.add(id);
      this.emit.push({ ui: "introduction_received", from: identity, token: true });
      return this.issueGrant(id, identity, grantId, ["dsip.invite"], this.now + 31536000);
    }
    this.requests.set(id, { device: m["from"] as string, identity });
    this.answered.add(id);
    // §19.4: a requests surface, never a ring
    this.emit.push({ ui: "introduction_received", from: identity });
  }

  private readonly answered = new Set<string>();

  private recvIntroductionOutcome(m: JsonObject): void {
    const intro = m["session"] as string;
    const by = this.identityOf(m["from"] as string);
    const followed = this.grantsHeld.get(intro);
    const sentTo = this.pendingSent.get(intro);
    // Spec: §19.4 (2.0, spec-gap 239) — the answer to an introduction is the introduced identity's: it answers only
    // when its signer acts for the identity the introduction was sent to (its `to`, or the identity that device acts
    // for); from anyone else it is handled as one that names nothing, and the request stays pending
    if (sentTo !== undefined && this.identityOf(sentTo) === by) {
      this.pendingSent.delete(intro);
    } else if (m["type"] === "grant" && followed !== undefined && followed.by === by && followed.valid_until > this.now) {
      // §19.4 (spec-gap 150): a grant following a live grant we hold from the same identity replaces it
      this.grantsHeld.delete(intro);
    } else {
      return void this.emit.push({ drop: "unknown-introduction" });
    }
    if (m["type"] === "grant") {
      this.grantsHeld.set(m["id"] as string, { by, valid_until: m["valid_until"] as number, scope: (m["scope"] as string[] | undefined) ?? [] });
      // P§12.4: the keys it carried; per scope, those of the two highest epochs are kept
      for (const k of (m["presence_keys"] as Json[] | undefined) ?? []) {
        const kid = parseKid(k);
        if (kid === undefined) continue;
        const scopes = this.heldKeys.get(by) ?? new Map<string, Set<number>>();
        this.heldKeys.set(by, scopes);
        const epochs = scopes.get(kid[0]) ?? new Set<number>();
        scopes.set(kid[0], epochs);
        epochs.add(kid[1]);
        while (epochs.size > 2) epochs.delete(Math.min(...epochs));
      }
      this.emit.push({ ui: "granted", by: this.identityOf(m["from"] as string) });
    } else {
      this.emit.push({ ui: "introduction_rejected", reason: this.reasonOf(m) });
    }
  }
}
