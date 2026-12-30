/**
 * The two stateful sides of the subscription protocol: the authority that holds publication
 * records and presence for its targets, and the subscriber.
 *
 * Spec: §9.3 (subscribe/notify, soft state, seq-ordered notifies, anti-enumeration; v0.17: presence is private by
 * default), §19.4 (v0.17: `presence_audience` on a grant, `grant-revocation`), §22.1
 * (publication records: publisher binding, stream-id namespace, newer ULID replaces), §22.3
 * (provenance statements attach to a record and never replace its publisher); Presence Profile P§3 (a device's
 * signed record published to its authority: refusals in order, the body with `records`, expiry, the unbind grace,
 * notifying on body changes), P§4 (`seq` per `(subject, device)`), P§6 (admission order, audiences, the body per
 * subscription), P§7 (a share's `valid_until`, revocation), P§8 (lifetime bounds, T-Presence-Grace, the
 * publish interval), P§12.6 (sealed records kept and routed as plain ones, given only to subscriptions that
 * listed `presence/0.2`), P§13.2 (2.0, spec-gap 275: resting records, kept while the authority can wake the device
 * and shown while it holds no ordinary record in their place; given only to subscriptions that listed `presence/0.3`).
 */
import type { Json, JsonObject } from "./did.js";
import { byCodePoint } from "./recording/recording.js";

interface Publication {
  id: string;
  publisher: string;
  state: string;
  variants: string[];
  expires?: number;
  provenance: string[];
}

/** One presence record, as the authority holds it: the current record of a `(subject, device, audience)`. Spec: P§3, P§6 */
interface PresenceRecord {
  id: string;
  device: string;
  /** Absent: the record names no audience, which counts as an audience of its own. Spec: P§6 */
  audience?: string;
  /** A plain record's state. A sealed one carries `kid` and `sealed_state` instead, which the authority never opens. Spec: P§12.2, P§12.6 */
  state?: string;
  kid?: string;
  sealed_state?: string;
  seq: number;
  expires_at: number;
  /** A resting record: what is shown of the device while it sleeps. A record without it is ordinary. Spec: P§13.1 */
  resting?: boolean;
}

/** Subject → {@link recordKey} → record. */
type RecordStore = Map<string, Map<string, PresenceRecord>>;

/** Spec: P§8 — T-Presence-Grace default, seconds. */
export const PRESENCE_GRACE_DEFAULT_S = 60;
/** Spec: §13.3 — the RECOMMENDED `offline_retention_s`, used when the trace context gives none, seconds. */
const OFFLINE_RETENTION_DEFAULT_S = 86_400;
/** Spec: P§8 — record lifetime bounds (`expires_at − issued_at`), seconds. */
export const PRESENCE_LIFETIME_MIN_S = 60;
/** Spec: P§8 — record lifetime upper bound, seconds. */
export const PRESENCE_LIFETIME_MAX_S = 3600;
/** Spec: P§8 (T-Presence-Rest), P§13.2 — a resting record's lifetime upper bound, seconds. */
export const PRESENCE_REST_MAX_S = 86_400;
/** Spec: P§8 — least interval between two accepted records of one device and audience, seconds. */
export const PRESENCE_PUBLISH_INTERVAL_S = 5;

/**
 * The event classes this authority serves. Spec: §9.3 (2.0, spec-gap 238) — any other entry of `events`
 * contributes nothing: it admits nothing, caps nothing and has no body.
 */
const SERVED_CLASSES = ["presence", "publication"] as const;
type ServedClass = (typeof SERVED_CLASSES)[number];

interface Subscription {
  id: string;
  device: string;
  subscriber: string;
  target: string;
  events: string[];
  seq: number;
  expires_at: number;
  /** Admitted as one of the subject's own devices: sees every record. Spec: P§6 rule 1 */
  own?: boolean;
  /** The admitting grant, under P§6 rule 2. Spec: P§6, P§7 */
  grant?: { id: string; valid_until: number };
  /** The audience fixed at admission. Spec: P§6 */
  audience?: string;
  /** Its `subscribe` listed `presence/0.2` in `profiles`: it is given sealed records. Spec: P§12.6 */
  sealed?: boolean;
  /** Its `subscribe` listed `presence/0.3` in `profiles`: it is given resting records. Spec: P§13.2 */
  resting?: boolean;
  /** The last presence body sent, for "notified exactly when its own body changes". Spec: P§6 */
  lastBody?: string;
}

/** Trace context shared by both components. */
export interface BroadcastContext {
  start: number;
  identities?: Record<string, string>;
  /** T-Presence-Grace, seconds (default 60). Spec: P§8 */
  presence_grace?: number;
  /** How long a target is known after its last binding ended, seconds (default 86,400). Spec: §9.3, §13.3 */
  offline_retention_s?: number;
}

/** The key a record is held under, and its key in the `presence` snapshot: `device` or `device/audience`. */
function recordKey(device: string, audience: string | undefined): string {
  return audience === undefined ? device : `${device}/${audience}`;
}

/** The key a grace is held under: the identity the ended binding was for, and the device. Spec: P§3, §13.2 (spec-gap 250) */
function graceKey(identity: string, device: string): string {
  return `${identity}\n${device}`;
}

/** P§6 order: by device, then by audience, a record without one first. */
function recordOrder(a: PresenceRecord, b: PresenceRecord): number {
  const d = byCodePoint(a.device, b.device);
  if (d !== 0) return d;
  if (a.audience === b.audience) return 0;
  if (a.audience === undefined) return -1;
  if (b.audience === undefined) return 1;
  return byCodePoint(a.audience, b.audience);
}

/** A target's authority: its relay or domain endpoint. */
export class Authority {
  private now: number;
  private emit: Json[] = [];
  private readonly policy = new Map<string, { mode: string; allow: string[]; audience?: string }>();
  private readonly capabilities = new Map<string, string>(); // token → target
  private readonly publications = new Map<string, Publication>();
  private subscriptions: Subscription[] = [];
  private readonly bound = new Map<string, string>(); // device → identity
  /**
   * Identity → when a binding of one of its devices last ended; dropped once the retention window has passed.
   * Spec: §9.3, §13.3 (2.0, spec-gap 249) — a target is seen while bound, and for `offline_retention_s` after its
   * last binding ended.
   */
  private readonly lastEnded = new Map<string, number>();
  /** The ordinary records. */
  private readonly records: RecordStore = new Map();
  /** The resting records, kept beside the ordinary ones. Spec: P§13.2 */
  private readonly resting: RecordStore = new Map();
  /** Devices with a wake registration that serves calls: those this authority can wake. Spec: P§13.2, W§4.2 */
  private readonly wakeable = new Set<string>();
  /**
   * {@link graceKey} → when the unbind grace runs out. Spec: P§3, P§6 — the grace is per device.
   * Spec: §13.2 (2.0, spec-gap 250) — and of the binding that ended: a binding for another identity does not cancel it.
   */
  private readonly graceUntil = new Map<string, number>();
  private readonly lastAccepted = new Map<string, number>(); // recordKey → when its last ordinary record was accepted
  private readonly lastResting = new Map<string, number>(); // recordKey → when its last resting record was accepted (P§13.2)
  /** `target identity \n grant id` → the grant's `valid_until`. Spec: P§7 */
  private readonly revoked = new Map<string, number>();

  constructor(private readonly ctx: BroadcastContext) {
    this.now = ctx.start;
  }

  /** Apply one trace event; returns the ordered emissions. */
  step(e: JsonObject): Json[] {
    this.emit = [];
    if ("advance" in e) this.advance(e["advance"] as number);
    else if ("recv" in e) this.recv(e["recv"] as JsonObject);
    else if (e["local"] === "policy") {
      this.policy.set(e["target"] as string, {
        mode: e["mode"] as string, allow: (e["allow"] ?? []) as string[],
        ...(typeof e["audience"] === "string" ? { audience: e["audience"] } : {}),
      });
    } else if (e["local"] === "issue_capability") this.capabilities.set(e["token"] as string, e["target"] as string);
    else if (e["relay"] === "bind" || e["relay"] === "unbind") this.bindingChange(e);
    else if (e["wake"] === "registered" || e["wake"] === "ended") this.registration(e);
    else if (e["restart"] === true) this.restart();
    else throw new Error(`unknown authority event ${JSON.stringify(e)}`);
    return this.emit;
  }

  /** The snapshot members a step's `expect` names, in full. */
  snapshot(expect: JsonObject): JsonObject {
    const out: JsonObject = {};
    if ("publications" in expect) {
      out["publications"] = Object.fromEntries(
        [...this.publications].map(([stream, p]) => [stream, { publication: p.id, publisher: p.publisher, state: p.state }]),
      );
    }
    if ("subscriptions" in expect) {
      out["subscriptions"] = Object.fromEntries(
        this.subscriptions.map((s) => [s.id, {
          subscriber: s.subscriber, target: s.target, events: s.events, seq: s.seq, expires_at: s.expires_at,
          ...(s.own ? { own: true } : {}),
          ...(s.grant ? { grant: s.grant.id } : {}),
          ...(s.audience !== undefined ? { audience: s.audience } : {}),
          ...(s.sealed ? { sealed: true } : {}),
          ...(s.resting ? { resting: true } : {}),
        }]),
      );
    }
    if ("presence" in expect) out["presence"] = this.recordsSnapshot(this.records);
    if ("resting" in expect) out["resting"] = this.recordsSnapshot(this.resting);
    return out;
  }

  /** The records of one store by subject and key; the grace is of ordinary records only (P§13.2). */
  private recordsSnapshot(store: RecordStore): JsonObject {
    const out: JsonObject = {};
    for (const [subject, held] of store) {
      if (held.size === 0) continue;
      out[subject] = Object.fromEntries(
        [...held].map(([key, r]) => {
          const grace = r.resting ? undefined : this.graceUntil.get(graceKey(subject, r.device));
          const form: JsonObject = r.state !== undefined ? { state: r.state } : { kid: r.kid! };
          return [key, { seq: r.seq, ...form, expires_at: r.expires_at, ...(grace !== undefined ? { grace_until: grace } : {}) }];
        }),
      );
    }
    return out;
  }

  private identityOf(did: string): string {
    return this.ctx.identities?.[did] ?? did;
  }

  /**
   * The class whose body a subscription's notifies carry.
   * Spec: §9.3 (2.0, spec-gap 238) — the body of a `notify` is that of a named class the authority serves, never a
   * default: the publication body when `publication` is named, else the presence body (an admitted subscription
   * names at least one of the two). A class this authority does not serve has no body.
   */
  private bodyClass(s: Subscription): ServedClass {
    return s.events.includes("publication") ? "publication" : "presence";
  }

  private body(s: Subscription, event: ServedClass): JsonObject {
    if (event === "presence") return this.presenceBody(s);
    const p = this.publications.get(s.target)!;
    return { event, state: p.state, publication: p.id, ...(p.provenance.length ? { provenance: p.provenance } : {}) };
  }

  /** §9.3: notifies are seq-ordered per subscription. */
  private notify(s: Subscription, terminal?: string): void {
    const event = this.bodyClass(s);
    s.seq += 1;
    const body = this.body(s, event);
    if (event === "presence") s.lastBody = JSON.stringify(body);
    this.emit.push({
      send: {
        type: "notify", to: s.device, subscription: s.id, seq: s.seq,
        state: terminal ? "terminated" : "active", ...(terminal ? { reason: terminal } : {}),
        body,
      },
    });
  }

  /**
   * Spec: P§6 — a subscription sees the records with no audience, those of its own audience, and, when own, all.
   * Spec: P§12.6 — but no sealed record unless its `subscribe` listed `presence/0.2`, own or not.
   * Spec: P§13.2 "To whom" — and no resting record unless it listed `presence/0.3`, own or not.
   */
  private sees(s: Subscription, r: PresenceRecord): boolean {
    if (r.resting === true && s.resting !== true) return false;
    if (r.sealed_state !== undefined && s.sealed !== true) return false;
    return s.own === true || r.audience === undefined || r.audience === s.audience;
  }

  /**
   * The presence body for one subscription. Spec: §9.3, P§3, P§6 — computed over what the subscription sees: the
   * state is the authority's assertion, `available` when any bound device of the subject holds no record the
   * subscription sees; `records`, ordered by device then audience (none first), when it sees any.
   * Spec: P§13.2 "In the body" — a resting record takes part while the authority holds no ordinary record for the same
   * `(subject, device, audience)`, and then stands where that one would. It is what the authority holds that counts, not
   * what the subscription sees: an ordinary record sealed out of its sight still hides the resting one.
   * Impl: device and audience order is code-point order; a record is carried as the vectors README's
   * `{id, device, state, seq, expires_at, audience?}` summary of the signed envelope.
   */
  private presenceBody(s: Subscription): JsonObject {
    const ordinary = this.records.get(s.target);
    const resting = [...(this.resting.get(s.target) ?? [])].filter(([key]) => !ordinary?.has(key)).map(([, r]) => r);
    const visible = [...(ordinary?.values() ?? []), ...resting].filter((r) => this.sees(s, r)).sort(recordOrder);
    const asserted = [...this.bound].some(([device, identity]) => identity === s.target && !visible.some((r) => r.device === device));
    const body: JsonObject = { event: "presence", state: asserted ? "available" : "offline" };
    if (visible.length > 0) {
      body["records"] = visible.map((r) => ({
        id: r.id, device: r.device, seq: r.seq, expires_at: r.expires_at,
        ...(r.state !== undefined ? { state: r.state } : { kid: r.kid!, sealed_state: r.sealed_state! }),
        ...(r.audience !== undefined ? { audience: r.audience } : {}),
        ...(r.resting ? { resting: true } : {}),
      }));
    }
    return body;
  }

  /**
   * Spec: P§3, P§6 — after an event that may change presence, every presence subscription whose own body changed
   * since its last notify gets one.
   * Impl: subjects in order (P§3), then subscription order within a subject, read as subscription-id code-point
   * order (the order `state/presence-audiences` expects).
   * Spec: vectors README, "Classes" (one body) — a subscription naming both `presence` and `publication` carries the publication body (§9.3, spec-gap
   * 238): it is notified when the publication changes and not when presence does, so it is not notified here.
   */
  private notifyChanged(): void {
    const order = this.subscriptions
      .filter((s) => this.bodyClass(s) === "presence")
      .sort((a, b) => byCodePoint(a.target, b.target) || byCodePoint(a.id, b.id));
    for (const s of order) {
      if (s.lastBody !== JSON.stringify(this.presenceBody(s))) this.notify(s);
    }
  }

  private notifyAll(target: string, event: ServedClass): void {
    for (const s of this.subscriptions) if (s.target === target && s.events.includes(event)) this.notify(s);
  }

  private setState(stream: string, p: Publication, state: string): void {
    p.state = state;
    this.emit.push({ publication: { stream, state } });
    this.notifyAll(stream, "publication");
  }

  /** Ends subscriptions with a terminal notify, in subscription (id) order. Spec: §9.3, P§7 */
  private terminate(ended: Subscription[], reason: string): void {
    for (const s of [...ended].sort((a, b) => byCodePoint(a.id, b.id))) {
      this.notify(s, reason);
      this.subscriptions = this.subscriptions.filter((x) => x !== s);
    }
  }


  private advance(seconds: number): void {
    this.now += seconds;
    for (const [stream, p] of this.publications) {
      // §8.3 / §22.1: a record past expiration is invalid — subscribers are told
      if (p.state === "live" && p.expires !== undefined && p.expires <= this.now) this.setState(stream, p, "expired");
    }
    // §9.3: subscriptions are soft state; a lapsed one ends with a terminal notify. P§7: a subscription admitted
    // by a grant ends when the clock reaches its valid_until (§12.9, exclusive), with policy.terminated; one that
    // lapses at the same instant ends with session.expired instead.
    // Impl: one pass over the subscriptions in subscription-id order, each ending by the first of the two that
    // applies to it (not every lapse before every share end), before record drops; the order the Python harness
    // was observed to take through probe vectors, where the README says only "after lapses (which win)".
    for (const s of [...this.subscriptions].sort((a, b) => byCodePoint(a.id, b.id))) {
      const reason = s.expires_at <= this.now ? "session.expired"
        : s.grant !== undefined && s.grant.valid_until <= this.now ? "policy.terminated" : undefined;
      if (reason === undefined) continue;
      this.notify(s, reason);
      this.subscriptions = this.subscriptions.filter((x) => x !== s);
    }
    // P§7: a revocation is kept until the grant's valid_until.
    for (const [key, until] of this.revoked) if (until <= this.now) this.revoked.delete(key);
    // P§3, P§6: each record past its expires_at, and every record of a device whose unbind grace has run out,
    // is dropped and its seq forgotten.
    for (const [subject, held] of this.records) {
      for (const [key, r] of [...held]) {
        const grace = this.graceUntil.get(graceKey(subject, r.device));
        if (r.expires_at <= this.now || (grace !== undefined && grace <= this.now)) held.delete(key);
      }
    }
    // P§13.2 "Kept until": a resting record goes at its own expires_at; the end of a grace leaves it.
    for (const held of this.resting.values()) {
      for (const [key, r] of [...held]) if (r.expires_at <= this.now) held.delete(key);
    }
    // P§3: the grace is the device's, from its first unbind; it outlives a record that expires meanwhile, so a record
    // accepted within it is still dropped when it runs out.
    for (const [key, until] of this.graceUntil) if (until <= this.now) this.graceUntil.delete(key);
    // §9.3, §13.3 (spec-gap 249): at exactly `offline_retention_s` after its last binding ended a target is still known.
    const retention = this.ctx.offline_retention_s ?? OFFLINE_RETENTION_DEFAULT_S;
    for (const [identity, ended] of this.lastEnded) if (this.now - ended > retention) this.lastEnded.delete(identity);
    this.notifyChanged();
  }

  /**
   * A device binds to or unbinds from this relay, the source of the authority's assertion (§9.3).
   * Spec: P§3, P§6 — an unbound device keeps its records for T-Presence-Grace (0 drops them at the unbind),
   * counted from the first unbind; a bind within the grace keeps them as if the device had never left. The grace
   * is per device and covers all of its records. Subscribers hear only a changed body.
   * Spec: §13.2 (2.0, spec-gap 250) — a device has one binding: a bind for another identity first ends the earlier
   * one as its unbind would, its notifies first; an unbind of the earlier one after that does nothing.
   * Impl (spec-gap 250): an unbind of a device with no binding at all ends none, but starts the grace of the records it published
   * for that identity (P§3 speaks of "a device that unbinds"; the vectors README, of "a device holding a record").
   */
  private bindingChange(e: JsonObject): void {
    const identity = e["identity"] as string;
    const device = e["device"] as string;
    const before = this.bound.get(device);
    if (e["relay"] === "bind") {
      if (before !== undefined && before !== identity) this.unbind(device, before);
      this.bound.set(device, identity);
      this.graceUntil.delete(graceKey(identity, device));
      this.notifyChanged();
    } else if (before === identity) {
      this.unbind(device, identity);
    } else if (before === undefined) {
      this.startGrace(device, identity);
      this.notifyChanged();
    }
  }

  /**
   * The authority took a wake registration of a device, in place of any earlier one, or the registration ended.
   * Spec: P§13.2 (2.0, spec-gap 275) — it can wake a device whose registration's `kinds` are absent or include `call`;
   * once it cannot, the device's resting records are dropped, which notifies like any drop.
   */
  private registration(e: JsonObject): void {
    const device = e["device"] as string;
    const kinds = e["kinds"];
    if (e["wake"] === "registered" && (kinds === undefined || (Array.isArray(kinds) && kinds.includes("call")))) {
      this.wakeable.add(device);
      return;
    }
    this.wakeable.delete(device);
    for (const held of this.resting.values()) {
      for (const [key, r] of [...held]) if (r.device === device) held.delete(key);
    }
    this.notifyChanged();
  }

  /**
   * End a device's binding: its records there enter their grace, and the identity's retention window starts.
   * Spec: §9.3, §13.3 (2.0, spec-gap 249) — the window runs from the end of the identity's last binding.
   */
  private unbind(device: string, identity: string): void {
    this.bound.delete(device);
    this.lastEnded.set(identity, this.now);
    this.startGrace(device, identity);
    this.notifyChanged();
  }

  /**
   * Spec: P§3 — the grace runs from the first unbind; 0 drops the device's records at once.
   * Spec: P§13.2 — it is of the ordinary records only: a resting record is not dropped by an unbind and starts none.
   */
  private startGrace(device: string, identity: string): void {
    const held = this.records.get(identity);
    const mine = [...(held ?? [])].filter(([, r]) => r.device === device);
    const key = graceKey(identity, device);
    if (mine.length > 0 && !this.graceUntil.has(key)) {
      const grace = this.ctx.presence_grace ?? PRESENCE_GRACE_DEFAULT_S;
      if (grace === 0) for (const [k] of mine) held!.delete(k);
      else this.graceUntil.set(key, this.now + grace);
    }
  }

  /**
   * The authority stops and starts again: every subscription is gone with no `notify`, and every binding; for a
   * device's presence records the restart is its unbind at that instant, so they are held through the grace
   * (P§3: a grace of 0 drops them at the restart; a grace already running runs on). Policies, capabilities,
   * publications, grant revocations and the last accepted record times (per device and audience, P§8) are kept; the
   * clock is not changed; nothing is emitted (vectors README, "Restart").
   * Spec: §12.9 (2.0, spec-gap 235) — "What this specification tells a component to hold in order to refuse
   * something later, it holds across a restart, for as long as it would have held it": grant revocations until
   * `valid_until` (P§7) and the last accepted time of each presence record's device (P§8); "bindings and
   * subscriptions end with the process (… a subscriber renews, §9.3)".
   * Spec: §9.3, §13.3 (2.0, spec-gap 249) — a target seen through a binding stays seen: a binding live at the restart
   * ended then, and the time an earlier one ended is kept, so each window runs on.
   * Spec: P§13.2 (2.0, spec-gap 275) — "Resting records are kept over a restart, as registrations are".
   */
  private restart(): void {
    // Subscriptions first: with none left, the unbinds below have nobody to notify.
    this.subscriptions = [];
    for (const [device, identity] of [...this.bound]) this.unbind(device, identity);
  }

  /**
   * A device publishes its record. Spec: P§3 — refused with `error`, the first that applies:
   * `presence.signer-mismatch` → `presence.lifetime` → `presence.stale` → `policy.rate-limited`; otherwise
   * it replaces the record of its `(subject, device, audience)` (P§6), unacknowledged, and every subscription whose
   * body it changes is notified.
   * Spec: P§3 rule 4, P§6 — the publish interval runs per device and audience from the last accepted record,
   * whether or not that record is still held.
   * Spec: P§13.2 "Accepting" (2.0, spec-gap 275) — a resting record lives 60–86,400 s, and after that rule it is refused
   * `presence.not-wakeable` when the authority cannot wake the device; it is stale against the resting record held only,
   * and its publish interval runs apart from the ordinary records'.
   */
  private presence(m: JsonObject): void {
    const from = m["from"] as string;
    const subject = m["subject"] as string;
    const audience = typeof m["audience"] === "string" ? m["audience"] : undefined;
    const refuse = (reason: string, extra: JsonObject = {}): void =>
      void this.emit.push({ send: { type: "error", to: from, in_reply_to: m["id"]!, reason, ...extra } });
    // P§3 rule 1: the record names its signing device, for the identity that device is delegated by
    // (`context.identities`, the identity its delegation names).
    if (typeof m["device"] !== "string" || m["device"] !== from || subject !== this.identityOf(from)) {
      return refuse("presence.signer-mismatch");
    }
    const resting = m["resting"] === true;
    // P§3 rule 2, P§8: lifetime 60–3,600 s; P§13.2: a resting record's, 60–86,400 s.
    const lifetime = (m["expires_at"] as number) - (m["issued_at"] as number);
    if (lifetime < PRESENCE_LIFETIME_MIN_S || lifetime > (resting ? PRESENCE_REST_MAX_S : PRESENCE_LIFETIME_MAX_S)) return refuse("presence.lifetime");
    if (resting && !this.wakeable.has(from)) return refuse("presence.not-wakeable");
    const store = resting ? this.resting : this.records;
    const accepted = resting ? this.lastResting : this.lastAccepted;
    // P§3 rule 3, P§4, P§6: seq is ordered per (subject, device, audience).
    const key = recordKey(from, audience);
    const held = store.get(subject) ?? new Map<string, PresenceRecord>();
    const current = held.get(key);
    if (current && current.seq >= (m["seq"] as number)) return refuse("presence.stale");
    // P§3 rule 4, P§6, P§8: at most one accepted record per device and audience every 5 s; retry_after is the
    // whole seconds left.
    const last = accepted.get(key);
    if (last !== undefined && this.now - last < PRESENCE_PUBLISH_INTERVAL_S) {
      return refuse("policy.rate-limited", { retry_after: PRESENCE_PUBLISH_INTERVAL_S - (this.now - last) });
    }
    // P§3: a record accepted from a device in its grace keeps the grace running (the grace is the device's).
    held.set(key, {
      id: m["id"] as string, device: from, ...(audience !== undefined ? { audience } : {}),
      // P§12.6: a sealed record is checked and kept as any other; its state stays sealed.
      ...(typeof m["state"] === "string" ? { state: m["state"] } : { kid: m["kid"] as string, sealed_state: m["sealed_state"] as string }),
      seq: m["seq"] as number, expires_at: m["expires_at"] as number,
      ...(resting ? { resting: true } : {}),
    });
    store.set(subject, held);
    accepted.set(key, this.now);
    this.notifyChanged();
  }

  /**
   * A device of the granting identity withdraws a grant. Spec: P§7, §19.4 — not answered; kept until the grant's
   * `valid_until`; every subscription that grant admitted, the grant issued by the revocation signer's identity,
   * ends at once with `terminated` `policy.terminated`, in subscription order.
   * Impl: `grantee` is not checked against the subscriptions the grant admitted (the vectors README's rule names
   * only the signer's identity and the grant id).
   */
  private grantRevocation(m: JsonObject): void {
    const identity = this.identityOf(m["from"] as string);
    const grant = m["grant"] as string;
    const validUntil = m["valid_until"] as number;
    // §12.9: a revocation whose grant has already ended has nothing left to keep.
    if (validUntil > this.now) this.revoked.set(`${identity}\n${grant}`, validUntil);
    this.terminate(this.subscriptions.filter((s) => s.grant?.id === grant && s.target === identity), "policy.terminated");
  }

  private recv(m: JsonObject): void {
    const sender = this.identityOf(m["from"] as string);
    switch (m["type"]) {
      case "publish": {
        const stream = m["stream_id"] as string;
        // §22.1: `publisher` MUST equal the verified identity; stream ids live under the publisher's DID
        if (m["publisher"] !== sender) return void this.emit.push({ drop: "publisher-mismatch" });
        if (!stream.startsWith(`${sender}:`)) return void this.emit.push({ drop: "stream-id-namespace" });
        const current = this.publications.get(stream);
        if (current && (m["id"] as string) <= current.id) return void this.emit.push({ drop: "stale-publication" });
        const record: Publication = {
          id: m["id"] as string, publisher: sender, state: "", provenance: [],
          variants: ((m["variants"] ?? []) as JsonObject[]).map((v) => v["id"] as string),
          expires: m["expires_at"] as number | undefined,
        };
        this.publications.set(stream, record);
        return this.setState(stream, record, m["state"] as string);
      }
      case "unpublish": {
        const stream = m["stream_id"] as string;
        const p = this.publications.get(stream);
        if (m["publisher"] !== sender || (p && p.publisher !== sender)) return void this.emit.push({ drop: "publisher-mismatch" });
        if (!p || p.id !== m["publication"]) return void this.emit.push({ drop: "unknown-publication" });
        return this.setState(stream, p, "withdrawn");
      }
      case "provenance": {
        const stream = m["original_stream"] as string;
        const found = [...this.publications].find(([, p]) => p.id === m["original_publication"]);
        if (!found) return void this.emit.push({ drop: "provenance-unknown-publication" });
        const [recordStream, p] = found;
        if (recordStream !== stream) return void this.emit.push({ drop: "provenance-stream-mismatch" });
        if (m["processor"] !== sender) return void this.emit.push({ drop: "provenance-processor-mismatch" });
        // §22.3: `input_variant` MUST be one the publication advertises (the output is the processor's own)
        for (const k of ["input_variant"]) {
          if (k in m && !p.variants.includes(m[k] as string)) return void this.emit.push({ drop: "provenance-variant-unknown" });
        }
        // §22.3: the statement is attached; the publisher stays the publisher
        p.provenance.push(sender);
        this.emit.push({ provenance: { stream, processor: sender } });
        return this.notifyAll(stream, "publication");
      }
      case "subscribe":
        return this.subscribe(m, sender);
      case "presence":
        return this.presence(m);
      case "grant-revocation":
        return this.grantRevocation(m);
      default:
        throw new Error(`authority cannot receive ${String(m["type"])}`);
    }
  }

  /**
   * P§6 rule 2: the first `dsip-grant` claim that admits, in `claims` order. Spec: P§6, §9.3, §12.9 — it verifies,
   * its signer acts for the target, it is to the subscriber's identity, its scope includes `dsip.subscribe`, its
   * `valid_until` is after now, and the target has not revoked it (P§7). Its delivery expiry is not applied.
   */
  private admittingGrant(m: JsonObject, subscriber: string, target: string): JsonObject | undefined {
    const claims = Array.isArray(m["claims"]) ? (m["claims"] as Json[]) : [];
    for (const c of claims) {
      if (c === null || typeof c !== "object" || Array.isArray(c) || c["type"] !== "dsip-grant") continue;
      const g = c["grant"];
      if (g === null || typeof g !== "object" || Array.isArray(g)) continue;
      const scope = Array.isArray(g["scope"]) ? (g["scope"] as Json[]) : [];
      if (
        g["verified"] !== false &&
        g["identity"] === target &&
        g["to"] === subscriber &&
        scope.includes("dsip.subscribe") &&
        typeof g["valid_until"] === "number" && g["valid_until"] > this.now &&
        !this.revoked.has(`${target}\n${String(g["id"])}`)
      ) return g;
    }
    return undefined;
  }

  /**
   * Whether the authority holds a resting record of the target, shown or not: while it does, it has seen the target, however
   * long ago the last binding ended. An ordinary record in its grace does not count.
   * Spec: §9.3, P§13.2 "A target it has seen" (2.0, spec-gap 275)
   */
  private holdsResting(target: string): boolean {
    return (this.resting.get(target)?.size ?? 0) > 0;
  }

  /** Whether a device is bound for the target, or its last binding ended within retention. Spec: §9.3, §13.3 (spec-gap 249) */
  private seenBound(target: string): boolean {
    return [...this.bound.values()].includes(target) || this.lastEnded.has(target);
  }

  /**
   * Admission. Spec: §9.3 — a target never seen and an unauthorized subscriber get the identical reject. For
   * `presence`, P§6 — the first that applies: (1) the subject's own devices (every audience), (2) a presented
   * grant (its `presence_audience`), (3) a capability issued for the target, (4) the authority's policy (its
   * audience); with no policy, only (1)–(3) admit. A `subscribe` naming only `publication` keeps the publication
   * rules: a policy (public or allow) or a capability, under a policy.
   * Spec: §9.3 (spec-gap 149 (a)) — a target is "seen" when a policy or an issued capability names it, a device of it
   * is bound here or was within the retention window (spec-gap 249), or a resting record of it is held (spec-gap 275), or it is an identity of `context.identities` (the identities the authority knows its devices by);
   * a publication target must also be published.
   * Spec: §9.3 (2.0, spec-gap 238) — a class this authority does not serve (it serves `presence` and
   * `publication`), an unregistered one included, admits nothing: a `subscribe` is admitted only when it names at
   * least one served class and every served class it names admits it, each by its own rule and its own
   * target-exists check. What the subscription records (own, grant, audience) is the presence rule's.
   */
  private admit(m: JsonObject, subscriber: string, target: string, events: string[]):
    Pick<Subscription, "own" | "grant" | "audience"> | undefined {
    const policy = this.policy.get(target);
    const capability = this.capabilities.get(m["capability"] as string) === target;
    const known = policy !== undefined || this.seenBound(target) || this.holdsResting(target) || Object.values(this.ctx.identities ?? {}).includes(target)
      || [...this.capabilities.values()].includes(target);
    const byPolicy = policy !== undefined && (policy.mode === "public" || policy.allow.includes(subscriber));
    // §9.3 (spec-gap 238): an unserved class contributes nothing; with no served class named, nothing admits
    if (!events.some((e) => (SERVED_CLASSES as readonly string[]).includes(e))) return undefined;
    if (events.includes("publication")) {
      // §22, §9.3: a publication target is seen while it is published; a policy or a capability under one admits
      if (!this.publications.has(target) || policy === undefined || !(byPolicy || capability)) return undefined;
    }
    if (!events.includes("presence")) return {};
    if (!known) return undefined;
    if (subscriber === target) return { own: true };
    const g = this.admittingGrant(m, subscriber, target);
    if (g) {
      return {
        grant: { id: g["id"] as string, valid_until: g["valid_until"] as number },
        ...(typeof g["presence_audience"] === "string" ? { audience: g["presence_audience"] } : {}),
      };
    }
    if (capability) return {};
    if (byPolicy) return policy.audience !== undefined ? { audience: policy.audience } : {};
    return undefined;
  }

  private subscribe(m: JsonObject, subscriber: string): void {
    const target = m["target"] as string;
    const events = m["events"] as string[];
    // §9.3 (spec-gap 177): a subscription is the subscribing device's; renewal and termination match its device
    const same = (s: Subscription): boolean =>
      s.device === m["from"] && s.target === target && JSON.stringify(s.events) === JSON.stringify(events);
    const prior = this.subscriptions.find(same);
    if (m["expires_in"] === 0) {
      // §9.3: `expires_in: 0` terminates a matching subscription
      if (!prior) return void this.emit.push({ drop: "no-matching-subscription" });
      this.subscriptions = this.subscriptions.filter((s) => s !== prior);
      return void this.emit.push({ subscription: { id: prior.id, state: "terminated" } });
    }
    const admitted = this.admit(m, subscriber, target, events);
    if (!admitted) {
      // §9.3 anti-enumeration: unauthorized and nonexistent get the identical response. A refused renewal leaves
      // the earlier subscription as it was.
      return void this.emit.push({ send: { type: "reject", to: m["from"]!, session: m["id"]!, reason: "policy.blocked" } });
    }
    if (prior) {
      // §9.3: a fresh subscribe from the same device for the same target+events replaces the prior subscription
      this.subscriptions = this.subscriptions.filter((s) => s !== prior);
      this.emit.push({ subscription: { id: prior.id, state: "replaced" } });
    }
    const s: Subscription = {
      id: m["id"] as string, device: m["from"] as string, subscriber, target, events, seq: 0,
      expires_at: this.now + (m["expires_in"] as number), ...admitted,
      ...(Array.isArray(m["profiles"]) && m["profiles"].includes("presence/0.2") ? { sealed: true } : {}),
      ...(Array.isArray(m["profiles"]) && m["profiles"].includes("presence/0.3") ? { resting: true } : {}),
    };
    this.subscriptions.push(s);
    // §9.3: the first notify carries current state; its body is that of a served class named (spec-gap 238)
    this.notify(s);
  }
}

interface Held {
  target: string;
  state: "pending" | "active" | "rejected" | "terminated" | "lapsed";
  seq: number;
  expires_at: number;
}

/** The subscribing side. */
export class Subscriber {
  private now: number;
  private emit: Json[] = [];
  private readonly held = new Map<string, Held>();

  constructor(ctx: BroadcastContext) {
    this.now = ctx.start;
  }

  /** Apply one trace event; returns the ordered emissions. */
  step(e: JsonObject): Json[] {
    this.emit = [];
    if ("advance" in e) {
      this.now += e["advance"] as number;
      for (const [id, s] of this.held) {
        // §9.3: soft state — not renewed means lapsed, without waiting to be told
        if ((s.state === "active" || s.state === "pending") && s.expires_at <= this.now) {
          s.state = "lapsed";
          this.emit.push({ ui: "subscription_lapsed", subscription: id });
        }
      }
    } else if (e["local"] === "subscribe") {
      const { id, to, target, events, expires_in } = e;
      this.held.set(id as string, { target: target as string, state: "pending", seq: 0, expires_at: this.now + (expires_in as number) });
      this.emit.push({ send: { type: "subscribe", to: to!, id: id!, target: target!, events: events!, expires_in: expires_in! } });
    } else {
      this.recv(e["recv"] as JsonObject);
    }
    return this.emit;
  }

  /** The snapshot members a step's `expect` names, in full. */
  snapshot(expect: JsonObject): JsonObject {
    if (!("subscriptions" in expect)) return {};
    return {
      subscriptions: Object.fromEntries([...this.held].map(([id, s]) => [id, { target: s.target, state: s.state, seq: s.seq }])),
    };
  }

  private recv(m: JsonObject): void {
    if (m["type"] === "reject") {
      const s = this.held.get(m["session"] as string);
      if (!s) return void this.emit.push({ drop: "unknown-subscription" });
      s.state = "rejected";
      return void this.emit.push({ ui: "subscription_rejected", reason: m["reason"]! });
    }
    const s = this.held.get(m["subscription"] as string);
    if (!s) return void this.emit.push({ drop: "unknown-subscription" });
    // §9.3: a terminated notify is final
    if (s.state === "terminated") return void this.emit.push({ drop: "terminated-subscription" });
    const seq = m["seq"] as number;
    if (seq <= s.seq) return void this.emit.push({ drop: "stale-seq" });
    s.seq = seq;
    if (m["state"] === "terminated") {
      s.state = "terminated";
      return void this.emit.push({ ui: "subscription_terminated", reason: m["reason"] ?? null });
    }
    s.state = "active";
    const body = m["body"] as JsonObject;
    this.emit.push({ ui: "notify", event: body["event"]!, state: body["state"]! });
  }
}
