/**
 * The mailbox service: an identity's store for what arrives while its devices are away.
 *
 * Spec: M§4.4 (modes and retention), M§5.2 (forwarding, spec-gap 45), M§5.4 (sync, cursors, acks),
 * M§5.5 (KeyPackages; how long one is kept — 2.0, spec-gap 260), M§5.7 (configuration, revocation — spec-gap 57), M§6.6 (group registration,
 * redelivery and restarts — spec-gap 59), M§7.4 (following a hub move — spec-gaps 60 and 71), M§9.4
 * (`mailbox.hub-unreachable`, spec-gap 72), M§11.2 (ephemeral is pushed, never stored), M§12.2
 * (archive: first wins), M§14.1 / §19.4 (introductions and grants held for the owner — spec-gap 54),
 * M§14.2 (authorization of welcomes and KeyPackage fetches — spec-gap 46; `successor_of` authorizes nothing — spec-gap 226), M§4.3 / M§14.3 (`quota_bytes` —
 * spec-gap 99; introductions and grants are not counted or refused for quota, except a grant that follows a held one or
 * is deposited again — M§4.4, 2.0, spec-gap 241), M§4.3 / §7.4 (a device's access
 * lasts as long as the delegation it bound with — 2.0, spec-gap 234), M§5.7 (2.0, spec-gap 241) / M§14.1 (a grant
 * that follows a grant the owner listed in `grants_held` is solicited and takes its place; a grant that answers an entry
 * of `introductions` is entered there by the mailbox itself; one deposited again is solicited while its own id is
 * entered; `dropped_contacts` takes an identity's entries out), §19.4 (2.0, spec-gap 240)
 * / M§14.1 (the inbox's limit is never answered: at it, and at the hold bound, the oldest counted item held gives way).
 *
 * Envelope verification has already happened; a trace presents grants and origins as verified facts.
 */
import type { Json, JsonObject } from "../did.js";
import type { Machine, Step } from "./device.js";

/** Spec: M§14.2 — `origin` is no later than the hub deposit plus 300 s of skew, and no older than the pending-group
 *  retention before it (spec-gap 118: the hub re-signs each retry; a welcome delivered after an outage carries an origin
 *  as old as the outage). */
const ORIGIN_SKEW_S = 300;
/** Spec: M§7.4 (spec-gap 71) — RECOMMENDED; the mailbox's own choice. */
const HANDOVER_WAIT_S = 300;
/** Spec: M§5.5 — one-time KeyPackages kept per device. */
const MAX_KEY_PACKAGES = 100;

/**
 * The KeyPackages of one device, each held as the instant it ends: its MLS lifetime's end or that of the delegation in
 * its leaf, whichever is first; `Infinity` for one that has no end in the trace.
 *
 * Spec: M§5.5 "How long a KeyPackage is kept" (2.0, spec-gap 260)
 */
interface KeyPackages {
  /** One-time KeyPackages, in the order they came. */
  oneTime: number[];
  lastResort: number | null;
}
const MODES = ["sync", "queue"];

interface Item {
  cursor: string;
  class: string;
  group?: string;
  seq?: number;
  until?: number;
  depositor?: string;
  /** A welcome's MLS bytes, for recognising the hub's retry of it (spec-gap 66). */
  digest?: string;
  /** Bytes counted against `quota_bytes` (Spec: M§4.3, M§14.3 — spec-gap 99); 0 when the deposit carried none. */
  size: number;
  /**
   * The inbox (recipient identity) a counted first-contact item is held for; absent on everything else, a solicited
   * grant and an introduction with a valid contact token included.
   * Spec: §19.4 (2.0, spec-gap 240) — only a counted item is in the hold bound and gives way.
   */
  inbox?: string;
}

interface Registration {
  hub: string;
  state: "pending" | "joined";
  since: number;
  count: number;
  high: number;
  seen: Map<number, string>;
  previous?: { hub: string; handover_seq: number; since: number; released: boolean };
}

interface Grant {
  id: string;
  from: string;
  to: string;
  scope: string[];
  valid_until: number;
}

/** Trace context for a mailbox. */
export interface MailboxContext {
  mailbox: string;
  owner: string;
  serves: string[];
  devices: string[];
  now: number;
  mode: string;
  admit: string;
  pending_group_ttl: number;
  pending_group_max_items: number;
  groups: Record<string, { hub: string; state: "pending" | "joined" }>;
  key_packages: Record<string, { one_time: number; last_resort: boolean }>;
  intro_limit?: number;
  intro_window?: number;
  inbox_cap?: number;
  handover_wait?: number;
  /** Spec: M§4.3 `quota_bytes`, M§14.3 (spec-gap 99) — absent means no quota is enforced. */
  quota_bytes?: number;
  /**
   * Owner device → the `expires_at` of the delegation it bound with; a device not listed has no end in the trace.
   * Spec: M§4.3 (2.0, spec-gap 234)
   */
  delegation_until?: Record<string, number>;
}

/** One owner's mailbox. */
export class Mailbox implements Machine {
  private now: number;
  private mode: string;
  private counter = 0;
  private items: Item[] = [];
  private readonly groups = new Map<string, Registration>();
  /** Owner device → the KeyPackages held for it. Durable. Spec: M§5.5 */
  private readonly keyPackages: Record<string, KeyPackages>;
  private devices: string[];
  private live = new Set<string>();
  private readonly acks = new Map<string, string>();
  private readonly archive = new Map<string, string>();
  private readonly revokedGrants = new Set<string>();
  /** Introductions the owner sent and has not yet been answered for (mailbox-config `introductions_sent`). */
  private readonly introductionsSent = new Set<string>();
  /**
   * Introductions the owner sent, each with the identity it was sent to (mailbox-config `introductions`): id → `to`.
   * Spec: M§5.7 (2.0, spec-gap 239) — durable like `introductions_sent`; an id listed both ways is held to its `to`.
   */
  private readonly introductions = new Map<string, string>();
  /**
   * Grants the owner holds, each with the identity that issued it (mailbox-config `grants_held`, and those the
   * mailbox entered itself: an answer to an entry of `introductions`, a follower of a held grant): id → `from`.
   * Spec: M§5.7 (2.0, spec-gap 241) — durable like the introductions, added to what is held; a later entry for the
   * same id replaces the earlier. No bound is modelled (the trace holds every entry).
   */
  private readonly grantsHeld = new Map<string, string>();
  /**
   * Counted deposits, per sender identity: every one that was not answered `policy.rate-limited`, stored or not.
   * Spec: §19.4 (2.0, spec-gap 240) — "A sender over its own limit is answered `policy.rate-limited`".
   */
  private readonly senderTimes: { sender: string; at: number }[] = [];
  /**
   * Counted deposits stored, per recipient inbox; a stored one stays in the count after it gave way or expired.
   * Spec: §19.4 (2.0, spec-gap 240) — the inbox's limit bounds what is held for the recipient and is never answered.
   */
  private readonly inboxTimes: { recipient: string; at: number }[] = [];
  /**
   * Owner device → the `expires_at` of the delegation it bound with. Durable: it survives a `restart`.
   * Spec: M§4.3 (2.0, spec-gap 234); §7.4 — the verifier keeps, with the link, the `expires_at` it verified.
   */
  private readonly delegationUntil = new Map<string, number>();
  private emit: Json[] = [];

  constructor(private readonly ctx: MailboxContext) {
    for (const [device, until] of Object.entries(ctx.delegation_until ?? {})) this.delegationUntil.set(device, until);
    this.now = ctx.now;
    this.mode = ctx.mode;
    this.devices = [...ctx.devices];
    this.keyPackages = {};
    for (const [d, k] of Object.entries(ctx.key_packages)) {
      this.keyPackages[d] = { oneTime: Array<number>(k.one_time).fill(Infinity), lastResort: k.last_resort === true ? Infinity : null };
    }
    for (const [g, r] of Object.entries(ctx.groups)) {
      this.groups.set(g, { hub: r.hub, state: r.state, since: ctx.now, count: 0, high: 0, seen: new Map() });
    }
  }

  step(e: JsonObject): Step {
    this.emit = [];
    const [kind] = Object.keys(e) as [string];
    const body = e[kind] as JsonObject;
    switch (kind) {
      case "advance": this.advance(e["advance"] as number); break;
      case "restart": this.live = new Set(); break; // spec-gap 59: everything answered from is durable; live bindings are not
      case "unbind": this.live.delete(body["device"] as string); break;
      case "hub_deposit": this.hubDeposit(body); break;
      case "welcome": this.welcome(body); break;
      case "first_contact": this.firstContact(body); break;
      case "delegation":
        // M§4.3 (spec-gap 234): the device bound again with a delegation that verified; nothing is emitted and only
        // the end is set — a live binding still comes from a `sync` with `live: true`
        this.delegationUntil.set(body["device"] as string, body["until"] as number);
        break;
      case "sync": if (!this.delegationEnded(body)) this.sync(body); break;
      case "config": if (!this.delegationEnded(body)) this.config(body); break;
      case "archive": if (!this.delegationEnded(body)) this.archiveDeposit(body); break;
      case "kp_upload": if (!this.delegationEnded(body)) this.kpUpload(body); break;
      case "kp_fetch": this.kpFetch(body); break;
      case "forward": if (!this.delegationEnded(body)) this.forward(body); break;
      case "forward_failed":
        if (this.delegationEnded(body)) break;
        // M§9.4 (spec-gap 72): the device keeps the deposit pending
        this.error(body["device"] as string, body["id"] as string, "mailbox.hub-unreachable");
        break;
      default: throw new Error(`unknown mailbox event ${kind}`);
    }
    const groups: JsonObject = {};
    for (const [g, r] of this.groups) groups[g] = r.state;
    const state: JsonObject = { items: this.items.map((i) => i.cursor), groups, key_packages: this.keyPackageCounts() };
    if (this.ctx.quota_bytes !== undefined) state["used_bytes"] = this.usedBytes();
    return { emit: this.emit, state };
  }

  // ---- helpers

  private error(to: string, inReplyTo: string, reason: string, extra: JsonObject = {}): void {
    this.emit.push({ error: { to, in_reply_to: inReplyTo, reason, ...extra } });
  }

  private accepted(to: string, inReplyTo: string, extra: JsonObject = {}): void {
    this.emit.push({ accepted: { to, in_reply_to: inReplyTo, ...extra } });
  }

  /**
   * Refuse an owner operation of a device whose delegation has ended: `policy.blocked`, before anything else about
   * the operation is looked at, and nothing else about the device changes (registration, KeyPackages, acks).
   * Returns whether it was refused.
   *
   * Spec: M§4.3 (2.0, spec-gap 234) — "at that delegation's `expires_at` the mailbox ... refuses its owner
   * operations (`policy.blocked`) until it binds again with one that verifies"; §7.4 — the link ends at that instant.
   * Spec: M§4.3 (2.0, spec-gap 234) — every step an owner device makes: `sync`, `config`, `archive`, `kp_upload`,
   * `forward` and `forward_failed` (vectors README, `mailbox-trace`).
   */
  private delegationEnded(op: JsonObject): boolean {
    const device = op["device"] as string;
    const until = this.delegationUntil.get(device);
    if (until === undefined || this.now < until) return false;
    this.error(device, op["id"] as string, "policy.blocked");
    return true;
  }

  /** Cursors are `c:` + 16 lowercase hex digits (Impl, vectors README). */
  private store(item: Omit<Item, "cursor" | "size">, size = 0): string {
    const cursor = `c:${(++this.counter).toString(16).padStart(16, "0")}`;
    this.items.push({ cursor, ...item, size });
    return cursor;
  }

  /** Spec: M§4.3, M§14.3 (spec-gap 99) — the bytes of the retained items; durable, so it survives `restart`. */
  private usedBytes(): number {
    return this.items.reduce((n, i) => n + i.size, 0);
  }

  /**
   * Whether storing `size` more bytes would exceed `quota_bytes`. Callers check it after their duplicate checks
   * (a redelivery is never refused) and before anything is stored or registered.
   *
   * Spec: M§4.3, M§14.3 (spec-gap 99)
   */
  private overQuota(size: number): boolean {
    return this.ctx.quota_bytes !== undefined && this.usedBytes() + size > this.ctx.quota_bytes;
  }

  /** M§5.4 `live`: push a new item to the bound devices, in device order, other than the one that deposited it. */
  private push(cursor: string, except?: string): void {
    for (const device of [...this.devices].sort()) if (this.live.has(device) && device !== except) this.emit.push({ push: { to: device, cursor } });
  }

  private advance(seconds: number): void {
    this.now += seconds;
    // M§4.3 (spec-gap 234): at a delegation's expires_at the device's live binding is closed, devices in DID order,
    // first in the step's emit; a device with no live binding is closed nowhere
    for (const device of [...this.delegationUntil.keys()].sort()) {
      if (this.delegationUntil.get(device)! <= this.now && this.live.delete(device)) {
        this.emit.push({ close: { device, reason: "delegation-expired" } });
      }
    }
    // held introductions and grants are kept only until their envelope expires: kept while now < expires_at,
    // dropped at it (§12.9, spec-gap 141)
    this.items = this.items.filter((i) => i.until === undefined || this.now < i.until);
    for (const [g, r] of this.groups) {
      // M§6.6: an unconfirmed pending group is dropped, with its items, after pending_group_ttl — the hub deposits it
      // admitted; an archive record that references the group is the owner's history (M§12.2), kept whatever the
      // group's registration, so it stays
      if (r.state === "pending" && this.now - r.since > this.ctx.pending_group_ttl) {
        this.groups.delete(g);
        this.items = this.items.filter((i) => i.group !== g || i.class === "archive");
      }
    }
  }

  // ---- M§6.6 / M§7.4 hub fan-out

  private hubDeposit(d: JsonObject): void {
    const [id, from, group, cls] = [d["id"] as string, d["from"] as string, d["group"] as string, d["class"] as string];
    const r = this.groups.get(group);
    if (!r) return this.error(from, id, "mailbox.unknown-group");
    const seq = d["seq"] as number | null;
    const prev = r.previous;
    if (from !== r.hub) {
      // M§7.4: the old hub is still admitted through handover_seq, so its queue drains
      if (!prev || from !== prev.hub || seq === null || seq > prev.handover_seq) return this.error(from, id, "mailbox.unknown-group");
    } else if (prev) {
      if (!prev.released) {
        const missing = this.missing(r, prev.handover_seq);
        if (missing.length > 0) {
          // held off until the old hub's items are stored, for at most handover_wait (spec-gap 71)
          if (this.now - prev.since < (this.ctx.handover_wait ?? HANDOVER_WAIT_S)) return this.error(from, id, "mailbox.unknown-group");
          this.emit.push({ handover_expired: { group, hub: prev.hub, missing } });
          // only an expired wait makes the old hub's later items below the highest stored fills rather than
          // redeliveries; a move with nothing missing leaves the redelivery rule as it is (spec-gap 93)
          prev.released = true;
        }
      }
      // the new hub's numbering continues past handover_seq, or it is a wrong handover
      if (seq !== null && seq <= prev.handover_seq) return this.error(from, id, "policy.blocked");
    }
    if (cls === "ephemeral") {
      // M§11.2: pushed to bound devices, never stored, dropped at the originating expires_at (§12.9, spec-gap 141)
      if (typeof d["expires_at"] === "number" && d["expires_at"] <= this.now) return;
      for (const device of [...this.devices].sort()) if (this.live.has(device)) this.emit.push({ push: { to: device, class: "ephemeral" } });
      return;
    }
    if (seq !== null) {
      // spec-gap 59: at or below the highest stored is a redelivery — except the old hub's late
      // items after the wait ran out, which fill the gap (spec-gap 71)
      const known = r.seen.get(seq);
      const late = prev?.released === true && from === prev.hub;
      if (known !== undefined || (seq <= r.high && !late)) {
        // the original cursor while the item is still retained — by group and seq, so also across a registration the
        // owner left and made again (spec-gap 92)
        const retained = this.items.find((i) => i.group === group && i.seq === seq && i.class !== "archive")?.cursor;
        return this.accepted(from, id, { ...(retained !== undefined ? { cursor: retained } : {}), duplicate: true });
      }
    }
    if (r.state === "pending" && r.count >= this.ctx.pending_group_max_items) return this.error(from, id, "mailbox.quota-exceeded");
    // spec-gap 99: after the duplicate checks and the pending-group bound, before anything is stored
    const size = (d["size"] as number | undefined) ?? 0;
    if (this.overQuota(size)) return this.error(from, id, "mailbox.quota-exceeded");
    // a mailbox keeps only the latest GroupInfo per group
    if (cls === "group-info") this.items = this.items.filter((i) => !(i.class === "group-info" && i.group === group));
    const cursor = this.store({ class: cls, group, ...(seq !== null ? { seq } : {}) }, size);
    r.count += 1;
    if (seq !== null) {
      r.seen.set(seq, cursor);
      r.high = Math.max(r.high, seq);
    }
    this.accepted(from, id, { cursor });
    this.push(cursor);
  }

  /** The seqs through `handover` the old hub has not delivered, counted from where this mailbox started. */
  /**
   * What the old hub still owes through `handover_seq`, judged by the highest seq stored: the hub delivers in
   * order (M§6.5 rule 5), so a stored seq says every lower one was delivered before it (spec-gap 95).
   */
  private missing(r: Registration, handover: number): number[] {
    const out: number[] = [];
    for (let s = r.high + 1; s <= handover; s++) out.push(s);
    return out;
  }

  // ---- M§14.2 authorization

  /**
   * Spec: M§14.2 — `admit: open`, the owner itself, or a live grant from the owner to the requester. `successor_of`
   * "is not among them" (2.0, spec-gap 226): a mailbox does not know who is in a group, so a successor's creator
   * presents the grant the member's device gave it (M§7.5), on a `welcome` and on a `key-package-fetch` alike.
   */
  private authorized(requester: string, grant: Grant | null): boolean {
    if (this.ctx.admit === "open" || requester === this.ctx.owner) return true;
    return (
      grant !== null && grant.from === this.ctx.owner && grant.to === requester &&
      grant.scope.some((s) => s === "dsip.message" || s === "dsip.invite") &&
      grant.valid_until > this.now && !this.revokedGrants.has(grant.id)
    );
  }

  private welcome(w: JsonObject): void {
    const [id, from, group] = [w["id"] as string, w["from"] as string, w["group"] as string];
    if (!this.ctx.serves.includes(w["recipient"] as string)) return this.error(from, id, "transport.unknown-recipient");
    let adder = w["adder_identity"] as string | undefined;
    if (w["via_hub"] === true) {
      // spec-gap 46: only `origin` — the adder device's signed `welcome-origin` (2.0, spec-gap 208) — names the adder
      const origin = w["origin"] as JsonObject | undefined;
      const age = origin ? (w["issued_at"] as number) - (origin["issued_at"] as number) : NaN;
      const fresh = origin !== undefined && age >= -ORIGIN_SKEW_S && age <= this.ctx.pending_group_ttl;
      if (!origin || origin["group"] !== group || !fresh) return this.error(from, id, "policy.blocked");
      adder = origin["identity"] as string;
    }
    if (!this.authorized(adder!, w["grant"] as Grant | null)) {
      return this.error(from, id, "policy.first-contact-required");
    }
    // spec-gap 66: the same Welcome bytes again are a redelivery; another welcome for the group is a new invitation.
    // Judged among the welcomes still held for that group: one dropped with an expired pending registration is held
    // no more, and the same bytes for another group are not this group's welcome (spec-gap 94).
    const digest = w["digest"] as string | undefined;
    const known = digest !== undefined ? this.items.find((i) => i.class === "welcome" && i.group === group && i.digest === digest) : undefined;
    if (known !== undefined) return this.accepted(from, id, { cursor: known.cursor, duplicate: true });
    // spec-gap 99: refused before the welcome is stored or its group registered
    const size = (w["size"] as number | undefined) ?? 0;
    if (this.overQuota(size)) return this.error(from, id, "mailbox.quota-exceeded");
    const cursor = this.store({ class: "welcome", group, ...(digest !== undefined ? { digest } : {}) }, size);
    if (!this.groups.has(group)) {
      this.groups.set(group, { hub: w["hub"] as string, state: "pending", since: this.now, count: 0, high: 0, seen: new Map() });
    }
    this.accepted(from, id, { cursor });
    this.push(cursor);
  }

  /**
   * Whether a grant `id` naming `session`, signed for `sender`, is the answer to an introduction the owner listed; the
   * entry it answers is consumed.
   * Spec: M§5.7, M§14.1 (2.0, spec-gap 239) — an entry that names whom the introduction went to is answered only by
   * a grant signed for that identity; from anyone else the grant is unsolicited and the entry stays. An id listed
   * both ways is held to its `to`, so the bare entry is consulted only when the id has no `to`.
   * Spec: M§5.7 (2.0, spec-gap 239) — the answer to an id listed both ways consumes both entries.
   * Spec: M§5.7 (2.0, spec-gap 241) — an answer to an entry of `introductions` is entered among the grants held, with
   * the answering identity as its `from`, whether or not the deposit is then stored; an answer to an entry of
   * `introductions_sent` alone is not, since that entry does not say whose answer was expected.
   */
  private answers(id: string, session: string, sender: string): boolean {
    const to = this.introductions.get(session);
    if (to === undefined) return this.introductionsSent.delete(session);
    if (to !== sender) return false;
    this.introductions.delete(session);
    this.introductionsSent.delete(session);
    this.grantsHeld.set(id, sender);
    return true;
  }

  /**
   * Whether a grant naming `session`, signed for `sender`, follows a grant held for the owner. Nothing changes here:
   * it takes the entry's place (`takesPlace`) once the quota has not refused it.
   * Spec: M§5.7 (2.0, spec-gap 241) — an id is looked for among the introductions first: an id that has an
   * introduction entry of either kind is never judged here. The follower is solicited only from the identity that
   * issued the listed grant (the two strings compared); from anyone else it is unsolicited and the entry stays.
   */
  private follows(session: string, sender: string): boolean {
    if (this.introductions.has(session) || this.introductionsSent.has(session)) return false;
    return this.grantsHeld.get(session) === sender;
  }

  /**
   * A follower `id` takes the place of the held grant `session` it follows.
   * Spec: M§5.7, M§14.1 (2.0, spec-gap 241) — so the grant that follows it is solicited in turn; also when its
   * recipient is not served and nothing is stored, but not when the quota refused it (M§4.4).
   */
  private takesPlace(id: string, session: string, sender: string): void {
    this.grantsHeld.delete(session);
    this.grantsHeld.set(id, sender);
  }

  /**
   * Whether a grant `id`, signed for `sender`, is a solicited one deposited again (its first `accepted` was lost): its
   * own id is entered among the grants held with that identity as `from`. No entry changes.
   * Spec: M§5.7, M§14.1 (2.0, spec-gap 241) — asked only of a grant that neither answers an introduction nor follows a
   * held grant, whatever its `session`; it is then stored as any other, a further item.
   */
  private depositedAgain(id: string, sender: string): boolean {
    return this.grantsHeld.get(id) === sender;
  }

  /**
   * Take out the entries of identities the owner no longer keeps as contacts.
   * Spec: M§5.7 (2.0, spec-gap 241) — every grant held `from` one of them and every introduction sent `to` one of them,
   * compared as strings; with an entry of `introductions` goes the entry of `introductions_sent` with the same id, which
   * would otherwise admit anyone's answer. Another entry of `introductions_sent` names nobody and stays. The drop is not
   * remembered.
   */
  private dropContacts(identities: string[]): void {
    const dropped = new Set(identities);
    for (const [id, from] of this.grantsHeld) if (dropped.has(from)) this.grantsHeld.delete(id);
    for (const [id, to] of this.introductions) {
      if (!dropped.has(to)) continue;
      this.introductions.delete(id);
      this.introductionsSent.delete(id);
    }
  }

  /**
   * A deposited introduction or grant, in the order the vectors README gives for `first_contact`.
   * Spec: M§14.1 (spec-gap 54) — §19.4's relay rules, applied by the mailbox.
   * Spec: §19.4 (2.0, spec-gap 240) — a sender over its own limit is answered; the inbox's limit never is, and never
   * refuses: at it, and at the hold bound, the oldest counted item held for the inbox gives way to the new one.
   * Spec: §19.4 (2.0, spec-gap 240) — an introduction bearing a valid contact token is counted toward neither rate
   * limit nor the hold bound, is not passed over for them, and does not give way.
   * Spec: M§14.1 (spec-gap 81; 2.0, spec-gap 240) — an unsolicited grant takes the introduction budget, is held in
   * the same bound and gives way like an introduction; a solicited grant is in neither count and does not give way.
   */
  private firstContact(f: JsonObject): void {
    const [id, from, sender] = [f["id"] as string, f["from"] as string, f["sender_identity"] as string];
    const recipient = f["recipient"] as string;
    const window = this.ctx.intro_window ?? 3600;
    const limit = this.ctx.intro_limit ?? Infinity;
    const cap = this.ctx.inbox_cap ?? Infinity;
    // a deposit made at t is in the window while t > now − window
    const inWindow = (t: { at: number }): boolean => t.at > this.now - window;
    // M§14.1 (spec-gap 81): a grant answering an introduction the owner sent is the reply it asked for —
    // not metered, and the entry is consumed: one introduction, one answer
    // M§14.1 (2.0, spec-gap 241): so is a grant that follows a grant the owner holds, from the identity that issued it;
    // the held grants are consulted before the introduction entry is consumed, which decides whether the id had one.
    // One that does neither may be a solicited grant deposited again
    const session = f["kind"] === "grant" && typeof f["session"] === "string" ? f["session"] : null;
    const follows = session !== null && this.follows(session, sender);
    const answers = !follows && session !== null && this.answers(id, session, sender);
    const again = !follows && !answers && f["kind"] === "grant" && this.depositedAgain(id, sender);
    const solicited = follows || answers || again;
    // M§4.4 (2.0, spec-gap 241): the inbox does not bound what an existing contact sends, so the quota does; refused
    // before any entry changes. A recipient that is not served is accepted like any other, below, and stores nothing
    const size = follows || again ? ((f["size"] as number | undefined) ?? 0) : 0;
    if ((follows || again) && this.ctx.serves.includes(recipient) && this.overQuota(size)) {
      return this.error(from, id, "mailbox.quota-exceeded");
    }
    if (follows) this.takesPlace(id, session, sender);
    // §19.4 (2.0, spec-gap 240): an introduction with a token the mailbox found valid is outside both limits and the bound
    const counted = !solicited && !(f["kind"] === "introduction" && f["token"] === true);
    if (counted) {
      // §19.4: the sender's own limit is the one that is answered, with the seconds until its oldest counted
      // deposit leaves the window; nothing else happens
      const bySender = this.senderTimes.filter((t) => t.sender === sender && inWindow(t));
      if (bySender.length >= limit) {
        // Impl: `intro_limit` is at least 1 (vectors README), so a deposit over it has a counted one before it; a trace
        // with 0 is not valid, and gets "retrying will not help" (§15.2) rather than an exception.
        const retry = bySender.length > 0 ? bySender[0]!.at + window - this.now : 0;
        return this.error(from, id, "policy.rate-limited", { retry_after: retry });
      }
      this.senderTimes.push({ sender, at: this.now });
    }
    // anti-enumeration: an unserved recipient is accepted exactly like a held one, and nothing is held
    if (!this.ctx.serves.includes(recipient)) return this.accepted(from, id);
    if (counted) {
      const held = this.items.filter((i) => i.inbox === recipient);
      const recent = this.inboxTimes.filter((t) => t.recipient === recipient && inWindow(t)).length;
      if (held.length > 0 && (recent >= limit || held.length >= cap)) {
        // §19.4 (2.0, spec-gap 240): at the inbox's limit and at the hold bound the oldest held (the lowest cursor)
        // gives way, silently
        const oldest = held.reduce((x, y) => (y.cursor < x.cursor ? y : x));
        this.items = this.items.filter((i) => i !== oldest);
      } else if (held.length >= cap) {
        // §19.4 (2.0, spec-gap 240): nothing held to give way and no room in the bound (a bound of 0) — "accepted
        // and not held"
        return this.accepted(from, id);
      }
      this.inboxTimes.push({ recipient, at: this.now });
    }
    const cursor = this.store({ class: f["kind"] as string, until: f["expires_at"] as number, ...(counted ? { inbox: recipient } : {}) }, size);
    this.accepted(from, id, { cursor });
    this.push(cursor);
  }

  // ---- M§5.4 sync

  private sync(s: JsonObject): void {
    const [id, device] = [s["id"] as string, s["device"] as string];
    const since = s["since"] as string | null;
    if (since !== null && !this.known(since)) return this.error(device, id, "mailbox.cursor-invalid");
    // M§5.4 (2.0, spec-gap 253): one this mailbox never issued acknowledges, deletes and binds nothing; one it issued is
    // accepted whether or not the item is still held
    if (typeof s["ack_through"] === "string" && !this.known(s["ack_through"])) return this.error(device, id, "mailbox.cursor-invalid");
    if (typeof s["ack_through"] === "string") {
      // M§4.4: what a device has acknowledged stays so; a later, lower `ack_through` takes nothing back
      if (s["ack_through"] > (this.acks.get(device) ?? "")) this.acks.set(device, s["ack_through"]);
      // M§4.4 queue mode: an item is deleted once every registered device has acknowledged it
      if (this.mode === "queue") {
        this.items = this.items.filter((i) => !this.devices.every((d) => (this.acks.get(d) ?? "") >= i.cursor));
      }
    }
    if (s["live"] === true) this.live.add(device);
    const after = this.items.filter((i) => since === null || i.cursor > since);
    const limit = (s["limit"] as number | undefined) ?? after.length;
    const page = after.slice(0, limit);
    this.emit.push({
      items: { to: device, in_reply_to: id, cursors: page.map((i) => i.cursor), next: after.length > page.length ? page.at(-1)!.cursor : null },
    });
  }

  /** Whether this mailbox issued `cursor`, its item held or not. Spec: M§5.4 (`since`; `ack_through`, 2.0, spec-gap 253) */
  private known(cursor: string): boolean {
    const n = /^c:[0-9a-f]{16}$/.test(cursor) ? parseInt(cursor.slice(2), 16) : NaN;
    return n >= 1 && n <= this.counter;
  }

  // ---- M§5.7 configuration

  private config(c: JsonObject): void {
    const [id, device] = [c["id"] as string, c["device"] as string];
    // nothing is changed by a config naming an unregistered mode
    if ("mode" in c && !MODES.includes(c["mode"] as string)) return this.error(device, id, "mailbox.unsupported-mode");
    if ("mode" in c) this.mode = c["mode"] as string;
    for (const g of (c["groups"] ?? []) as JsonObject[]) {
      const group = g["group"] as string;
      const r = this.groups.get(group);
      if (g["state"] === "left") this.groups.delete(group);
      else if (r) {
        r.state = "joined";
        // M§7.4: the owner's device names the new hub and the moving commit's seq
        if (typeof g["hub"] === "string" && g["hub"] !== r.hub) {
          r.previous = { hub: r.hub, handover_seq: g["handover_seq"] as number, since: this.now, released: false };
          r.hub = g["hub"];
        }
      } else if (typeof g["hub"] === "string") {
        this.groups.set(group, { hub: g["hub"], state: "joined", since: this.now, count: 0, high: 0, seen: new Map() });
      }
    }
    for (const grant of (c["revoked_grants"] ?? []) as string[]) this.revokedGrants.add(grant);
    // M§5.7 (2.0, spec-gap 241): what the message drops goes before what it lists is added
    this.dropContacts((c["dropped_contacts"] ?? []) as string[]);
    for (const intro of (c["introductions_sent"] ?? []) as string[]) this.introductionsSent.add(intro);
    // M§5.7 (2.0, spec-gap 239): each with the identity it was sent to; added to what the mailbox holds
    for (const intro of (c["introductions"] ?? []) as JsonObject[]) this.introductions.set(intro["id"] as string, intro["to"] as string);
    // M§5.7 (2.0, spec-gap 241): grants the owner holds, each with the identity that issued it
    for (const grant of (c["grants_held"] ?? []) as JsonObject[]) this.grantsHeld.set(grant["id"] as string, grant["from"] as string);
    this.accepted(device, id);
    for (const revoked of (c["revoked_devices"] ?? []) as string[]) {
      // M§5.7 (spec-gap 57): refuse the device from then on, forget its registration and KeyPackages, and close its
      // live binding, when it has one
      this.devices = this.devices.filter((d) => d !== revoked);
      delete this.keyPackages[revoked];
      this.acks.delete(revoked);
      if (this.live.delete(revoked)) this.emit.push({ close: { device: revoked, reason: "delegation-revoked" } });
    }
  }

  // ---- M§12.2 archive

  private archiveDeposit(a: JsonObject): void {
    const [id, device] = [a["id"] as string, a["device"] as string];
    if (this.mode !== "sync") return this.error(device, id, "mailbox.unsupported-class"); // queue mode keeps no history
    const key = `${String(a["ref_group"])}/${String(a["ref_seq"])}`;
    const first = this.archive.get(key);
    // every device may try; exactly one record is kept
    if (first !== undefined) return this.accepted(device, id, { cursor: first, duplicate: true });
    // spec-gap 99: an archive record counts against the quota like any item
    const size = (a["size"] as number | undefined) ?? 0;
    if (this.overQuota(size)) return this.error(device, id, "mailbox.quota-exceeded");
    const cursor = this.store({ class: "archive", group: a["ref_group"] as string, seq: a["ref_seq"] as number }, size);
    this.archive.set(key, cursor);
    this.accepted(device, id, { cursor });
    this.push(cursor, device);
  }

  // ---- M§5.5 KeyPackages

  /**
   * Delete every KeyPackage that has ended, one-time or last-resort: at the instant it ends, it has.
   *
   * Spec: M§5.5 (2.0, spec-gap 260) — a mailbox MUST NOT serve one, and it counts for nothing against the bound.
   */
  private dropEndedKeyPackages(): void {
    for (const held of Object.values(this.keyPackages)) {
      held.oneTime = held.oneTime.filter((end) => this.now < end);
      if (held.lastResort !== null && this.now >= held.lastResort) held.lastResort = null;
    }
  }

  /** The `state.key_packages` of a trace: a device whose KeyPackages are all gone stays, with none. Contract: README, `mailbox-trace` */
  private keyPackageCounts(): JsonObject {
    this.dropEndedKeyPackages();
    return Object.fromEntries(
      Object.entries(this.keyPackages).map(([device, held]) => [device, { one_time: held.oneTime.length, last_resort: held.lastResort !== null }]),
    );
  }

  /**
   * An owner device's upload.
   *
   * Spec: M§5.5 — refused `policy.blocked` from a device that is not a registered device of the owner, a revoked one
   * included (M§5.7); (2.0, spec-gap 260) and, nothing of it kept, when a KeyPackage in it has ended; past the bound the oldest one-time KeyPackages give way to the new ones; the newest `last_resort` replaces the
   * older, whichever ends first.
   */
  private kpUpload(u: JsonObject): void {
    const device = u["device"] as string;
    const end = (u["until"] as number | undefined) ?? Infinity;
    if (!this.devices.includes(device) || this.now >= end) return this.error(device, u["id"] as string, "policy.blocked");
    this.dropEndedKeyPackages();
    const held = (this.keyPackages[device] ??= { oneTime: [], lastResort: null });
    held.oneTime = [...held.oneTime, ...Array<number>(u["count"] as number).fill(end)].slice(-MAX_KEY_PACKAGES);
    if (u["last_resort"] === true) held.lastResort = end;
    this.accepted(device, u["id"] as string);
  }

  /**
   * A fetch: of each device its oldest one-time KeyPackage, which is consumed, else its last-resort one, which is reused.
   *
   * Spec: M§5.5, M§14.2; M§5.5 (2.0, spec-gap 260) for the order, and for one that has ended, which is not served
   */
  private kpFetch(f: JsonObject): void {
    const [id, from] = [f["id"] as string, f["from"] as string];
    if (!this.authorized(f["from_identity"] as string, f["grant"] as Grant | null)) {
      return this.error(from, id, "policy.first-contact-required");
    }
    this.dropEndedKeyPackages();
    const devices: Record<string, string> = {};
    for (const [device, held] of Object.entries(this.keyPackages)) {
      if (held.oneTime.shift() !== undefined) {
        devices[device] = "one-time";
      } else if (held.lastResort !== null) devices[device] = "last-resort";
    }
    if (Object.keys(devices).length === 0) return this.error(from, id, "mailbox.no-key-packages");
    this.emit.push({ key_packages: { to: from, in_reply_to: id, devices } });
  }

  // ---- M§5.2 forwarding (spec-gap 45)

  private forward(f: JsonObject): void {
    const [id, device] = [f["id"] as string, f["device"] as string];
    if (f["identity"] !== this.ctx.owner) return this.error(device, id, "policy.blocked"); // not an open relay
    const r = this.groups.get(f["group"] as string);
    // only to the hub registered for the group: a mailbox cannot tell a hub from any other service
    if (!r || r.hub !== f["to"]) return this.error(device, id, "mailbox.unknown-group");
    this.emit.push({ forward: { to: r.hub, id } });
  }
}
