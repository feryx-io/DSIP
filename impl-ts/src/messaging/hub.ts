/**
 * The hub: one ordering authority per group.
 *
 * Spec: M§6.5 (authenticate depositors, order commits, bound staleness, sequence, fan out in
 * order, welcomes queued — spec-gaps 34, 50, 59, 66), M§6.8 (external joins, spec-gap 62), M§7.3
 * (device-ownership rule on the public commit), M§7.4 (moving the group, spec-gap 60), M§9.3
 * (idempotent re-deposits), M§11.2 (ephemeral is forwarded, never stored).
 *
 * MLS is abstracted as the traces abstract it: the hub sees an epoch, a commit's adds and removes,
 * whether it validated, and a digest of the MLS bytes.
 */
import type { Json, JsonObject } from "../did.js";
import type { Machine, Step } from "./device.js";
import { byCodePoint } from "../recording/recording.js";
import { externalJoin } from "./rules.js";

interface Leaf {
  identity: string;
  device: string;
  delegation_valid?: boolean;
}

interface Commit {
  adds: Leaf[];
  removes: Leaf[];
  valid?: boolean;
  external?: boolean;
  moves_to?: string;
}

interface Deposit {
  id: string;
  device: string;
  identity: string;
  class: string;
  epoch?: number;
  digest: string;
  commit?: Commit;
  expires_at?: number;
  /** spec-gap 128: on a `group-info` that brings a moved group back, the seq the other hub gave the moving commit. */
  handover_seq?: number;
  /**
   * What the hub reads in a `group-info` deposit's GroupInfo: its `group_id` when the trace gives one, its epoch,
   * and its roster, which stands for the tree hash and the confirmed transcript hash (spec-gap 221). Absent or
   * null, the GroupInfo could not be read. On a return (spec-gap 128) it is the GroupInfo that names this hub.
   */
  view?: { group?: string; epoch: number; roster: Record<string, string[]> } | null;
}

/** Trace context for a hub. */
export interface HubContext {
  now: number;
  kind: string;
  /** The group this hub orders: what a GroupInfo's `group_id` is compared with (spec-gap 221). */
  group?: string;
  epoch: number;
  roster: Record<string, string[]>;
  owner?: string;
  /** A new hub continues after the moving commit's seq (`handover_seq` + 1). */
  next_seq?: number;
  /** How long a member identity may acknowledge nothing before its queues are dropped (spec-gap 119). */
  mls_retention_s?: number;
}

/** M§4.4's RECOMMENDED `mls_retention_s`, the hub's default bound (spec-gap 119). */
export const MLS_RETENTION_S = 2_592_000;

/**
 * A roster as the hub holds and reports it: every identity's device list sorted by code point, however it was given.
 *
 * Spec: M§6.5. The vectors README's `hub-trace` rule: "Device lists in `roster` are sorted" — of every member, whether
 * or not a commit touched it.
 */
function sortedRoster(roster: Record<string, string[]>): Record<string, string[]> {
  return Object.fromEntries(Object.entries(roster).map(([identity, devices]) => [identity, [...devices].sort(byCodePoint)]));
}

/**
 * Whether two rosters are the same, identity for identity and device for device, in whatever order either lists them.
 *
 * Spec: M§6.5 rule 1 (spec-gap 221): in the traces a roster stands for the tree hash and the confirmed transcript
 * hash of the hub's view.
 */
function sameRoster(a: Record<string, string[]>, b: Record<string, string[]>): boolean {
  const ids = Object.keys(a);
  if (ids.length !== Object.keys(b).length) return false;
  return ids.every((id) => {
    const x = [...a[id]!].sort(byCodePoint);
    const y = b[id] === undefined ? undefined : [...b[id]].sort(byCodePoint);
    return y !== undefined && x.length === y.length && x.every((device, i) => device === y[i]);
  });
}

/** One group at its hub. */
export class Hub implements Machine {
  private epoch: number;
  private nextSeq: number;
  private roster: Record<string, string[]>;
  private readonly pending: Record<string, number[]> = {};
  private readonly welcomes: Record<string, number[]> = {};
  private readonly classes = new Map<number, string>();
  private readonly digests = new Map<string, number>();
  private sent = new Set<string>();
  /** Identities whose mailbox has no registration yet: nothing but the welcome goes to them. */
  private readonly unregistered = new Set<string>();
  private groupInfo = false;
  private movedTo: string | null = null;
  private emit: Json[] = [];
  private now: number;
  private readonly retention: number;
  /** spec-gap 119: per identity with anything queued, when its queues last went from empty to not or saw a head acknowledged. */
  private readonly waiting = new Map<string, number>();

  constructor(private readonly ctx: HubContext) {
    this.now = ctx.now;
    this.retention = ctx.mls_retention_s ?? MLS_RETENTION_S;
    this.epoch = ctx.epoch;
    this.nextSeq = ctx.next_seq ?? 1;
    this.roster = sortedRoster(ctx.roster);   // sorted from the start: a list given unsorted is not reported as given
  }

  step(e: JsonObject): Step {
    this.emit = [];
    if ("deposit" in e) this.deposit(e["deposit"] as unknown as Deposit);
    else if ("ack" in e) this.ack(e["ack"] as { identity: string; seq: number; class?: string });
    else if ("advance" in e) this.advance(e["advance"] as number);
    else if ("restart" in e) {
      // spec-gap 59: state survives; the head of every unacknowledged queue is re-sent, welcomes included
      this.sent = new Set();
      this.flush();
    }
    return {
      emit: this.emit,
      state: structuredClone({
        epoch: this.epoch, next_seq: this.nextSeq, roster: this.roster, pending: this.pending,
        group_info: this.groupInfo, moved_to: this.movedTo, welcomes: this.welcomes,
      }) as JsonObject,
    };
  }

  private refuse(d: Deposit, reason: string): void {
    this.emit.push({ error: { to: d.device, in_reply_to: d.id, reason } });
  }

  /**
   * The group comes back to this hub, which it left: the view's epoch and roster, numbering from `handover_seq` + 1;
   * the queues it still holds drain as before.
   *
   * Spec: M§7.4, M§12.2; M§6.5 rule 1 (a GroupInfo that brings a group to a hub is still of the deposit's group).
   * Impl (spec-gap 128): a `handover_seq` below `next_seq` would give a seq twice.
   * Impl (spec-gap 221): a returning GroupInfo of another group is refused `mailbox.unknown-group`, before the
   * return's other checks; the vectors README gives the return no order for it.
   */
  private returned(d: Deposit): void {
    const view = d.view ?? { epoch: this.epoch, roster: {} };
    // M§6.5 rule 1 (spec-gap 221): there is no view to compare with, but the group_id MUST still be the deposit's group
    if (view.group !== undefined && view.group !== this.ctx.group) return this.refuse(d, "mailbox.unknown-group");
    if (!(d.identity in view.roster) || d.handover_seq! < this.nextSeq) return this.refuse(d, "policy.blocked");
    this.movedTo = null;
    this.epoch = view.epoch;
    this.roster = sortedRoster(view.roster);
    this.nextSeq = d.handover_seq! + 1;
    this.groupInfo = true;
    this.emit.push({ accepted: { to: d.device, in_reply_to: d.id } });
    for (const to of Object.keys(this.roster).sort()) this.emit.push({ fanout: { to, class: "group-info" } });
  }

  private deposit(d: Deposit): void {
    // spec-gap 128: a member's handover group-info brings a moved group back
    if (this.movedTo !== null && d.class === "group-info" && d.handover_seq !== undefined) return this.returned(d);
    // M§7.4: a group that has moved is refused here, whatever the deposit
    if (this.movedTo !== null) return this.refuse(d, "mailbox.unknown-group");
    // rule 1: a hub orders handshake and application, forwards ephemeral, keeps group-info; nothing else
    if (!["handshake", "application", "ephemeral", "group-info"].includes(d.class)) return this.refuse(d, "mailbox.unsupported-class");
    // M§11.2: activity at or past its expires_at is dropped silently, whoever sent it (§12.9, spec-gap 141)
    if (d.class === "ephemeral" && d.expires_at !== undefined && d.expires_at <= this.now) return;
    // M§9.3: the same MLS bytes again get the original seq and fan out nothing. A sequenced item is
    // recognised before anything else is asked of it: its bytes were authenticated when first accepted.
    const known = d.class === "handshake" || d.class === "application" ? this.digests.get(d.digest) : undefined;
    if (known !== undefined) return void this.emit.push({ accepted: { to: d.device, in_reply_to: d.id, seq: known, duplicate: true } });
    const external = d.class === "handshake" && d.commit?.external === true;
    // rule 1: only a device whose identity has a leaf in the group — or an authorized external joiner (M§6.8)
    if (external ? !this.authorized(d, d.commit!) : !(d.identity in this.roster)) return this.refuse(d, "policy.blocked");
    if (d.class === "ephemeral") {
      // forwarded to the other member identities; no seq, no `accepted`, nothing queued
      for (const to of Object.keys(this.roster).sort()) if (to !== d.identity) this.emit.push({ forward: { to, class: "ephemeral" } });
      return;
    }
    if (d.class === "group-info") {
      const reason = this.groupInfoRefusal(d);
      if (reason !== null) return this.refuse(d, reason);
      // state, not conversation: stored as the latest and forwarded without a seq
      this.groupInfo = true;
      this.emit.push({ accepted: { to: d.device, in_reply_to: d.id } });
      for (const to of Object.keys(this.roster).sort()) this.emit.push({ fanout: { to, class: "group-info" } });
      return;
    }

    const recipients = Object.keys(this.roster);
    const welcomed: string[] = [];
    if (d.class === "application") {
      // rule 3: epoch e or e − 1
      if (d.epoch !== this.epoch && d.epoch !== this.epoch - 1) return this.refuse(d, "mailbox.stale-epoch");
    } else if (!d.commit) {
      // a standalone proposal for the current epoch is sequenced without advancing it
      if (d.epoch !== this.epoch) return this.refuse(d, "mailbox.stale-epoch");
    } else {
      // rule 2: the first valid commit for the epoch wins; a later one arrives an epoch late
      // rule 2 (2.0, spec-gap 221): a hub's view changes only by a commit it orders — every refusal below comes
      // before anything of the epoch, the roster or the queues is touched
      if (d.epoch === this.epoch - 1) return this.refuse(d, "mailbox.commit-conflict");
      if (d.epoch !== this.epoch) return this.refuse(d, "mailbox.stale-epoch");
      if (!this.authorized(d, d.commit)) return this.refuse(d, "policy.blocked");
      for (const leaf of d.commit.removes) {
        this.roster[leaf.identity] = (this.roster[leaf.identity] ?? []).filter((x) => x !== leaf.device);
        if (this.roster[leaf.identity]!.length === 0) delete this.roster[leaf.identity];
      }
      for (const leaf of d.commit.adds) {
        const devices = (this.roster[leaf.identity] ??= []);
        if (devices.includes(leaf.device)) continue;
        devices.push(leaf.device);
        devices.sort(byCodePoint);
        // spec-gap 50: every identity that gains a device the group did not have gets a welcome —
        // except by external commit, where the joiner joined by its own commit
        if (!d.commit.external && !welcomed.includes(leaf.identity)) welcomed.push(leaf.identity);
        if (!recipients.includes(leaf.identity) && !d.commit.external) this.unregistered.add(leaf.identity);
      }
      // rule 5: the members as they were, so a removed identity still receives the commit
      this.epoch += 1;
      if (d.commit.moves_to !== undefined) this.movedTo = d.commit.moves_to;
    }

    const seq = this.nextSeq++;
    this.digests.set(d.digest, seq);
    this.classes.set(seq, d.class);
    this.emit.push({ accepted: { to: d.device, in_reply_to: d.id, seq } });
    for (const to of [...recipients, ...welcomed]) if (!this.waiting.has(to)) this.waiting.set(to, this.now);   // spec-gap 119
    for (const to of recipients) (this.pending[to] ??= []).push(seq);
    for (const to of welcomed) (this.welcomes[to] ??= []).push(seq);
    this.flush();
  }

  /**
   * Why a member's `group-info` deposit is refused, or null: the GroupInfo a hub keeps and hands on is one of the
   * group as the hub has it. In order: another group's (`mailbox.unknown-group`); another epoch's, or one the hub
   * cannot read (`mailbox.stale-epoch`); another tree's — the trace's roster stands for the tree hash and the
   * confirmed transcript hash (`policy.blocked`); a signer that is not a leaf of the depositor's identity
   * (`policy.blocked`). The depositor's membership was asked before.
   *
   * Spec: M§6.5 rule 1 (2.0, spec-gap 221); M§6.2 (the signer is a leaf that authenticates).
   */
  private groupInfoRefusal(d: Deposit): string | null {
    const view = d.view ?? null;
    if (view !== null && view.group !== undefined && view.group !== this.ctx.group) return "mailbox.unknown-group";
    // "A GroupInfo it cannot read is refused as one of another epoch."
    if (view === null || view.epoch !== this.epoch) return "mailbox.stale-epoch";
    if (!sameRoster(view.roster, this.roster)) return "policy.blocked";
    if (!(this.roster[d.identity] ?? []).includes(d.device)) return "policy.blocked";
    return null;
  }

  /**
   * Time passes. A member identity that has acknowledged nothing for `mls_retention_s` while something was queued for it
   * loses every queue it has here, welcome included, and its welcome hold; it stays in the roster.
   *
   * Spec: M§6.5 "How long a queue is kept" (v0.13, spec-gap 119): the clock restarts at every acknowledgement of a
   * head; a returning device re-joins by external commit (M§6.8).
   */
  private advance(n: number): void {
    this.now += n;
    const due = [...this.waiting].filter(([, since]) => this.now - since >= this.retention).map(([who]) => who).sort();
    for (const who of due) {
      this.emit.push({ dropped: { identity: who, pending: this.pending[who] ?? [], welcomes: this.welcomes[who] ?? [] } });
      delete this.pending[who];
      delete this.welcomes[who];
      this.unregistered.delete(who);
      this.waiting.delete(who);
    }
  }

  /** M§7.3 device-ownership rule and M§6.8, on the public commit; MLS validity is the trace's `valid`. */
  private authorized(d: Deposit, c: Commit): boolean {
    if (c.valid === false) return false;
    if (c.external) {
      const verdict = externalJoin({
        kind: this.ctx.kind, owner: this.ctx.owner, roster: Object.keys(this.roster),
        joiner: { identity: d.identity, device: d.device }, adds: c.adds, removes: c.removes,
      });
      return verdict.verdict === "accept";
    }
    // adding a device to another member identity is reserved to that identity's own devices
    if (c.adds.some((leaf) => leaf.identity !== d.identity && leaf.identity in this.roster)) return false;
    const others = new Set(c.removes.filter((leaf) => leaf.identity !== d.identity).map((leaf) => leaf.identity));
    for (const identity of others) {
      const removed = c.removes.filter((leaf) => leaf.identity === identity);
      const left = (this.roster[identity] ?? []).filter((device) => !removed.some((leaf) => leaf.device === device));
      // another identity goes entirely, or only leaves whose delegation no longer verifies
      if (left.length > 0 && !removed.every((leaf) => leaf.delegation_valid === false)) return false;
    }
    return true;
  }

  private ack(a: { identity: string; seq: number; class?: string }): void {
    const queue = a.class === "welcome" ? this.welcomes : this.pending;
    // delivery is in seq order, so only the head of a queue can have been delivered — and acknowledged
    if (queue[a.identity]?.[0] !== a.seq) return;
    const list = queue[a.identity]!.slice(1);
    if (list.length) queue[a.identity] = list;
    else delete queue[a.identity];
    if (a.class === "welcome" && !this.welcomes[a.identity]) this.unregistered.delete(a.identity);
    // spec-gap 119: progress restarts the clock; nothing left queued stops it
    if (this.pending[a.identity] || this.welcomes[a.identity]) this.waiting.set(a.identity, this.now);
    else this.waiting.delete(a.identity);
    this.flush();
  }

  /** Rule 5: per mailbox in seq order — the head of each queue, once; welcomes in their own queue. */
  private flush(): void {
    for (const to of Object.keys(this.pending).sort()) {
      const head = this.pending[to]![0]!;
      if (this.unregistered.has(to) || this.sent.has(`${to}/${head}`)) continue;
      this.sent.add(`${to}/${head}`);
      this.emit.push({ fanout: { to, seq: head, class: this.classes.get(head)! } });
    }
    for (const to of Object.keys(this.welcomes).sort()) {
      const head = this.welcomes[to]![0]!;
      if (this.sent.has(`${to}/w${head}`)) continue;
      this.sent.add(`${to}/w${head}`);
      this.emit.push({ fanout: { to, seq: head, class: "welcome" } });
    }
  }
}
