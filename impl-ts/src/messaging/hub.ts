/**
 * The hub: one ordering authority per group.
 *
 * Spec: M§6.5 (authenticate depositors, order commits, bound staleness, sequence, fan out in
 * order, welcomes queued — spec-gaps 34, 50, 59, 66, 267), M§6.8 (external joins, spec-gap 62), M§7.3
 * (device-ownership rule on the public commit), M§6.5 rules 1 and 3 (a deposit of any class only from a device that
 * has a leaf now; an application message of the epoch before only from one that also had a leaf then, spec-gap 223), M§7.4 (moving the group, spec-gap 60), M§9.3
 * (idempotent re-deposits), M§11.2 (ephemeral is forwarded, never stored), M§7.1 (a personal group gains no leaf
 * of another identity than its owner, spec-gap 225), M§6.5 rule 2 (the one standalone proposal is a leave, spec-gap 224;
 * what a commit carries is a closed list, spec-gap 261), M§7.2 (two identities in a direct conversation, spec-gap 263),
 * M§6.5 rule 5 (a fan-out a member's mailbox refuses as too large is dropped for that member, not retried, spec-gap 227).
 *
 * MLS is abstracted as the traces abstract it: the hub sees an epoch, a commit's adds and removes,
 * whether it validated, and a digest of the MLS bytes.
 */
import type { Json, JsonObject } from "../did.js";
import type { Machine, Step } from "./device.js";
import { byCodePoint } from "../recording/recording.js";
import { commitForm, directGroup, externalJoin, standaloneProposal, type CommitProposal } from "./rules.js";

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
  /** What the commit carries, by value or by reference; absent, the trace does not say. Spec: M§6.5 rule 2 (2.0, spec-gap 261) */
  proposals?: CommitProposal[];
  /**
   * The GroupInfo the committer sends on its commit (M§5.2), as the hub reads it: its `group_id` when the trace gives
   * one, its epoch and its roster. The member present and null is one the hub could not read; absent, none is carried.
   */
  group_info?: GroupInfoView | null;
}

/**
 * What the hub reads in a GroupInfo: its `group_id` when the trace gives one, its epoch, and its roster, which stands
 * for the tree hash and the confirmed transcript hash.
 *
 * Spec: M§6.5 rule 1 (2.0, spec-gap 221).
 */
interface GroupInfoView {
  group?: string;
  epoch: number;
  roster: Record<string, string[]>;
}

interface Deposit {
  id: string;
  device: string;
  identity: string;
  class: string;
  epoch?: number;
  digest: string;
  commit?: Commit;
  /**
   * What the hub reads in a standalone proposal (a `handshake` deposit with no `commit`): its type and, for a
   * Remove, the leaf it names. Absent, the proposal is a leave (spec-gap 224; the vectors README's `hub-trace` row).
   */
  proposal?: { type: string; target?: Leaf };
  expires_at?: number;
  /** spec-gap 128: on a `group-info` that brings a moved group back, the seq the other hub gave the moving commit. */
  handover_seq?: number;
  /**
   * What the hub reads in a `group-info` deposit's GroupInfo: its `group_id` when the trace gives one, its epoch,
   * and its roster, which stands for the tree hash and the confirmed transcript hash (spec-gap 221). Absent or
   * null, the GroupInfo could not be read. On a return (spec-gap 128) it is the GroupInfo that names this hub.
   */
  view?: GroupInfoView | null;
}

/** Trace context for a hub. */
export interface HubContext {
  now: number;
  kind: string;
  /** The group this hub orders: what a GroupInfo's `group_id` is compared with (spec-gap 221). */
  group?: string;
  epoch: number;
  roster: Record<string, string[]>;
  /** The roster of the epoch before, when the hub starts holding it: what a commit replaced (spec-gap 223). */
  previous_roster?: Record<string, string[]>;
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
  /**
   * The roster the last commit replaced: the leaves of the epoch before. Null while the hub holds none (no commit
   * yet, or a group that has just returned). Kept until the next commit and across a restart; not in the snapshot.
   *
   * Spec: M§6.5 rule 3 (2.0, spec-gap 223); the vectors README's hub refusal order: `context.previous_roster` is
   * taken as given, and every ordered commit replaces it.
   */
  private previousRoster: Record<string, string[]> | null;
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
    this.previousRoster = ctx.previous_roster ? sortedRoster(ctx.previous_roster) : null;
    this.roster = sortedRoster(ctx.roster);   // sorted from the start: a list given unsorted is not reported as given
  }

  step(e: JsonObject): Step {
    this.emit = [];
    if ("deposit" in e) this.deposit(e["deposit"] as unknown as Deposit);
    else if ("refused" in e) this.refused(e["refused"] as { identity: string; seq: number; class?: string; reason: string });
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
   * The vectors README's `hub-trace` rule: "A `group-info` with `handover_seq` at a hub the group left (spec-gap 128)
   * is tested for `view.group` the same way, first (`mailbox.unknown-group`), and is not tested against the hub's old
   * epoch and roster."
   * Impl (spec-gap 128): a `handover_seq` below `next_seq` would give a seq twice.
   */
  private returned(d: Deposit): void {
    const view = d.view ?? { epoch: this.epoch, roster: {} };
    // M§6.5 rule 1 (spec-gap 221): there is no view to compare with, but the group_id MUST still be the deposit's group
    if (view.group !== undefined && view.group !== this.ctx.group) return this.refuse(d, "mailbox.unknown-group");
    // rule 1 (spec-gap 223): membership is of the depositing device — listed under its identity in the view's roster
    if (!this.listed(d, view.roster) || d.handover_seq! < this.nextSeq) return this.refuse(d, "policy.blocked");
    this.movedTo = null;
    this.epoch = view.epoch;
    this.roster = sortedRoster(view.roster);
    // spec-gap 223: a group that has just returned has no roster of the epoch before here, until the next commit
    // this hub orders; only the current is tested
    this.previousRoster = null;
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
    // rule 1, rule 3 (2.0, spec-gap 223): the test is of the device — a deposit of any class only from a device
    // listed under its identity in the roster, before the epoch; or an authorized external joiner (M§6.8). So a
    // removed device deposits nothing more, though its identity is still a member.
    if (external ? !this.authorized(d, d.commit!) : !this.listed(d, this.roster)) return this.refuse(d, "policy.blocked");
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
    let carried = false;
    if (d.class === "application") {
      // rule 3: epoch e or e − 1
      if (d.epoch !== this.epoch && d.epoch !== this.epoch - 1) return this.refuse(d, "mailbox.stale-epoch");
      // rule 3 (2.0, spec-gap 223): after the epoch test, a message of e − 1 only from a device that also had a
      // leaf then — a device deposits nothing of an epoch before it joined. With no roster of the epoch before
      // held, only the current one (tested above) is.
      if (d.epoch === this.epoch - 1 && this.previousRoster !== null && !this.listed(d, this.previousRoster)) return this.refuse(d, "policy.blocked");
    } else if (!d.commit) {
      // a standalone proposal for the current epoch is sequenced without advancing it
      if (d.epoch !== this.epoch) return this.refuse(d, "mailbox.stale-epoch");
      // rule 2 (2.0, spec-gap 224): "The one standalone proposal is a leave" — any other is refused `policy.blocked`
      // and nothing is sequenced; tested after the epoch, with the depositor as the proposer (vectors README). A
      // deposit with no `proposal` member is a leave.
      if (d.proposal !== undefined) {
        const proposer = { identity: d.identity, device: d.device };
        if (standaloneProposal({ proposer, type: d.proposal.type, target: d.proposal.target }).verdict !== "accept") return this.refuse(d, "policy.blocked");
      }
    } else {
      // rule 2: the first valid commit for the epoch wins; a later one arrives an epoch late
      // rule 2 (2.0, spec-gap 221): a hub's view changes only by a commit it orders — every refusal below comes
      // before anything of the epoch, the roster or the queues is touched
      if (d.epoch === this.epoch - 1) return this.refuse(d, "mailbox.commit-conflict");
      if (d.epoch !== this.epoch) return this.refuse(d, "mailbox.stale-epoch");
      // M§7.1 (2.0, spec-gap 225): "The hub of a personal group MUST refuse such a commit (`policy.blocked`)" — one
      // that adds a leaf of another identity than the owner, before M§7.3's roster rule (vectors README)
      if (this.addsToPersonalGroupOfAnother(d.commit)) return this.refuse(d, "policy.blocked");
      if (d.commit.valid === false || !this.authorized(d, d.commit)) return this.refuse(d, "policy.blocked");
      // rule 2 (2.0, spec-gap 261): "What a commit carries is a closed list"; with the commit's validity, after the epoch
      if (d.commit.proposals !== undefined) {
        if (commitForm({ proposals: d.commit.proposals, external: d.commit.external }).verdict !== "accept") return this.refuse(d, "policy.blocked");
      }
      // M§7.2 (2.0, spec-gap 263): no commit leaves a direct conversation with leaves of more than two identities
      const leaves = Object.entries(this.roster).flatMap(([identity, devices]) => devices.map((device) => ({ identity, device })));
      if (directGroup({ kind: this.ctx.kind, leaves, adds: d.commit.adds, removes: d.commit.removes }).verdict !== "accept") return this.refuse(d, "policy.blocked");
      // the view as the commit leaves it, worked out aside: a refusal below still changes nothing
      const roster = structuredClone(this.roster);
      const joined: string[] = [];
      for (const leaf of d.commit.removes) {
        roster[leaf.identity] = (roster[leaf.identity] ?? []).filter((x) => x !== leaf.device);
        if (roster[leaf.identity]!.length === 0) delete roster[leaf.identity];
      }
      for (const leaf of d.commit.adds) {
        const devices = (roster[leaf.identity] ??= []);
        if (!devices.includes(leaf.device)) {
          devices.push(leaf.device);
          devices.sort(byCodePoint);
        }
        // rule 5 (spec-gap 50; 2.0, spec-gap 267): every identity the commit adds a device of gets a welcome, whether
        // or not the roster had the device: "A hub goes by the Adds of the commit". Not by external commit, where the
        // joiner joined by its own commit
        if (!d.commit.external && !welcomed.includes(leaf.identity)) welcomed.push(leaf.identity);
        if (!recipients.includes(leaf.identity) && !d.commit.external && !joined.includes(leaf.identity)) joined.push(leaf.identity);
      }
      // rule 1 (2.0, spec-gap 221): a carried GroupInfo is checked with the commit, after its validity and M§7.3,
      // and a failure refuses the commit — "it does not order the commit and drop the GroupInfo"
      if (d.commit.group_info !== undefined) {
        if (!this.carriedGroupInfoHolds(d, d.commit.group_info, roster)) return this.refuse(d, "policy.blocked");
        carried = true;
      }
      // rule 3 (spec-gap 223): the leaves of the epoch this commit ends; every ordered commit replaces it, one that
      // changes no leaf and an external one included
      this.previousRoster = this.roster;
      this.roster = roster;
      for (const identity of joined) this.unregistered.add(identity);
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
    if (carried) {
      // rule 1: "kept and handed on as a deposited one is, after the commit" — the latest, unsequenced, to each
      // identity of the new roster after the commit's fan-out and welcomes
      this.groupInfo = true;
      for (const to of Object.keys(this.roster).sort()) this.emit.push({ fanout: { to, class: "group-info" } });
    }
  }

  /**
   * Whether the GroupInfo a commit carries is one of the group as the commit leaves it: of this group, of the epoch
   * the commit makes, with the leaves the commit results in, and signed by a leaf of them that is the depositor's.
   * Every failure, an unreadable GroupInfo included, refuses the commit `policy.blocked`.
   *
   * Spec: M§6.5 rule 1 (2.0, spec-gap 221: "by the same tests against its view as the commit leaves it"); M§5.2
   * (`group_info` on the commit). The vectors README's `hub-trace` rule: `group_info.group` absent or
   * `context.group`, `epoch` the hub's epoch + 1, `roster` the hub's with the commit's removes and adds applied, and
   * the depositing `device` in it.
   */
  private carriedGroupInfoHolds(d: Deposit, info: GroupInfoView | null, after: Record<string, string[]>): boolean {
    if (info === null) return false;   // one the hub could not read
    if (info.group !== undefined && info.group !== this.ctx.group) return false;
    if (info.epoch !== this.epoch + 1) return false;
    if (!sameRoster(info.roster, after)) return false;
    return (after[d.identity] ?? []).includes(d.device);
  }

  /**
   * Why a member's `group-info` deposit is refused, or null: the GroupInfo a hub keeps and hands on is one of the
   * group as the hub has it. In order: another group's (`mailbox.unknown-group`); another epoch's, or one the hub
   * cannot read (`mailbox.stale-epoch`); another tree's — the trace's roster stands for the tree hash and the
   * confirmed transcript hash (`policy.blocked`). The depositing device's membership, a leaf of its identity, was
   * asked before (spec-gap 223), so the signer is a leaf of the depositor's.
   *
   * Spec: M§6.5 rule 1 (2.0, spec-gap 221); M§6.2 (the signer is a leaf that authenticates).
   */
  private groupInfoRefusal(d: Deposit): string | null {
    const view = d.view ?? null;
    if (view !== null && view.group !== undefined && view.group !== this.ctx.group) return "mailbox.unknown-group";
    // "A GroupInfo it cannot read is refused as one of another epoch."
    if (view === null || view.epoch !== this.epoch) return "mailbox.stale-epoch";
    if (!sameRoster(view.roster, this.roster)) return "policy.blocked";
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

  /**
   * Whether the depositing device is listed under its identity in a roster: has a leaf in it.
   *
   * Spec: M§6.5 rule 1 as rule 3 reads it (2.0, spec-gap 223: "Rule 1's test is of the device").
   */
  private listed(d: Deposit, roster: Record<string, string[]>): boolean {
    return (roster[d.identity] ?? []).includes(d.device);
  }

  /**
   * Whether a commit would add a leaf of another identity than its owner to a personal group.
   *
   * Spec: M§7.1 (2.0, spec-gap 225); the vectors README's `personal-group` row: "the hub of a personal group refuses
   * a commit that adds an identity other than `context.owner` `policy.blocked`, after the conflict and epoch tests
   * and before M§7.3's roster rule (with no `context.owner` the test is not made; an external commit has M§6.8's
   * check, which says the same)".
   */
  private addsToPersonalGroupOfAnother(c: Commit): boolean {
    const owner = this.ctx.owner;
    return this.ctx.kind === "personal" && owner !== undefined && c.adds.some((leaf) => leaf.identity !== owner);
  }

  /**
   * M§7.3 device-ownership rule, or for an external commit the M§6.8 authorization, on the public commit. Whether the
   * commit validates in MLS is the trace's `valid`, asked apart: M§6.5 "The order of a hub's refusals" puts the M§6.8
   * authorization before the epoch, and a commit's validity after it.
   */
  private authorized(d: Deposit, c: Commit): boolean {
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

  /**
   * A member's mailbox answered the fan-out of `seq` with an error.
   *
   * Spec: M§6.5 rule 5 (spec-gap 227) — `mailbox.object-too-large` would be the answer to every retry: the hub drops
   * that item for that member and goes on to the next; the member's devices find the gap (M§6.6). Any other refusal
   * changes nothing: the item stays the head of its queue and is retried.
   */
  private refused(r: { identity: string; seq: number; class?: string; reason: string }): void {
    if (r.reason !== "mailbox.object-too-large") return;
    const welcome = r.class === "welcome";
    // only the head of a queue has been sent, so only the head can have been refused
    if ((welcome ? this.welcomes : this.pending)[r.identity]?.[0] !== r.seq) return;
    this.emit.push({ skipped: { identity: r.identity, seq: r.seq, class: welcome ? "welcome" : this.classes.get(r.seq)! } });
    this.ack(welcome ? { identity: r.identity, seq: r.seq, class: "welcome" } : { identity: r.identity, seq: r.seq });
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
