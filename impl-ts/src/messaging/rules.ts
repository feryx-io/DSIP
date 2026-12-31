/**
 * Client-side rules of the Messaging Profile that need no state: when voicemail may be offered,
 * what goes into call history, which mailbox to use, which of two concurrent conversations wins,
 * and what a successor group or an external commit may do.
 *
 * Spec: M§4.2 (mailbox discovery; §8.1 authority order), M§15.4 (mailbox redirection), M§6.8
 * (external joins, spec-gap 62; the GroupInfo a device joins from, spec-gap 220), M§6.2 (the leaves a commit brings
 * and the leaf it comes from, a lapsed leaf's removal; spec-gap 222), M§6.4 (an item is held to its class, spec-gap 223),
 * M§6.5 rule 3 (whose a message of the epoch before is, spec-gap 223), M§7.2 (direct-conversation convergence), M§7.5 (successor groups),
 * M§13.2 (voicemail offer), M§13.4 (the greeting shown beside it, spec-gap 276), M§13.3 (call history, spec-gap 63), M§5.7 (registration on removal, spec-gap 53),
 * M§7.1 (what makes a group the personal group, spec-gap 225), M§6.5 rule 2 (the one standalone proposal is a leave,
 * spec-gap 224; what a commit carries, spec-gap 261), M§7.2 (two identities in a direct conversation, spec-gap 263),
 * M§6.8 (whose `group-record` counts, spec-gap 264), M§6.2 (the leaves of a Welcome, spec-gap 265; a leaf whose document is not held, spec-gap 269).
 */
import type { JsonObject } from "../did.js";
import { b64urlDecode, ulidSeconds, utf8Decode } from "../encoding.js";
import { isRegisteredReason } from "../registry.js";
import { reject, type Verdict } from "../verdict.js";
import { messagingSchemas } from "./schemas.js";

// ---- M§13.2 voicemail

/** Spec: M§13.2 rule 3 — attempt outcomes after which a caller MAY offer voicemail. */
const VOICEMAIL_REJECTS = ["user.no-answer", "user.declined", "endpoint.busy", "endpoint.unavailable"];

/**
 * Whether a caller may offer a voicemail after an attempt, of which kind, and the greeting shown beside the offer.
 *
 * Spec: M§13.2 — the kind is video only after an attempt that offered video, to a callee that accepts it (spec-gap 184);
 * the caller's own `cancel` `user.cancelled` allows the offer once a `progress` `ringing` had arrived (2.0, spec-gap 276).
 * Spec: M§13.4 (2.0, spec-gap 276) — the greeting of the callee's card is shown with the offer and nowhere else.
 */
export function voicemailOffer(
  voicemail: JsonObject | null,
  canSend: boolean,
  outcome: { type: string; reason: string; rang?: boolean },
  callVideo = false,
  accepts: readonly string[] = [],
  greeting?: JsonObject,
): JsonObject {
  const { type, reason } = outcome;
  // M§13.2: a call given up before it rang offers nothing, as the callee may be about to refuse for a reason that forbids it
  const cancelled = reason === "session.timeout" || (reason === "user.cancelled" && outcome.rang === true);
  const listed = type === "reject" ? VOICEMAIL_REJECTS.includes(reason) : type === "cancel" && cancelled;
  // §15.1 fallback: an unregistered endpoint.* condition is endpoint state, like busy; any other category may be block-like
  const byCategory = type === "reject" && !isRegisteredReason(reason) && reason.startsWith("endpoint.");
  if (voicemail === null || !canSend || !(listed || byCategory)) return { offer: false };
  const kind = callVideo && accepts.includes("video") ? "video" : "audio";
  return {
    offer: true, kind,
    ...("max_duration_s" in voicemail ? { max_duration_s: voicemail["max_duration_s"]! } : {}),
    ...(greeting !== undefined ? { greeting } : {}),
  };
}

// ---- M§13.3 call history

/** Spec: M§13.3 (spec-gap 63) — whether this device records the leg, and as what. */
export function callEvent(leg: { alerted: boolean; answered_here: boolean; ended_by: string; reason: string }): JsonObject {
  if (!leg.alerted || leg.answered_here || leg.reason === "session.answered-elsewhere") return { send: false };
  // `declined` only when this device ended the leg on its user's decision
  return { send: true, outcome: leg.ended_by === "local" && leg.reason === "user.declined" ? "declined" : "missed" };
}

/** Spec: M§13.3 — content keeps `seq` order; a call goes before the first content item later than it. */
export function peerTimeline(content: { id: string; at: number }[], calls: { session: string; at: number }[]): JsonObject {
  const seen = new Set<string>();
  const collapsed: string[] = [];
  const unique = calls.filter((c) => {
    // one call, one entry: collapse by session, keeping the first by seq
    if (!seen.has(c.session)) return seen.add(c.session), true;
    if (!collapsed.includes(c.session)) collapsed.push(c.session);
    return false;
  });
  const timeline: string[] = [];
  let next = 0;
  for (const item of content) {
    while (next < unique.length && unique[next]!.at < item.at) timeline.push(`call:${unique[next++]!.session}`);
    timeline.push(`content:${item.id}`);
  }
  while (next < unique.length) timeline.push(`call:${unique[next++]!.session}`);
  return { timeline, collapsed };
}

// ---- M§4.2 mailbox discovery

function usable(entry: JsonObject): boolean {
  const { service: _service, ...shape } = entry; // a hint entry names its service; the shape is otherwise the same
  return messagingSchemas.valid("mailbox-service", shape) && (entry["profiles"] as string[]).includes("messaging/2.0");
}

/**
 * Spec: M§4.2 — the DID document is authoritative; hints are consulted only when the document
 * lists no entry at all, never when it lists entries and none is usable (§8.1, M§15.4).
 */
export function mailboxSelect(documentEntries: JsonObject[], hintEntries: JsonObject[], reachable?: string[]): JsonObject {
  const fromDocument = documentEntries.length > 0;
  const entries = fromDocument ? documentEntries : hintEntries;
  if (entries.length === 0) return { source: null, selected: null, order: [], sync_targets: [], discarded: [] };
  const discarded = entries.filter((e) => !usable(e)).map((e) => e["uri"] as string);
  // lower priority first; absent is 0; equal priorities keep document order (sort is stable)
  const order = entries
    .filter(usable)
    .sort((a, b) => ((a["priority"] as number | undefined) ?? 0) - ((b["priority"] as number | undefined) ?? 0))
    .map((e) => e["mailbox"] as string);
  const selected = order.find((m) => reachable === undefined || reachable.includes(m)) ?? null;
  // the owner's devices sync every listed mailbox
  return { source: fromDocument ? "did-document" : "hint", selected, order, sync_targets: order, discarded };
}

/** Spec: M§4.2, M§15.4 — a hint never moves the mailbox of an established conversation. */
export function mailboxSwitch(established: { mailbox: string }, candidate: { mailbox: string; source: string }): JsonObject {
  if (candidate.mailbox === established.mailbox) return { switch: false, reason: "unchanged" };
  if (candidate.source === "hint") return { switch: false, reason: "hint-sourced" };
  return { switch: true, reason: "did-document" };
}

// ---- M§7.2, M§7.5 convergence

/** Spec: M§7.2 — concurrent direct conversations converge on the lowest ULID that passes the §20.6 guard. */
export function directSelect(candidates: { conversation: string; issued_at: number }[]): JsonObject {
  const ok = (c: { conversation: string; issued_at: number }): boolean => {
    const at = ulidSeconds(c.conversation);
    return at !== null && Math.abs(at - c.issued_at) <= 300;
  };
  const valid = candidates.filter(ok).map((c) => c.conversation).sort();
  return { winner: valid[0] ?? null, discarded: candidates.filter((c) => !ok(c)).map((c) => c.conversation) };
}

/** A group id is the base64url of a ULID's text. */
function groupUlid(groupId: string): string | null {
  const bytes = b64urlDecode(groupId);
  const text = bytes ? utf8Decode(bytes) : null;
  return text !== null && ulidSeconds(text) !== null ? text : null;
}

/** Spec: M§7.5 — concurrent successors converge on the lowest group id, compared as the decoded ULID. */
export function successorSelect(candidates: string[]): JsonObject {
  const valid = candidates.filter((g) => groupUlid(g) !== null).sort((a, b) => (groupUlid(a)! < groupUlid(b)! ? -1 : 1));
  return { winner: valid[0] ?? null, discarded: candidates.filter((g) => groupUlid(g) === null) };
}

/** Spec: M§7.5 — created by a predecessor member, adding no one from outside; it may omit members. */
export function successorCheck(predecessorRoster: string[], creator: string, roster: string[]): Verdict {
  const ok = predecessorRoster.includes(creator) && roster.every((identity) => predecessorRoster.includes(identity));
  return ok ? { verdict: "accept" } : reject("successor-invalid");
}

/** Input of the `successor-introduction` check. Spec: M§7.5 (2.0, spec-gap 226). */
export interface SuccessorIntroductionInput {
  /** The introduction's sender, verified. */
  identity: string;
  /** The dead group's id, from the introduction's sealed plaintext. */
  successor_of: string;
  /** The group of that id this device holds, with its last roster by identity; absent when it holds none. */
  group?: { roster: string[] };
  /** Identities this device already granted for this predecessor. */
  vouched?: string[];
  /** The owner's block list. */
  blocked?: string[];
}

/**
 * Whether a device answers a sealed introduction naming a dead group with a `grant`, without asking its user: "the
 * owner has not blocked the sender; the device holds the group named; the sender's identity is in the last roster the
 * device holds for it; and the device has not already granted that identity for that predecessor". On `accept` the
 * device sends the grant (scope `dsip.message`, `to` the creator's identity) and records the identity as vouched;
 * on any refusal the introduction is an ordinary request (M§14.1).
 *
 * Spec: M§7.5 (2.0, spec-gap 226), M§14.1; the vectors README's `successor-introduction` row for the order.
 */
export function successorIntroduction(i: SuccessorIntroductionInput): Verdict {
  if (i.blocked?.includes(i.identity)) return reject("successor-blocked");
  if (i.group === undefined) return reject("successor-unknown-group");
  if (!i.group.roster.includes(i.identity)) return reject("successor-not-a-member");
  if (i.vouched?.includes(i.identity)) return reject("successor-already-vouched");
  return { verdict: "accept" };
}

// ---- M§6.8 external joins

interface Leaf {
  identity: string;
  device: string;
}

/**
 * Whether a device takes a group as its personal group: by a Welcome, by a GroupInfo it would join from, or by
 * merging a commit in the one it holds. A group of another kind is not judged. A group of `kind: personal` is the
 * identity's only when every leaf, and every add whatever `via` is, is that identity's (`personal-foreign-leaf`; a
 * group with no leaves has none foreign);
 * then a device that holds its personal group takes no other by Welcome or GroupInfo, unless it is the held group
 * itself or its successor (`personal-second-group`). A refused Welcome or GroupInfo is not joined; a refused commit
 * is not merged.
 *
 * Spec: M§7.1 (2.0, spec-gap 225); M§7.5 (the successor); the vectors README's `personal-group` row for the order.
 * A GroupInfo a device joins from is asked `externalJoinFrom` first, then this (same row).
 */
export function personalGroup(i: {
  identity: string;
  kind: string;
  via: string;
  group: string;
  leaves: Leaf[];
  adds?: Leaf[];
  held?: string;
  successor_of?: string;
}): Verdict {
  if (i.kind !== "personal") return { verdict: "accept" };
  // M§7.1: "every leaf of which is that identity's" — the leaves first, whatever the group says of itself
  if ([...i.leaves, ...(i.adds ?? [])].some((leaf) => leaf.identity !== i.identity)) return reject("personal-foreign-leaf");
  // M§7.1: "A device that holds its personal group takes no other", "unless it is the held group's successor"
  const joins = i.via === "welcome" || i.via === "group-info";
  if (joins && i.held !== undefined && i.group !== i.held && i.successor_of !== i.held) return reject("personal-second-group");
  return { verdict: "accept" };
}

/**
 * Whether a group of `kind: direct` has leaves of at most two identities: the group of a Welcome or a GroupInfo, or the
 * one a commit leaves, whoever it adds and removes. A group of another kind is not judged. The hub refuses such a commit
 * `policy.blocked` and a member does not merge it; a device refuses the Welcome and does not join from the GroupInfo.
 *
 * Spec: M§7.2 "Two identities, and no third" (2.0, spec-gap 263); the vectors README's `direct-group` row.
 */
export function directGroup(i: { kind: string; leaves: Leaf[]; adds?: Leaf[]; removes?: Leaf[] }): Verdict {
  if (i.kind !== "direct") return { verdict: "accept" };
  const removed = (leaf: Leaf): boolean => (i.removes ?? []).some((r) => r.identity === leaf.identity && r.device === leaf.device);
  const after = [...i.leaves.filter((leaf) => !removed(leaf)), ...(i.adds ?? [])];
  if (new Set(after.map((leaf) => leaf.identity)).size > 2) return reject("direct-third-identity");
  return { verdict: "accept" };
}

/** Spec: M§6.5 rule 2 (2.0, spec-gap 261) — the proposals any commit may carry; an external one also ExternalInit. */
const COMMIT_PROPOSALS = ["add", "remove", "update", "group-context-extensions"];

/** A proposal of a commit, by value or by reference, as the hub reads it. Spec: M§6.5 rule 2 (2.0, spec-gap 261) */
export interface CommitProposal {
  type: string;
  /** Of a `group-context-extensions`: the extensions it adds, removes or alters, by name. */
  changes?: string[];
}

/**
 * Whether a commit carries only what the profile uses: no proposal outside the closed list (`commit-proposal-type`,
 * asked of every proposal first), and no change of a group extension but `dsip_conversation`
 * (`commit-context-extension`). A hub refuses another commit `policy.blocked`; a member refuses no ordered commit for it.
 *
 * Spec: M§6.5 rule 2 "What a commit carries is a closed list" (2.0, spec-gap 261); the vectors README's `commit-form` row.
 */
export function commitForm(i: { proposals: CommitProposal[]; external?: boolean }): Verdict {
  const allowed = (type: string): boolean => COMMIT_PROPOSALS.includes(type) || (i.external === true && type === "external-init");
  if (i.proposals.some((p) => !allowed(p.type))) return reject("commit-proposal-type");
  const context = i.proposals.filter((p) => p.type === "group-context-extensions");
  if (context.some((p) => (p.changes ?? []).some((name) => name !== "dsip-conversation"))) return reject("commit-context-extension");
  return { verdict: "accept" };
}

/**
 * Whether a device joins the group of a Welcome, by how its leaves' delegations stand: a lapsed one does not refuse it
 * (the leaf is in the group and unauthenticated); an invalid one does. Any value that is neither `valid` nor `lapsed`
 * is invalid, but for `unresolved`: with no invalid leaf beside it, the Welcome is kept until the document is held.
 *
 * Spec: M§6.2 "The leaves of a Welcome" (2.0, spec-gap 265), "A leaf whose document is not held" (2.0, spec-gap 269)
 */
export function welcomeLeaves(i: { leaves: { delegation: string }[] }): Verdict {
  if (i.leaves.some((leaf) => !["valid", "lapsed", "unresolved"].includes(leaf.delegation))) return reject("welcome-unauthenticated-leaf");
  if (i.leaves.some((leaf) => leaf.delegation === "unresolved")) return reject("welcome-leaf-unresolved");
  return { verdict: "accept" };
}

/** A `group-record` as the device keeps it: with the device that sent it, by its MLS sender leaf. Spec: M§6.8 (2.0, spec-gap 264) */
export interface SentGroupRecord {
  device: string;
  epoch: number;
}

/**
 * The record that says what a group is: the one at the highest epoch among those whose sender has a leaf in the
 * personal group now, the first received of two at one epoch; `null` when there is none.
 *
 * Spec: M§6.8 "The `group-record`" (2.0, spec-gap 264)
 */
export function newestGroupRecord(i: { leaves: string[]; records: SentGroupRecord[] }): { record: SentGroupRecord | null } {
  let newest: SentGroupRecord | null = null;
  for (const { device, epoch } of i.records) {
    if (i.leaves.includes(device) && (newest === null || epoch > newest.epoch)) newest = { device, epoch };
  }
  return { record: newest };
}

/** Spec: M§6.8 (spec-gap 62) — an external commit adds exactly the joiner's device and may remove only its own identity's leaves. */
export function externalJoin(i: { kind: string; owner?: string; roster: string[]; joiner: Leaf; adds: Leaf[]; removes: Leaf[] }): Verdict {
  const { joiner } = i;
  const addsOnlySelf = i.adds.length === 1 && i.adds[0]!.identity === joiner.identity && i.adds[0]!.device === joiner.device;
  if (!addsOnlySelf) return reject("external-join-adds");
  // a personal group belongs to its owner, even with no surviving leaf; any other group needs a member identity
  const member = i.kind === "personal" ? joiner.identity === i.owner : i.roster.includes(joiner.identity);
  if (!member) return reject("external-join-not-member");
  if (i.removes.some((leaf) => leaf.identity !== joiner.identity)) return reject("external-join-removes-other");
  return { verdict: "accept" };
}

/** What a device knows of a group: its own state for it, or a sibling's `group-record`. Spec: M§6.8 (spec-gap 220) */
export interface GroupReference {
  group: string;
  conversation: string;
  kind: string;
  /** The hub's DID. */
  hub: string;
  epoch: number;
  /** The group's identities. */
  roster: string[];
}

/** A GroupInfo as the device read it, each leaf's delegation already judged against M§6.2. Spec: M§6.8 (spec-gap 220) */
export interface JoinGroupInfo {
  group: string;
  conversation: string;
  kind: string;
  hub: string;
  epoch: number;
  /** The device that signed the GroupInfo. */
  signer: string;
  /**
   * `valid`: M§6.2 holds; `lapsed`: it holds but for being live (spec-gap 139); `unresolved`: the document of the
   * leaf's identity is not held yet (2.0, spec-gap 269); `invalid`: anything else.
   */
  leaves: (Leaf & { delegation: string })[];
}

/**
 * The test of the GroupInfo a device would join from, made before it builds an external commit: nothing about a
 * `group-info` item is believed for a mailbox having handed it over. Accepted, it names the hub and the roster
 * changes the device renders when it joins (M§7.3).
 *
 * Spec: M§6.8 "The GroupInfo a device joins from" (2.0, spec-gap 220); order of the checks: vectors README,
 * `external-join-from`. M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269): a GroupInfo that would be
 * accepted but for an unresolved leaf is not joined from yet (`external-join-from-unresolved-leaf`).
 */
export function externalJoinFrom(i: { identity: string; group_info: JoinGroupInfo; held?: GroupReference; record?: GroupReference }): Verdict {
  const gi = i.group_info;
  // M§6.8: the reference is the device's own state or a sibling's group-record, whichever is at the higher epoch
  // (its own state on a tie)
  const ref = i.held && i.record ? (i.record.epoch > i.held.epoch ? i.record : i.held) : (i.held ?? i.record);
  // M§6.8: with no reference a device joins only its identity's personal group; otherwise it waits to be added (M§12.3)
  if (!ref && gi.kind !== "personal") return reject("external-join-from-unknown-group");
  if (ref) {
    if (gi.group !== ref.group) return reject("external-join-from-other-group");
    if (gi.conversation !== ref.conversation || gi.kind !== ref.kind) return reject("external-join-from-other-conversation");
    if (gi.hub !== ref.hub) return reject("external-join-from-other-hub");
    if (gi.epoch < ref.epoch) return reject("external-join-from-older-epoch");
  }
  // M§6.8: a lapsed delegation is still its subject's (spec-gap 139); any other failure refuses the whole join
  if (gi.leaves.some((leaf) => !["valid", "lapsed", "unresolved"].includes(leaf.delegation))) {
    return reject("external-join-from-unauthenticated-leaf");
  }
  // M§6.8: in a personal group every leaf is the device's own identity
  if (gi.kind === "personal" && gi.leaves.some((leaf) => leaf.identity !== i.identity)) return reject("external-join-from-not-personal");
  // M§6.8: the signer is a leaf of an identity in the reference's roster; with no reference, of the device's own
  const known = (identity: string): boolean => (ref ? ref.roster.includes(identity) : identity === i.identity);
  if (!gi.leaves.some((leaf) => leaf.device === gi.signer && known(leaf.identity))) return reject("external-join-from-unknown-signer");
  // M§6.2 (spec-gap 269): last, so that an unresolved leaf hides no other refusal
  if (gi.leaves.some((leaf) => leaf.delegation === "unresolved")) return reject("external-join-from-unresolved-leaf");
  // M§6.8, M§7.3: the roster changes the device renders, as it would have had it seen their commits.
  // Vectors README (`external-join-from`): with no reference the roster compared with is the one identity; an
  // added identity is told once, in the order of its first leaf.
  const roster = ref ? ref.roster : [i.identity];
  const leafIdentities = [...new Set(gi.leaves.map((leaf) => leaf.identity))];
  return {
    verdict: "accept",
    hub: gi.hub,
    added: leafIdentities.filter((identity) => !roster.includes(identity)),
    removed: roster.filter((identity) => !leafIdentities.includes(identity)),
  } as Verdict;
}

// ---- M§6.2 the leaves a commit brings

/** A leaf with its credential already judged: `valid`, `lapsed` (it holds but for being live), `unresolved` (its
 * identity's document is not held) or `invalid`. Spec: M§6.2 (2.0, spec-gaps 222, 269) */
type JudgedLeaf = Leaf & { delegation: string };

/**
 * The test of the leaves a commit installs (the leaf of each Add, the new leaf of each Update, the committer's
 * own new leaf when the commit has an update path) and of the leaf it is sent from. The hub refuses
 * `policy.blocked`; a member does not merge. Not for an external commit, which has no sender leaf
 * (`externalJoin`).
 *
 * Spec: M§6.2 "Leaves a commit brings, and the leaf it comes from" (2.0, spec-gap 222), M§7.3; order of the
 * checks: vectors README, `commit-leaves` — the rules run in order, each over every leaf before the next: all
 * adds, then the path and every update for replacement, then the path and every update for passing, then the
 * sender. An `at` that is not `hub` is `member`; a `delegation` that is none of the known ones is
 * `invalid`; a leaf of a revoked device is `lapsed`; an empty list is none; a `before` is compared by identity and
 * device only.
 * Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269) — an `unresolved` leaf passes every rule, so that
 * whatever is wrong without the document is refused; then `commit-leaf-unresolved`, which refuses nothing: a member
 * keeps the commit, and the hub answers `mailbox.member-unresolved`.
 */
export function commitLeaves(i: {
  at: string;
  sender: JudgedLeaf;
  path?: JudgedLeaf;
  updates?: { before: Leaf; after: JudgedLeaf }[];
  adds?: JudgedLeaf[];
  removes?: Leaf[];
}): Verdict {
  const hub = i.at === "hub";
  const adds = i.adds ?? [];
  const updates = i.updates ?? [];
  const removes = i.removes ?? [];
  // M§6.2: the hub's clock is the one that orders, so only the hub asks for a live delegation; members share
  // no clock and take a leaf whose delegation has run out as in the group and unauthenticated
  const passes = (leaf: JudgedLeaf): boolean => 
    leaf.delegation === "valid" || leaf.delegation === "unresolved" || (!hub && leaf.delegation === "lapsed");
  if (adds.some((leaf) => !passes(leaf))) return reject("commit-add-unauthenticated");
  // M§6.2: a leaf changes its keys and its delegation, never whose it is; the path replaces the sender's leaf
  const replacements: { before: Leaf; after: JudgedLeaf }[] = [...(i.path ? [{ before: i.sender, after: i.path }] : []), ...updates];
  if (replacements.some((r) => r.after.identity !== r.before.identity || r.after.device !== r.before.device)) {
    return reject("commit-leaf-replaced");
  }
  if (replacements.some((r) => !passes(r.after))) return reject("commit-leaf-unauthenticated");
  // M§6.2: a commit sent from a leaf whose delegation was not signed by its subject for that device and key is
  // refused by hub and member alike, renewal or not
  if (!["valid", "lapsed", "unresolved"].includes(i.sender.delegation)) return reject("commit-sender-unauthenticated");
  if (hub && i.sender.delegation === "lapsed") {
    // M§6.2: the hub refuses a commit from a leaf that is no longer live, except one that does nothing but
    // replace that leaf with a live one (the renewal arriving late; the path passed above, so it is live)
    const renewalOnly = i.path !== undefined && adds.length === 0 && removes.length === 0 && updates.length === 0;
    if (!renewalOnly) return reject("commit-sender-lapsed");
  }
  const judged = [i.sender, ...adds, ...replacements.map((r) => r.after)];
  if (judged.some((leaf) => leaf.delegation === "unresolved")) return reject("commit-leaf-unresolved");
  return { verdict: "accept" };
}

/**
 * Whether a receiver takes an item as what its class says it is: a `handshake` item is a PublicMessage holding a
 * proposal or a commit; an `application` item is a PrivateMessage, and at a member one holding application
 * content. The hub refuses `policy.blocked`; a member drops the item without processing it.
 *
 * Spec: M§6.4 "A receiver holds an item to its class" (2.0, spec-gap 223); order of the checks: vectors README,
 * `item-form` — the wire form first (`item-wire-form`), then the content (`item-content`); any other class is
 * accepted. The hub cannot read what a PrivateMessage holds, so only a member asks for application content.
 * An absent `content` where it is tested is not one of the values (`item-content`); an `at` that is not `hub` is
 * `member`.
 */
export function itemForm(i: { at: string; class: string; wire: string; content?: string }): Verdict {
  if (i.class === "handshake") {
    // M§6.4: proposals and commits are PublicMessages, so the hub can validate them
    if (i.wire !== "public") return reject("item-wire-form");
    if (i.content !== "proposal" && i.content !== "commit") return reject("item-content");
  } else if (i.class === "application") {
    if (i.wire !== "private") return reject("item-wire-form");
    // M§6.4: a proposal or a commit inside a PrivateMessage passed the hub unseen, and the hub's epoch did not
    // move with it — a member drops it
    if (i.at !== "hub" && i.content !== "application") return reject("item-content");
  }
  return { verdict: "accept" };
}

/**
 * Whose an application message is: the leaf at its sender index in the tree of the message's own epoch.
 *
 * Spec: M§6.5 rule 3 "Whose a message of the epoch before is" (2.0, spec-gap 223); order of the checks: vectors
 * README, `epoch-sender` — the tree is chosen by epoch (`epoch-sender-tree-not-held` when the leaves of
 * `epoch` − 1 are not kept, `stale-epoch` for any other epoch), then the index is read (`epoch-sender-no-leaf`),
 * then, for the epoch before, the sender's device must still have a leaf now (`epoch-sender-removed`).
 * An index that is not a non-negative integer names no leaf (`epoch-sender-no-leaf`); `previous_leaves: null`
 * is absent.
 */
export function epochSender(i: {
  epoch: number;
  message_epoch: number;
  sender_index: number;
  leaves: (Leaf | null)[];
  previous_leaves?: (Leaf | null)[] | null;
}): Verdict | JsonObject {
  let tree: (Leaf | null)[];
  const before = i.message_epoch === i.epoch - 1;
  if (i.message_epoch === i.epoch) tree = i.leaves;
  else if (before) {
    // rule 3: a device that does not hold the leaves of e − 1 drops the message "instead of reading the index in
    // the tree it has"
    if (i.previous_leaves === undefined || i.previous_leaves === null) return reject("epoch-sender-tree-not-held");
    tree = i.previous_leaves;
  } else return reject("stale-epoch");   // rule 3: epoch e or e − 1 only
  const leaf = Number.isInteger(i.sender_index) && i.sender_index >= 0 ? (tree[i.sender_index] ?? null) : null;
  if (leaf === null) return reject("epoch-sender-no-leaf");
  // rule 3: a message of e − 1 counts only while its sender's device still has a leaf, at whatever index
  if (before && !i.leaves.some((now) => now !== null && now.identity === leaf.identity && now.device === leaf.device)) {
    return reject("epoch-sender-removed");
  }
  return { verdict: "accept", identity: leaf.identity, device: leaf.device };
}

/** Spec: M§6.2 — a delegation that expired this long ago or more: the device SHOULD propose the leaf's removal. */
const LAPSED_LEAF_REMOVAL_S = 604_800;

/**
 * Whether a member's device proposes (and commits, M§7.3) the removal of a leaf: at once when its device has
 * been revoked (§7.5); when its delegation expired 7 days ago or more; and, for a delegation under a key its
 * subject retired (`rotated`), at once when the rotation's reason is `compromised` or `lost`, otherwise as an
 * expired one, counted from the rotation.
 *
 * Spec: M§6.2 (2.0, spec-gaps 222, 228); vectors README, `lapsed-leaf` — one answer for the MUST (revoked) and
 * the SHOULD (expired); an absent `expired_for_s` or `rotated_for_s` is false; any other `reason`, or none, is
 * counted from the rotation.
 */
export function lapsedLeaf(i: { state: string; expired_for_s?: number; reason?: string; rotated_for_s?: number }): JsonObject {
  if (i.state === "revoked") return { propose: true };
  if (i.state === "expired") return { propose: typeof i.expired_for_s === "number" && i.expired_for_s >= LAPSED_LEAF_REMOVAL_S };
  if (i.state === "rotated") {
    // M§6.2: whoever holds a compromised or lost key can have made the delegation
    if (i.reason === "compromised" || i.reason === "lost") return { propose: true };
    return { propose: typeof i.rotated_for_s === "number" && i.rotated_for_s >= LAPSED_LEAF_REMOVAL_S };
  }
  return { propose: false };
}

/**
 * How a leaf's delegation stands to this device: `valid`, `lapsed`, `unresolved` or `invalid`, the value `commit-leaves` and
 * `external-join-from` take. The first that applies: it does not bind the leaf → `invalid`; the document of its
 * subject is not held and still waited for → `unresolved`, whatever else and whatever keys were kept; it verifies under
 * neither the subject's current key nor one this device verified earlier and kept → `invalid`; under a retired
 * key → `lapsed`, whatever else; expired or revoked → `lapsed`; else `valid`.
 *
 * Spec: M§6.2 "How a delegation stands" (2.0, spec-gap 228); vectors README, `leaf-delegation` — `binds` not
 * true (absent included) is `invalid`; `binds`, `expired` and `revoked` are true only as the JSON value `true`;
 * M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269).
 */
export function leafDelegation(i: { binds?: unknown; signed_by?: unknown; expired?: unknown; revoked?: unknown }): JsonObject {
  if (i.binds !== true) return { delegation: "invalid" };
  if (i.signed_by === "unresolved") return { delegation: "unresolved" };
  if (i.signed_by !== "current" && i.signed_by !== "retired") return { delegation: "invalid" };
  if (i.signed_by === "retired") return { delegation: "lapsed" };
  if (i.expired === true || i.revoked === true) return { delegation: "lapsed" };
  return { delegation: "valid" };
}

/** How long a device waits for a document, in seconds. Spec: M§6.2 (2.0, spec-gap 269; RECOMMENDED) */
const DOCUMENT_WAIT_S = 86_400;

/**
 * What a device does with the items it keeps because a leaf's document is not held: `process` them in order once every
 * document they wait for is held, however late; `wait`; or, `max_wait_s` after the first of them was kept, `judge`
 * the leaf without the document, by the keys the device kept (`leafDelegation` with `retired` or `unknown`).
 *
 * Spec: M§6.2 "A leaf whose document is not held" (2.0, spec-gap 269); vectors README, `document-wait` — a `now`
 * before `since` is no time passed.
 */
export function documentWait(i: { since: number; now: number; resolved?: unknown; max_wait_s?: number }): { then: "process" | "wait" | "judge" } {
  if (i.resolved === true) return { then: "process" };
  const waited = Math.max(0, i.now - i.since);
  return { then: waited < (i.max_wait_s ?? DOCUMENT_WAIT_S) ? "wait" : "judge" };
}

/** Spec: M§5.7 (spec-gap 53) — a registration belongs to the identity: `left` only when no leaf of it remains. */
export function registrationOnRemoval(me: string, remainingIdentities: string[]): JsonObject {
  return { left: !remainingIdentities.includes(me) };
}

/** What a member's device does with an identity's pending Remove proposals.
 * Spec: M§7.3 "Leaving" (v0.14, spec-gap 125) — a leaver proposes every leaf of its identity; another member commits. */
export function leaveProposals(i: { me: string; proposer: Leaf; removes: Leaf[]; others: number; roster: Leaf[] }): Record<string, string> {
  if (i.others > 0) return { action: "ignore", reason: "not-a-leave" };
  const who = i.proposer.identity;
  const leaves = new Set(i.roster.filter((r) => r.identity === who).map((r) => r.device));
  const removed = new Set<string>();
  for (const r of i.removes) {
    if (r.identity !== who || !leaves.has(r.device)) return { action: "ignore", reason: "not-own-leaves" };
    removed.add(r.device);
  }
  if (removed.size !== leaves.size) return { action: "wait" };
  if (who === i.me) return { action: "left" };
  return { action: "commit" };
}

/**
 * Whether a standalone proposal (one that reaches the group outside a commit) is the one a group takes: a leave, a
 * Remove of a leaf of the proposer's own identity. A hub refuses any other `policy.blocked` and sequences nothing; a
 * member's device drops one it is handed and keeps no proposal from it.
 *
 * Spec: M§6.5 rule 2 (2.0, spec-gap 224: "The one standalone proposal is a leave: a Remove of a leaf of the
 * proposer's own identity"), M§7.3 (leaving). The vectors README's `standalone-proposal` row: `accept` when `type`
 * is `remove` and `target.identity` is `proposer.identity`; otherwise `proposal-not-a-leave` — whatever the type's
 * name, known or not, and a `remove` that names no target included. The target's device is not compared with the
 * proposer's: a leave is of the whole identity, so a sibling leaf is one too.
 */
export function standaloneProposal(i: { proposer: Leaf; type: string; target?: Leaf }): Verdict {
  if (i.type === "remove" && i.target !== undefined && i.target.identity === i.proposer.identity) return { verdict: "accept" };
  return reject("proposal-not-a-leave");
}

/** The roster rules a member checks on every commit before merging it; the hub checks them too.
 * Spec: M§7.3 — another identity's devices are its own to add; its leaves are removed all together, or each because
 * its delegation no longer verifies (M§6.2). Members enforce this themselves (spec-gap 126). */
export function rosterChange(i: { committer: string; roster: Leaf[]; adds: Leaf[]; removes: (Leaf & { delegation_valid?: boolean })[] }): JsonObject {
  const members = new Set(i.roster.map((r) => r.identity));
  if (i.adds.some((a) => a.identity !== i.committer && members.has(a.identity))) return reject("roster-adds-other-devices");
  const others = new Set(i.removes.map((r) => r.identity).filter((w) => w !== i.committer));
  for (const who of others) {
    const rs = i.removes.filter((r) => r.identity === who);
    const removed = new Set(rs.map((r) => r.device));
    const whole = i.roster.filter((r) => r.identity === who).every((r) => removed.has(r.device));
    const lapsed = rs.every((r) => r.delegation_valid === false);
    if (!whole && !lapsed) return reject("roster-removes-part-of-identity");
  }
  return { verdict: "accept" };
}
