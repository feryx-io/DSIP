/**
 * The mailbox's view of whom it serves: configured identities, identities that enrol within the
 * operator's bound, and how an enrolment ends (release, by the operator, or idle expiry at the
 * operator's choice).
 *
 * Spec: M§4.1 ("Whom a mailbox serves", "When an enrolment ends"), M§4.4 (registered device,
 * `mls_retention_s`), M§5.7 (`release`), M§15.5, M§16 (`mailbox.not-served`,
 * `mailbox.not-enrolled`, `mailbox.admission-required`, `mailbox.admission-refused`) — spec-gaps
 * 115, 130, 164; admission codes, spec-gap 185; a release waits T-Release and can be cancelled,
 * M§4.1 (2.0, spec-gap 237).
 */
import type { Json, JsonObject } from "../did.js";
import type { Machine, Step } from "./device.js";

/** Spec: M§4.4 — RECOMMENDED `mls_retention_s`, 2,592,000 s (30 days). */
const MLS_RETENTION_S = 2_592_000;

/**
 * T-Release: how long a release waits before it ends the enrolment.
 *
 * Spec: M§4.1 (2.0, spec-gap 237) — 604,800 s
 */
const T_RELEASE_S = 604_800;

/** The trace context of an {@link Enrolment}. Spec: M§4.1, M§4.4 */
export interface EnrolmentContext {
  /** The trace's start time (seconds). */
  now: number;
  /** Identities the operator configures. */
  configured?: string[];
  /** The operator's bound on enrolled identities; 0 closes enrolment. */
  serve_any?: number;
  /** Whether the mailbox ends idle enrolments (a MAY). */
  expire_idle?: boolean;
  /** How long a device stays registered after its last verified `hello`. */
  mls_retention_s?: number;
  /** The admission codes the operator issued; present, the mailbox enrols only by code. */
  admission?: AdmissionCode[];
}

/** An admission code the operator issued. Spec: M§4.1 (spec-gap 185) */
export interface AdmissionCode {
  code: string;
  /** How many enrolments it admits; 1 unless issued for more. */
  uses?: number;
  /** Valid while now is before it; absent, it does not expire. */
  expires_at?: number;
}

/** One owner operation, a release, or the cancelling of one, from a device of an identity. */
interface OwnerOp {
  identity: string;
  device: string;
  id: string;
  /** The code a `mailbox-config` presents (M§5.7 `admission`). */
  admission?: string;
}

/**
 * The enrolment machine. Owner operations (`sync`, `key-packages`, `mailbox-config` without
 * `release`) on a verified binding enrol an unserved identity while the bound has room, else are
 * refused `mailbox.not-served`; `release: true` ends an enrolment T-Release later, the identity
 * served and its place taken meanwhile, unless `release: false` cancels it first; with idle expiry,
 * an enrolled identity with no registered device is released.
 *
 * Spec: M§4.1, M§4.4, M§5.7, M§16 (spec-gap 130)
 * Spec: M§4.1 (2.0, spec-gap 237) — the wait, its cancelling, and a second release not moving the time
 *
 * Impl: the enrolling owner operation counts as the identity's last verified `hello` (its device is
 * bound by one), and only a `hello` refreshes it; expiry is evaluated when time advances, every
 * expired identity released in enrolment order.
 */
export class Enrolment implements Machine {
  private now: number;
  private readonly configured: Set<string>;
  private readonly bound: number;
  private readonly expireIdle: boolean;
  private readonly retention: number;
  /** Enrolled identity → time of its last verified `hello`, in enrolment order. */
  private readonly enrolled = new Map<string, number>();
  /**
   * Enrolled identity whose release is waiting → the time it takes effect.
   *
   * Spec: M§4.1 (2.0, spec-gap 237)
   */
  private readonly ending = new Map<string, number>();
  /** Issued code → uses left and expiry, where the mailbox admits by code; else `null`. */
  private readonly codes: Map<string, { uses: number; expiresAt?: number }> | null;

  constructor(ctx: EnrolmentContext) {
    this.now = ctx.now;
    this.configured = new Set(ctx.configured ?? []);
    this.bound = ctx.serve_any ?? 0;
    this.expireIdle = ctx.expire_idle ?? false;
    this.retention = ctx.mls_retention_s ?? MLS_RETENTION_S;
    this.codes = ctx.admission
      ? new Map(ctx.admission.map((c) => [c.code, { uses: c.uses ?? 1, expiresAt: c.expires_at }]))
      : null;
  }

  step(e: JsonObject): Step {
    const emit: Json[] = [];
    if ("owner_op" in e) {
      this.ownerOp(e["owner_op"] as unknown as OwnerOp, emit);
    } else if ("release_cancel" in e) {
      const op = e["release_cancel"] as unknown as OwnerOp;
      if (this.ending.delete(op.identity)) {
        // Spec: M§4.1 (2.0, spec-gap 237), M§5.7 — `release: false` cancels a release that has
        // not taken effect, answered `accepted`; any device of the identity may
        emit.push({ accepted: { to: op.device, in_reply_to: op.id } });
        emit.push({ release_cancelled: { identity: op.identity } });
      } else {
        // Spec: M§5.7 — with nothing to cancel, `false` is the same as absent: an owner operation
        this.ownerOp(op, emit);
      }
    } else if ("release" in e) {
      const op = e["release"] as unknown as OwnerOp;
      if (this.enrolled.has(op.identity)) {
        // Spec: M§4.1 (2.0, spec-gap 237), M§5.7 — `accepted`, and the enrolment ends T-Release
        // later; a second `release: true` does not move the time
        emit.push({ accepted: { to: op.device, in_reply_to: op.id } });
        if (!this.ending.has(op.identity)) this.ending.set(op.identity, this.now + T_RELEASE_S);
      } else if (this.configured.has(op.identity)) {
        // Spec: M§4.1 — a configured identity is ended by its operator only
        emit.push(this.error(op, "mailbox.not-enrolled"));
      } else {
        // Spec: M§4.1 — a release never enrols
        emit.push(this.error(op, "mailbox.not-served"));
      }
    } else if ("operator_release" in e) {
      const identity = (e["operator_release"] as JsonObject)["identity"] as string;
      // Spec: M§4.1 — the operator MAY end an enrolment, as a release with nothing sent
      // (spec-gap 164); a configured identity leaves by the configuration
      if (this.enrolled.delete(identity)) {
        // Spec: M§4.1 (2.0, spec-gap 237) — a waiting release ends with the enrolment
        this.ending.delete(identity);
        emit.push({ released: { identity, cause: "operator" } });
      }
    } else if ("hello" in e) {
      const identity = (e["hello"] as JsonObject)["identity"] as string;
      if (this.enrolled.has(identity)) this.enrolled.set(identity, this.now);
    } else if ("advance" in e) {
      this.now += e["advance"] as number;
      for (const identity of [...this.enrolled.keys()]) {
        const at = this.ending.get(identity);
        // Spec: M§4.1 (2.0, spec-gap 237) — a waiting release takes effect once T-Release has passed
        if (at !== undefined && at <= this.now) {
          this.enrolled.delete(identity);
          this.ending.delete(identity);
          emit.push({ released: { identity, cause: "owner" } });
        }
      }
      if (this.expireIdle) {
        for (const [identity, last] of [...this.enrolled]) {
          // Spec: M§4.4 — registered while within `mls_retention_s`; at exactly the bound it still is
          if (this.now - last > this.retention) {
            this.enrolled.delete(identity);
            // Spec: M§4.1 (2.0, spec-gap 237) — a waiting release ends with the enrolment
            this.ending.delete(identity);
            emit.push({ released: { identity, cause: "idle" } });
          }
        }
      }
    }
    const state: JsonObject = { enrolled: [...this.enrolled.keys()], free: this.bound - this.enrolled.size };
    if (this.codes) state["codes"] = Object.fromEntries([...this.codes].map(([code, c]) => [code, c.uses]));
    if (this.ending.size > 0) {
      // in enrolment order, as `enrolled`
      state["ending"] = Object.fromEntries(
        [...this.enrolled.keys()].filter((i) => this.ending.has(i)).map((i) => [i, this.ending.get(i)!]),
      );
    }
    return { emit, state };
  }

  /**
   * An owner operation: nothing for a served identity; another one enrols while the bound has room
   * (and, where the mailbox admits by code, its code admits it), else is refused.
   *
   * Spec: M§4.1 ("Whom a mailbox serves", "Admission codes")
   */
  private ownerOp(op: OwnerOp, emit: Json[]): void {
    if (this.configured.has(op.identity) || this.enrolled.has(op.identity)) return;
    if (this.enrolled.size >= this.bound) {
      // Spec: M§4.1 — enrolment closed or the bound reached; checked before any code
      emit.push(this.error(op, "mailbox.not-served"));
      return;
    }
    const refusal = this.admit(op);
    if (refusal) {
      emit.push(this.error(op, refusal));
    } else {
      this.enrolled.set(op.identity, this.now);
      emit.push({ enrolled: { identity: op.identity } });
    }
  }

  /**
   * Where the mailbox admits by code, the refusal for an unserved identity's owner operation, or
   * `null` and its code spent; elsewhere always `null`.
   *
   * Spec: M§4.1 "Admission codes" (spec-gap 185) — no code: `mailbox.admission-required`; one not
   * issued, used up or past its expiry: `mailbox.admission-refused`; else one use is spent.
   */
  private admit(op: OwnerOp): string | null {
    if (!this.codes) return null;
    if (op.admission === undefined) return "mailbox.admission-required";
    const c = this.codes.get(op.admission);
    if (!c || c.uses === 0 || (c.expiresAt !== undefined && this.now >= c.expiresAt)) {
      return "mailbox.admission-refused";
    }
    c.uses -= 1;
    return null;
  }

  private error(op: OwnerOp, reason: string): Json {
    return { error: { to: op.device, in_reply_to: op.id, reason } };
  }
}
