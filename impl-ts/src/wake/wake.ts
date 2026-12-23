/**
 * Wake Profile (draft, `wake/0.1`): the push gateway's checks on an enrolment, on a wake and on a
 * `wake-revoke` (W§5.3, 2.0, spec-gap 243), a
 * waker's checks on a registration and on a hint schedule, the sealed hint a woken device opens, the
 * wakes a relay or mailbox sends, whose call a `callers: granted` device is woken for, and the
 * scheduled hints a waker publishes.
 *
 * Spec: W§3, W§4, W§4.5, W§5, W§6 (`v2.0/dsip-wake-profile-v2.0-draft.md`). Contract:
 * `impl/vectors/README.md`, "Kind: `wake`".
 */
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { bundleName, checkBundle, verifyHint, type HintContext } from "../dht.js";
import type { Json, JsonObject } from "../did.js";
import { b64urlDecode } from "../encoding.js";
import { decodePayload, isReject, keySources, openCredential, type ReceiverContext } from "../envelope.js";
import { HPKE_SEALED_ALG, hpkeOpen } from "../hpke.js";
import { byCodePoint } from "../recording/recording.js";
import { SchemaSet } from "../schema.js";
import { reject, type Reject } from "../verdict.js";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

/** Compiled `v2.0/dsip-wake-schemas-draft/schemas`. Spec: W§2 (schemas are normative for shape). */
export const wakeSchemas = new SchemaSet(join(REPO, "v2.0", "dsip-wake-schemas-draft", "schemas"));

/** The longest registration. Spec: W§7 (W-Registration). */
export const W_REGISTRATION_S = 2_592_000;
/** A mailbox's minimum gap between message wakes to one device. Spec: W§7 (W-Coalesce). */
export const W_COALESCE_S = 60;
/** How long a call-ended wake is worth delivering. Spec: W§7 (W-Call-Ended). */
export const W_CALL_ENDED_S = 60;
/** How far ahead a scheduled hint's `issued_at` may be. Spec: W§7 (W-Schedule). */
export const W_SCHEDULE_S = 604_800;
/** The most scheduled hints a waker holds for one device. Spec: W§4.5 step 3 */
export const SCHEDULE_MAX_HELD = 256;
/** How far ahead a registration's `issued_at` may be. Spec: W§4.2 step 3 (the §12.9 window). */
const FUTURE_S = 300;
/** Spec: W§6 — the hint's suite (M§6.9), its info string and its padded length. */
const HINT_ALG = HPKE_SEALED_ALG;
const HINT_INFO = Buffer.from("dsip wake hint v1");
const HINT_BYTES = 256;

/** A refusal carrying a W§8.1 token: the code is the token's condition. Spec: W§8.1 */
function refuse(token: string): Reject {
  return reject(token.slice("wake.".length), token);
}

const str = (o: JsonObject, k: string) => o[k] as string;
const num = (o: JsonObject, k: string) => o[k] as number;

/**
 * Verify a registration credential: its signature by a key of `key`, its payload's schema. No
 * replay window: it is presented for its whole lifetime.
 *
 * Spec: W§4.1, W§4.2 step 1, §7.4 (the delegation's form).
 */
export function verifyRegistration(value: Json | undefined, ctx: JsonObject): JsonObject | null {
  const opened = openCredential(value, keySources(ctx as unknown as ReceiverContext));
  if ("verdict" in opened) return null;
  const p = opened.payload;
  if (!wakeSchemas.valid("wake-registration", p) || opened.signer !== p["key"]) return null;
  return p;
}

/** The gateway's reading of a verified `wake-enrol`. Spec: W§3 */
export function enrol(input: JsonObject, ctx: JsonObject): Json {
  const p = input["enrol"] as JsonObject;
  if (!wakeSchemas.valid("wake-enrol", p)) return reject("schema-invalid");
  const apps = ctx["apps"] as JsonObject[];
  if (!apps.some((a) => a["provider"] === p["provider"] && a["app"] === p["app"])) return refuse("wake.unsupported-app");
  const out: JsonObject = { key: p["from"]!, provider: p["provider"]!, app: p["app"]!, token: p["token"]! };
  // Spec: W§3 — `environment` is APNs only, `production` by default.
  if (p["provider"] === "apns") out["environment"] = (p["environment"] as string | undefined) ?? "production";
  return { verdict: "accept", enrolment: out };
}

/** A waker's checks on a verified `wake-register`, in the order W§4.2 gives. Spec: W§4.2 */
export function register(input: JsonObject, ctx: JsonObject): Json {
  const p = input["register"] as JsonObject;
  const now = num(ctx, "now");
  if (!wakeSchemas.valid("wake-register", p)) return reject("schema-invalid");
  if (p["remove"] === true) return { verdict: "accept", removed: true };
  const r = verifyRegistration(p["registration"], ctx);
  if (!r) return refuse("wake.registration-invalid");
  if (r["waker"] !== ctx["waker"]) return refuse("wake.waker-mismatch");
  if (!registrationTimesHold(r, now)) return refuse("wake.registration-invalid");
  const expires = num(r, "expires_at");
  const gateways = ctx["gateways"] as string[] | undefined;
  if (gateways && !gateways.includes(str(r, "gateway"))) return refuse("wake.gateway-unknown");
  const out: JsonObject = {
    device: input["device"]!,
    key: r["key"]!,
    gateway: r["gateway"]!,
    handle: r["handle"]!,
    expires_at: expires,
  };
  if (Array.isArray(p["kinds"])) out["kinds"] = [...new Set(p["kinds"] as string[])].sort(byCodePoint);
  if (typeof p["seal_key"] === "string") out["seal_key"] = p["seal_key"];
  // Spec: W§4.2 (2.0, spec-gap 242) — `callers` is kept as sent, a token the waker does not know included;
  // it is read (as `granted`) only when deciding whom to wake (W§5.1).
  if (typeof p["callers"] === "string") out["callers"] = p["callers"];
  return { verdict: "accept", registration: out };
}

/**
 * The times a registration must have, the same at a waker and at the gateway: it lives at most
 * W-Registration, has not ended, and was not signed more than 300 s ahead.
 *
 * Spec: W§4.2 step 3; W§5.3 step 1 (2.0, spec-gap 243: the gateway holds the bound too)
 */
function registrationTimesHold(r: JsonObject, now: number): boolean {
  const issued = num(r, "issued_at");
  const expires = num(r, "expires_at");
  return issued < expires && expires <= issued + W_REGISTRATION_S && expires > now && issued <= now + FUTURE_S;
}

/**
 * Whether the device has revoked `waker` under `handle` at this gateway: a held revocation of the
 * handle that is still kept (`until` after now) and names this waker or none (every waker).
 *
 * Spec: W§5.3 step 2 and "`wake-revoke`" (2.0, spec-gap 243)
 */
function revokedAtGateway(revoked: Json | undefined, handle: string, waker: string, now: number): boolean {
  if (!Array.isArray(revoked)) return false;
  return (revoked as JsonObject[]).some(
    (e) => e["handle"] === handle && num(e, "until") > now && (e["waker"] === undefined || e["waker"] === null || e["waker"] === waker),
  );
}

/**
 * The gateway's checks on a verified `wake`, and the push it forwards.
 *
 * Spec: W§5.3; W§5.3 (2.0, spec-gap 243) for the registration's times and `wake.registration-ended`
 * under a revoked handle.
 */
export function gatewayWake(input: JsonObject, ctx: JsonObject): Json {
  const p = input["wake"] as JsonObject;
  const now = num(ctx, "now");
  const signer = str(input, "signer");
  if (!wakeSchemas.valid("wake", p)) return reject("schema-invalid");
  const handles = ctx["handles"] as Record<string, JsonObject>;
  const r = verifyRegistration(p["registration"], ctx);
  const h = r && Object.prototype.hasOwnProperty.call(handles, str(r, "handle")) ? handles[str(r, "handle")]! : null;
  if (!r || !h || r["key"] !== h["key"] || r["waker"] !== signer || r["gateway"] !== ctx["gateway"] || !registrationTimesHold(r, now)) {
    return refuse("wake.not-authorized");
  }
  // Spec: W§5.3 step 2 (2.0, spec-gap 243) — after not-authorized, before expired.
  if (revokedAtGateway(ctx["revoked"], str(r, "handle"), signer, now)) return refuse("wake.registration-ended");
  if (num(p, "deliver_by") <= now) return refuse("wake.expired");
  const data: JsonObject = { kind: p["kind"]!, waker: signer };
  if ("session" in p) data["session"] = p["session"]!;
  if ("sealed" in p) data["sealed"] = p["sealed"]!;
  const kind = str(p, "kind");
  const forward: JsonObject = {
    provider: h["provider"]!,
    app: h["app"]!,
    token: h["token"]!,
    // Spec: W§5.3, W§8.2 — call and call-ended are the call class; any other kind, unknown ones included, is message.
    class: kind === "call" || kind === "call-ended" ? "call" : "message",
    deliver_by: p["deliver_by"]!,
    data: { "dsip-wake": data },
  };
  if (h["provider"] === "apns") forward["environment"] = (h["environment"] as string | undefined) ?? "production";
  return { verdict: "accept", forward };
}

/**
 * The gateway's checks on a verified `wake-revoke`, and the revocation it then holds: the handle,
 * the waker it names (`null` for every waker) and the time it is kept until, W-Registration + 300 s
 * after it was received: a registration may be issued up to 300 s ahead, so by then none signed
 * before it is still live.
 *
 * Spec: W§5.3 "`wake-revoke`" (2.0, spec-gap 243), W§4.2 step 3 (the 300 s), W§7 (W-Registration)
 */
export function gatewayRevoke(input: JsonObject, ctx: JsonObject): Json {
  const p = input["revoke"] as JsonObject;
  if (!wakeSchemas.valid("wake-revoke", p)) return reject("schema-invalid");
  const handles = ctx["handles"] as Record<string, JsonObject>;
  const handle = str(p, "handle");
  // Spec: W§5.3 (2.0, spec-gap 243) — the handle is one the gateway issued, and `from` is its wake key.
  if (!Object.prototype.hasOwnProperty.call(handles, handle) || handles[handle]!["key"] !== p["from"]) {
    return refuse("wake.not-authorized");
  }
  return {
    verdict: "accept",
    revocation: { handle, waker: p["waker"] ?? null, until: num(ctx, "now") + W_REGISTRATION_S + FUTURE_S },
  };
}

/** A woken device opens a call wake's sealed hint. Spec: W§6 */
export function openHint(input: JsonObject): Json {
  const sealed = input["sealed"] as JsonObject;
  if (sealed["alg"] !== HINT_ALG) return reject("sealed-alg-unsupported");
  const enc = b64urlDecode(str(sealed, "enc"));
  const ct = b64urlDecode(str(sealed, "ct"));
  if (!enc || !ct) return reject("sealed-open-failed");
  const pt = hpkeOpen(enc, Buffer.from(str(input, "secret_hex"), "hex"), HINT_INFO, Buffer.from(str(input, "session"), "utf8"), ct);
  if (!pt) return reject("sealed-open-failed");
  const bad = reject("sealed-plaintext-invalid");
  if (pt.length !== HINT_BYTES) return bad;
  let end = pt.length;
  while (end > 0 && pt[end - 1] === 0x20) end--;
  const decoded = decodePayload(pt.subarray(0, end));
  if (!decoded.ok || !wakeSchemas.valid("wake-hint", decoded.value)) return bad;
  return { verdict: "accept", hint: decoded.value };
}

/** What a waker keeps of a scheduled hint to decide when to publish it. Spec: W§4.5 */
export type ScheduleEntry = { seq: number; issued_at: number; expires_at: number };

/**
 * Verify one scheduled hint as a receiver of the hints tier would at the hint's own `issued_at`; its
 * payload, or null when it does not verify.
 *
 * Spec: W§4.5 step 1 (DHT Hints Profile §4 steps 1–2, the clock at the hint's `issued_at`), §10.3.
 * Spec: §8.3, DHT Hints Profile §2 (2.0, spec-gap 233) — that its `seq` is its `issued_at` is part of verifying it.
 * The verification is `verifyHint`, the `dht` kind's, with no existing record and no seen ids
 * (vectors README, kind `wake`, `schedule`).
 */
export function verifyScheduledHint(envelope: Json, ctx: JsonObject, coreSchemas: SchemaSet): JsonObject | null {
  const bytes = b64urlDecode(str(envelope as JsonObject, "payload"));
  if (!bytes) return null;
  const decoded = decodePayload(bytes);
  if (!decoded.ok) return null;
  const hint = decoded.value as JsonObject;
  const issued = hint["issued_at"];
  if (typeof issued !== "number" || !Number.isInteger(issued)) return null;
  const then: JsonObject = { ...ctx, now: issued };
  delete then["seen_ids"];
  if (verifyHint(envelope, then as unknown as HintContext, coreSchemas).verdict !== "accept") return null;
  return hint;
}

/**
 * A waker's checks on a verified `hint-schedule`, in the order W§4.5 gives, and what it would keep.
 *
 * Spec: W§4.5 (steps 1–3), W§8.1 (`wake.schedule-invalid`, `wake.schedule-too-long`).
 */
export function schedule(input: JsonObject, ctx: JsonObject, coreSchemas: SchemaSet): Json {
  const p = input["schedule"] as JsonObject;
  if (!wakeSchemas.valid("hint-schedule", p)) return reject("schema-invalid");
  const now = num(ctx, "now");
  const replace = p["replace"] === true;
  const hints = p["hints"] as Json[];
  const entries: ScheduleEntry[] = [];
  // Spec: W§4.5 (2.0, spec-gap 205) — a carried credential bundle is checked as the Hints Profile §2.1 requires,
  // for the identity the device is bound for; it then counts as one the waker holds.
  let carried: string | undefined;
  if (typeof p["credentials"] === "string") {
    const bytes = Buffer.from(p["credentials"], "utf8");
    if (isReject(checkBundle(bytes, str(ctx, "identity"), ctx as unknown as ReceiverContext, coreSchemas))) return refuse("wake.schedule-invalid");
    carried = bundleName(bytes);
    ctx = { ...ctx, bundles: [...((ctx["bundles"] as Json[] | undefined) ?? []), p["credentials"]] };
  }
  // Spec: W§4.5 steps 1 and 2 — each hint verifies, is the bound identity's, and follows the one before it.
  for (const env of hints) {
    const hint = verifyScheduledHint(env, ctx, coreSchemas);
    if (!hint || typeof hint["subject"] !== "string" || hint["subject"] !== str(ctx, "identity")) return refuse("wake.schedule-invalid");
    const e: ScheduleEntry = { seq: num(hint, "seq"), issued_at: num(hint, "issued_at"), expires_at: num(hint, "expires_at") };
    const prev = entries[entries.length - 1];
    if (prev && !(e.seq > prev.seq && e.issued_at > prev.issued_at)) return refuse("wake.schedule-invalid");
    entries.push(e);
  }
  // Spec: W§4.5 step 3, W§7 (W-Schedule) — no hint too far ahead, and at most 256 held for the device.
  const held = replace ? 0 : ((ctx["held"] as number | undefined) ?? 0);
  if (entries.some((e) => e.issued_at > now + W_SCHEDULE_S) || entries.length + held > SCHEDULE_MAX_HELD) {
    return refuse("wake.schedule-too-long");
  }
  const kept: JsonObject = { device: input["device"]!, replace, entries: entries as unknown as Json };
  if (carried !== undefined) kept["credentials"] = carried;
  return { verdict: "accept", schedule: kept };
}

/**
 * The scheduled hints a waker holds, per device by `seq`, and the ones it publishes as time passes.
 *
 * Spec: W§4.5 ("Publishing", "When a schedule ends").
 */
export class HintScheduler {
  private readonly byDevice = new Map<string, Map<number, ScheduleEntry>>();

  /** How many scheduled hints each device still has, devices in code-point order. */
  held(): JsonObject {
    const out: JsonObject = {};
    for (const d of [...this.byDevice.keys()].sort(byCodePoint)) out[d] = this.byDevice.get(d)!.size;
    return out;
  }

  /** Apply one event, then publish what is due at its `at`; the emissions, in order. */
  step(ev: JsonObject): Json[] {
    const at = num(ev, "at");
    if ("schedule" in ev) {
      const s = ev["schedule"] as JsonObject;
      const d = str(s, "device");
      // Spec: W§4.5 — `replace: true` first drops every scheduled hint held for the device.
      if (s["replace"] === true) this.byDevice.delete(d);
      const entries = s["entries"] as unknown as ScheduleEntry[];
      if (entries.length > 0) {
        const mine = this.byDevice.get(d) ?? new Map<number, ScheduleEntry>();
        // Spec: W§4.5 — kept by `seq`: one already held with the same `seq` is replaced.
        for (const e of entries) mine.set(e.seq, { seq: e.seq, issued_at: e.issued_at, expires_at: e.expires_at });
        this.byDevice.set(d, mine);
      }
    } else if ("revoke" in ev) {
      // Spec: W§4.5, §7.4 — a revoked delegation ends the device's schedule.
      this.byDevice.delete(str(ev, "revoke"));
    } else if ("forget" in ev) {
      // Spec: W§4.5, W§4.3 — a forgotten device's schedule ends.
      this.byDevice.delete(str(ev, "forget"));
    } else if (!("tick" in ev)) {
      throw new Error(`unknown schedule event ${JSON.stringify(ev)}`);
    }
    const out: Json[] = [];
    for (const d of [...this.byDevice.keys()].sort(byCodePoint)) {
      const mine = this.byDevice.get(d)!;
      const due = [...mine.values()].filter((e) => e.issued_at <= at);
      if (due.length === 0) continue;
      // Spec: W§4.5 — of several whose time has come, only the highest `seq` is published, and
      // none that has expired (§12.9: `expires_at` is the first instant it is no longer valid).
      const top = due.reduce((a, b) => (b.seq > a.seq ? b : a));
      if (top.expires_at > at) out.push({ publish: { device: d, seq: top.seq } });
      for (const e of due) mine.delete(e.seq);
      if (mine.size === 0) this.byDevice.delete(d);
    }
    return out;
  }
}

/** The `dsip-wake-callers` token of a device woken for every held invite and stored item. Spec: W§4.2 */
export const CALLERS_ANY = "any";
/** The grant scope an invite requires. Spec: §19.4 */
const SCOPE_INVITE = "dsip.invite";

/**
 * Whether a registration's `callers` makes its device granted-only: absent it is `any`, and a token
 * the waker does not know is read as `granted`.
 *
 * Spec: W§4.2 (`callers`; 2.0, spec-gap 242), W§5.1 (2.0, spec-gap 242)
 */
export function grantedOnly(callers: string | undefined): boolean {
  return callers !== undefined && callers !== CALLERS_ANY;
}

/**
 * Whether the grant an `invite` presents admits its caller, as a relay judges it from what is
 * presented: the grant verified as a `grant` signed by a device the relay knows to act for the
 * invited identity, its `to` is the caller's identity, its `scope` contains `dsip.invite`, its
 * `valid_until` is ahead, and the relay holds no revocation of it. Nothing presented admits nobody.
 *
 * Spec: W§5.1 (2.0, spec-gap 242), §19.4 (a grant admits only the operations in its `scope`).
 * Contract: vectors README, "Whose call" (`check: "caller-admitted"`).
 */
export function callerAdmitted(invite: JsonObject, grant: JsonObject | null, now: number, revoked: readonly string[]): boolean {
  if (grant === null) return false;
  return (
    grant["verified"] === true &&
    grant["identity"] === invite["to_identity"] &&
    grant["to"] === invite["from_identity"] &&
    Array.isArray(grant["scope"]) &&
    grant["scope"].includes(SCOPE_INVITE) &&
    // §12.9: `valid_until` is the first instant the grant is over.
    num(grant, "valid_until") > now &&
    !revoked.includes(str(grant, "id"))
  );
}

type Registration = { identity: string; expires_at: number; kinds?: string[]; callers?: string };
type Held = { expires_at: number; admitted: boolean; devices: Set<string>; woken: Set<string> };

/**
 * A relay's or a mailbox's wake state: registrations, bindings, held invites, and the wakes it sends.
 *
 * Spec: W§4.3 (when a registration ends), W§5.1 (when a waker wakes), §13.3 (a binding flushes what is held).
 * Spec: W§5.1 (2.0, spec-gap 242) — a `callers: granted` device is woken only for what its identity asked for.
 */
export class Waker {
  private readonly regs = new Map<string, Registration>();
  private readonly bound = new Set<string>();
  private readonly held = new Map<string, Held>();
  private readonly lastMessage = new Map<string, number>();

  constructor(private readonly component: string) {}

  private live(d: string, t: number): boolean {
    const r = this.regs.get(d);
    return !!r && r.expires_at > t;
  }

  private wants(d: string, kind: string): boolean {
    const k = this.regs.get(d)?.kinds;
    return !k || k.includes(kind);
  }

  /** Spec: W§5.1 (2.0, spec-gap 242), W§4.2 */
  private grantedOnly(d: string): boolean {
    return grantedOnly(this.regs.get(d)?.callers);
  }

  private end(d: string, cause: string): Json[] {
    if (!this.regs.delete(d)) return [];
    return [{ ended: { device: d, cause } }];
  }

  /** The invite `session` stops being held at `when`. Spec: W§5.1 (call-ended) */
  private stopHolding(session: string, when: number): Json[] {
    const h = this.held.get(session)!;
    this.held.delete(session);
    return [...h.woken]
      .filter((d) => h.devices.has(d) && this.live(d, when) && this.wants(d, "call-ended"))
      .sort(byCodePoint)
      .map((d) => ({ wake: { device: d, kind: "call-ended", session, deliver_by: when + W_CALL_ENDED_S } }));
  }

  /** The registrations held, by device, in code-point order. */
  registrations(): string[] {
    return [...this.regs.keys()].sort(byCodePoint);
  }

  /** Apply one event; the emissions, in order. */
  step(ev: JsonObject): Json[] {
    const at = num(ev, "at");
    const out: Json[] = [];
    for (const s of [...this.held.keys()].sort(byCodePoint)) {
      const h = this.held.get(s)!;
      if (h.expires_at <= at) out.push(...this.stopHolding(s, h.expires_at));
    }
    for (const d of this.registrations()) {
      // §12.9: `expires_at` is the first instant the registration is no longer valid.
      if (this.regs.get(d)!.expires_at <= at) out.push(...this.end(d, "expired"));
    }
    if ("register" in ev) {
      const r = ev["register"] as JsonObject;
      const reg: Registration = { identity: str(r, "identity"), expires_at: num(r, "expires_at") };
      if (Array.isArray(r["kinds"])) reg.kinds = r["kinds"] as string[];
      if (typeof r["callers"] === "string") reg.callers = r["callers"];
      this.regs.set(str(r, "device"), reg);
    } else if ("remove" in ev) {
      out.push(...this.end(str(ev, "remove"), "removed"));
    } else if ("revoke" in ev) {
      out.push(...this.end(str(ev, "revoke"), "revoked"));
    } else if ("forget" in ev) {
      out.push(...this.end(str(ev, "forget"), "forgotten"));
    } else if ("bind" in ev) {
      const d = str(ev, "bind");
      this.bound.add(d);
      for (const h of this.held.values()) {
        h.devices.delete(d);
        h.woken.delete(d);
      }
      this.lastMessage.delete(d);
    } else if ("unbind" in ev) {
      this.bound.delete(str(ev, "unbind"));
    } else if ("hold" in ev && this.component === "relay") {
      const x = ev["hold"] as JsonObject;
      const session = str(x, "session");
      if (num(x, "expires_at") > at) {
        let h = this.held.get(session);
        if (!h) {
          // Spec: W§5.1 (2.0, spec-gap 242) — whether the invite presents a grant that admits its caller; the
          // first hold of a session fixes it, like its `expires_at` (vectors README, wake traces).
          h = { expires_at: num(x, "expires_at"), admitted: x["admitted"] === true, devices: new Set(), woken: new Set() };
          this.held.set(session, h);
        }
        for (const d of [...new Set(x["devices"] as string[])].sort(byCodePoint)) {
          if (this.bound.has(d)) continue;
          h.devices.add(d);
          // Spec: W§5.1 (2.0, spec-gap 242) — a granted-only device gets a `call` wake only for an admitted
          // invite; any other is held for it all the same and wakes nobody.
          if (!h.woken.has(d) && this.live(d, at) && this.wants(d, "call") && (!this.grantedOnly(d) || h.admitted)) {
            h.woken.add(d);
            out.push({ wake: { device: d, kind: "call", session, deliver_by: num(x, "expires_at") } });
          }
        }
      }
    } else if ("drop" in ev && this.component === "relay") {
      const s = str(ev, "drop");
      if (this.held.has(s)) out.push(...this.stopHolding(s, at));
    } else if ("store" in ev && this.component === "mailbox") {
      const x = ev["store"] as JsonObject;
      if (x["class"] !== "ephemeral") {
        // Spec: W§5.1 (2.0, spec-gap 242) — no `message` wake to a granted-only device for a stored
        // `introduction`, nor for a `grant` that answers no introduction its owner sent (M§14.1).
        const unasked = x["class"] === "introduction" || (x["class"] === "grant" && x["solicited"] !== true);
        for (const d of this.registrations()) {
          const r = this.regs.get(d)!;
          if (r.identity !== x["identity"] || this.bound.has(d) || !this.live(d, at) || !this.wants(d, "message")) continue;
          // Passing over does not touch the W-Coalesce count (vectors README, `store`).
          if (unasked && this.grantedOnly(d)) continue;
          const last = this.lastMessage.get(d);
          if (last !== undefined && at - last < W_COALESCE_S) continue;
          this.lastMessage.set(d, at);
          out.push({ wake: { device: d, kind: "message", deliver_by: at + W_COALESCE_S } });
        }
      }
    } else if ("answer" in ev) {
      const a = ev["answer"] as JsonObject;
      // Spec: W§4.3, W§8.1 — any `wake.*` answer, known or not, ends the registration.
      if (str(a, "reason").startsWith("wake.")) out.push(...this.end(str(a, "device"), "gateway"));
    } else if (!("tick" in ev)) {
      throw new Error(`unknown wake event ${JSON.stringify(ev)}`);
    }
    return out;
  }
}

/** The `wake` vector kind's runner. Spec: none (infrastructure). */
export function runWake(ctx: JsonObject, input: JsonObject, coreSchemas: SchemaSet): Json | undefined {
  switch (input["check"]) {
    case "schema":
      return wakeSchemas.valid(str(input, "schema"), input["value"]!) ? { verdict: "accept" } : reject("schema-invalid");
    case "enrol":
      return enrol(input, ctx);
    case "register":
      return register(input, ctx);
    case "gateway":
      return gatewayWake(input, ctx);
    case "gateway-revoke":
      return gatewayRevoke(input, ctx);
    case "open-hint":
      return openHint(input);
    case "schedule":
      return schedule(input, ctx, coreSchemas);
    case "caller-admitted": {
      const revoked = (ctx["revoked"] as string[] | undefined) ?? [];
      const grant = input["grant"] as JsonObject | null;
      return { verdict: "accept", admitted: callerAdmitted(input["invite"] as JsonObject, grant, num(ctx, "now"), revoked) };
    }
    case "schedule-trace": {
      const s = new HintScheduler();
      return (input["steps"] as JsonObject[]).map((st) => ({ emit: s.step(st["event"] as JsonObject), held: s.held() }));
    }
    case undefined: {
      const w = new Waker(str(ctx, "component"));
      return (input["steps"] as JsonObject[]).map((st) => ({
        emit: w.step(st["event"] as JsonObject),
        registrations: w.registrations(),
      }));
    }
    default:
      return undefined;
  }
}
