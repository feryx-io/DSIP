/**
 * Renewing another device's delegation: what a device takes from a `delegation-renewal` object, and when a device
 * that can sign delegations sends one. The object itself is `object.ts`'s.
 *
 * Spec: M§12.3 "Renewing another device's delegation", M§8.1, §7.4 "Lifetime" (2.0, spec-gap 256)
 */
import type { Json, JsonObject } from "../did.js";
import { delegationPayload, isReject, verifyDelegationFor, type ReceiverContext } from "../envelope.js";
import { reject, type Verdict } from "../verdict.js";

/** The delegation's `capabilities`, or none when the member is not a list. */
function capabilitiesOf(delegation: JsonObject): Json[] {
  return Array.isArray(delegation["capabilities"]) ? delegation["capabilities"] : [];
}

/**
 * Whether this device takes `offered` in place of the delegation it holds.
 *
 * Spec: M§12.3 (2.0, spec-gap 256); vectors README, `delegation-renewal` — `offered` is verified as
 * `mls-credential` verifies a delegation, for this identity and device, as at the later of now and its own
 * `issued_at`; then against `held`, of which only the payload is read (it was verified when it was taken, and may
 * have run out since): `renewal-key-mismatch` → `renewal-capability` → `renewal-not-newer`. When either ends is
 * not compared. Last, one whose `issued_at` is ahead of the clock is `renewal-not-yet`: nothing else is wrong with
 * it, and the device keeps it and asks again at that time. After any other refusal it ignores the object.
 */
export function checkRenewal(
  i: { identity: string; device: string; held: Json; offered: Json },
  ctx: ReceiverContext,
): Verdict {
  const from = delegationPayload(i.offered)?.["issued_at"];
  const at = typeof from === "number" ? Math.max(ctx.now, from) : ctx.now;
  const offered = verifyDelegationFor(i.offered, i.device, i.identity, "dsip.messaging", ctx, at);
  if (isReject(offered)) return offered;
  const held = delegationPayload(i.held) ?? {};
  // §7.4 allows one spelling of the 1,312 bytes, so equal strings are equal keys
  if (offered["mls_key"] !== held["mls_key"]) return reject("renewal-key-mismatch");
  const offers = capabilitiesOf(offered);
  if (!capabilitiesOf(held).every((c) => offers.includes(c))) return reject("renewal-capability");
  if (!((offered["issued_at"] as number) > (held["issued_at"] as number))) return reject("renewal-not-newer");
  if ((offered["issued_at"] as number) > ctx.now) return reject("renewal-not-yet");
  return { verdict: "accept", issued_at: offered["issued_at"]!, expires_at: offered["expires_at"]! };
}

/** The times of a delegation. */
interface Times {
  issued_at: number;
  expires_at: number;
}

/** Another device's leaf in the personal group, with the times of its delegation. Spec: M§12.3 (2.0, spec-gap 256) */
export interface RenewableLeaf extends Times {
  /** `leaf-delegation`'s answer. */
  delegation: string;
  /**
   * The epoch that began when the device last joined the group, by an Add or an external commit, or when the device
   * that asks did, whichever is later; absent when neither is known.
   */
  joined?: number;
}

/** A renewal sent for a device, by this device or another. Spec: M§12.3 (2.0, spec-gap 256) */
export interface SentRenewal extends Times {
  /** The epoch of the personal group it was sent in. */
  epoch?: number;
  /** The device would not take it: `checkRenewal` refuses it with a code other than `renewal-not-yet`. */
  refused?: boolean;
}

/**
 * Whether a device that can sign delegations sends a renewal for a sibling's leaf now. `leaf.delegation` is
 * `leaf-delegation`'s answer; `sent` holds the renewals already sent for that leaf's device.
 *
 * Spec: M§12.3 (2.0, spec-gap 256); vectors README, `delegation-renewal-send` — only for a `valid` leaf, from half
 * of its delegation's lifetime (rounded down to a second), and not while a renewal newer than the leaf's
 * delegation has not run out, one ahead of the clock included. A renewal the device would refuse with any code but
 * `renewal-not-yet` (`refused`) is waited for in vain and does not count, nor does one
 * whose `issued_at` is not before the end of the leaf's delegation, nor one sent in an epoch before `joined`: the
 * device cannot read an epoch from before it joined, and a device that asks and has itself joined since does not know
 * whether the other did. With `joined` or the renewal's `epoch` unknown, the renewal is not set aside for that.
 */
export function renewalDue(i: { leaf: RenewableLeaf; sent?: SentRenewal[] }, now: number): Verdict {
  const { delegation, issued_at, expires_at, joined } = i.leaf;
  const half = issued_at + Math.floor((expires_at - issued_at) / 2);
  const beforeJoin = (s: SentRenewal) => joined !== undefined && s.epoch !== undefined && s.epoch < joined;
  const waiting = (i.sent ?? []).some((s) =>
    s.refused !== true && !beforeJoin(s) && s.issued_at > issued_at && s.issued_at < expires_at && now < s.expires_at);
  return { verdict: "accept", send: delegation === "valid" && now >= half && !waiting };
}
