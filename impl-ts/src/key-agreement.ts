/**
 * Key agreement delegation: an identity-signed credential naming an X-Wing key, and the X-Wing key
 * agreement key a sender seals to; and which private half a device of the identity uses once the key was replaced.
 *
 * Spec: §7.3 ("Key agreement delegation", 1.x, spec-gap 179; 2.0, spec-gaps 197, 199, 236), §10.4 rule 3
 * (the recipient key), §10.4 "Who seals" and "A key that was not found" (2.0, spec-gaps 218, 257), M§12.4 "The `key-agreement-key` object" (2.0, spec-gap 251), DHT Hints Profile §2.1 (the bundle's `key_agreement` member). Contract:
 * `impl/vectors/README.md`, "Kind: `key-agreement`".
 */
import { akpPublicKey, exactB64url, type Json, type JsonObject } from "./did.js";
import { b64urlDecode } from "./encoding.js";
import { decodePayload, keySources, MAX_DELEGATION_LIFETIME_S, openCredential, type ReceiverContext } from "./envelope.js";
import { isDidDsip, recordKeyAgreementKey, XWING_PUBLIC_BYTES, XWING_SEED_BYTES, xwingPublic, type KeyRecords } from "./pq.js";
import type { SchemaSet } from "./schema.js";
import { reject, type Verdict } from "./verdict.js";

/** The longest key agreement delegation. Spec: §7.3 (`expires_at ≤ issued_at + 31,536,000`). */
export const MAX_KEY_AGREEMENT_VALIDITY_S = 31_536_000;
/** How far ahead `issued_at` may be. Spec: §7.3 (`issued_at ≤ now + 300`). */
const FUTURE_S = 300;
/** Spec: §7.2 (spec-gap 198) — the JWK `alg` of a document's `keyAgreement` method DSIP reads. */
const XWING_JWK_ALG = "X-Wing";

/** A verified key agreement delegation. */
export interface KeyAgreementDelegation {
  subject: string;
  /** The X-Wing encapsulation key, unpadded base64url, as the payload gives it. */
  key: string;
  issued_at: number;
  expires_at: number;
}

/** What a key agreement delegation is verified with besides the receiver's context. */
export interface KeyAgreementOptions {
  /** The subject it must be for. */
  subject?: string;
  /** Key records presented with it (a credential bundle's `keys`). Spec: DHT Hints Profile §2.1 */
  records?: KeyRecords;
  /** Judge its times at its own `issued_at`: expiry is not checked. Spec: DHT Hints Profile §2.1 */
  atOwnIssuedAt?: boolean;
  /** Do not check expiry at `ctx.now`; every other time is judged as usual. Spec: §7.3 (2.0, spec-gap 236) */
  expiredCounts?: boolean;
}

/**
 * Verify one key agreement delegation at `ctx.now`.
 *
 * Spec: §7.3 — a credential (stages 2–6 as a delegation, no replay window, no dedup), valid against
 * `key-agreement-delegation` (whose pattern admits exactly the unpadded base64url of 1,216 bytes as
 * `key`), signed directly by a verification key of its subject (never a device, whatever delegation
 * it holds), `issued_at < expires_at ≤ issued_at + 31,536,000`, `issued_at ≤ now + 300`,
 * `now < expires_at`. Refusal order: README "Kind: `key-agreement`".
 */
export function verifyKeyAgreement(
  value: Json | undefined,
  ctx: ReceiverContext,
  schemas: SchemaSet,
  options: KeyAgreementOptions = {},
): KeyAgreementDelegation | ReturnType<typeof reject> {
  const held = keySources(ctx);
  const sources = options.records ? { documents: held.documents, records: options.records } : held;
  const opened = openCredential(value, sources);
  if ("verdict" in opened) return reject("credential-invalid");
  const p = opened.payload;
  if (!schemas.valid("key-agreement-delegation", p)) return reject("schema-invalid");
  const subject = p["subject"] as string;
  if (opened.signer !== subject) return reject("not-subject-signed");
  if (options.subject !== undefined && subject !== options.subject) return reject("subject-mismatch");
  const issued = p["issued_at"] as number;
  const expires = p["expires_at"] as number;
  if (!(issued < expires && expires <= issued + MAX_KEY_AGREEMENT_VALIDITY_S)) return reject("validity-invalid");
  const now = options.atOwnIssuedAt ? issued : ctx.now;
  if (issued > now + FUTURE_S) return reject("not-yet-valid");
  if (!options.expiredCounts && now >= expires) return reject("expired");
  return { subject, key: p["key"] as string, issued_at: issued, expires_at: expires };
}

function isDelegation(v: KeyAgreementDelegation | ReturnType<typeof reject>): v is KeyAgreementDelegation {
  return !("verdict" in v);
}

/**
 * Whether delegation `a` is current over `b`: the greater `issued_at`, ties to the smaller `key` (compared as strings).
 *
 * Spec: §7.3 ("A newer one replaces an older one")
 */
function supersedes(a: KeyAgreementDelegation, b: KeyAgreementDelegation): boolean {
  return a.issued_at > b.issued_at || (a.issued_at === b.issued_at && a.key < b.key);
}

/**
 * The current key agreement delegation among `candidates` for `did`: of those that verify with expiry
 * set aside, the greatest `issued_at`, ties to the smaller `key` (compared as strings).
 *
 * Spec: §7.3 ("A newer one replaces an older one"; "A sender never goes back", 2.0, spec-gap 236) — one that has
 * expired, and verifies in every other respect, still supersedes the older ones.
 */
export function currentKeyAgreement(
  did: string,
  candidates: Json[],
  ctx: ReceiverContext,
  schemas: SchemaSet,
): KeyAgreementDelegation | null {
  let best: KeyAgreementDelegation | null = null;
  for (const c of candidates) {
    const d = verifyKeyAgreement(c, ctx, schemas, { subject: did, expiredCounts: true });
    if (!isDelegation(d)) continue;
    if (!best || supersedes(d, best)) best = d;
  }
  return best;
}

/**
 * The X-Wing key agreement key of `did`: the document's `keyAgreement` method, else the current
 * key agreement delegation, an expired one included, else for a `did:dsip` the `#ka` key of its key record, else none.
 * Nothing is derived from a signing key.
 *
 * Spec: §7.3 (the key agreement key, in §8.1 order; a delegation is ignored when the document names
 * one; an expired delegation does not bring back the `#ka` key, 2.0, spec-gap 236), §10.4 rule 3, §7.2 (a `keyAgreement` method DSIP reads is an AKP JWK with `alg` `X-Wing`;
 * any other is ignored).
 */
export function recipientKey(
  did: string,
  delegations: Json[],
  documentKeyAgreement: Json | undefined,
  ctx: ReceiverContext,
  schemas: SchemaSet,
): JsonObject {
  if (akpPublicKey(documentKeyAgreement, XWING_JWK_ALG, XWING_PUBLIC_BYTES)) {
    return { verdict: "accept", source: "document", key: (documentKeyAgreement as JsonObject)["pub"]! };
  }
  const current = currentKeyAgreement(did, delegations, ctx, schemas);
  if (current) return { verdict: "accept", source: "delegation", key: current.key };
  const record = isDidDsip(did) ? keySources(ctx).records.get(did) : undefined;
  if (record) return { verdict: "accept", source: "record", key: recordKeyAgreementKey(record).toString("base64url") };
  return { verdict: "accept", source: "none" };
}

/** What becomes of the sealable fields of a message: `not-sent` is a message that is not sent. Spec: §10.4 (2.0, spec-gap 257) */
export type Bodies = "sealed" | "clear" | "not-sent";

/** What a sender knows when it decides how the sealable fields of a message to `to` go out. */
export interface BodiesInput {
  to: string;
  /** Where the key agreement key of `to` came from, as `recipientKey` says; `none` when it gave no key. */
  source: string;
  /** The DID document of `to` was obtained. It says nothing for a `did:dsip`, which has none. */
  document_obtained?: boolean;
  /** The attempt (one call) the message belongs to. */
  attempt: string;
  /** The attempts for which the user, or with no user present the operator, chose to send in clear. */
  clear_chosen?: string[];
}

/**
 * Whether the sealable fields of a message to `to` are sealed, sent in clear, or not sent.
 *
 * Spec: §10.4 "Who seals" (2.0, spec-gap 218), "A key that was not found" (2.0, spec-gap 257) — a key held is sealed to,
 * whatever a lookup gave or the user chose. There is no key only when a document that was obtained names none: a
 * `did:dsip` always has one (§7.2), so for it no key means one that was not found. A key that was not found leaves the
 * message unsent, unless clear was chosen for this very attempt. What a failed lookup answered changes nothing, so it
 * is not asked for here.
 */
export function bodiesOf(i: BodiesInput): Bodies {
  if (i.source !== "none") return "sealed";
  if (!isDidDsip(i.to) && i.document_obtained === true) return "clear";
  return (i.clear_chosen ?? []).includes(i.attempt) ? "clear" : "not-sent";
}

/** The `issued_at` an envelope's payload claims, before anything is verified; `null` when it has none. */
export function claimedIssuedAt(envelope: Json | undefined): number | null {
  const payload = envelope && typeof envelope === "object" && !Array.isArray(envelope) ? envelope["payload"] : undefined;
  const bytes = typeof payload === "string" ? b64urlDecode(payload) : null;
  const decoded = bytes ? decodePayload(bytes) : null;
  const issued = decoded?.ok ? decoded.value["issued_at"] : undefined;
  return Number.isInteger(issued) ? (issued as number) : null;
}

/**
 * Whether an identity that revokes a device with `reason` must, or only should, replace its key agreement key.
 *
 * Spec: §7.3 "After a device is revoked" (2.0, spec-gap 236) — MUST for `lost` and `compromised`, SHOULD for any
 * other reason, registered or not.
 */
export function newKeyAfterRevocation(reason: Json | undefined): "must" | "should" {
  return reason === "lost" || reason === "compromised" ? "must" : "should";
}

/** Devices by DID, such as those a key was made to exclude, each with the `revoked_at` of its revocation. Spec: M§12.4 (2.0, spec-gap 251) */
export type Withheld = Record<string, number>;

/** A key agreement key of its own identity that a device holds. Spec: M§12.4 (2.0, spec-gap 251) */
export interface OwnKey {
  /** The X-Wing decapsulation key: its 32-byte seed, unpadded base64url. */
  key: string;
  /** The identity's delegation for it, verified when the key was taken. */
  delegation: KeyAgreementDelegation;
  withheld: Withheld;
}

/** The key agreement key a device uses, with what it remembers beside it. Spec: M§12.4 (2.0, spec-gap 251) */
export interface CurrentOwnKey extends OwnKey {
  /**
   * The revocations other keys were made for and this one does not account for: when there is one, a device that holds
   * the identity's signing key replaces the key once more, excluding those devices too.
   */
  unaccounted: Withheld;
}

/** What a device holds once it has taken a `key-agreement-key` object. Spec: M§12.4 (2.0, spec-gap 251) */
export interface OwnKeys {
  /** The device's key agreement key. */
  current: CurrentOwnKey;
  /** The other key, kept to open what was sealed to it; `null` when there is none. */
  older: OwnKey | null;
}

/**
 * Read the members of a `key-agreement-key` object as a key of `identity`, or say why the object is ignored.
 *
 * Spec: M§12.4 "Receiving" (2.0, spec-gap 251) — `delegation` verifies as §7.3 says, expiry aside, for the device's
 * own identity, and names the encapsulation key of `key`. Refusal order: README "A device's own key".
 */
export function openOwnKey(
  identity: string,
  offered: JsonObject,
  ctx: ReceiverContext,
  schemas: SchemaSet,
): OwnKey | ReturnType<typeof reject> {
  const delegation = verifyKeyAgreement(offered["delegation"], ctx, schemas, { subject: identity, expiredCounts: true });
  if (!isDelegation(delegation)) return delegation;
  // the object has passed its schema, whose pattern admits exactly the unpadded base64url of 32 bytes as `key`;
  // anything else is no seed, and no delegation names its encapsulation key
  const seed = exactB64url(offered["key"], XWING_SEED_BYTES);
  if (!seed || xwingPublic(seed).toString("base64url") !== delegation.key) return reject("key-mismatch");
  return { key: offered["key"] as string, delegation, withheld: (offered["withheld"] ?? {}) as Withheld };
}

/**
 * The entries of both, the later `revoked_at` for a device in both.
 *
 * Spec: M§12.4 "Receiving" (two copies of one key), "Two devices that revoke at once" (2.0, spec-gap 251)
 */
export function joinWithheld(a: Withheld, b: Withheld): Withheld {
  const joined = { ...a };
  for (const [device, revokedAt] of Object.entries(b)) {
    if (!Object.hasOwn(joined, device) || joined[device]! < revokedAt) joined[device] = revokedAt;
  }
  return joined;
}

/**
 * Of `entries`, those a current key with `withheld` does not account for at `now`: it does not have them, or has them
 * with an earlier `revoked_at`.
 *
 * Spec: M§12.4 "Two devices that revoke at once" (2.0, spec-gap 251) — an entry stops being unaccounted at
 * D-Delegation (§7.4) after its `revoked_at`.
 */
export function unaccountedRevocations(withheld: Withheld, entries: Withheld, now: number): Withheld {
  return Object.fromEntries(
    Object.entries(entries).filter(([device, revokedAt]) =>
      now < revokedAt + MAX_DELEGATION_LIFETIME_S && (!Object.hasOwn(withheld, device) || withheld[device]! < revokedAt)),
  );
}

/**
 * Which of the key a device holds and the one it received is its key agreement key, and what it keeps of the other.
 *
 * Spec: M§12.4 "Receiving", "Two devices that revoke at once" (2.0, spec-gap 251), §7.3 (which delegation is current).
 * `held` is not verified again. Two copies of one key (both delegations name the same `key`) are one key with the
 * `withheld` of both and the delegation with the greater `issued_at`. A copy of a key kept only as an older one is not
 * joined with it.
 */
export function takeOwnKey(held: CurrentOwnKey | null, offered: OwnKey, now: number): OwnKeys {
  if (!held) return { current: { ...offered, unaccounted: {} }, older: null };
  const offeredIsCurrent = supersedes(offered.delegation, held.delegation);
  if (offered.delegation.key === held.delegation.key) {
    const withheld = joinWithheld(held.withheld, offered.withheld);
    const delegation = offeredIsCurrent ? offered.delegation : held.delegation;
    return { current: { key: held.key, delegation, withheld, unaccounted: unaccountedRevocations(withheld, held.unaccounted, now) }, older: null };
  }
  const [current, older]: [OwnKey, OwnKey] = offeredIsCurrent ? [offered, held] : [held, offered];
  const entries = joinWithheld(held.unaccounted, older.withheld);
  return { current: { ...current, unaccounted: unaccountedRevocations(current.withheld, entries, now) }, older };
}

/** A leaf of the personal group: its device, and the `issued_at` of the delegation in its credential. */
export interface PersonalLeaf {
  device: string;
  delegated_at: number;
}

/**
 * Whether a device may send its `key-agreement-key` object to the personal group now.
 *
 * Spec: M§12.4 "Sending" (2.0, spec-gap 251) — only while no leaf belongs to a device in `withheld` under a delegation
 * its revocation covers, one whose `issued_at` is not after the `revoked_at` (§7.4), expired since or not: a lapsed
 * leaf still reads the group. A device enrolled again since is not excluded.
 */
export function maySendOwnKey(withheld: Withheld, leaves: PersonalLeaf[]): boolean {
  return !leaves.some((leaf) => Object.hasOwn(withheld, leaf.device) && leaf.delegated_at <= withheld[leaf.device]!);
}

/** A key the vectors say is held: its delegation is read, not verified again. Contract: README "A device's own key". */
function readHeldKey(held: JsonObject): CurrentOwnKey {
  const payload = (held["delegation"] as JsonObject)["payload"] as string;
  const decoded = decodePayload(b64urlDecode(payload)!);
  if (!decoded.ok) throw new Error("a held key's delegation has been verified, and this one has no payload");
  return {
    key: held["key"] as string,
    delegation: decoded.value as unknown as KeyAgreementDelegation,
    withheld: (held["withheld"] ?? {}) as Withheld,
    unaccounted: (held["unaccounted"] ?? {}) as Withheld,
  };
}

/**
 * Kind `key-agreement`: checks `delegation`, `recipient-key`, `bodies`, `after-revocation`, `own-key` and `own-key-send`. Contract:
 * README "Kind: `key-agreement`".
 */
export function runKeyAgreement(ctx: JsonObject, input: JsonObject, schemas: SchemaSet): Verdict {
  const rctx = ctx as unknown as ReceiverContext;
  switch (input["check"]) {
    case "delegation": {
      const subject = typeof input["subject"] === "string" ? input["subject"] : undefined;
      const d = verifyKeyAgreement(input["delegation"], rctx, schemas, { subject });
      if (!isDelegation(d)) return d;
      return { verdict: "accept", subject: d.subject, key: d.key, expires_at: d.expires_at };
    }
    case "recipient-key":
      return recipientKey(input["did"] as string, (input["delegations"] ?? []) as Json[], input["document_key_agreement"], rctx, schemas) as Verdict;
    case "bodies":
      return { verdict: "accept", bodies: bodiesOf(input as unknown as BodiesInput) };
    case "after-revocation":
      return { verdict: "accept", new_key: newKeyAfterRevocation(input["reason"]) };
    case "own-key": {
      const offered = openOwnKey(input["identity"] as string, input["offered"] as JsonObject, rctx, schemas);
      if ("verdict" in offered) return offered;
      const held = input["held"] ? readHeldKey(input["held"] as JsonObject) : null;
      const { current, older } = takeOwnKey(held, offered, rctx.now);
      return {
        verdict: "accept", current: current.key, older: older ? [older.key] : [],
        issued_at: current.delegation.issued_at, withheld: current.withheld, unaccounted: current.unaccounted,
      };
    }
    case "own-key-send":
      return { verdict: "accept", send: maySendOwnKey((input["withheld"] ?? {}) as Withheld, input["leaves"] as unknown as PersonalLeaf[]) };
    default:
      throw new Error(`unknown key-agreement check ${String(input["check"])}`);
  }
}
