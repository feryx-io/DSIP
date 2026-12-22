/**
 * Key agreement delegation: an identity-signed credential naming an X-Wing key, and the X-Wing key
 * agreement key a sender seals to.
 *
 * Spec: §7.3 ("Key agreement delegation", 1.x, spec-gap 179; 2.0, spec-gaps 197, 199, 236), §10.4 rule 3
 * (the recipient key), DHT Hints Profile §2.1 (the bundle's `key_agreement` member). Contract:
 * `impl/vectors/README.md`, "Kind: `key-agreement`".
 */
import { akpPublicKey, type Json, type JsonObject } from "./did.js";
import { b64urlDecode } from "./encoding.js";
import { decodePayload, keySources, openCredential, type ReceiverContext } from "./envelope.js";
import { isDidDsip, recordKeyAgreementKey, XWING_PUBLIC_BYTES, type KeyRecords } from "./pq.js";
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
    if (!best || d.issued_at > best.issued_at || (d.issued_at === best.issued_at && d.key < best.key)) best = d;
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

/** Kind `key-agreement`: checks `delegation`, `recipient-key` and `after-revocation`. Contract: README "Kind: `key-agreement`". */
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
    case "after-revocation":
      return { verdict: "accept", new_key: newKeyAfterRevocation(input["reason"]) };
    default:
      throw new Error(`unknown key-agreement check ${String(input["check"])}`);
  }
}
