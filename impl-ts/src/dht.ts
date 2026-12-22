/**
 * Reachability hints: signed, expiring records that are hints, never authority, each verified through
 * the credential bundle it names.
 *
 * Spec: §8.3 (conflict rules), §8.5 (DHT status), §8.1 (hints sit last in the authority order),
 * DHT Hints Profile §2 (the record), §2.1 (the credential bundle; 2.0, spec-gap 205), §4 (verification).
 * The order of the checks is the conformance suite's (`impl/vectors/README.md`, "Kind: `dht`").
 */
import { createHash } from "node:crypto";
import { didOf, type Json, type JsonObject, type KeySources } from "./did.js";
import { b64urlDecode } from "./encoding.js";
import {
  bindAndWindow, decodeCore, decodePayload, encodedSize, isReject, keySources, mlsKeyRuleHolds, delegationLifetimeHolds, openCredential, parseEnvelope, verifySignature,
  type Envelope, type PresentedRevocation, type ReceiverContext,
} from "./envelope.js";
import { verifyKeyAgreement } from "./key-agreement.js";
import { didOfRecord, isKeyRecord, KeyRecords } from "./pq.js";
import type { SchemaSet } from "./schema.js";
import { checkPayload } from "./semantic.js";
import { reject, type Reject, type Verdict } from "./verdict.js";

/** Spec: DHT Hints Profile §2 — a hint's encoded envelope is at most 8,192 bytes. */
export const MAX_HINT_BYTES = 8192;
/** Spec: DHT Hints Profile §2.1 — a credential bundle is at most 32,768 bytes. */
export const MAX_BUNDLE_BYTES = 32768;

/** What a hint's verifier knows: the envelope context and the credential bundles it holds. */
export interface HintContext extends ReceiverContext {
  /** Credential bundles held, each a JSON string whose UTF-8 is the bundle's bytes. Spec: DHT Hints Profile §2.1 */
  bundles?: Json[];
}

function payloadOf(envelope: Json): JsonObject {
  return JSON.parse(b64urlDecode((envelope as unknown as Envelope).payload)!.toString("utf8"));
}

/** A bundle's name: the unpadded base64url of SHA-256 of its bytes. Spec: DHT Hints Profile §2.1 ("A bundle is its bytes") */
export function bundleName(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("base64url");
}

/** A credential bundle that passed its checks: what it presents to a hint's verification. */
export interface Bundle {
  records: KeyRecords;
  /** Its `delegation`, when it has one. */
  delegation?: Json;
  /** Its `keys` as carried, unpadded base64url. */
  keys: Json[];
  /** Its `revocations`, none of them verified: one that does not verify is ignored when a hint binds. Spec: DHT Hints Profile §2.1 (2.0, spec-gap 232) */
  revocations: Json[];
}

/** The payload an envelope claims, read before anything is verified; `null` when it cannot be read. */
function claimedPayload(envelope: Json | undefined): JsonObject | null {
  const payload = envelope && typeof envelope === "object" && !Array.isArray(envelope) ? envelope["payload"] : undefined;
  const bytes = typeof payload === "string" ? b64urlDecode(payload) : null;
  const decoded = bytes ? decodePayload(bytes) : null;
  return decoded?.ok ? decoded.value : null;
}

/**
 * Check a credential bundle for `subject`, refusing it whole on the first failure.
 *
 * Spec: DHT Hints Profile §2.1 — at most 32,768 bytes, a §10.3 JSON object valid against
 * `credential-bundle`, its `subject` the hint's, each of `keys` a key record of the subject or of the
 * device its `delegation` names (`credentials-invalid`); `delegation` a DeviceDelegation of the
 * subject, signed by a key of the subject and keeping the `mls_key` rule and the lifetime rule
 * (2.0, spec-gap 231) of §7.4, whether or not a hint needs it to bind (`delegation-invalid`); `key_agreement` a key agreement delegation of the
 * subject (`key-agreement-invalid`). Expiry is not a bundle check: the delegation's capability, time
 * and revocation are judged when a hint binds through it (vectors README, "Checking a bundle").
 * §7.2 — the bundle's `keys` serve its `delegation` and `key_agreement`; the `dsip_keys` either carries
 * in its own header serve it alone.
 * §7.4 (2.0, spec-gap 232), DHT Hints Profile §2.1 — `revocations` is held to the schema alone (at most 2
 * envelope objects): an entry that does not verify as a revocation by the subject refuses nothing.
 */
export function checkBundle(bytes: Uint8Array, subject: string, ctx: ReceiverContext, schemas: SchemaSet): Bundle | Reject {
  if (bytes.length > MAX_BUNDLE_BYTES) return reject("credentials-invalid");
  const decoded = decodePayload(bytes);
  if (!decoded.ok || !schemas.valid("credential-bundle", decoded.value)) return reject("credentials-invalid");
  const bundle = decoded.value;
  if (bundle["subject"] !== subject) return reject("credentials-invalid");
  const delegation = bundle["delegation"];
  // the device is read from the delegation's payload before the delegation is verified
  const claimed = delegation === undefined ? null : claimedPayload(delegation);
  const device = claimed && typeof claimed["device"] === "string" ? claimed["device"] : null;
  for (const entry of bundle["keys"] as string[]) {
    const record = b64urlDecode(entry);
    if (!record || !isKeyRecord(record)) return reject("credentials-invalid");
    const did = didOfRecord(record);
    if (did !== subject && !(device !== null && did === device)) return reject("credentials-invalid");
  }
  const held = keySources(ctx);
  const sources: KeySources = { documents: held.documents, records: held.records.with(bundle["keys"]) };
  if (delegation !== undefined) {
    const opened = openCredential(delegation, sources); // stages 2–6
    if (isReject(opened)) return reject("delegation-invalid");
    const p = opened.payload;
    const forSubject = p["type"] === "DeviceDelegation" && typeof p["subject"] === "string" && p["subject"] === subject;
    if (!forSubject || opened.signer !== subject || !mlsKeyRuleHolds(p) || !delegationLifetimeHolds(p)) return reject("delegation-invalid");
  }
  if ("key_agreement" in bundle) {
    const verified = verifyKeyAgreement(bundle["key_agreement"], ctx, schemas, { subject, records: sources.records, atOwnIssuedAt: true });
    if ("verdict" in verified) return reject("key-agreement-invalid");
  }
  const revocations = Array.isArray(bundle["revocations"]) ? bundle["revocations"] : [];
  return { records: sources.records, keys: bundle["keys"] as Json[], revocations, ...(delegation !== undefined ? { delegation } : {}) };
}

/** The held bundle named `name`, as bytes; `undefined` when none is. */
function heldBundle(name: Json | undefined, bundles: Json[] | undefined): Buffer | undefined {
  if (typeof name !== "string") return undefined;
  for (const b of bundles ?? []) {
    if (typeof b !== "string") continue;
    const bytes = Buffer.from(b, "utf8");
    if (bundleName(bytes) === name) return bytes;
  }
  return undefined;
}

/**
 * The revocations presented when a hint of `subject` binds: those of every held bundle that passes its
 * check for that subject, the one the hint names or not.
 *
 * Spec: DHT Hints Profile §4 step 2, §7.4 (2.0, spec-gap 232) — a held bundle of another subject, or one
 * that fails its check, is not read; they count also when the hint names no bundle. They are verified
 * with every key record at hand, the node's own and the `keys` of every such bundle, so a revocation in a
 * bundle that carries no record of the subject is verified with the record another bundle gives (vectors
 * README, "Checking a bundle"). §7.2 — a record counts for the DID it hashes to, wherever it came from.
 */
function bundleRevocations(subject: Json | undefined, ctx: HintContext, schemas: SchemaSet): PresentedRevocation[] {
  if (typeof subject !== "string") return [];
  const held = keySources(ctx);
  let records = held.records;
  const carried: Json[] = [];
  for (const b of ctx.bundles ?? []) {
    if (typeof b !== "string") continue;
    const bundle = checkBundle(Buffer.from(b, "utf8"), subject, ctx, schemas);
    if (isReject(bundle)) continue;
    records = records.with(bundle.keys);
    carried.push(...bundle.revocations);
  }
  const sources: KeySources = { documents: held.documents, records };
  return carried.map((record) => ({ record, sources }));
}

/**
 * Verify a hint and decide whether it replaces `existing`, a record accepted earlier for the subject.
 *
 * Spec: DHT Hints Profile §4 — the header carries no `delegations`, no `dsip_keys` and no `revocations`
 * (§7.4, 2.0, spec-gap 232: they ride in the bundle); the envelope is
 * at most 8,192 bytes; the bundle it names is held and checks out for the hint's subject; the envelope
 * verifies with the bundle's key records and delegation as the ones presented, the delegation live at
 * the hint's own time; `from == subject == verified identity`. §4 step 2, §7.4 (2.0, spec-gap 232) — the
 * revocations of every held bundle that passes its check for the hint's subject count, whichever bundle
 * the hint names, verified with the key records the node holds and those of every such bundle. §8.3 — higher `seq` wins; a record past
 * expiration is invalid and carries no authority; two live records with the same `seq` and different
 * content are a warning and the existing one is kept.
 */
export function verifyHint(envelope: Json, ctx: HintContext, schemas: SchemaSet, existing?: Json): Verdict {
  const parsed = parseEnvelope(envelope);
  if (isReject(parsed)) return parsed;
  if (["delegations", "dsip_keys", "revocations"].some((member) => member in parsed.header)) return reject("hint-header");
  // the payload is parsed before the signature here: it names what the signature is checked with
  const core = decodeCore(parsed.bytes);
  if (isReject(core)) return core;
  const hint = core.payload;
  if (encodedSize(envelope) > MAX_HINT_BYTES) return reject("hint-too-large");

  let sources = keySources(ctx);
  let presented: Json[] = [];
  if ("credentials" in hint) {
    const bytes = heldBundle(hint["credentials"], ctx.bundles);
    if (!bytes) return reject("credentials-missing");
    const bundle = checkBundle(bytes, hint["subject"] as string, ctx, schemas);
    if (isReject(bundle)) return bundle;
    sources = { documents: sources.documents, records: bundle.records };
    if (bundle.delegation !== undefined) presented = [bundle.delegation];
  }
  const opened = verifySignature(parsed, sources);
  if (isReject(opened)) return opened;
  const revocations = bundleRevocations(hint["subject"], ctx, schemas);
  const bound = bindAndWindow(opened, core, ctx, opened.sources, { delegations: presented, delegationNow: core.issued, revocations });
  if (isReject(bound)) return bound;
  if (core.type !== "reachability-hint" || typeof hint["subject"] !== "string" || hint["subject"] !== bound.identity) {
    return reject("hint-subject-mismatch");
  }
  const verdict = checkPayload(hint, { ...ctx, signer_kid: opened.kid, encoded_size: ctx.encoded_size ?? encodedSize(envelope) }, schemas);
  if (verdict.verdict === "reject") return verdict;

  let winner = "input";
  let conflict = "none";
  // Impl: the existing record was verified when it was accepted; only its liveness is re-checked.
  // §8.3, §12.9 (spec-gap 141): the existing record is live while now < expires_at.
  const held = existing === undefined ? null : payloadOf(existing);
  if (held && ctx.now < (held["expires_at"] as number)) {
    const [a, b] = [hint["seq"] as number, held["seq"] as number];
    if (a > b) conflict = "newer-seq";
    else if (a < b) [winner, conflict] = ["existing", "older-seq"];
    else {
      const same = (envelope as unknown as Envelope).payload === (existing as unknown as Envelope).payload;
      [winner, conflict] = ["existing", same ? "none" : "same-seq-live"];
    }
  }
  return { ...verdict, type: core.type, signer: didOf(opened.kid), identity: bound.identity, winner, conflict };
}
