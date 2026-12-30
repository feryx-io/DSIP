/**
 * The DSIP-JOSE envelope verification pipeline: from received bytes to a verified payload.
 *
 * Spec: §10.2 (the `ML-DSA-65-Ed25519` signature over the transmitted bytes), §7.2 (`did:dsip` key
 * records, held or presented in `dsip_keys`), §10.3 (payload rules), §7.4 (delegation, its `mls_key`
 * rule and revocation; 2.0, spec-gap 232: revocations presented in the header's `revocations`), §12.9 (replay window; the held `introduction`, `grant` (2.0, spec-gap 254), `reachability-hint` and `presence`
 * exceptions, P§3), §8.3 and DHT Hints Profile §2 (2.0, spec-gap 233: a hint's `seq` is its `issued_at`), §20.6 (ULID/`issued_at`), §13.2 (frame cap, hello first).
 * The stage order is the conformance suite's (`impl/vectors/README.md`, "Pipeline order").
 */
import { didOf, isWellFormedKid, resolveKey, type DidDocuments, type Json, type JsonObject, type KeySources } from "./did.js";
import { b64urlDecode, hasNonWireNumber, hasSoundStrings, isUlid, ulidSeconds, utf8Decode } from "./encoding.js";
import { COMPOSITE_ALG, compositeVerify, KeyRecords } from "./pq.js";
import type { SchemaSet } from "./schema.js";
import { checkPayload, type SemanticContext } from "./semantic.js";
import { reject, type Reject, type Verdict } from "./verdict.js";

/** Spec: §13.2 (2.0, spec-gap 208) — a `ws/2.0` text frame is at most 524,288 bytes. */
export const MAX_FRAME_BYTES = 524288;
/** Spec: §12.9 — replay window, seconds either side of receipt. */
export const REPLAY_WINDOW_S = 300;
/** Spec: §20.6 — Impl: tolerance between the ULID timestamp and `issued_at` (spec-gap 6). */
export const ULID_TOLERANCE_S = 300;
/** Spec: §19.4 — longest introduction validity, seconds (7 days). */
export const MAX_INTRODUCTION_VALIDITY_S = 604800;
/** Spec: §12.9, §19.4 (2.0, spec-gap 254) — longest validity of a grant's delivery, seconds (7 days). */
export const MAX_GRANT_VALIDITY_S = 604800;
/** Spec: §12.9 (v0.8, spec-gap 96), DHT profile §2 — longest reachability-hint validity, seconds. */
export const MAX_HINT_VALIDITY_S = 3600;
/** Spec: §12.9 (v0.17, spec-gap 134), P§3, P§8 — longest presence-record validity, seconds. */
export const MAX_PRESENCE_VALIDITY_S = 3600;
/** Spec: §12.9 (2.0, spec-gap 275), P§8 (T-Presence-Rest), P§13 — longest validity of a resting presence record, seconds. */
export const MAX_RESTING_PRESENCE_VALIDITY_S = 86_400;
/** Spec: §7.2 — a `dsip_keys` of more than 4 entries is a failure of the header's shape. */
export const MAX_HEADER_KEY_RECORDS = 4;
/** Spec: §7.4 (2.0, spec-gap 232) — a protected header's `revocations` of more than 4 entries is a failure of the header. */
export const MAX_HEADER_REVOCATIONS = 4;
/** Spec: §7.4 (2.0, spec-gap 203) — `mls_key`: the unpadded base64url of 1,312 bytes, exactly 1,750 characters. */
const MLS_KEY = /^[A-Za-z0-9_-]{1749}[AQgw]$/;
/** Spec: §7.4 (2.0, spec-gap 231) — D-Delegation, the longest a device delegation lasts, seconds (30 days). */
export const MAX_DELEGATION_LIFETIME_S = 2592000;
/** Spec: §7.4 — the capability that makes `mls_key` required, and without which it is forbidden. */
const MESSAGING_CAPABILITY = "dsip.messaging";
/** The capability stage 7 asks of a delegation. Spec: §7.4 */
const SIGNALING_CAPABILITY = "dsip.signaling";

/** A DSIP-JOSE envelope as transmitted. Spec: §10.2 */
export interface Envelope {
  protected: string;
  payload: string;
  signature: string;
}

/** Everything a receiver knows when an envelope arrives. */
export interface ReceiverContext extends SemanticContext {
  /** Receiver clock at receipt, integer seconds. */
  now: number;
  did_documents?: DidDocuments;
  /** Delegations held by the verifier (envelopes). Spec: §7.4 */
  delegations?: Json[];
  /** Delegation revocations held by the verifier (envelopes). Spec: §7.4 (v0.8) */
  revocations?: Json[];
  /** Key records the verifier holds, unpadded base64url. Spec: §7.2 */
  key_records?: Json[];
  /** Message ids already seen inside the replay window; not consulted for `reachability-hint` or `presence`. Spec: §12.9 (spec-gap 141) */
  seen_ids?: string[];
  /** False while the connection has no verified `hello`. Spec: §13.2 */
  hello_verified?: boolean;
  /**
   * The DIDs this receiver acts on envelopes for: a service's own DID; an endpoint's device and the identity
   * it acts for. Absent switches stage 7b off. Spec: §10.2 ("Addressed to the receiver")
   */
  addressed_as?: Json[];
}

/** The documents and key records `ctx` holds. Spec: §7.2, §8.1 */
export function keySources(ctx: { did_documents?: DidDocuments; key_records?: Json[] }): KeySources {
  return { documents: ctx.did_documents ?? {}, records: new KeyRecords(ctx.key_records) };
}

/** An envelope that passed stages 2–3: its parts decoded and its header read, nothing verified yet. */
export interface Parsed {
  env: Envelope;
  header: JsonObject;
  kid: string;
  /** The payload exactly as signed. */
  bytes: Buffer;
  signature: Buffer;
}

/** An envelope whose signature verified. */
interface Opened extends Parsed {
  /** What verified it: the verifier's sources and the records its header presented. */
  sources: KeySources;
}

/**
 * An envelope object: exactly `protected`, `payload`, `signature`, all strings. With `compact`, the
 * `protected.payload.signature` text is read too — the form of a revocation a document publishes
 * (`dsipDelegationRevocations`, §7.4) and of the delegation an MLS leaf carries (M§6.2). A received
 * envelope and a presented or held delegation are objects; a revocation is read in either form
 * wherever it is found (vectors README, the Revocations fixture).
 */
function asEnvelope(value: Json | undefined, compact = false): Envelope | null {
  if (typeof value === "string") {
    const parts = compact ? value.split(".") : [];
    return parts.length === 3 ? { protected: parts[0]!, payload: parts[1]!, signature: parts[2]! } : null;
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const keys = Object.keys(value).sort().join(",");
  if (keys !== "payload,protected,signature") return null;
  if (!["protected", "payload", "signature"].every((k) => typeof value[k] === "string")) return null;
  return value as unknown as Envelope;
}

/**
 * Stages 2–3: `envelope-shape`, then `header-invalid` → `alg-unsupported` → `kid-invalid`.
 *
 * Spec: §10.2 (one `alg`; every other is rejected), §7.2 (`dsip_keys`: an array of at most 4 strings,
 * judged with the header's shape and so before `alg`), §7.4 (2.0, spec-gap 232) (`revocations`: an array of
 * at most 4 JSON objects, likewise; `{}` passes here and is ignored later; the rule is of every header parsed), §7.2 (2.0, spec-gap 246) (a `kid` whose DID is a
 * `did:dsip` in another spelling than the one is `kid-invalid`), §10.3 (2.0, spec-gap 247) (a header holding a
 * number that is not an integer of the wire format is `header-invalid`; of every header parsed).
 */
export function parseEnvelope(value: Json | undefined, compact = false): Parsed | Reject {
  const env = asEnvelope(value, compact);
  const parts = env && [env.protected, env.payload, env.signature].map(b64urlDecode);
  // vectors README, `envelope-shape`: each member is a base64url string of at least one character
  if (!env || !parts || parts.some((p) => p === null) || [env.protected, env.payload, env.signature].includes("")) return reject("envelope-shape");
  const [headerBytes, bytes, signature] = parts as [Buffer, Buffer, Buffer];

  let header: Json;
  const headerText = utf8Decode(headerBytes) ?? "!";
  try {
    header = JSON.parse(headerText);
  } catch {
    return reject("header-invalid");
  }
  // §10.3 (2.0, spec-gaps 247, 255): a protected header is held to the payload's rules for strings, names and numbers,
  // as written
  if (!hasSoundStrings(headerText) || hasNonWireNumber(headerText)) return reject("header-invalid");
  if (!header || typeof header !== "object" || Array.isArray(header)) return reject("header-invalid");
  if (typeof header["alg"] !== "string" || typeof header["kid"] !== "string") return reject("header-invalid");
  if ("dsip_keys" in header) {
    const keys = header["dsip_keys"];
    if (!Array.isArray(keys) || keys.length > MAX_HEADER_KEY_RECORDS || keys.some((k) => typeof k !== "string")) {
      return reject("header-invalid");
    }
  }
  if ("revocations" in header) {
    // §7.4 (2.0, spec-gap 232): more than 4, a value that is not an array, or an entry that is not an object
    const revocations = header["revocations"];
    const isObject = (r: Json): boolean => r !== null && typeof r === "object" && !Array.isArray(r);
    if (!Array.isArray(revocations) || revocations.length > MAX_HEADER_REVOCATIONS || !revocations.every(isObject)) {
      return reject("header-invalid");
    }
  }
  if (header["alg"] !== COMPOSITE_ALG) return reject("alg-unsupported"); // §10.2: EdDSA, ES256 and ML-DSA-65 included
  const kid = header["kid"];
  // §7.2 (2.0, spec-gap 246): a `did:dsip` in another spelling than the one is refused here, before resolution
  if (!isWellFormedKid(kid)) return reject("kid-invalid");
  return { env, header, kid, bytes, signature };
}

/**
 * Stages 4–5: resolve the `kid` and verify the signature, with `sources` and the key records the
 * envelope's own header presents.
 *
 * Spec: §7.2 (a record counts for a DID when it hashes to it, whatever carried it; entries that are no
 * record, or serve nothing, are ignored), §10.2 (the signing input is the transmitted ASCII text,
 * never a re-serialization).
 */
export function verifySignature(parsed: Parsed, sources: KeySources): Opened | Reject {
  const effective: KeySources = { documents: sources.documents, records: sources.records.with(parsed.header["dsip_keys"]) };
  const key = resolveKey(parsed.kid, effective);
  if (!key) return reject("kid-unresolvable");
  const signingInput = Buffer.from(`${parsed.env.protected}.${parsed.env.payload}`, "ascii");
  if (!compositeVerify(key, signingInput, parsed.signature)) return reject("signature-invalid");
  return { ...parsed, sources: effective };
}

/** Stages 2–5. The payload stays raw bytes until the signature has verified (§10.2). */
function open(value: Json | undefined, sources: KeySources, compact = false): Opened | Reject {
  const parsed = parseEnvelope(value, compact);
  return isReject(parsed) ? parsed : verifySignature(parsed, sources);
}

/**
 * Verify a credential envelope (a delegation's form): stages 2–6 with no core-field check, no replay
 * window and no dedup, and give its payload and the DID of the key that signed it.
 *
 * Spec: §7.4 (credentials are verified by signature, not by a delivery window), §10.2, §10.3; W§4.1
 * (a Wake Profile registration is such a credential); §7.2 (its header may present key records).
 */
export function openCredential(value: Json | undefined, sources: KeySources): { payload: JsonObject; signer: string } | Reject {
  const opened = open(value, sources);
  if (isReject(opened)) return opened;
  const decoded = decodePayload(opened.bytes);
  if (!decoded.ok) return decoded.error;
  return { payload: decoded.value, signer: didOf(opened.kid) };
}

/**
 * A decoded payload or the reason it failed, tagged so that no decoded object (whatever keys it
 * holds) can be mistaken for a failure.
 */
export type Decoded = { ok: true; value: JsonObject } | { ok: false; error: Reject };

/**
 * Stage 6, first three steps: UTF-8, a JSON object, no number but an integer of the wire format. The one parse of
 * a payload, a sealed plaintext, a delegation or revocation payload and a credential bundle; a protected header is
 * held to the same rules in `parseEnvelope`.
 *
 * Spec: §10.3; §10.3 (2.0, spec-gap 247) — `payload-float` for a fraction, an exponent, `-0`, or an integer outside
 * −(2^53−1) … 2^53−1. Before it, `payload-not-json` for a lone surrogate, or (2.0, spec-gap 255) for an object that names
 * a member twice. All are judged as written.
 */
export function decodePayload(bytes: Uint8Array): Decoded {
  const fail = (code: string): Decoded => ({ ok: false, error: reject(code) });
  const text = utf8Decode(bytes);
  if (text === null) return fail("payload-not-utf8");
  let value: Json;
  try {
    value = JSON.parse(text);
  } catch {
    return fail("payload-not-json");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return fail("payload-not-json");
  // §10.3: a text with a lone surrogate, or (2.0, spec-gap 255) an object that names a member twice, is not a payload
  if (!hasSoundStrings(text)) return fail("payload-not-json");
  if (hasNonWireNumber(text)) return fail("payload-float");
  return { ok: true, value };
}

/** True for a rejection verdict. */
export function isReject(v: unknown): v is Reject {
  return !!v && typeof v === "object" && (v as Reject).verdict === "reject";
}

/** True for a JSON integer. */
function isInteger(value: Json | undefined): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

/** A verified `delegation-revocation`. */
interface Revocation {
  subject: string;
  device: string;
  revoked_at: number;
}

/**
 * A `delegation-revocation` presented with what is being verified, and what it is verified with.
 *
 * Spec: §7.4 (2.0, spec-gap 232) — an entry of a protected header's `revocations` is verified with the key
 * records the receiver holds and the envelope presents; DHT Hints Profile §4 step 2 — one a credential
 * bundle carries, with the records the hint itself is verified with (the node's and the named bundle's).
 */
export interface PresentedRevocation {
  /** The record, an envelope object. */
  record: Json;
  /** The key sources it is verified with. */
  sources: KeySources;
}

/**
 * The revocations that count: signed directly by their subject, `from` = `subject`.
 *
 * Spec: §7.4 (v0.8) — verified by signature and subject, not by a delivery window; found in the
 * verifier's store and in the subject's document (`dsipDelegationRevocations`), in object or compact
 * form in either place. Invalid ones are ignored, one whose signature cannot be checked included.
 * §7.4 (2.0, spec-gap 232) — and those `presented` alongside (a protected header's `revocations`, a
 * credential bundle's): one that does not verify as a revocation by its subject is ignored, not a failure.
 * §7.2 (vectors README, "Key records and the credentials an envelope carries") — `sources` is what the
 * envelope being verified is verified with, its own `dsip_keys` and its carrier's included; a
 * revocation's own `dsip_keys` serve that revocation alone.
 */
function revocationsFor(subject: string, ctx: ReceiverContext, sources: KeySources, presented: PresentedRevocation[] = []): Revocation[] {
  const published = sources.documents[subject]?.["dsipDelegationRevocations"];
  const out: Revocation[] = [];
  // §7.4: a validly signed revocation only removes authority, so neither its source nor its form matters.
  const found: PresentedRevocation[] = [...(ctx.revocations ?? []), ...(Array.isArray(published) ? published : [])].map((record) => ({ record, sources }));
  for (const { record, sources: using } of [...found, ...presented]) {
    const opened = open(record, using, true);
    if (isReject(opened)) continue;
    const decoded = decodePayload(opened.bytes);
    if (!decoded.ok) continue;
    const p = decoded.value;
    if (p["type"] !== "delegation-revocation") continue;
    if (typeof p["subject"] !== "string" || typeof p["from"] !== "string") continue;
    if (p["subject"] !== subject || p["from"] !== subject || didOf(opened.kid) !== subject) continue;
    if (typeof p["device"] !== "string" || typeof p["revoked_at"] !== "number") continue;
    out.push({ subject, device: p["device"], revoked_at: p["revoked_at"] });
  }
  return out;
}

/** What an envelope's sender presented besides its own header, and the clock delegations are judged at. */
export interface Presented {
  /** Delegations presented as header delegations are (a credential bundle's `delegation`). Spec: DHT Hints Profile §4 */
  delegations?: Json[];
  /** The time a delegation's validity is judged at; the receiver's clock when absent. Spec: DHT Hints Profile §4 */
  delegationNow?: number;
  /** Revocations presented besides the header's own `revocations` (credential bundles'). Spec: §7.4 (2.0, spec-gap 232), DHT Hints Profile §4 */
  revocations?: PresentedRevocation[];
}

/**
 * Bind `device` to `identity` through a delegation; `null` when bound.
 *
 * Spec: §7.4 — a delegation is an envelope signed directly by a key of the subject (no chains),
 * valid when `issued_at ≤ now < expires_at`, carrying `capability` (`dsip.signaling` in stage 7;
 * `dsip.messaging` for a `welcome-origin`, M§14.2); revocation is checked after the signature, capability
 * and validity checks.
 * A delegation, held or presented (header, or a credential bundle's), that names another pair, cannot
 * be read, or is not an envelope object links nothing and is not looked at further: with no
 * delegation naming this subject and device the verdict is `signer-mismatch` (vectors README, verdict
 * table; spec-gap 207). Of those that name the pair, one that passes binds, wherever it sits; when
 * none does, the verdict is the candidates' result latest in the order `delegation-invalid` →
 * `delegation-capability` → `delegation-expired` → `delegation-revoked`, so the order of the candidates
 * never matters (vectors README, "Stage 7 in detail").
 * §7.4 (2.0, spec-gap 232) — the entries of the header's `revocations` count for this envelope's own
 * verification, each verified with the key records the receiver holds and the envelope presents
 * (`sources`), beside those the receiver holds and those `presented` brings.
 */
function bind(
  device: string,
  identity: string,
  header: JsonObject,
  ctx: ReceiverContext,
  sources: KeySources,
  presented: Presented,
  capability: string = SIGNALING_CAPABILITY,
): Reject | null {
  const inHeader = Array.isArray(header["delegations"]) ? header["delegations"] : [];
  const candidates = [...inHeader, ...(presented.delegations ?? []), ...(ctx.delegations ?? [])];
  // `parseEnvelope` has held the header's `revocations` to an array of objects
  const carried = Array.isArray(header["revocations"]) ? header["revocations"] : [];
  const revocations: PresentedRevocation[] = [...carried.map((record) => ({ record, sources })), ...(presented.revocations ?? [])];
  let failure: Reject | null = null;
  for (const d of candidates) {
    const verdict = checkDelegation(d, device, identity, sources, ctx, capability, presented.delegationNow ?? ctx.now, revocations);
    if (verdict === "bound") return null;
    if (verdict === "unrelated") continue;
    if (!failure || DELEGATION_CHECK_ORDER.indexOf(verdict.code) > DELEGATION_CHECK_ORDER.indexOf(failure.code)) failure = verdict;
  }
  return failure ?? reject("signer-mismatch");
}

/**
 * The order in which one delegation is checked, which is also the order that ranks the failures of
 * several: the latest is reported.
 *
 * Spec: §7.4 (vectors README, "Stage 7 in detail"; spec-gap 207)
 */
const DELEGATION_CHECK_ORDER = ["delegation-invalid", "delegation-capability", "delegation-expired", "delegation-revoked"];

/**
 * Spec: §7.4 (2.0, spec-gap 203) — with `dsip.messaging` among its capabilities a delegation carries
 * `mls_key`, the unpadded base64url of 1,312 bytes; without it, it carries none.
 */
export function mlsKeyRuleHolds(delegation: JsonObject): boolean {
  const capabilities = delegation["capabilities"];
  const messaging = Array.isArray(capabilities) && capabilities.includes(MESSAGING_CAPABILITY);
  if (!messaging) return !("mls_key" in delegation);
  return typeof delegation["mls_key"] === "string" && MLS_KEY.test(delegation["mls_key"]);
}

/**
 * Whether a reachability hint keeps the `seq` rule: its `seq` equals its `issued_at`, so no hint outranks
 * the present by more than the 300 s a clock may run ahead. A `seq` that is absent or not an integer is
 * not judged here: the schema refuses it later.
 *
 * Spec: §8.3, DHT Hints Profile §2 (2.0, spec-gap 233)
 */
export function hintSeqHolds(hint: JsonObject): boolean {
  const { seq, issued_at } = hint;
  return !isInteger(seq) || seq === issued_at;
}

/**
 * Whether a delegation keeps the lifetime rule: `expires_at` is not greater than `issued_at` +
 * D-Delegation. It reads no clock.
 *
 * Spec: §7.4 (2.0, spec-gap 231) — one that lasts longer is no delegation (`delegation-invalid`)
 * wherever a delegation is verified. Vectors README, `delegation-invalid`: the rule is broken only
 * when both times are integers; times that are not, or an `expires_at` not after `issued_at`, are left
 * to `delegation-expired`.
 */
export function delegationLifetimeHolds(delegation: JsonObject): boolean {
  const { issued_at, expires_at } = delegation;
  if (!isInteger(issued_at) || !isInteger(expires_at)) return true;
  return expires_at <= issued_at + MAX_DELEGATION_LIFETIME_S;
}

/**
 * Check one delegation for `device` and `identity`: `unrelated` when it does not name the pair or
 * cannot be read, else its first failure in the order of {@link DELEGATION_CHECK_ORDER}, else `bound`.
 *
 * Spec: §7.4 (signed directly by the subject, the `mls_key` rule, the lifetime rule (2.0, spec-gap
 * 231), capability, validity at `at`, revocation); §7.2 — the subject's key record is one of `sources` (the verifier's store and what the
 * carrying envelope presented) or in the delegation's own `dsip_keys`, which serve the delegation alone:
 * never the carrying envelope, nor the revocations (vectors README, "Key records and the credentials
 * an envelope carries"). §7.4 (2.0, spec-gap 232) — `revocations` are those presented with the envelope
 * the delegation is checked for.
 */
function checkDelegation(
  candidate: Json,
  device: string,
  identity: string,
  sources: KeySources,
  ctx: ReceiverContext,
  capability: string,
  at: number,
  revocations: PresentedRevocation[] = [],
  compact = false,
): "bound" | "unrelated" | Reject {
  const env = asEnvelope(candidate, compact);
  const bytes = env && b64urlDecode(env.payload);
  const decoded = bytes ? decodePayload(bytes) : null;
  if (!decoded || !decoded.ok) return "unrelated";
  const claimed = decoded.value;
  if (typeof claimed["device"] !== "string" || typeof claimed["subject"] !== "string") return "unrelated";
  if (claimed["device"] !== device || claimed["subject"] !== identity) return "unrelated";

  // §7.2: without the subject's key record the signature cannot be checked
  const opened = open(candidate, sources, compact);
  if (isReject(opened)) return reject("delegation-invalid");
  if (claimed["type"] !== "DeviceDelegation" || didOf(opened.kid) !== identity) return reject("delegation-invalid");
  const { capabilities, issued_at, expires_at } = claimed;
  if (!mlsKeyRuleHolds(claimed)) return reject("delegation-invalid"); // §7.4: before the capability check
  // §7.4 (2.0, spec-gap 231): after the `mls_key` rule, before the capability check, whatever the clock says
  if (!delegationLifetimeHolds(claimed)) return reject("delegation-invalid");
  // vectors README, "Stage 7 in detail": a malformed member fails the check that reads it — a `capabilities`
  // that is not a list holds no capability, an absent or non-integer time is no time the delegation is valid at.
  if (!Array.isArray(capabilities) || !capabilities.includes(capability)) return reject("delegation-capability");
  if (!isInteger(issued_at) || !isInteger(expires_at) || !(issued_at <= at && at < expires_at)) {
    return reject("delegation-expired");
  }
  const revoked = revocationsFor(identity, ctx, sources, revocations).some((r) => r.device === device && issued_at <= r.revoked_at);
  return revoked ? reject("delegation-revoked") : "bound";
}

/**
 * Verify one presented delegation for `device` under `capability`, and say whose device it is and
 * which MLS key it names.
 *
 * Spec: §7.4; M§6.2 uses it as the MLS authentication service — the identity a leaf belongs to is
 * the delegation's `subject`, and the leaf's key is its `mls_key`. A delegation that does not name
 * `device` is `delegation-invalid`.
 */
export function delegationSubject(
  candidate: Json,
  device: string,
  capability: string,
  ctx: ReceiverContext,
): { subject: string; mls_key?: string } | Reject {
  const env = asEnvelope(candidate, true); // M§6.2: the extension's data is the compact envelope
  const bytes = env && b64urlDecode(env.payload);
  const decoded = bytes ? decodePayload(bytes) : null;
  const claimed = decoded?.ok ? decoded.value : null;
  if (!claimed || typeof claimed["subject"] !== "string") return reject("delegation-invalid");
  const verdict = checkDelegation(candidate, device, claimed["subject"], keySources(ctx), ctx, capability, ctx.now, [], true);
  if (verdict === "bound") {
    return { subject: claimed["subject"], ...(typeof claimed["mls_key"] === "string" ? { mls_key: claimed["mls_key"] } : {}) };
  }
  return verdict === "unrelated" ? reject("delegation-invalid") : verdict;
}

/**
 * Verify a delegation in its JSON envelope form for `device` and `identity` under `capability` at the time `at`, and
 * give its payload.
 *
 * Spec: §7.4; M§12.3 (2.0, spec-gap 256) — the order is `mls-credential`'s: `delegation-invalid` (one that names
 * another identity or device included) → `delegation-capability` → `delegation-expired` → `delegation-revoked`.
 */
export function verifyDelegationFor(
  delegation: Json,
  device: string,
  identity: string,
  capability: string,
  ctx: ReceiverContext,
  at: number,
): JsonObject | Reject {
  const verdict = checkDelegation(delegation, device, identity, keySources(ctx), ctx, capability, at);
  if (verdict === "unrelated") return reject("delegation-invalid");
  if (verdict !== "bound") return verdict;
  return delegationPayload(delegation)!;
}

/** The payload of a delegation in its JSON envelope form, read without any check: `null` when it is no JSON object. Spec: §10.2 */
export function delegationPayload(delegation: Json): JsonObject | null {
  const env = asEnvelope(delegation, false);
  const bytes = env && b64urlDecode(env.payload);
  const decoded = bytes ? decodePayload(bytes) : null;
  return decoded?.ok ? decoded.value : null;
}

/** A payload that passed stage 6: its core fields are present and typed. */
export interface Core {
  payload: JsonObject;
  type: string;
  id: string;
  from: string;
  issued: number;
  expires: number;
}

/** Stage 6 in full: `payload-not-utf8` → `payload-not-json` → `payload-float` → `payload-shape`. Spec: §10.3 */
export function decodeCore(bytes: Uint8Array): Core | Reject {
  const decoded = decodePayload(bytes);
  if (!decoded.ok) return decoded.error;
  const payload = decoded.value;
  const { dsip, type, id, from, issued_at, expires_at } = payload;
  const shaped =
    !!dsip && typeof dsip === "object" && !Array.isArray(dsip) &&
    typeof type === "string" && typeof id === "string" && isUlid(id) && typeof from === "string" &&
    Number.isInteger(issued_at) && Number.isInteger(expires_at);
  if (!shaped) return reject("payload-shape");
  return { payload, type: type as string, id: id as string, from: from as string, issued: issued_at as number, expires: expires_at as number };
}

/**
 * Stage 7 alone: bind the signing key to `from` and, with `onBehalfOf` (a `hello`'s binding), `from` to the
 * payload's `on_behalf_of`; each is direct when the two DIDs are equal and otherwise by a delegation that
 * carries `capability`.
 *
 * Spec: §7.4, §13.2 (vectors README, "Stage 7 in detail": a failure of the first binding is the verdict).
 */
function bindSigner(
  opened: { header: JsonObject; kid: string },
  core: Core,
  ctx: ReceiverContext,
  sources: KeySources,
  presented: Presented,
  onBehalfOf: boolean,
  capability: string = SIGNALING_CAPABILITY,
): { signer: string; identity: string } | Reject {
  const signer = didOf(opened.kid);
  let identity = core.from;
  let unbound = signer === identity ? null : bind(signer, identity, opened.header, ctx, sources, presented, capability);
  const behalf = core.payload["on_behalf_of"];
  if (!unbound && onBehalfOf && typeof behalf === "string") {
    if (behalf !== identity) unbound = bind(identity, behalf, opened.header, ctx, sources, presented, capability);
    identity = behalf;
  }
  return unbound ?? { signer, identity };
}

/**
 * Verify a compact envelope as a credential whose signer is bound as a `hello`'s is: stages 2–6 in full
 * (core fields included), then `accepts` on the decoded payload, then stage 7 with the `on_behalf_of`
 * binding, its delegations carrying `capability` and judged at `ctx.now`, revocations included. No later
 * stage runs: no expiry order, replay window, `expires_at`, dedup, ULID or version check.
 *
 * Spec: M§14.2 (2.0, spec-gap 208: a `welcome-origin` "is verified as a credential: the envelope pipeline
 * through the binding of its signer ... as for a `hello` (§13.2) but by a delegation for `dsip.messaging`"),
 * §7.2 (the key records its header presents), §7.4, §10.2.
 */
export function openBoundCredential(
  compact: Json | undefined,
  ctx: ReceiverContext,
  accepts: (payload: JsonObject) => boolean,
  capability: string,
): { payload: JsonObject; device: string; identity: string } | Reject {
  if (typeof compact !== "string") return reject("envelope-shape");
  const opened = open(compact, keySources(ctx), true);
  if (isReject(opened)) return opened;
  const core = decodeCore(opened.bytes);
  if (isReject(core)) return core;
  if (!accepts(core.payload)) return reject("schema-invalid");
  const bound = bindSigner(opened, core, ctx, opened.sources, {}, true, capability);
  if (isReject(bound)) return bound;
  return { payload: core.payload, device: core.from, identity: bound.identity };
}

/**
 * Stages 7–11b: bind the signer to `from` (and on `hello` to `on_behalf_of`), then the addressee (7b), the
 * expiry order, the delivery window, deduplication, the ULID check and the hello-first rule.
 *
 * Spec: §7.4, §10.2 (addressed to the receiver), §13.2, §12.9, §20.6.
 */
export function bindAndWindow(
  opened: { header: JsonObject; kid: string },
  core: Core,
  ctx: ReceiverContext,
  sources: KeySources,
  presented: Presented = {},
): { signer: string; identity: string } | Reject {
  const { type, id, issued, expires } = core;
  // Stage 7: bind kid → from, and on hello from → on_behalf_of (§7.4, §13.2).
  const bound = bindSigner(opened, core, ctx, sources, presented, type === "hello");
  if (isReject(bound)) return type === "hello" ? reject(bound.code, "transport.hello-rejected") : bound;
  const { signer, identity } = bound;

  // Stage 7b. §10.2 ("Addressed to the receiver"): a receiver that would act on an envelope refuses one whose
  // `to` names neither itself; the test follows the signer's binding and precedes the replay window, so what is
  // refused is not remembered. A service that routes it (§13.3) is not its receiver. §13.2: a `hello` whose `to`
  // is not the server's DID is refused as a `hello` is, with `transport.hello-rejected`.
  // A `to` that is absent or not a string is the schema's concern (vectors README, "Stage 7b and the `hello` URI").
  const to = core.payload["to"];
  if (Array.isArray(ctx.addressed_as) && ctx.router !== true && typeof to === "string" && !ctx.addressed_as.includes(to)) {
    return reject("misdirected", type === "hello" ? "transport.hello-rejected" : "transport.misdirected");
  }

  if (expires <= issued) return reject("expiry-order");
  if (type === "introduction") {
    // §12.9 (v0.8): a held introduction has no age bound; its validity is capped instead.
    if (expires - issued > MAX_INTRODUCTION_VALIDITY_S) return reject("introduction-validity");
    if (issued > ctx.now + REPLAY_WINDOW_S) return reject("replay-window");
  } else if (type === "grant") {
    // §12.9, §19.4 (2.0, spec-gap 254): a grant is held for a grantee who is offline, as an introduction is for its
    // recipient: its age is bounded by expires_at under a cap; the future bound stays. `valid_until` bounds the
    // permission and is not judged here.
    if (expires - issued > MAX_GRANT_VALIDITY_S) return reject("grant-validity");
    if (issued > ctx.now + REPLAY_WINDOW_S) return reject("replay-window");
  } else if (type === "reachability-hint") {
    // §12.9 (v0.8, spec-gap 96): a hint lives in the DHT for its whole lifetime, so its age is
    // bounded by expires_at under a 3,600 s cap; the future bound stays.
    if (expires - issued > MAX_HINT_VALIDITY_S) return reject("hint-validity");
    // §8.3, DHT Hints Profile §2 (2.0, spec-gap 233): a hint's `seq` MUST equal its `issued_at`; a hint with
    // another number is refused, after the validity cap and before the window. A `seq` that is absent or
    // no integer is the schema's concern (stage 13).
    if (!hintSeqHolds(core.payload)) return reject("hint-seq");
    if (issued > ctx.now + REPLAY_WINDOW_S) return reject("replay-window");
  } else if (type === "presence") {
    // §12.9 (v0.17, spec-gap 134), P§3: the authority keeps and forwards a record for its whole
    // lifetime, so its age is bounded by expires_at under a 3,600 s cap; the future bound stays.
    // P§13 (2.0, spec-gap 275): a resting record's cap is 86,400 s. Only `true` makes one; any other value is the
    // schema's concern (stage 13) and leaves the ordinary cap.
    if (expires - issued > (core.payload["resting"] === true ? MAX_RESTING_PRESENCE_VALIDITY_S : MAX_PRESENCE_VALIDITY_S)) return reject("presence-validity");
    if (issued > ctx.now + REPLAY_WINDOW_S) return reject("replay-window");
  } else if (issued < ctx.now - REPLAY_WINDOW_S || issued > ctx.now + REPLAY_WINDOW_S) {
    return reject("replay-window");
  }
  // §12.9 (v0.17, spec-gap 141): expires_at is exclusive — valid while now < expires_at.
  if (expires <= ctx.now) return reject("expired", type === "invite" ? "session.expired" : undefined);
  // §12.9 (spec-gap 141): reachability-hint and presence records are never id-deduplicated.
  const deduplicated = type !== "reachability-hint" && type !== "presence";
  if (deduplicated && (ctx.seen_ids ?? []).includes(id)) return reject("duplicate-id");
  const ulidAt = ulidSeconds(id);
  if (ulidAt !== null && Math.abs(ulidAt - issued) > ULID_TOLERANCE_S) return reject("ulid-issued-at-mismatch");
  if (ctx.hello_verified === false && type !== "hello") return reject("hello-required", "transport.hello-required");
  return { signer, identity };
}

/** The size of an envelope as it goes on the wire: the compact JSON of the envelope object, in bytes. Spec: §13.2 */
export function encodedSize(envelope: Json): number {
  return Buffer.byteLength(typeof envelope === "string" ? envelope : JSON.stringify(envelope), "utf8");
}

/**
 * The value a text frame holds, or `undefined` when it is no JSON text as §10.3 has it, which `envelope-shape` refuses.
 *
 * Spec: §10.2, §10.3 (2.0, spec-gap 255) — the envelope names each of its members once, compared with escapes decoded;
 * a text that names one twice is refused before a signature is computed.
 * Impl: a number that is not of the wire format needs no check here, since an envelope that holds any number fails its shape.
 */
function readFrame(frame: string): Json | undefined {
  try {
    const value = JSON.parse(frame) as Json;
    return hasSoundStrings(frame) ? value : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Verify a received envelope: stages 1–14, first failure wins.
 *
 * `frame`, when given, is the exact text frame the envelope arrived in: its size is held to the §13.2 cap, and the
 * envelope is read from it (§10.2; 2.0, spec-gap 255), `received` being what some parser made of it.
 */
export function verifyEnvelope(received: Json, ctx: ReceiverContext, schemas: SchemaSet, frame?: string): Verdict {
  if (frame !== undefined && Buffer.byteLength(frame, "utf8") > MAX_FRAME_BYTES) {
    return reject("frame-too-large", "transport.envelope-too-large");
  }
  const envelope = frame === undefined ? received : readFrame(frame);
  if (envelope === undefined) return reject("envelope-shape");
  const opened = open(envelope, keySources(ctx));
  if (isReject(opened)) return opened;
  const core = decodeCore(opened.bytes);
  if (isReject(core)) return core;
  const bound = bindAndWindow(opened, core, ctx, opened.sources);
  if (isReject(bound)) return bound;

  // §19.4 (2.0, spec-gap 255): an introduction's cap is of the text received, where there is one
  const size = ctx.encoded_size ?? encodedSize(frame ?? envelope);
  const verdict = checkPayload(
    core.payload,
    { ...ctx, signer_kid: opened.kid, encoded_size: size },
    schemas,
  );
  if (verdict.verdict === "reject") return verdict;
  return { ...verdict, type: core.type, signer: bound.signer, identity: bound.identity };
}
