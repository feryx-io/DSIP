/**
 * Reachability hints: signed, expiring records that are hints, never authority, each verified through
 * the credential bundle it names.
 *
 * Spec: §8.3 (conflict rules), §8.5 (DHT status), §8.1 (hints sit last in the authority order),
 * DHT Hints Profile §2 (the record), §2.1 (the credential bundle; 2.0, spec-gap 205), §4 (verification).
 * Which bundles a node keeps: §8.3 / §8.5 (Hints Profile §4; 2.0, spec-gap 244), `BundleStore`.
 * Where a record is put: §8.3 / §8.5 (Hints Profile §3; 2.0, spec-gap 252), `hintPuts`.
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
  return { records: sources.records, revocations, ...(delegation !== undefined ? { delegation } : {}) };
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
 * with `sources`, the key records the hint itself is verified with (the node's own and the `keys` of the
 * bundle the hint names) and no others: the `keys` of the bundle that carries a revocation serve it only
 * when that is the bundle the hint names (vectors README, "Checking a bundle").
 */
function bundleRevocations(subject: Json | undefined, ctx: HintContext, schemas: SchemaSet, sources: KeySources): PresentedRevocation[] {
  if (typeof subject !== "string") return [];
  const out: PresentedRevocation[] = [];
  for (const b of ctx.bundles ?? []) {
    if (typeof b !== "string") continue;
    const bundle = checkBundle(Buffer.from(b, "utf8"), subject, ctx, schemas);
    if (isReject(bundle)) continue;
    for (const record of bundle.revocations) out.push({ record, sources });
  }
  return out;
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
 * the hint names, verified with the key records the hint itself is verified with and no others. §8.3 — higher `seq` wins; a record past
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
  const revocations = bundleRevocations(hint["subject"], ctx, schemas, opened.sources);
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

/** Spec: §8.3 / §8.5 (Hints Profile §4; 2.0, spec-gap 244) — T-Bundle: a bundle no held hint names is kept 300 s. */
export const T_BUNDLE = 300;
/** Spec: §8.3 / §8.5 (Hints Profile §4; 2.0, spec-gap 244) — a node holds at most 4 provisional bundles for one subject. */
export const MAX_PROVISIONAL_BUNDLES = 4;

/** A bundle a node holds for a subject: when it became provisional, and its place in the order of puts. */
interface StoredBundle {
  /** The time it has been provisional since; meaningful while no held, unexpired hint names it. */
  since: number;
  /** Order of the put that stored it, for two provisional as long. */
  order: number;
}

/** What a node holds for one subject: its bundles by name, and the one hint. */
interface SubjectStore {
  bundles: Map<string, StoredBundle>;
  hint?: { credentials: string; expires_at: number };
}

/**
 * Which credential bundles a hints node keeps: the bundles and the one hint it holds for each subject.
 *
 * Spec: §8.3 / §8.5 (Hints Profile §4; 2.0, spec-gap 244) — a bundle that a held, unexpired hint names
 * is kept, whatever else arrives; one that no held hint names is provisional and is kept for T-Bundle
 * (300 s) from when it was put, or from when it stopped being named (its hint expired, or a newer hint
 * names another bundle); a node holds at most 4 provisional bundles for one subject, a fifth dropping
 * the one provisional longest (of two as old, the one put first); the named bundle is not counted and
 * never dropped for it. A node holds one record a subject (§8.3).
 * The trace's rules are the conformance suite's (`impl/vectors/README.md`, "Which bundles a node keeps").
 */
export class BundleStore {
  private readonly subjects = new Map<string, SubjectStore>();
  private puts = 0;

  /** `now` is the node's clock, in seconds. */
  constructor(private now: number) {}

  private subject(did: string): SubjectStore {
    let s = this.subjects.get(did);
    if (!s) this.subjects.set(did, (s = { bundles: new Map() }));
    return s;
  }

  /**
   * Settle everything due at the clock.
   *
   * Spec: §8.3 / §8.5 (Hints Profile §4; 2.0, spec-gap 244) — a bundle whose hint expired is provisional
   * from that hint's `expires_at`; a provisional bundle is dropped when now ≥ that time + 300; of more
   * than 4 provisional the one provisional longest goes, of two with the same time the one put first.
   */
  private settle(): void {
    for (const [did, s] of this.subjects) {
      // §8.3, Hints Profile §4: a hint names its bundle only while expires_at > now
      if (s.hint && s.hint.expires_at <= this.now) {
        const named = s.bundles.get(s.hint.credentials);
        if (named) named.since = s.hint.expires_at;
        delete s.hint;
      }
      const named = s.hint?.credentials;
      const provisional = [...s.bundles].filter(([name]) => name !== named);
      // longest provisional first; of two with the same time, the one put first
      provisional.sort(([, a], [, b]) => a.since - b.since || a.order - b.order);
      let kept = provisional.length;
      for (const [name, b] of provisional) {
        if (this.now >= b.since + T_BUNDLE || kept > MAX_PROVISIONAL_BUNDLES) {
          s.bundles.delete(name);
          kept -= 1;
        }
      }
      if (s.bundles.size === 0 && !s.hint) this.subjects.delete(did);
    }
  }

  /**
   * A bundle that passed its check is put for `subject`.
   *
   * Spec: §8.3 / §8.5 (Hints Profile §4; 2.0, spec-gap 244) — it is provisional from when it was put;
   * putting a bundle the node already holds changes nothing.
   */
  putBundle(subject: string, name: string): void {
    const s = this.subject(subject);
    if (!s.bundles.has(name)) s.bundles.set(name, { since: this.now, order: this.puts++ });
    this.settle();
  }

  /**
   * A hint that verified, naming the bundle `credentials`, is put for `subject`; true when it is stored.
   *
   * Spec: §8.3 / §8.5 (Hints Profile §4; 2.0, spec-gap 244) — it is stored when the bundle it names is
   * held and `expires_at` > now, and then replaces the subject's hint; a bundle the replaced hint named,
   * when the new one names another, is provisional from now.
   */
  putHint(subject: string, credentials: string, expiresAt: number): boolean {
    const s = this.subjects.get(subject);
    const stored = s !== undefined && s.bundles.has(credentials) && expiresAt > this.now;
    if (stored) {
      const before = s.hint?.credentials;
      if (before !== undefined && before !== credentials) {
        const unnamed = s.bundles.get(before);
        if (unnamed) unnamed.since = this.now;
      }
      s.hint = { credentials, expires_at: expiresAt };
    }
    this.settle();
    return stored;
  }

  /** The clock moves on by `seconds`. */
  advance(seconds: number): void {
    this.now += seconds;
    this.settle();
  }

  /** Each subject that has bundles, with their names sorted by code point. */
  held(): JsonObject {
    const out: JsonObject = {};
    for (const did of [...this.subjects.keys()].sort(byCodePoint)) {
      const names = [...this.subjects.get(did)!.bundles.keys()].sort(byCodePoint);
      if (names.length > 0) out[did] = names;
    }
    return out;
  }
}

/** Order strings by Unicode code point (not by UTF-16 code unit). */
function byCodePoint(a: string, b: string): number {
  const [x, y] = [Array.from(a), Array.from(b)];
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i]!.codePointAt(0)! - y[i]!.codePointAt(0)!;
    if (d !== 0) return d;
  }
  return x.length - y.length;
}

/**
 * Runner for a `dht` vector with `input.check: "bundle-store"`: a trace with no envelope.
 *
 * Spec: §8.3 / §8.5 (Hints Profile §4; 2.0, spec-gap 244). Steps and results: `impl/vectors/README.md`,
 * "Which bundles a node keeps" — one entry a step, `held` and, for a `put_hint`, `stored`.
 */
export function runBundleStore(context: JsonObject, input: JsonObject): Json {
  const store = new BundleStore(context["now"] as number);
  const steps: Json[] = [];
  for (const step of input["steps"] as JsonObject[]) {
    const entry: JsonObject = {};
    if ("put_bundle" in step) {
      const put = step["put_bundle"] as JsonObject;
      store.putBundle(put["subject"] as string, put["name"] as string);
    } else if ("put_hint" in step) {
      const put = step["put_hint"] as JsonObject;
      entry["stored"] = store.putHint(put["subject"] as string, put["credentials"] as string, put["expires_at"] as number);
    } else {
      store.advance(step["advance"] as number);
    }
    steps.push({ held: store.held(), ...entry });
  }
  return { verdict: "accept", steps };
}

/** The multihash prefix of a SHA-256 digest: `sha2-256`, 32 bytes. Spec: DHT Hints Profile §3 */
const SHA2_256_MULTIHASH = Buffer.from([0x12, 0x20]);

/**
 * The normalized form of a subject DID: `did:` and the method lower-cased, the method-specific id untouched.
 *
 * Spec: DHT Hints Profile §3.
 * Impl: no case folding, percent-decoding or port handling of the id, so two spellings of one `did:web` have two
 * keys. A hint that passed its schema has a lower-case scheme and method already.
 */
export function normalizedDid(did: string): string {
  const idAt = did.indexOf(":", did.indexOf(":") + 1) + 1;
  return did.slice(0, idAt).toLowerCase() + did.slice(idAt);
}

/** The key a subject's hints are stored under: the multihash of its normalized DID. Spec: DHT Hints Profile §3 */
export function hintKey(subject: string): Buffer {
  return Buffer.concat([SHA2_256_MULTIHASH, createHash("sha256").update(normalizedDid(subject), "utf8").digest()]);
}

/**
 * The key a bundle is stored under, from its name (`credentials`): the multihash of its bytes. The name is the
 * same digest in base64url, so the bytes are not needed.
 *
 * Spec: DHT Hints Profile §3, §2.1 ("A bundle is its bytes").
 * Impl: throws on a name that is not base64url of 32 bytes; the hint schema admits none.
 */
export function bundleKey(name: string): Buffer {
  const digest = b64urlDecode(name);
  if (digest?.length !== 32) throw new RangeError("a bundle's name is the base64url of a SHA-256 digest");
  return Buffer.concat([SHA2_256_MULTIHASH, digest]);
}

/** One put on the overlay: what is stored, under which key, and the key whose closest nodes store it. */
export interface Put {
  record: "bundle" | "hint";
  key: Buffer;
  near: Buffer;
}

/**
 * The puts, in order, that place a hint on the overlay.
 *
 * Spec: §8.3 / §8.5 (Hints Profile §3; 2.0, spec-gap 252) — the bundle first, near its own key; then the hint,
 * always under its subject's key, near that key and near the key of the bundle it names. A hint that names no
 * bundle goes to its own key's nodes only.
 */
export function hintPuts(subject: string, credentials?: string): Put[] {
  const key = hintKey(subject);
  const own: Put = { record: "hint", key, near: key };
  if (credentials === undefined) return [own];
  const bundle = bundleKey(credentials);
  return [{ record: "bundle", key: bundle, near: bundle }, own, { record: "hint", key, near: bundle }];
}

/**
 * Runner for a `dht` vector with `input.check: "puts"`: no envelope, keys in lower-case hex.
 *
 * Spec: §8.3 / §8.5 (Hints Profile §3; 2.0, spec-gap 252). Result: `impl/vectors/README.md`, "Where a record is put".
 */
export function runPuts(input: JsonObject): Json {
  const hint = input["hint"] as JsonObject;
  const puts = hintPuts(hint["subject"] as string, hint["credentials"] as string | undefined);
  return {
    verdict: "accept",
    puts: puts.map(({ record, key, near }) => ({ record, key: key.toString("hex"), near: near.toString("hex") })),
  };
}
