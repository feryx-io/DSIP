/**
 * Resolving a `kid` to an `ML-DSA-65-Ed25519` verification key.
 *
 * Spec: §8.1 (the DID document is the top of the authority order), §7.2 (`did:dsip` key records,
 * AKP JWKs in documents; `did:key` is not a 2.0 method), §10.2 (`kid`).
 */
import { COMPOSITE_ALG, COMPOSITE_PUBLIC_BYTES, isDidDsip, isDidDsipSpelling, recordSigningKey, type KeyRecords } from "./pq.js";

/** Any decoded JSON value. */
export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
/** A decoded JSON object. */
export type JsonObject = { [k: string]: Json };

/** DID documents a verifier holds, keyed by DID. Vectors supply them; nothing here touches a network. */
export type DidDocuments = Record<string, JsonObject>;

/** The DID part of a DID URL (everything before `#`). */
export function didOf(didUrl: string): string {
  const i = didUrl.indexOf("#");
  return i < 0 ? didUrl : didUrl.slice(0, i);
}

/** True when `kid` is a DID URL with a non-empty fragment. Spec: §10.2 */
export function isDidUrlWithFragment(kid: string): boolean {
  return /^did:[a-z0-9]+:[^#\s]+#[^#\s]+$/.test(kid);
}

/**
 * True when `kid` is one stage 3 lets through: a DID URL with a fragment whose DID, when it begins `did:dsip:`,
 * is in the one spelling a `did:dsip` has. Any other is `kid-invalid`.
 *
 * Spec: §10.2, §7.2 (2.0, spec-gap 246) — a receiver refuses any other spelling wherever a DID is carried.
 */
export function isWellFormedKid(kid: string): boolean {
  if (!isDidUrlWithFragment(kid)) return false;
  const did = didOf(kid);
  return !isDidDsip(did) || isDidDsipSpelling(did);
}

/** What a verifier resolves a `kid` with: the documents it holds and the key records held or presented. */
export interface KeySources {
  documents: DidDocuments;
  records: KeyRecords;
}

/**
 * The `length` bytes `text` is exactly the unpadded base64url of, or `null`: stray bits in its last character refuse it.
 *
 * Spec: §7.2 (a JWK's `pub`), §10.2 (base64url)
 */
export function exactB64url(text: Json | undefined, length: number): Buffer | null {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) return null;
  const bytes = Buffer.from(text, "base64url");
  // unpadded and canonical: the text is exactly what these bytes encode
  return bytes.length === length && bytes.toString("base64url") === text ? bytes : null;
}

/** The `pub` of an AKP JWK of algorithm `alg` and `length` key bytes, or `null`. Spec: §7.2 (spec-gap 198) */
export function akpPublicKey(jwk: Json | undefined, alg: string, length: number): Buffer | null {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) return null;
  if (jwk["kty"] !== "AKP" || jwk["alg"] !== alg) return null;
  return exactB64url(jwk["pub"], length);
}

/**
 * The 1,984-byte composite key `kid` names, or `null` when it cannot be resolved.
 *
 * Spec: §7.2, §8.1 — a `did:dsip` resolves by presentation: its only signing method is `#sig`, read
 * from a key record that hashes to the DID, the base32 computed from the record compared with the DID as a string
 * (§7.2 (2.0, spec-gap 246): nothing is folded, so a DID in another spelling or with extensions has no record). A `did:key` is not a 2.0 method. Any other DID resolves
 * through its document: a `JsonWebKey` method whose `publicKeyJwk` is `{kty: AKP, alg:
 * ML-DSA-65-Ed25519, pub}`; a method of another type or `alg` is not one DSIP reads, so a rotated-out
 * or foreign fragment names nothing (§7.5).
 * Impl: a method whose `pub` is not the unpadded base64url of exactly 1,984 bytes holds no
 * `ML-DSA-65-Ed25519` key and is unresolvable too (§10.2: a key of another length is rejected before
 * anything is verified).
 */
export function resolveKey(kid: string, sources: KeySources): Buffer | null {
  const did = didOf(kid);
  const fragment = kid.slice(did.length + 1);
  if (did.startsWith("did:key:")) return null;
  if (isDidDsip(did)) {
    const record = fragment === "sig" ? sources.records.get(did) : undefined;
    return record ? recordSigningKey(record) : null;
  }
  const doc = sources.documents[did];
  const methods = doc?.["verificationMethod"];
  if (!Array.isArray(methods)) return null;
  for (const m of methods) {
    if (m && typeof m === "object" && !Array.isArray(m) && m["id"] === kid) {
      return m["type"] === "JsonWebKey" ? akpPublicKey(m["publicKeyJwk"], COMPOSITE_ALG, COMPOSITE_PUBLIC_BYTES) : null;
    }
  }
  return null;
}
