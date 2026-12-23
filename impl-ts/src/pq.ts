/**
 * The 2.0 public-key suite: the composite signature `ML-DSA-65-Ed25519`, the X-Wing KEM, and the key
 * record a `did:dsip` commits to.
 *
 * Spec: §10.2 (the composite construction, stated in full), §10.4 rule 2 (X-Wing, stated in full),
 * §7.2 (`did:dsip`: key record, DID, resolution by presentation).
 * Impl: ML-DSA and ML-KEM come from `@noble/post-quantum`, X25519 from `@noble/curves`, SHA-3 from
 * `@noble/hashes`; Ed25519 and SHA-2 are `node:crypto`. The composite and X-Wing are assembled here
 * from the spec text, not taken from a library's hybrid.
 */
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { x25519 } from "@noble/curves/ed25519.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

/** Spec: §10.2 — the one `alg` of 2.0. */
export const COMPOSITE_ALG = "ML-DSA-65-Ed25519";
/** Spec: §10.2 — ML-DSA-65 public key (1,952) followed by the Ed25519 public key (32). */
export const COMPOSITE_PUBLIC_BYTES = 1984;
/** Spec: §10.2 — ML-DSA-65 signature (3,309) followed by the Ed25519 signature (64). */
export const COMPOSITE_SIGNATURE_BYTES = 3373;
const MLDSA_PUBLIC_BYTES = 1952;
const MLDSA_SIGNATURE_BYTES = 3309;

/** Spec: §10.2 — `Prefix`, the 32 ASCII octets every RFC 10073 composite signs under. */
const PREFIX = Buffer.from("CompositeAlgorithmSignatures2025", "ascii");
/** Spec: §10.2 — `Label`, also the ML-DSA context string. */
const LABEL = Buffer.from("COMPSIG-MLDSA65-Ed25519-SHA512", "ascii");

const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");

/** Spec: §10.2 — `M' = Prefix ‖ Label ‖ 0x00 ‖ SHA-512(M)`; the application context is empty. */
function representative(message: Uint8Array): Buffer {
  return Buffer.concat([PREFIX, LABEL, Buffer.from([0x00]), createHash("sha512").update(message).digest()]);
}

/** Ed25519 verification over exact bytes (RFC 8032). Spec: §10.2 (the classical component) */
export function ed25519Verify(key: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (key.length !== 32 || signature.length !== 64) return false;
  try {
    const pub = createPublicKey({ key: Buffer.concat([SPKI_ED25519, key]), format: "der", type: "spki" });
    return cryptoVerify(null, message, pub, signature);
  } catch {
    return false;
  }
}

/**
 * Verify an `ML-DSA-65-Ed25519` signature over `message` (the JWS signing input).
 *
 * Spec: §10.2 — a key or signature of any other length is rejected before anything is verified; both
 * components must verify over `M'`, the ML-DSA one with `Label` as its context; neither alone counts.
 */
export function compositeVerify(key: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (key.length !== COMPOSITE_PUBLIC_BYTES || signature.length !== COMPOSITE_SIGNATURE_BYTES) return false;
  const m = representative(message);
  if (!ed25519Verify(key.subarray(MLDSA_PUBLIC_BYTES), m, signature.subarray(MLDSA_SIGNATURE_BYTES))) return false;
  try {
    return ml_dsa65.verify(signature.subarray(0, MLDSA_SIGNATURE_BYTES), m, key.subarray(0, MLDSA_PUBLIC_BYTES), { context: LABEL });
  } catch {
    return false;
  }
}

/** A composite signing key from its two 32-byte seeds. Spec: §10.2 (private keys are kept as the seeds) */
export interface CompositeKey {
  mldsaSecret: Uint8Array;
  ed25519Seed: Uint8Array;
  /** The 1,984-byte public key. */
  public: Buffer;
}

/** Spec: §10.2 — the key pair is `ML-DSA.KeyGen_internal(seed)` and the Ed25519 key of its seed. */
export function compositeKey(mldsaSeed: Uint8Array, ed25519Seed: Uint8Array): CompositeKey {
  const { publicKey, secretKey } = ml_dsa65.keygen(mldsaSeed);
  const ed = createPublicKey(createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, ed25519Seed]), format: "der", type: "pkcs8" }))
    .export({ format: "der", type: "spki" }).subarray(-32);
  return { mldsaSecret: secretKey, ed25519Seed, public: Buffer.concat([publicKey, ed]) };
}

/**
 * Sign `message` (the JWS signing input) with a composite key.
 *
 * Spec: §10.2 — signing MAY be hedged or deterministic.
 * Impl: deterministic (FIPS 204 with `rnd` of 32 zero octets), so output is reproducible.
 */
export function compositeSign(key: CompositeKey, message: Uint8Array): Buffer {
  const m = representative(message);
  const pq = ml_dsa65.sign(m, key.mldsaSecret, { context: LABEL, extraEntropy: false });
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, key.ed25519Seed]), format: "der", type: "pkcs8" });
  return Buffer.concat([pq, cryptoSign(null, m, priv)]);
}

// ---- X-Wing (§10.4 rule 2)

/** Spec: §10.4 — the X-Wing encapsulation key: ML-KEM-768 public key (1,184) ‖ X25519 public key (32). */
export const XWING_PUBLIC_BYTES = 1216;
/** Spec: §10.4 — the X-Wing ciphertext: ML-KEM-768 ciphertext (1,088) ‖ ephemeral X25519 public key (32). */
export const XWING_CIPHERTEXT_BYTES = 1120;
/** Spec: §10.4 — the decapsulation key is a 32-byte seed. */
export const XWING_SEED_BYTES = 32;
const MLKEM_PUBLIC_BYTES = 1184;
const MLKEM_CIPHERTEXT_BYTES = 1088;
/** Spec: §10.4 — the six-octet label `5c2e2f2f5e5c` that ends the combiner's input. */
const XWING_LABEL = Buffer.from("5c2e2f2f5e5c", "hex");

interface XWingKey {
  mlkemSecret: Uint8Array;
  x25519Secret: Uint8Array;
  x25519Public: Uint8Array;
  public: Buffer;
}

/**
 * Spec: §10.4 — `e = SHAKE256(sk)` to 96 octets; ML-KEM-768 is `KeyGen_internal(d = e[0..32], z = e[32..64])`
 * and the X25519 secret is `e[64..96]`.
 */
function xwingExpand(seed: Uint8Array): XWingKey {
  if (seed.length !== XWING_SEED_BYTES) throw new Error("an X-Wing seed is 32 bytes");
  const e = shake256(seed, { dkLen: 96 });
  const { publicKey, secretKey } = ml_kem768.keygen(e.subarray(0, 64));
  const x25519Secret = e.subarray(64, 96);
  const x25519Public = x25519.getPublicKey(x25519Secret);
  return { mlkemSecret: secretKey, x25519Secret, x25519Public, public: Buffer.concat([publicKey, x25519Public]) };
}

/** The 1,216-byte encapsulation key of a seed. Spec: §10.4 */
export function xwingPublic(seed: Uint8Array): Buffer {
  return xwingExpand(seed).public;
}

/**
 * Decapsulate: the 32-byte shared secret of ciphertext `ct` under seed `sk`.
 *
 * Spec: §10.4 — `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)`. Throws when `ct` is not 1,120 bytes.
 */
export function xwingDecapsulate(ct: Uint8Array, seed: Uint8Array): Buffer {
  if (ct.length !== XWING_CIPHERTEXT_BYTES) throw new Error("an X-Wing ciphertext is 1,120 bytes");
  const key = xwingExpand(seed);
  const ctX = ct.subarray(MLKEM_CIPHERTEXT_BYTES);
  const ssM = ml_kem768.decapsulate(ct.subarray(0, MLKEM_CIPHERTEXT_BYTES), key.mlkemSecret);
  const ssX = x25519.getSharedSecret(key.x25519Secret, ctX);
  return Buffer.from(sha3_256(Buffer.concat([ssM, ssX, ctX, key.x25519Public, XWING_LABEL])));
}

// ---- did:dsip (§7.2)

/** Spec: §7.2 — `0x02 ‖ sig_pub (1,984) ‖ ka_pub (1,216) ‖ next (32)`. */
export const KEY_RECORD_BYTES = 3233;
const KEY_RECORD_VERSION = 0x02;
const DID_DSIP = "did:dsip:";

const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

/** Unpadded lowercase base32 (RFC 4648 §6). Spec: §7.2, P§12.1 */
export function base32Lower(bytes: Uint8Array): string {
  let out = "";
  let acc = 0, bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(acc >> (bits - 5)) & 31];
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += BASE32[(acc << (5 - bits)) & 31];
  return out;
}

/** True when `bytes` has a key record's length and version octet. Spec: §7.2 */
export function isKeyRecord(bytes: Uint8Array): boolean {
  return bytes.length === KEY_RECORD_BYTES && bytes[0] === KEY_RECORD_VERSION;
}

/** The `did:dsip` a key record hashes to. Spec: §7.2 */
export function didOfRecord(record: Uint8Array): string {
  return DID_DSIP + base32Lower(createHash("sha256").update(record).digest());
}

/** The signing key (`#sig`) of a key record. Spec: §7.2 */
export function recordSigningKey(record: Uint8Array): Buffer {
  return Buffer.from(record.subarray(1, 1 + COMPOSITE_PUBLIC_BYTES));
}

/** The key agreement key (`#ka`) of a key record. Spec: §7.2 */
export function recordKeyAgreementKey(record: Uint8Array): Buffer {
  return Buffer.from(record.subarray(1 + COMPOSITE_PUBLIC_BYTES, 1 + COMPOSITE_PUBLIC_BYTES + XWING_PUBLIC_BYTES));
}

/**
 * Key records by the `did:dsip` each hashes to: what a verifier holds or was presented.
 *
 * Spec: §7.2 — a record counts for a DID when SHA-256 of it is the hash the DID encodes, whatever
 * carried it; `next` is ignored. A record is a DID's when the base32 computed from it equals the DID as a
 * string: nothing is lowercased and nothing decoded (§7.2 (2.0, spec-gap 246)).
 */
export class KeyRecords {
  private readonly byDid = new Map<string, Buffer>();

  /**
   * Take what `values` holds: every entry that is the unpadded base64url of a key record. Anything
   * else names no DID and is passed over.
   */
  constructor(...lists: unknown[]) {
    for (const list of lists) this.add(list);
  }

  /** Add the records of one more list (ignored when it is not an array). */
  add(list: unknown): this {
    if (!Array.isArray(list)) return this;
    for (const value of list) {
      if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value)) continue;
      const bytes = Buffer.from(value, "base64url");
      if (isKeyRecord(bytes)) this.byDid.set(didOfRecord(bytes), bytes);
    }
    return this;
  }

  /** A copy that also holds `list`'s records. */
  with(list: unknown): KeyRecords {
    const out = new KeyRecords();
    for (const [did, record] of this.byDid) out.byDid.set(did, record);
    return out.add(list);
  }

  /** The record of `did`, compared as a string, or `undefined`. Spec: §7.2 (2.0, spec-gap 246) */
  get(did: string): Buffer | undefined {
    return this.byDid.get(did);
  }
}

/**
 * True for a DID that begins `did:dsip:`, as a string: in its one spelling or not.
 *
 * Spec: §7.2 (2.0, spec-gap 246)
 */
export function isDidDsip(did: string): boolean {
  return did.startsWith(DID_DSIP);
}

/**
 * True when `did` is a `did:dsip` in its one spelling: `did:dsip:`, 52 characters of `a`–`z` and `2`–`7`, then
 * any number of `:`-separated extensions. Nothing is folded and nothing decoded.
 *
 * Spec: §7.2 (2.0, spec-gap 246); the extensions' characters are the vectors README's (`[A-Za-z0-9.%_-]+`
 * each), which are the schemas' `did`.
 */
export function isDidDsipSpelling(did: string): boolean {
  return /^did:dsip:[a-z2-7]{52}(:[A-Za-z0-9.%_-]+)*$/.test(did);
}
