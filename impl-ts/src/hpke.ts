/**
 * HPKE (RFC 9180) base mode with the KEM X-Wing, HKDF-SHA256 and AES-256-GCM — the one suite of
 * everything DSIP seals: sealed bodies, sealed introductions, profile cards, presence keys, wake hints.
 *
 * Spec: §10.4 rule 2 (`hpke-base-xwing-sha256-aes256gcm`; KEM `0x647a`, suite identifier
 * `HPKE ‖ 647a ‖ 0001 ‖ 0002`; the X-Wing shared secret is the KEM output unchanged), M§6.9, M§14.1,
 * §19.4, P§12.3, W§6.
 */
import { createDecipheriv, createHmac } from "node:crypto";
import { XWING_CIPHERTEXT_BYTES, XWING_SEED_BYTES, xwingDecapsulate } from "./pq.js";

/** Spec: §10.4 — the one `sealed.alg` of 2.0; 1.0's X25519 suite is refused as unknown. */
export const HPKE_SEALED_ALG = "hpke-base-xwing-sha256-aes256gcm";

/** `HPKE` ‖ kem_id `0x647a` ‖ kdf_id `0x0001` ‖ aead_id `0x0002`. Spec: §10.4 */
const HPKE_SUITE = Buffer.concat([Buffer.from("HPKE"), Buffer.from([0x64, 0x7a, 0x00, 0x01, 0x00, 0x02])]);
const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

function hmac(key: Buffer, data: Buffer): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

function labeledExtract(salt: Buffer, label: string, ikm: Buffer): Buffer {
  return hmac(salt.length ? salt : Buffer.alloc(32), Buffer.concat([Buffer.from("HPKE-v1"), HPKE_SUITE, Buffer.from(label), ikm]));
}

function labeledExpand(prk: Buffer, label: string, info: Buffer, length: number): Buffer {
  const labeled = Buffer.concat([Buffer.from([length >> 8, length & 0xff]), Buffer.from("HPKE-v1"), HPKE_SUITE, Buffer.from(label), info]);
  let out: Buffer = Buffer.alloc(0);
  let block: Buffer = Buffer.alloc(0);
  for (let i = 1; out.length < length; i++) {
    block = hmac(prk, Buffer.concat([block, labeled, Buffer.from([i])]));
    out = Buffer.concat([out, block]);
  }
  return out.subarray(0, length);
}

/**
 * Single-shot base-mode open (sequence 0) with the recipient's 32-byte X-Wing seed; `null` when it
 * does not open. An `enc` that is not 1,120 bytes, or a seed that is not 32, does not open.
 *
 * Spec: §10.4, M§6.9; RFC 9180 §5.1 (key schedule), §5.2 (the nonce of sequence 0 is the base nonce).
 */
export function hpkeOpen(enc: Buffer, seed: Buffer, info: Buffer, aadBytes: Buffer, ct: Buffer): Buffer | null {
  if (enc.length !== XWING_CIPHERTEXT_BYTES || seed.length !== XWING_SEED_BYTES || ct.length < TAG_BYTES) return null;
  try {
    const sharedSecret = xwingDecapsulate(enc, seed);
    const empty = Buffer.alloc(0);
    const context = Buffer.concat([
      Buffer.from([0x00]), // mode_base
      labeledExtract(empty, "psk_id_hash", empty),
      labeledExtract(empty, "info_hash", info),
    ]);
    const secret = labeledExtract(sharedSecret, "secret", empty);
    const key = labeledExpand(secret, "key", context, KEY_BYTES);
    const nonce = labeledExpand(secret, "base_nonce", context, NONCE_BYTES);
    const d = createDecipheriv("aes-256-gcm", key, nonce);
    d.setAAD(aadBytes);
    d.setAuthTag(ct.subarray(ct.length - TAG_BYTES));
    return Buffer.concat([d.update(ct.subarray(0, ct.length - TAG_BYTES)), d.final()]);
  } catch {
    return null;
  }
}
