/**
 * Byte and text encodings the wire format depends on.
 *
 * Spec: §10.2 (base64url envelope members), §10.3 (UTF-8, numbers that are integers of the wire format, ULID ids), did:webvh v1.0 (base58btc multibase and Ed25519 Multikey values, used by `did/webvh.ts` only; `did:key` is not a 2.0 method, §7.2).
 */

const B64URL = /^[A-Za-z0-9_-]*$/;

/** Decode unpadded base64url; `null` when the text is not base64url. Spec: §10.2 */
export function b64urlDecode(text: string): Buffer | null {
  if (!B64URL.test(text) || text.length % 4 === 1) return null;
  return Buffer.from(text, "base64url");
}

/** Strict UTF-8 decode; `null` on any invalid sequence. Spec: §10.3 */
export function utf8Decode(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** The digits of 2^53−1, the largest magnitude of a wire-format integer. Spec: §10.3 (2.0, spec-gap 247) */
const MAX_INTEGER_DIGITS = "9007199254740991";

/**
 * True when `token`, one JSON number as written, is an integer of the wire format: `0`, or an optional `-`, a digit
 * from 1 to 9 and further digits, from −(2^53−1) to 2^53−1. `1.0`, `1e3`, `-0` and 2^53 are not.
 *
 * Spec: §10.3 (2.0, spec-gap 247) — "A receiver refuses a payload that holds any other number, as written and
 * whatever value its parser would give it". The range is judged on the digits (their count, then their order as
 * text against those of 2^53−1), never on a parsed value: `JSON.parse` reads 2^53 + 1 as 2^53 and `1.0` as `1`.
 */
export function isWireInteger(token: string): boolean {
  if (!/^(?:0|-?[1-9][0-9]*)$/.test(token)) return false;
  const digits = token.startsWith("-") ? token.slice(1) : token;
  return digits.length < MAX_INTEGER_DIGITS.length || (digits.length === MAX_INTEGER_DIGITS.length && digits <= MAX_INTEGER_DIGITS);
}

/**
 * True when any JSON number in `text` is not an integer of the wire format (`isWireInteger`): the one reading of
 * numbers for a payload, a protected header, a sealed plaintext, a delegation or revocation payload and a
 * credential bundle.
 *
 * Spec: §10.3 (2.0, spec-gap 247) — the rule is of the number as written, so the scan is of the text that was
 * signed or opened: every number token outside a string, a member the parser would drop for a repeated name
 * included. `text` must already be known to be valid JSON (`JSON.parse` has read it).
 */
export function hasNonWireNumber(text: string): boolean {
  let i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (c === '"') {
      i++;
      while (text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
      i++;
    } else if (c === "-" || (c >= "0" && c <= "9")) {
      const start = i;
      while (i < text.length && /[-+0-9.eE]/.test(text[i]!)) i++;
      if (!isWireInteger(text.slice(start, i))) return true;
    } else {
      i++;
    }
  }
  return false;
}

/**
 * True when any string or member name in `text` holds an unpaired surrogate, which `JSON.parse` lets through from an
 * escape such as `"\\ud83d"`. An escaped pair is one character.
 *
 * Spec: §10.3 (1.x, spec-gap 188; 2.0, spec-gap 247) — the scan is of the text, as for numbers (`hasNonWireNumber`),
 * so a member the parser would drop for a repeated name is judged too. `text` must already be known to be valid JSON.
 */
export function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== '"') continue;
    const start = i++;
    while (text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    // with `u`, only an unpaired surrogate matches
    if (/[\uD800-\uDFFF]/u.test(JSON.parse(text.slice(start, i + 1)) as string)) return true;
  }
  return false;
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Decode base58btc; `null` on a character outside the alphabet. */
export function base58Decode(text: string): Buffer | null {
  let n = 0n;
  for (const ch of text) {
    const v = B58.indexOf(ch);
    if (v < 0) return null;
    n = n * 58n + BigInt(v);
  }
  const out: number[] = [];
  while (n > 0n) {
    out.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const ch of text) {
    if (ch !== "1") break;
    out.unshift(0);
  }
  return Buffer.from(out);
}

/** Encode bytes as base58btc (no multibase prefix); leading zero bytes become `1`s. */
export function base58Encode(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = "";
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = "1" + out;
  }
  return out;
}

/**
 * The raw Ed25519 public key inside a `z6Mk…` multibase value, or `null`.
 *
 * Spec: §7.2 (`did:webvh` log keys stay Ed25519, spec-gap 204) — multibase `z` (base58btc) over multicodec
 * `ed25519-pub` (0xed 0x01) + 32 key bytes.
 */
export function ed25519FromMultibase(multibase: string): Buffer | null {
  if (!multibase.startsWith("z")) return null;
  const raw = base58Decode(multibase.slice(1));
  if (!raw || raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) return null;
  return raw.subarray(2);
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** True for a 26-character Crockford base32 ULID. Spec: §10.3 */
export function isUlid(text: string): boolean {
  return /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(text);
}

/** The ULID's 48-bit timestamp in whole seconds, or `null` when `text` is not a ULID. Spec: §20.6 */
export function ulidSeconds(text: string): number | null {
  if (!isUlid(text)) return null;
  let ms = 0;
  for (const ch of text.slice(0, 10)) ms = ms * 32 + CROCKFORD.indexOf(ch);
  return Math.floor(ms / 1000);
}
