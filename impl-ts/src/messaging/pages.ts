/**
 * A mailbox's `items` pages: each one fits the `ws/2.0` cap as it goes on the wire, encoded and signed.
 *
 * Spec: M§5.4 ("A mailbox MUST paginate so every `items` envelope fits the transport cap"; spec-gap 180), §13.2
 * (524,288 bytes: `MAX_FRAME_BYTES`), M§5.1 (the deposit budget makes any one item fit, spec-gap 227).
 */
import { createHash } from "node:crypto";
import type { Json, JsonObject } from "../did.js";
import { MAX_FRAME_BYTES } from "../envelope.js";
import { COMPOSITE_ALG, compositeKey, compositeSign, didOfRecord, xwingPublic, type CompositeKey } from "../pq.js";

const seedOf = (label: string): Buffer => createHash("sha256").update("dsip-vector:" + label).digest();

/**
 * A fixture identity from its name (vectors README, Fixed fixtures): Ed25519 seeded with
 * `sha256("dsip-vector:" + name)`, ML-DSA-65 with `… + ":ml-dsa"`, X-Wing with `… + ":x-wing"`; its key record is
 * `0x02 ‖ sig_pub ‖ ka_pub ‖ next` with `next` 32 zero octets, and its DID the record's hash (§7.2).
 * Spec: none (infrastructure)
 */
function fixtureKey(name: string): { key: CompositeKey; did: string; record: string } {
  const key = compositeKey(seedOf(name + ":ml-dsa"), seedOf(name));
  const record = Buffer.concat([Buffer.from([0x02]), key.public, xwingPublic(seedOf(name + ":x-wing")), Buffer.alloc(32)]);
  return { key, did: didOfRecord(record), record: record.toString("base64url") };
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** A ULID for `ms` whose random part is `n`. Spec: none (infrastructure) */
function ulid(ms: number, n: number): string {
  let time = "";
  for (let t = ms, i = 0; i < 10; i++, t = Math.floor(t / 32)) time = CROCKFORD[t % 32] + time;
  let rand = "";
  for (let r = n, i = 0; i < 16; i++, r = Math.floor(r / 32)) rand = CROCKFORD[r % 32] + rand;
  return time + rand;
}

/** Stands in for a signature while a page is being sized: the same length as a real one (3,373 bytes). */
const SIGNATURE_PLACEHOLDER = Buffer.alloc(3373).toString("base64url");

interface PagesInput {
  limit?: number;
  items: (JsonObject & { cursor: string; mls_bytes: number })[];
}

/**
 * Answers a `sync` from `null` with signed `items` envelopes, and follows each `next`, as the device would, until it is
 * `null`. Reports the cursors delivered, whether every frame fits the cap and every page the limit, and whether `next`
 * chains (each page's last cursor; `null` only on the last, with nothing left).
 *
 * Spec: M§5.4, §13.2 (spec-gap 180).
 * Impl: a page is the longest prefix of what is left, at most `limit`, whose frame fits; one item always goes.
 */
export function itemsPages(ctx: JsonObject, input: PagesInput): JsonObject {
  const { key, did, record } = fixtureKey(ctx["mailbox_key"] as string);
  const kid = `${did}#sig`;
  const now = ctx["now"] as number;
  const limit = input.limit ?? 200;
  const stored: JsonObject[] = input.items.map(({ mls_bytes, ...rest }) => ({ ...rest, mls: Buffer.alloc(mls_bytes).toString("base64url") }));
  const syncId = ulid(now * 1000, 0);
  let n = 0;
  const frame = (page: JsonObject[], next: Json, signed = false): string => {
    const payload = {
      dsip: { core: "2.0", min_core: "2.0", profiles: ["messaging/2.0"], extensions: [], critical: [] },
      type: "items", id: ulid(now * 1000, n), from: did, to: ctx["device"], in_reply_to: syncId,
      items: page, next, issued_at: now, expires_at: now + 30,
    };
    // §7.2: every Messaging Profile message carries the key record of its `kid`'s `did:dsip`
    const prot = Buffer.from(JSON.stringify({ alg: COMPOSITE_ALG, kid, typ: "dsip+json", dsip_keys: [record] })).toString("base64url");
    const pay = Buffer.from(JSON.stringify(payload)).toString("base64url");
    // §10.2: the composite signature is 4,498 characters whatever it signs, so sizing a page needs no real one;
    // the pages that go on the wire are signed below.
    const sig = signed ? compositeSign(key, Buffer.from(`${prot}.${pay}`, "ascii")).toString("base64url") : SIGNATURE_PLACEHOLDER;
    return JSON.stringify({ protected: prot, payload: pay, signature: sig });
  };
  const fits = (f: string): boolean => Buffer.byteLength(f, "utf8") <= MAX_FRAME_BYTES;

  const cursors: string[] = [];
  let fit = true, withinLimit = true, chain = true;
  let rest = stored;
  for (;;) {
    let k = Math.min(limit, rest.length);
    while (k > 1 && !fits(frame(rest.slice(0, k), rest[k - 1]!["cursor"]!))) k--;
    const page = rest.slice(0, k);
    const next = rest.length > k ? page[k - 1]!["cursor"]! : null;
    fit &&= fits(frame(page, next, true));
    n++;
    withinLimit &&= page.length <= limit;
    cursors.push(...page.map((it) => it["cursor"] as string));
    rest = rest.slice(k);
    if (next === null) {
      chain &&= rest.length === 0;
      break;
    }
    chain &&= page.length > 0 && next === page[page.length - 1]!["cursor"];
  }
  return { cursors, fit, within_limit: withinLimit, next_chain: chain };
}
