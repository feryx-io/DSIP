/**
 * Content objects: what the plaintext of an MLS application message may be, and how a client reads it.
 *
 * Spec: M§8.1 (objects, sender/conversation/ULID rules), M§8.2 (kind and purpose, with fallback),
 * M§10 (receipts), M§10.5 (the personal-group read watermark, spec-gap 52), M§11.1 (activity),
 * M§12 / M§13.3 (archive keys and call events live in the personal group only), C§5 (recording acceptances
 * too, v0.10), M§12.4 (a replaced key agreement key too, 2.0, spec-gap 251; what a device does with one is
 * `takeOwnKey` in `key-agreement.ts`), C§9 (call records, at the record-keeper only, v0.13), M§8.6 (profile cards, direct conversations
 * only, spec-gap 193), M§6.8 (group records, personal group only, spec-gap 220), §10.3 (no floats), M§7.1 (everything
 * in a personal group is the identity's own to send, spec-gap 225).
 */
import type { Json, JsonObject } from "../did.js";
import { ulidSeconds } from "../encoding.js";
import { takeCard } from "../profile-card.js";
import { reject, type Verdict } from "../verdict.js";
import { messagingSchemas } from "./schemas.js";

/** Spec: M§8.1 — object discriminator → schema; anything else is ignored. */
const OBJECTS: Record<string, string> = {
  content: "content", receipt: "receipt", activity: "activity", "archive-key": "archive-key", "call-event": "call-event",
  "recording-acceptance": "recording-acceptance", "call-record": "call-record", "profile-card": "profile-card",
  "group-record": "group-record", "key-agreement-key": "key-agreement-key",
  "delegation-renewal": "delegation-renewal", // Spec: M§8.1, M§12.3 (2.0, spec-gap 256)
};
/**
 * Spec: M§12, M§12.4 (`key-agreement-key`, 2.0, spec-gap 251), M§12.3 (`delegation-renewal`, 2.0, spec-gap 256), M§13.3, C§5, M§6.8 / M§8.1 (`group-record`,
 * spec-gap 220) — objects that would disclose the identity's
 * own state to a peer anywhere else.
 */
const PERSONAL_ONLY = ["archive-key", "key-agreement-key", "delegation-renewal", "call-event", "recording-acceptance", "group-record"];

/**
 * Registry `dsip-content-kind` → the body members the kind MUST carry.
 * Spec: M§8.2, E§5 (v0.9 adds `device-event` and `alarm-ack` for the Device Events Profile)
 */
const KIND_BODY: Record<string, string[]> = {
  text: ["text"], audio: ["blob", "duration_ms"], video: ["blob", "duration_ms"], image: ["blob"],
  file: ["blob", "name"], contact: ["did"], location: ["lat_e7", "lon_e7"],
  "device-event": ["event"], "alarm-ack": ["alarm", "state"],
};
/** Spec: M§8.2 — registry `dsip-content-purpose`. */
const PURPOSES = ["message", "voice-message", "video-message", "voicemail", "attachment", "reaction", "callback-request"];
/** Spec: M§11.1 — registry `dsip-activity`. */
const ACTIVITIES = ["typing", "recording-audio", "recording-video", "uploading"];
/** Spec: M§8.1 / §20.6 — ULID timestamp within 300 s of `sent_at`. */
const ULID_TOLERANCE_S = 300;
/** Spec: M§8.2 — a reaction is one emoji grapheme cluster of at most 32 bytes. */
const MAX_REACTION_BYTES = 32;

/**
 * Whether a decrypted object, given already parsed, holds a number that cannot be an integer of the wire format: a
 * fraction, a value outside −(2^53−1) … 2^53−1 (every integer written outside the range parses to one), or −0.
 * How a number was written (`1.0`, `1e3`) is not visible on a parsed value; the text is judged where it is read
 * (`hasNonWireNumber`).
 *
 * Spec: §10.3 (2.0, spec-gap 247)
 */
function hasFloat(value: Json): boolean {
  if (typeof value === "number") return !Number.isSafeInteger(value) || Object.is(value, -0);
  if (Array.isArray(value)) return value.some(hasFloat);
  return value !== null && typeof value === "object" && Object.values(value).some(hasFloat);
}

/** What the receiving device knows about the group the object arrived in. */
export interface ObjectContext {
  /** The group's `dsip_conversation.conversation`. */
  conversation: string;
  conversation_kind: string;
  /** The identity of the MLS sender leaf (M§6.2). */
  leaf_identity: string;
  /** The device of the MLS sender leaf: what a call record's `device` must be (C§9). */
  leaf_device?: string;
  /** The capabilities of the sender leaf's device delegation; absent is none (E§2, spec-gap 165). */
  leaf_capabilities?: string[];
  /** Whether the receiver holds a live grant from the object's `sender`; absent is `false` (M§8.6, spec-gap 193). */
  grant_from_sender?: boolean;
  /**
   * The receiving device's own identity: what the sender leaf of an object in its personal group must be.
   * Spec: M§7.1 (2.0, spec-gap 225); the vectors README's `object` row: "with no `context.self` the question is
   * not asked".
   */
  self?: string;
}

/** Check one decrypted object. */
export function checkObject(object: JsonObject, ctx: ObjectContext): Verdict {
  if (hasFloat(object)) return reject("payload-float"); // §10.3 holds inside MLS plaintext too
  const schema = OBJECTS[object["object"] as string];
  // M§8.1: an unknown object is ignored — not rendered, not an error
  // M§7.1 (2.0, spec-gap 225): "a device MUST refuse an object in it whose MLS sender leaf is not its own
  // identity's" — the rule is of the sender, not of the object: after a known object's schema and before every
  // other rule, and for an unknown object in place of its accept (vectors README, `object`)
  const foreign = ctx.conversation_kind === "personal" && ctx.self !== undefined && ctx.leaf_identity !== ctx.self;
  if (!schema) return foreign ? reject("personal-foreign-sender") : { verdict: "accept", effective: { render: "ignore" } };
  if (!messagingSchemas.valid(schema, object)) return reject("schema-invalid");
  if (foreign) return reject("personal-foreign-sender");

  // M§8.1: the sender is the MLS leaf's identity, or the object is unauthenticated
  if ("sender" in object && object["sender"] !== ctx.leaf_identity) return reject("sender-mismatch");
  // M§10.5 (spec-gap 52): the one exemption — an undisclosed read watermark in the personal group
  // C§5: a recording acceptance's `conversation` names the recorded conversation, never the carrying group.
  // Impl: exempt wherever it arrives, so one sent outside the personal group still reports
  // `personal-group-only` (vectors README pipeline); M§10.5 still calls the read watermark "the one" exemption.
  const exempt = (ctx.conversation_kind === "personal" && object["object"] === "receipt" && object["kind"] === "read") ||
    object["object"] === "recording-acceptance" ||
    // Spec: M§6.8 (spec-gap 220) — a group record's `conversation` names the conversation it describes, wherever
    // it arrives (vectors README, `object`), so one outside the personal group reports `personal-group-only`.
    object["object"] === "group-record";
  if ("conversation" in object && object["conversation"] !== ctx.conversation && !exempt) return reject("conversation-mismatch");
  if (typeof object["id"] === "string" && typeof object["sent_at"] === "number") {
    const at = ulidSeconds(object["id"]);
    if (at !== null && Math.abs(at - object["sent_at"]) > ULID_TOLERANCE_S) return reject("ulid-sent-at-mismatch");
  }
  if (PERSONAL_ONLY.includes(schema) && ctx.conversation_kind !== "personal") return reject("personal-group-only");

  if (schema === "call-record") return checkCallRecord(object, ctx);
  if (schema === "profile-card") return checkProfileCard(object, ctx);
  if (schema === "content") return checkContent(object, ctx);
  if (schema === "receipt") return checkReceipt(object);
  if (schema === "activity") {
    const activity = object["activity"] as string;
    return { verdict: "accept", effective: { activity: ACTIVITIES.includes(activity) ? activity : "active" } };
  }
  return { verdict: "accept" };
}

function checkContent(o: JsonObject, ctx: ObjectContext): Verdict {
  const kind = o["kind"] as string;
  const body = KIND_BODY[kind];
  if (body && body.some((member) => !(member in o))) return reject("content-body");
  // Spec: E§5 Bodies (spec-gap 166) — the Device Events Profile's two kinds have a minimal shape
  if (kind === "device-event" && !deviceEventBody(o["event"])) return reject("content-body");
  if (kind === "alarm-ack" && !alarmAckBody(o["alarm"], o["state"])) return reject("content-body");
  // Spec: E§2 (spec-gap 165) — only a device delegated with `dsip.events`, a gateway, sends device events
  if (kind === "device-event" && !(ctx.leaf_capabilities ?? []).includes("dsip.events")) return reject("delegation-capability");
  // M§8.2: a voicemail names the unanswered session (M§13)
  if (o["purpose"] === "voicemail" && !("session" in o)) return reject("content-body");
  if (o["purpose"] === "reaction") {
    const text = o["text"];
    const graphemes = typeof text === "string" ? [...new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(text)].length : 2;
    const ok = kind === "text" && typeof o["reply_to"] === "string" && typeof text === "string" &&
      Buffer.byteLength(text, "utf8") <= MAX_REACTION_BYTES && graphemes <= 1;
    if (!ok) return reject("reaction-invalid");
  }
  const purpose = o["purpose"] as string | undefined;
  return {
    verdict: "accept",
    effective: {
      // M§8.2: an unknown kind with a blob is offered as a file, otherwise an "unsupported message" placeholder
      kind: body ? kind : "blob" in o ? "file" : "unsupported",
      purpose: purpose !== undefined && PURPOSES.includes(purpose) ? purpose : "message",
    },
  };
}

const isObject = (v: unknown): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v);
const isText = (v: unknown, nonEmpty = false): boolean => typeof v === "string" && (!nonEmpty || v.length > 0);
const optionalText = (o: JsonObject, member: string): boolean => !(member in o) || typeof o[member] === "string";

/**
 * A `device-event`'s `event`. Spec: E§5 Bodies (spec-gap 166) — `source` (non-empty `address`, string `basis`) unless
 * `heartbeat` is present; `alarm`'s `resource`, non-empty `type`, `severity` (a string or null), boolean `cleared`;
 * `heartbeat.interval_s` an integer ≥ 1; `raw` and `syslog_gap` objects. Members not named, and token values, are
 * not checked.
 */
function deviceEventBody(e: unknown): boolean {
  if (!isObject(e)) return false;
  if ("heartbeat" in e) {
    const h = e["heartbeat"];
    if (!isObject(h) || !Number.isInteger(h["interval_s"]) || (h["interval_s"] as number) < 1) return false;
  } else if (!("source" in e)) return false;
  if ("source" in e) {
    const src = e["source"];
    if (!isObject(src) || !isText(src["address"], true) || !isText(src["basis"])) return false;
  }
  if ("alarm" in e) {
    const a = e["alarm"];
    if (!isObject(a) || !isText(a["resource"]) || !isText(a["type"], true)) return false;
    if (!("severity" in a) || !(a["severity"] === null || typeof a["severity"] === "string")) return false;
    if (typeof a["cleared"] !== "boolean" || !optionalText(a, "qualifier") || !optionalText(a, "text")) return false;
  }
  return ["raw", "syslog_gap"].every((m) => !(m in e) || isObject(e[m]));
}

/** An `alarm-ack`'s body. Spec: E§5 Bodies (spec-gap 166) — any string `state`: the alarm list ignores unknown ones. */
function alarmAckBody(alarm: unknown, state: unknown): boolean {
  return isObject(alarm) && isText(alarm["resource"]) && isText(alarm["type"], true) && optionalText(alarm, "qualifier") &&
    typeof state === "string";
}

function checkReceipt(o: JsonObject): Verdict {
  const kind = o["kind"] as string;
  // M§10: unknown receipt kinds are ignored, never errors
  if (!["delivered", "read", "played"].includes(kind)) return { verdict: "accept", effective: { render: "ignore" } };
  // M§10.3: read carries `through` instead of `targets`
  const shaped = kind === "read" ? "through" in o && !("targets" in o) : "targets" in o && !("through" in o);
  return shaped ? { verdict: "accept", effective: { receipt: kind } } : reject("receipt-shape");
}

/**
 * A call record at the record-keeper: the sender leaf's own device, a direct conversation, `answered_at` exactly on an
 * answered leg, and invited ≤ answered ≤ ended. Kept, never rendered.
 *
 * Spec: Recording Profile C§9 (v0.13, spec-gap 121).
 */
function checkCallRecord(record: JsonObject, ctx: ObjectContext): Verdict {
  if (record["device"] !== ctx.leaf_device) return reject("sender-mismatch");
  if (ctx.conversation_kind !== "direct") return reject("recorder-conversation-only");
  const hasAnswer = "answered_at" in record;
  const times = [record["invited_at"], ...(hasAnswer ? [record["answered_at"]] : []), record["ended_at"]] as number[];
  const ordered = times.every((t, i) => i === 0 || times[i - 1]! <= t);
  if (hasAnswer !== (record["outcome"] === "answered") || !ordered) return reject("call-record-invalid");
  return { verdict: "accept", effective: { render: "ignore", store: "call-record" } };
}

/**
 * A profile card sent in a conversation, after the sender, conversation and ULID rules of a content object: refused
 * outside a direct conversation; ignored, nothing held changing, unless the receiver holds a live grant from the
 * sender and the card is one §19.4 takes; otherwise kept as that grant's card. Never rendered as a message.
 *
 * Spec: M§8.6 (spec-gap 193), §19.4 (Profile cards: the card as taken)
 */
function checkProfileCard(object: JsonObject, ctx: ObjectContext): Verdict {
  if (ctx.conversation_kind !== "direct") return reject("direct-conversation-only");
  // M§8.6: taken only from an identity whose live grant the receiver holds; a card §19.4 ignores is ignored whole
  const card = ctx.grant_from_sender === true ? takeCard(object["profile"]) : null;
  if (card === null) return { verdict: "accept", effective: { render: "ignore" } };
  return { verdict: "accept", effective: { render: "ignore", store: "profile-card", card } };
}
