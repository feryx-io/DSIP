/**
 * Rendering the basis of verification: what a client may say about who is calling.
 *
 * Spec: §18.1 (no generic verified badge — show the basis), §18.2 (display fields are claims),
 * §6.3 / G§6 (gateway downgrade), G§5 (PSTN caller identity as a `tel` claim).
 * Impl: the exact wording is the conformance suite's (`impl/vectors/README.md`, kind `trust`);
 * the spec gives the form of each line, not its text.
 */
import type { JsonObject } from "./did.js";
import { isDidDsip } from "./pq.js";

/**
 * The name a verifier is shown by: all that follows `did:web:`, a path included, otherwise the DID itself.
 *
 * Spec: G§5 (2.0, spec-gap 262) — "a user of a domain is not the domain". Nothing is decoded (vectors README, `basis`).
 */
function verifierName(did: string): string {
  return did.startsWith("did:web:") ? did.slice("did:web:".length) : did;
}

/**
 * The gateway's `tel` claim in a message `identity` signed: the first `tel` claim whose `verifier` is that identity.
 *
 * Spec: G§5 (a gateway asserts a PSTN caller as a `tel` claim with a `verifier`; 2.0, spec-gap 262: it is a gateway's
 * claim only when `verifier` is the identity that signed the message, compared as strings), N§4 (a `tel` claim with a
 * `binding` is the caller's own number, not a gateway claim).
 * Spec: README kind `tn-binding`, `check: "claim"` — a claim with a string `verifier` is a gateway claim even when
 * it carries a `binding`.
 */
function gatewayTelClaim(identity: string, claims: JsonObject[]): JsonObject | undefined {
  return claims.find((c) => c["type"] === "tel" && c["verifier"] === identity);
}

/**
 * The basis line for an identity and the claims it presented.
 *
 * Spec: §18.1 — a `tel` claim is rendered with its attestation level and the gateway that asserts
 * it, never as a verified identity of the caller; it takes precedence over the carrying identity's
 * own basis (the gateway's domain says nothing about the caller). G§5 (2.0, spec-gap 262): a `tel` claim that names
 * another identity as its `verifier` is passed over, and the basis is that of the identity itself. N§4: a `tel` claim with a `binding` (the
 * identity's own number) never changes the basis.
 */
export function verificationBasis(identity: string, claims: JsonObject[]): string {
  const tel = gatewayTelClaim(identity, claims);
  if (tel) {
    const level = tel["attestation"] as string;
    const attested =
      level === "none" || level === undefined
        ? "no attestation"
        : `STIR attestation ${level} (${tel["verified"] === true ? "verified" : "unverified"})`;
    return `Gateway attested by ${verifierName(tel["verifier"] as string)} · ${attested}`;
  }
  if (isDidDsip(identity)) return "Self-issued identity";
  if (identity.startsWith("did:web:")) return `Domain verified (${identity})`;
  return "Unrecognized identity method";
}

/**
 * The caller headline for a gateway's `tel` claim; `null` for any other claim, including a `tel` claim with no
 * string `verifier`, and for one whose `verifier` is not `identity`, who signed the message it came in, when given.
 *
 * Spec: §18.1, §18.2 (CNAM is a claim), G§5 (2.0, spec-gap 262: the client shows neither such a claim nor its number); N§4 (a caller's own bound number is not a PSTN caller).
 */
export function telCallerLine(claim: JsonObject, identity?: string): string | null {
  if (claim["type"] !== "tel" || typeof claim["verifier"] !== "string") return null;
  if (identity !== undefined && claim["verifier"] !== identity) return null;
  const cnam = claim["cnam"];
  return `PSTN caller ${String(claim["number"])}${typeof cnam === "string" ? ` · ${cnam}` : ""}`;
}

/** Spec: §6.3, G§6 — what each named loss means to the person looking at the call. */
const LOSSES: Record<string, string> = {
  "no-srtp-on-trunk": "media is not encrypted on the PSTN trunk",
  "identity-not-assertable": "your identity could not be asserted into the PSTN",
  "no-attestation": "the caller carried no verified attestation",
  "policy-unenforceable": "your media policy cannot be enforced past the gateway",
  "recording-not-disclosed": "the PSTN party was not told this call is recorded",
};

/** The `gateway.downgraded` summary for a list of loss tokens. Spec: §6.3 */
export function downgradeSummary(losses: string[]): string {
  const head = "Trust downgraded crossing the gateway (§6.3)";
  return losses.length ? `${head}: ${losses.map((l) => LOSSES[l] ?? l).join("; ")}` : head;
}
