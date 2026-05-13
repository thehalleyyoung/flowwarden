/**
 * Attestation verifier — validates an attestation JSON against the
 * flowwarden attestation wire-format schema and verifies Ed25519
 * signature chains.
 *
 * Ed25519 verification uses Node.js built-in `node:crypto` (Web Crypto
 * API via `crypto.subtle`) — no external dependencies.
 *
 * The signature chain semantics match `flowwarden/provenance/signing.py`:
 *
 *   signed payload for chain[i] =
 *     canonical_json({"body": body, "chain": chain[0..i-1]})
 *
 * where `body` is the attestation object minus `sig` and
 * `signature_chain`, and canonical_json is JSON with sorted keys and
 * no extra whitespace.
 *
 * DID-key decoding: `did:key:z<base58btc(0xed01 || pub_bytes)>`.
 */

import { createVerify, webcrypto } from "node:crypto";
import { validateSchema } from "./schema_validator.ts";
import type { ValidationResult, SchemaError } from "./schema_validator.ts";

// ---------------------------------------------------------------------------
// base58btc (Bitcoin alphabet)
// ---------------------------------------------------------------------------

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function b58decode(s: string): Uint8Array {
  let n = 0n;
  for (const ch of s) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid base58 character: ${JSON.stringify(ch)}`);
    n = n * 58n + BigInt(idx);
  }
  let pad = 0;
  for (const ch of s) {
    if (ch === "1") pad++;
    else break;
  }
  const bits = n === 0n ? 0 : n.toString(16).length * 4;
  const byteLen = Math.ceil(bits / 8);
  const result = new Uint8Array(pad + byteLen);
  for (let i = byteLen - 1; i >= 0 && n > 0n; i--) {
    result[pad + i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return result;
}

/** Decode a `did:key:z…` string to a 32-byte Ed25519 public key. */
export function pubkeyFromDidKey(did: string): Uint8Array {
  if (!did.startsWith("did:key:z")) {
    throw new Error(`Not a did:key Ed25519 identifier: ${JSON.stringify(did)}`);
  }
  const body = b58decode(did.slice("did:key:z".length));
  // multicodec prefix for Ed25519: 0xed 0x01
  if (body[0] !== 0xed || body[1] !== 0x01) {
    throw new Error(`did:key payload is not Ed25519 (multicodec prefix ${body[0]},${body[1]})`);
  }
  const pub = body.slice(2);
  if (pub.length !== 32) {
    throw new Error(`Decoded did:key payload is not 32 bytes: got ${pub.length}`);
  }
  return pub;
}

// ---------------------------------------------------------------------------
// Canonical JSON (matches Python json.dumps(sort_keys=True, separators=(',',':')))
// ---------------------------------------------------------------------------

export function canonicalJson(obj: unknown): string {
  if (obj === null || typeof obj !== "object") {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return "[" + obj.map(canonicalJson).join(",") + "]";
  }
  const sorted = Object.keys(obj as Record<string, unknown>).sort();
  const parts = sorted.map(k => {
    const v = (obj as Record<string, unknown>)[k];
    return JSON.stringify(k) + ":" + canonicalJson(v);
  });
  return "{" + parts.join(",") + "}";
}

// ---------------------------------------------------------------------------
// Attestation body extraction
// ---------------------------------------------------------------------------

/**
 * Extract the attestation body (the part that is signed) from the
 * full attestation JSON, matching `ProvenanceAttestation.body()` in Python.
 *
 * Body fields: schema, run_id, response_hash, provenance_graph_hash,
 *   label_inheritance, policy_version, policy_decisions, signer,
 *   + optionally label_coverage, sidechannel_calibration, hybrid_signatures.
 */
export function extractBody(attestation: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {
    schema: attestation.schema,
    run_id: attestation.run_id,
    response_hash: attestation.response_hash,
    provenance_graph_hash: attestation.provenance_graph_hash,
    label_inheritance: attestation.label_inheritance ?? [],
    policy_version: attestation.policy_version ?? "",
    policy_decisions: attestation.policy_decisions ?? [],
    signer: attestation.signer,
  };
  if (attestation.label_coverage != null) {
    body.label_coverage = attestation.label_coverage;
  }
  if (attestation.sidechannel_calibration != null) {
    body.sidechannel_calibration = attestation.sidechannel_calibration;
  }
  if (attestation.hybrid_signatures != null) {
    body.hybrid_signatures = attestation.hybrid_signatures;
  }
  return body;
}

// ---------------------------------------------------------------------------
// Ed25519 chain verification
// ---------------------------------------------------------------------------

export interface ChainVerificationResult {
  valid: boolean;
  error?: string;
  signers: string[];
}

/**
 * Verify an Ed25519 signature chain against the attestation body.
 *
 * Uses `node:crypto` (SubtleCrypto Ed25519 — available Node.js 15+).
 */
export async function verifyChain(
  body: Record<string, unknown>,
  chain: unknown[],
): Promise<ChainVerificationResult> {
  if (!Array.isArray(chain) || chain.length === 0) {
    return { valid: false, error: "empty or missing signature_chain", signers: [] };
  }
  const prior: unknown[] = [];
  const signers: string[] = [];
  for (const entry of chain) {
    const e = entry as Record<string, unknown>;
    if (e.alg !== "ed25519") {
      return { valid: false, error: `unsupported algorithm: ${e.alg}`, signers };
    }
    const sigStr = String(e.sig ?? "");
    if (!sigStr.startsWith("ed25519:")) {
      return { valid: false, error: `signature missing 'ed25519:' prefix`, signers };
    }
    let sigBytes: Uint8Array;
    try {
      sigBytes = hexToBytes(sigStr.slice("ed25519:".length));
    } catch {
      return { valid: false, error: `invalid signature hex`, signers };
    }
    if (sigBytes.length !== 64) {
      return { valid: false, error: `signature must be 64 bytes, got ${sigBytes.length}`, signers };
    }

    let pub: Uint8Array;
    try {
      pub = pubkeyFromDidKey(String(e.signer ?? ""));
    } catch (err) {
      return { valid: false, error: `invalid signer DID: ${(err as Error).message}`, signers };
    }

    // Verify `prev` field
    const expectedPrev = prior.length > 0
      ? (prior[prior.length - 1] as Record<string, unknown>).sig
      : null;
    if (e.prev !== expectedPrev) {
      return {
        valid: false,
        error: `chain entry ${prior.length}: prev mismatch`,
        signers,
      };
    }

    // Reconstruct signed payload
    const payload = canonicalJson({ body, chain: prior });
    const payloadBytes = new TextEncoder().encode(payload);

    // Verify using Node.js SubtleCrypto
    let ok: boolean;
    try {
      const key = await webcrypto.subtle.importKey(
        "raw",
        pub.buffer.slice(pub.byteOffset, pub.byteOffset + pub.byteLength) as ArrayBuffer,
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      ok = await webcrypto.subtle.verify(
        { name: "Ed25519" },
        key,
        sigBytes.buffer.slice(sigBytes.byteOffset, sigBytes.byteOffset + sigBytes.byteLength) as ArrayBuffer,
        payloadBytes.buffer.slice(payloadBytes.byteOffset, payloadBytes.byteOffset + payloadBytes.byteLength) as ArrayBuffer,
      );
    } catch {
      // Fallback: try createVerify (older Node without SubtleCrypto Ed25519)
      try {
        const verify = createVerify("Ed25519");
        verify.update(payloadBytes);
        ok = verify.verify(
          {
            key: pubkeyToNodeKey(pub),
            format: "der",
            type: "spki",
          },
          sigBytes,
        );
      } catch {
        return { valid: false, error: `Ed25519 verification failed (crypto error)`, signers };
      }
    }

    if (!ok) {
      return { valid: false, error: `signature verification failed at chain index ${prior.length}`, signers };
    }
    signers.push(String(e.signer));
    prior.push(entry);
  }
  return { valid: true, signers };
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error(`Odd hex string length: ${hex.length}`);
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

/** Convert a raw 32-byte Ed25519 public key to Node.js DER SPKI format. */
function pubkeyToNodeKey(pub: Uint8Array): Buffer {
  // Ed25519 SPKI header: 30 2a 30 05 06 03 2b 65 70 03 21 00
  const header = Buffer.from("302a300506032b657003210", "hex") + "0";
  const h = Buffer.from("302a300506032b6570032100", "hex");
  return Buffer.concat([h, pub]);
}

// ---------------------------------------------------------------------------
// High-level verify API
// ---------------------------------------------------------------------------

export interface AttestationReport {
  /** Schema validation result. */
  schemaValid: boolean;
  schemaErrors: SchemaError[];
  /** Signature chain result (undefined if no chain present). */
  chain?: ChainVerificationResult;
  /** Overall validity: schema valid AND (no chain OR chain valid). */
  valid: boolean;
}

/** Loaded schemas — injected at construction so callers can supply schemas. */
export class AttestationVerifier {
  private schema: Record<string, unknown>;
  constructor(schema: Record<string, unknown>) {
    this.schema = schema;
  }

  /** Synchronously validate schema only (no crypto). */
  validateSchema(attestation: unknown): ValidationResult {
    return validateSchema(attestation, this.schema);
  }

  /** Full verification: schema + Ed25519 chain (if present). */
  async verify(attestation: unknown): Promise<AttestationReport> {
    const sv = this.validateSchema(attestation);
    const att = attestation as Record<string, unknown>;
    const chainRaw = att.signature_chain as unknown[] | undefined;
    let chain: ChainVerificationResult | undefined;
    if (chainRaw && Array.isArray(chainRaw) && chainRaw.length > 0) {
      const body = extractBody(att);
      chain = await verifyChain(body, chainRaw);
    }
    const valid = sv.valid && (chain === undefined || chain.valid);
    return { schemaValid: sv.valid, schemaErrors: sv.errors, chain, valid };
  }
}
