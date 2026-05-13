---
number: 0005
title: Attestation Bundle Wire Format v1
status: Accepted
spec_version: fw-ifc-v0.1-draft
breaking_change: false
---

# RFC 0005 — Attestation Bundle Wire Format v1

## Summary

Specifies the `attestation` wire-format bundle (JSON Schema v1), the Ed25519
signing scheme, the `did:key:` issuer field, the CycloneDX-AI 1.0 BOM mapping,
and the Sigstore Rekor anchoring extension.

## Motivation

A signed, schema-valid attestation is the primary handoff artefact for compliance:
it lets downstream auditors verify that a specific agent run was evaluated under a
specific policy without access to the agent's source code.

## Detailed design

### JSON Schema

The canonical schema is at `flowwarden/spec/schemas/v1/attestation.schema.json`.
Bundle version: `1.0.0`.  Compatibility rule: `major-equal`.

Top-level shape (subset):

```json
{
  "fw_ifc_bundle": "attestation",
  "bundle_version": "1.0.0",
  "run_id": "<UUID>",
  "policy_uri": "policy.fw@sha256:<hex>",
  "decisions": [ ... ],
  "label_coverage": {
    "bytes_via_marker": N,
    "bytes_via_fallback": N,
    "bytes_unknown": N,
    "confidence_lower_bound": 0.0
  },
  "provenance_graph_digest": "sha256:<hex>",
  "signature": { ... }
}
```

### Signing

Signatures use Ed25519.  The `signature` object:

```json
{
  "alg": "Ed25519",
  "issuer": "did:key:z6Mk…",
  "sig": "<base64url>",
  "signed_at": "<RFC-3339-UTC>"
}
```

The signed payload is the canonical JSON of the attestation object with the
`signature` field removed (sorted keys, NFC-normalised strings).

### CycloneDX-AI mapping

The `AttestationBundleSpec` dataclass defines the mapping from flowwarden
attestation fields to CycloneDX-AI 1.0 BOM components.  The `flowwarden verify`
command validates the emitted BOM against the official CycloneDX-AI JSON Schema.

### Rekor anchoring

The optional `rekor` extension field:

```json
{
  "rekor": {
    "log_url": "https://rekor.sigstore.dev",
    "entry_uuid": "…",
    "inclusion_proof": "…"
  }
}
```

Presence of this field indicates the attestation was anchored in the Sigstore
transparency log.  Verifiers SHOULD check inclusion when the field is present.

## Drawbacks

Ed25519 without a PKI requires out-of-band key distribution.  The `did:key:`
issuer field is self-describing but not rotatable without breaking existing
attestations.

## Alternatives

- X.509 / PKI (rejected for v1: too heavyweight for the target audience).
- JWT (rejected: binary payload size and no standard for post-quantum upgrade).

## Prior art

- CycloneDX-AI 1.0 BOM specification.
- Sigstore Cosign attestation format.
- in-toto attestation framework.

## Unresolved questions

- When should ML-DSA (post-quantum) become a MUST alongside Ed25519?
