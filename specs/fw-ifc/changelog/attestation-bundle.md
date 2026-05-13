# `attestation-bundle` wire-format changelog

This file records every wire-observable change to the
`fw-ifc/attestation-bundle` spec descriptor (see
`flowwarden.spec.AttestationBundleSpec`). It pins the on-the-wire
shape of a `flowwarden.ProvenanceAttestation` and the transparency-log
receipt fields. See `../CHANGELOG.md` for the entry skeleton and
versioning rules.

## fw-ifc-v0.1-draft — 2025-01-15

Status: draft

### Added
- Initial publication of the descriptor.
- `bundle_schema`: `"cyclonedx-ai/1.0-flowwarden"` — the schema
  identifier embedded in every signed bundle.
- `body_keys` (the canonical SIGNED body): `schema`, `run_id`,
  `response_hash`, `provenance_graph_hash`, `label_inheritance`,
  `policy_version`, `policy_decisions`, `signer`. Sorted-key canonical
  JSON of these keys is what Ed25519 signs.
- `optional_keys`: `sig`, `signature_chain` — appear next to the
  signed body but are not part of the signed payload.
- `hash_algorithm`: `"SHA-256"` — used for `response_hash` and
  `provenance_graph_hash`.
- `signature_algorithms`: `["Ed25519", "HMAC-SHA-256"]`. HMAC mode
  exists for offline tests; production use is Ed25519.
- `canonical_signature_algorithm`: `"Ed25519"` — the algorithm a
  binding MUST emit when producing a new attestation; it MUST appear
  in `signature_algorithms` (validated in `__post_init__`).
- `timestamp_format`: `"RFC-3339-UTC"` for human-readable timestamps.
- `integer_seconds_since_epoch`: `true` — numeric timestamps inside
  the signed body are integer seconds since the Unix epoch (no
  floats; canonical JSON forbids floats anyway).
- `signature_chain_link_keys`: `["alg", "key_id", "sig", "prev"]` —
  every link in a multi-signer chain.
- `receipt_keys`: `["log_id", "leaf_index", "leaf_hash", "tree_size",
  "inclusion_proof", "signed_tree_head"]` — the transparency-log
  receipt that may be attached to a bundle.

### Security
- `canonical_signature_algorithm = "Ed25519"` is **normative for
  emission**. A binding that emits HMAC-SHA-256 attestations in
  production is non-conforming.
- The on-the-wire signed body is the canonical JSON encoding of the
  `body_keys` subset, in sorted-key order. Bindings MUST NOT include
  `optional_keys` (`sig`, `signature_chain`) inside the signed bytes.
- Adding a key to `body_keys` is a **breaking** change because it
  changes what bytes get signed; deployments would have to roll keys.
- Adding a key to `optional_keys` is additive (`v0.x` → `v0.x+1`).

### Conformance
- digest_sha256: `b9d2342a5e844add9159c477ede19131ace1d08268855dc171f3a571c86a82a2`
- vectors: `specs/fw-ifc/v0.1/vectors/attestation-bundle/`
- descriptor vector: `specs/fw-ifc/v0.1/vectors/spec-descriptors/attestation-bundle.json`

### Notes for future versions
- The `100_STEPS.md` roadmap calls out post-quantum signatures
  (ML-DSA / SLH-DSA), threshold signing, KMS/HSM-backed keys, witness
  cosigning, and gossip-based split-view detection. Each of those
  will land as additions to `signature_algorithms` /
  `signature_chain_link_keys` / `receipt_keys` and bump the spec
  version; no existing v0.1 bundle will become invalid.

<!-- Future entries go ABOVE this comment, newest first. -->
