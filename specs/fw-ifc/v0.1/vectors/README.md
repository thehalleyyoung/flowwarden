# FW-IFC v0.1 golden conformance vectors

This directory holds the **golden conformance vectors** for the
FW-IFC v0.1 wire-format specification (see `100_STEPS.md` §24).

Python is the *reference* generator and consumer. Bindings in
Rust (`flowwarden-core/`), TypeScript (`packages/flowwarden-js/`),
Go (`go/flowwarden`), and JVM (`jvm/flowwarden`) **MUST** reproduce
each vector byte-for-byte before claiming FW-IFC v0.1 conformance.

## Layout

```
vectors/
├── INDEX.json                 # suite manifest + suite_digest_sha256
├── spec-descriptors/          # the four spec dataclasses, frozen
│   ├── label-lattice.json
│   ├── marker-codec.json
│   ├── policy-ir.json
│   └── attestation-bundle.json
├── label-lattice/             # Label / LabelSet canonical encodings
├── marker-codec/              # MarkerSpan + visible/stealth round-trips
├── policy-ir/                 # canonical Policy IR
└── attestation-bundle/        # ProvenanceAttestation canonical bundles
```

## Vector file format

Each vector file is a JSON document with three top-level keys:

```json
{
  "meta":   { "spec_version": "fw-ifc-v0.1-draft",
              "kind": "...", "name": "...", "description": "..." },
  "inputs": { "...": "human-readable inputs producing this vector" },
  "expected": {
    "canonical":      <JSON value: parsed canonical body>,
    "canonical_json": "<canonical JSON string, byte-exact>",
    "digest_sha256":  "<hex SHA-256 of canonical_json bytes>"
  }
}
```

A binding consumes a vector by:

1. Re-running its encoder on the declared inputs.
2. Asserting `binding.canonical_json == expected.canonical_json`
   (byte equality, including no trailing newline).
3. Asserting `sha256(binding.canonical_json) == expected.digest_sha256`.

## Suite digest

`INDEX.json` records `suite_digest_sha256`, the SHA-256 of canonical
JSON of the sorted list of `(kind, name, digest_sha256)` triples. A
binding can fingerprint the entire suite in one shot by computing the
same digest from its own vector run.

## Regenerating vectors

The Python reference generator lives at:

```
scripts/regen_fw_ifc_vectors.py
```

Run it from the repo root:

```
python3 scripts/regen_fw_ifc_vectors.py
```

The accompanying test suite (`tests/test_fw_ifc_vectors.py`) re-runs
every vector in CI; drift between the encoders and the on-disk
vectors fails the build.

## Spec-version bumps

Vectors are pinned to a specific `FW_IFC_SPEC_VERSION`. Any change
to the encoders, spec dataclasses, or canonical-JSON rules that
alters a recorded vector requires:

1. A bump to `FW_IFC_SPEC_VERSION` in `flowwarden/spec.py`.
2. A new vector directory under `specs/fw-ifc/<new-version>/vectors/`.
3. A migration vector under `compat/` per `STABILITY.md`.
4. A `CHANGELOG.md` entry.

See `STABILITY.md` for the SemVer / wire-format rules.
