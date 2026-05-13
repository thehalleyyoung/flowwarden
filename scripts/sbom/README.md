# SBOM generation for flowwarden release artifacts

Step #17 of `100_STEPS.md`.

This directory ships a small, reproducible harness for emitting a
[CycloneDX 1.5](https://cyclonedx.org/specification/overview/) SBOM for
every release artifact flowwarden publishes:

| Artifact                  | Tool                          | Output (JSON)                                  |
| ------------------------- | ----------------------------- | ---------------------------------------------- |
| Python wheel + sdist      | `cyclonedx-py`                | `dist/sbom/flowwarden-python.cdx.json`         |
| Rust workspace `flowwarden-core` | `cargo-cyclonedx`     | `dist/sbom/flowwarden-core.cdx.json`           |
| Rust binary `flowwarden-proxy/fwd` | `cargo-cyclonedx`   | `dist/sbom/flowwarden-proxy-bin.cdx.json`      |
| Container `flowwarden-proxy:*` | `syft`                   | `dist/sbom/flowwarden-proxy-image.cdx.json`    |
| Container `flowwarden-bench:*` | `syft`                   | `dist/sbom/flowwarden-bench-image.cdx.json`    |
| Container `fw-ifc-conformance:*` | `syft`                 | `dist/sbom/fw-ifc-conformance-image.cdx.json`  |

All outputs are CycloneDX 1.5 JSON. The same files are attached to
GitHub release artifacts in `.github/workflows/sbom.yml` and validated
end-to-end in CI.

## Quick start

```bash
# Generate every SBOM the toolchain allows, skipping any artifact whose
# tooling is not installed locally. Outputs land under dist/sbom/.
scripts/sbom/generate_sbom.sh

# Only the Python wheel SBOM (no Rust / Docker required):
scripts/sbom/python_sbom.sh

# Only the Rust SBOMs (requires `cargo install cargo-cyclonedx`):
scripts/sbom/rust_sbom.sh

# Only the container SBOMs (requires `syft` and built local images):
scripts/sbom/image_sbom.sh
```

Every script is a thin, idempotent wrapper. They do not download, modify
or publish anything; they only read the local source tree / built
artifacts and emit JSON under `dist/sbom/`.

## Tool installation

```bash
# Python: ships in the [dev] extra; otherwise install directly.
pip install 'cyclonedx-bom>=4.4'

# Rust:
cargo install --locked cargo-cyclonedx

# Containers:
#   macOS: brew install syft
#   Linux: curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
```

## CI

`.github/workflows/sbom.yml` runs on every push to `main`, on pull
requests that touch packaging or release manifests, and on tag pushes
matching `v*`. On tag pushes it uploads every generated SBOM as a
GitHub release asset alongside the wheel / sdist.

## Why CycloneDX

CycloneDX 1.5 is the OWASP-stewarded SBOM format that is best supported
across Python (`cyclonedx-py`), Rust (`cargo-cyclonedx`), and container
scanners (`syft`, `trivy`). Picking a single format across every
artifact lets downstream consumers run one validator and ingest one
schema.
