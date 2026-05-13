#!/usr/bin/env bash
# scripts/sbom/rust_sbom.sh
#
# Emit CycloneDX 1.5 JSON SBOMs for the two Rust artifacts flowwarden
# ships:
#
#   1. The `flowwarden-core` Cargo workspace (multiple crates).
#   2. The `flowwarden-proxy` `fwd` binary crate.
#
# Strategy: invoke `cargo-cyclonedx` per Cargo.toml. If it is not
# installed, exit 127 so generate_sbom.sh reports "skip".
#
# Outputs:
#   ${OUT_DIR}/flowwarden-core.cdx.json
#   ${OUT_DIR}/flowwarden-proxy-bin.cdx.json

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist/sbom}"
mkdir -p "${OUT_DIR}"

if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found on PATH" >&2
    exit 127
fi

if ! cargo cyclonedx --help >/dev/null 2>&1; then
    echo "cargo-cyclonedx not installed (cargo install --locked cargo-cyclonedx)" >&2
    exit 127
fi

emit_one() {
    local manifest="$1"
    local label="$2"
    local out="${OUT_DIR}/${label}.cdx.json"
    echo "── cargo cyclonedx · ${label} ──"
    # `--format json` and `--describe binaries` keep the SBOM focused on
    # what we actually ship. `--spec-version 1.5` aligns every emitter on
    # the same CycloneDX schema. cargo-cyclonedx writes one file per
    # package next to its Cargo.toml, so we run it then move/concat.
    (
        cd "$(dirname "${manifest}")"
        cargo cyclonedx \
            --format json \
            --spec-version 1.5 \
            --override-filename "${label}.cdx" \
            >/dev/null
    )
    # `cargo cyclonedx` writes to the workspace target dir or alongside
    # each crate. Find the produced file(s) and merge by collecting them
    # into a single CycloneDX BOM container with one component per
    # member crate.
    python3 "${REPO_ROOT}/scripts/sbom/_merge_cdx.py" \
        --root "$(dirname "${manifest}")" \
        --pattern "${label}.cdx.json" \
        --label "${label}" \
        --out "${out}"
    echo "wrote ${out}"
}

emit_one "${REPO_ROOT}/flowwarden-core/Cargo.toml"  "flowwarden-core"
emit_one "${REPO_ROOT}/flowwarden-proxy/Cargo.toml" "flowwarden-proxy-bin"
