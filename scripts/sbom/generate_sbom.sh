#!/usr/bin/env bash
# scripts/sbom/generate_sbom.sh
#
# Step #17 of 100_STEPS.md: generate CycloneDX SBOMs for every flowwarden
# release artifact. This wrapper invokes the per-artifact scripts and
# tolerates missing tools (so a contributor can run it locally without
# installing the full Rust + Docker + syft toolchain).
#
# Outputs: dist/sbom/*.cdx.json
#
# Exit status: nonzero only if at least one tool was available *and*
# failed. Skipped artifacts (tool missing) are reported and do not
# fail the run; CI installs every tool so its run is exhaustive.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist/sbom}"

mkdir -p "${OUT_DIR}"

failures=0
ran=0

run_one() {
    local label="$1"
    shift
    echo
    echo "── SBOM · ${label} ──"
    if OUT_DIR="${OUT_DIR}" "$@"; then
        ran=$((ran + 1))
    else
        rc=$?
        if [ "${rc}" -eq 127 ]; then
            echo "skip · ${label}: tool not installed"
        else
            echo "fail · ${label}: rc=${rc}"
            failures=$((failures + 1))
        fi
    fi
}

run_one "python wheel + sdist"  "${SCRIPT_DIR}/python_sbom.sh"
run_one "rust workspace + proxy" "${SCRIPT_DIR}/rust_sbom.sh"
run_one "container images"      "${SCRIPT_DIR}/image_sbom.sh"

echo
echo "── summary ──"
echo "ran=${ran} failures=${failures}"
ls -la "${OUT_DIR}" 2>/dev/null || true

exit "${failures}"
