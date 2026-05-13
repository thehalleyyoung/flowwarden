#!/usr/bin/env bash
# scripts/sbom/image_sbom.sh
#
# Emit CycloneDX 1.5 JSON SBOMs for the three release container images
# flowwarden ships (see step #16 of 100_STEPS.md):
#
#   * flowwarden-proxy
#   * flowwarden-bench
#   * fw-ifc-conformance
#
# Strategy: use Anchore's `syft` because it understands every layer
# format (Debian apt, Python site-packages, Rust binary metadata) we
# embed and emits CycloneDX natively. If `syft` is missing, exit 127 so
# the umbrella script reports "skip".
#
# Image tag selection (in priority order):
#   1. If the env var FW_IMAGE_<NAME>_TAG is set, use it.
#   2. Otherwise, prefer "<image>:ci" (the tag CI builds during the
#      containers workflow).
#   3. Otherwise, fall back to "<image>:latest".
#
# Outputs:
#   ${OUT_DIR}/flowwarden-proxy-image.cdx.json
#   ${OUT_DIR}/flowwarden-bench-image.cdx.json
#   ${OUT_DIR}/fw-ifc-conformance-image.cdx.json

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist/sbom}"
mkdir -p "${OUT_DIR}"

if ! command -v syft >/dev/null 2>&1; then
    echo "syft not found on PATH" >&2
    echo "  install: https://github.com/anchore/syft#installation" >&2
    exit 127
fi

# Pick the first image tag that exists locally.
pick_tag() {
    local image="$1"
    local override_var="$2"
    local override="${!override_var:-}"
    if [ -n "${override}" ]; then
        echo "${override}"
        return 0
    fi
    for cand in "${image}:ci" "${image}:latest"; do
        if docker image inspect "${cand}" >/dev/null 2>&1; then
            echo "${cand}"
            return 0
        fi
    done
    return 1
}

emit_one() {
    local image="$1"
    local override_var="$2"
    local out="${OUT_DIR}/${image}-image.cdx.json"
    local tag
    if ! tag="$(pick_tag "${image}" "${override_var}")"; then
        echo "skip · ${image}: no local tag (build with docker/${image}/Dockerfile first)"
        return 0
    fi
    echo "── syft · ${image} (${tag}) ──"
    syft "docker:${tag}" -o "cyclonedx-json=${out}"
    echo "wrote ${out}"
}

emit_one "flowwarden-proxy"     "FW_IMAGE_PROXY_TAG"
emit_one "flowwarden-bench"     "FW_IMAGE_BENCH_TAG"
emit_one "fw-ifc-conformance"   "FW_IMAGE_CONFORMANCE_TAG"
