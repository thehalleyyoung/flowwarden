#!/usr/bin/env bash
# scripts/sbom/python_sbom.sh
#
# Emit a CycloneDX 1.5 JSON SBOM for the flowwarden Python distribution.
#
# Strategy:
#   * If `cyclonedx-py` (from the `cyclonedx-bom` PyPI package, version
#     4+) is on PATH, prefer it because it understands the project
#     metadata directly.
#   * Otherwise, exit 127 so generate_sbom.sh treats us as "skip".
#
# Output: ${OUT_DIR}/flowwarden-python.cdx.json

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist/sbom}"
mkdir -p "${OUT_DIR}"

OUT="${OUT_DIR}/flowwarden-python.cdx.json"

if ! command -v cyclonedx-py >/dev/null 2>&1; then
    echo "cyclonedx-py not found on PATH (pip install 'cyclonedx-bom>=4.4')" >&2
    exit 127
fi

cd "${REPO_ROOT}"

# `cyclonedx-py environment` reads the *active* environment. We instead
# want the project's declared metadata, so use the `requirements`
# subcommand against an exported requirements set when possible, and
# fall back to `environment` otherwise.

# `cyclonedx-py poetry` / `cyclonedx-py pipenv` / `cyclonedx-py
# requirements` exist; for a PEP 621 project we use `cyclonedx-py
# environment` after `pip install -e .` to capture the resolved
# dependency tree, but to keep this script side-effect free we prefer
# `cyclonedx-py requirements` against the build backend.
#
# pyproject.toml today has no runtime deps (offline-by-default), but the
# extras still need capturing; future refactors that add runtime deps
# will be picked up automatically.

if cyclonedx-py --help 2>&1 | grep -qE 'environment.*\(env, venv\)|^\s*environment\b'; then
    # cyclonedx-py 4+: subcommand CLI. `--of JSON` selects JSON output,
    # `--sv 1.5` pins the CycloneDX spec version, and `-o` writes to a
    # file. The pyproject.toml hint anchors the main component metadata
    # on flowwarden's declared project name + version.
    cyclonedx-py environment \
        --of JSON \
        --sv 1.5 \
        --pyproject "${REPO_ROOT}/pyproject.toml" \
        --mc-type library \
        -o "${OUT}" \
        || {
            echo "cyclonedx-py environment failed" >&2
            exit 1
        }
else
    # Older cyclonedx-py CLI shape (<4.0). Fall back to the legacy
    # invocation which always produces CycloneDX 1.4 JSON.
    cyclonedx-py -F -o "${OUT}" \
        || {
            echo "legacy cyclonedx-py invocation failed" >&2
            exit 1
        }
fi

echo "wrote ${OUT}"
