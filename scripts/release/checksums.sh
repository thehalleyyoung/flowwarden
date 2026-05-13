#!/usr/bin/env bash
# scripts/release/checksums.sh
#
# Generate a deterministic SHA256SUMS file for a directory of release
# artifacts (Python wheel/sdist, container image digests, SBOMs).
#
# Output format mirrors `sha256sum`'s text output so the file can be
# verified with the standard one-liner:
#
#     sha256sum --check SHA256SUMS
#
# The SHA256SUMS file is the canonical input to the sigstore signing
# step (see scripts/release/sign_artifacts.sh) and is what end users
# verify after downloading from a GitHub release.
#
# Usage:
#   scripts/release/checksums.sh <input-dir> [out-file]
#
# Defaults:
#   input-dir = dist/
#   out-file  = <input-dir>/SHA256SUMS

set -euo pipefail

IN_DIR="${1:-dist}"
OUT="${2:-${IN_DIR}/SHA256SUMS}"

if [ ! -d "${IN_DIR}" ]; then
    echo "checksums.sh: input dir ${IN_DIR} does not exist" >&2
    exit 2
fi

cd "${IN_DIR}"

# Sort filenames so the output is deterministic across CI runners and
# filesystems with non-stable readdir order. Skip the SHA256SUMS file
# itself (and any prior signature/intoto bundles) so re-running the
# script is idempotent.
files=()
while IFS= read -r -d '' f; do
    case "${f#./}" in
        SHA256SUMS|SHA256SUMS.sig|SHA256SUMS.sigstore|SHA256SUMS.asc) continue ;;
        *.sigstore|*.sig|*.intoto.jsonl) continue ;;
    esac
    files+=("${f#./}")
done < <(find . -maxdepth 2 -type f -print0 | sort -z)

if [ "${#files[@]}" -eq 0 ]; then
    echo "checksums.sh: no artifacts found under ${IN_DIR}" >&2
    exit 3
fi

# `sha256sum` is GNU coreutils; on macOS dev boxes the equivalent is
# `shasum -a 256`. Prefer the GNU tool in CI; fall back transparently.
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${files[@]}" >"${OUT}"
else
    shasum -a 256 "${files[@]}" >"${OUT}"
fi

echo "wrote ${OUT}:"
cat "${OUT}"
