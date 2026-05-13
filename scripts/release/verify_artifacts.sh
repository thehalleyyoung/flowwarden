#!/usr/bin/env bash
# scripts/release/verify_artifacts.sh
#
# End-user verification helper for a downloaded flowwarden release.
#
# Given a directory containing the artifacts published to a GitHub
# release (wheel, sdist, SBOMs, SHA256SUMS, SHA256SUMS.sigstore), this
# script:
#
#   1. Verifies SHA256SUMS against every artifact via `sha256sum -c`.
#   2. Verifies the sigstore bundle on SHA256SUMS using `sigstore`.
#
# This script intentionally has no flowwarden imports so users can run
# it without installing the package.
#
# Usage:
#   scripts/release/verify_artifacts.sh <release-dir> <tag>
#
# Example:
#   scripts/release/verify_artifacts.sh ./flowwarden-0.1.0 v0.1.0

set -euo pipefail

REL_DIR="${1:-.}"
TAG="${2:-}"
REPO_SLUG="${FW_REPO_SLUG:-flowwarden/flowwarden}"

if [ -z "${TAG}" ]; then
    echo "usage: $0 <release-dir> <tag>" >&2
    exit 2
fi

cd "${REL_DIR}"

if [ ! -f SHA256SUMS ]; then
    echo "verify: SHA256SUMS not found in ${REL_DIR}" >&2
    exit 3
fi

echo "── verifying SHA256SUMS ──"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum --check SHA256SUMS
else
    shasum -a 256 -c SHA256SUMS
fi

if [ ! -f SHA256SUMS.sigstore ]; then
    echo "verify: SHA256SUMS.sigstore bundle not found; sigstore step skipped" >&2
    exit 4
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "verify: python3 required for sigstore verification" >&2
    exit 5
fi

if ! python3 -c "import sigstore" 2>/dev/null; then
    echo "verify: installing sigstore client into a temporary venv"
    venv="$(mktemp -d)/venv"
    python3 -m venv "${venv}"
    "${venv}/bin/pip" install --quiet --upgrade pip
    "${venv}/bin/pip" install --quiet 'sigstore>=3.0'
    SIGSTORE="${venv}/bin/python -m sigstore"
else
    SIGSTORE="python3 -m sigstore"
fi

echo "── verifying SHA256SUMS.sigstore ──"
${SIGSTORE} verify github \
    --cert-identity-regexp "https://github.com/${REPO_SLUG}/.github/workflows/release.yml@refs/tags/v.*" \
    --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
    --bundle SHA256SUMS.sigstore \
    SHA256SUMS

echo
echo "OK · ${TAG} · checksums match and sigstore bundle verified"
