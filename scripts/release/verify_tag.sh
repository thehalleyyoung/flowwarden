#!/usr/bin/env bash
# scripts/release/verify_tag.sh
#
# Used by the release workflow's `verify-tag` job to fail closed if a
# pushed tag is not signed by a maintainer key committed under
# docs/maintainer-keys/.
#
# Strategy:
#   * Try OpenPGP verification first if any *.asc files are present.
#   * Then try SSH verification via `gpg.ssh.allowedSignersFile` if the
#     `allowed_signers` file has any uncommented key entries.
#   * If neither path succeeds, exit non-zero with a clear message.
#
# Usage:
#   scripts/release/verify_tag.sh <tag>

set -euo pipefail

TAG="${1:?usage: $0 <tag>}"
KEY_DIR="${FW_KEY_DIR:-docs/maintainer-keys}"

if ! git rev-parse --verify "${TAG}^{tag}" >/dev/null 2>&1; then
    echo "verify-tag: ${TAG} is not an annotated tag (lightweight tags cannot carry a signature)" >&2
    exit 2
fi

verified=0

# ---- OpenPGP path ---------------------------------------------------------
shopt -s nullglob
asc_keys=("${KEY_DIR}"/*.asc)
shopt -u nullglob

if [ "${#asc_keys[@]}" -gt 0 ]; then
    GNUPGHOME="$(mktemp -d)"
    export GNUPGHOME
    trap 'rm -rf "${GNUPGHOME}"' EXIT
    for k in "${asc_keys[@]}"; do
        gpg --quiet --import "${k}"
    done
    if git -c gpg.program=gpg tag --verify "${TAG}" 2>/dev/null; then
        echo "verify-tag: ${TAG} verified against OpenPGP key(s) in ${KEY_DIR}"
        verified=1
    fi
fi

# ---- SSH path -------------------------------------------------------------
allowed="${KEY_DIR}/allowed_signers"
if [ "${verified}" -eq 0 ] && [ -f "${allowed}" ] && grep -Eq '^[^#[:space:]]' "${allowed}"; then
    if git -c gpg.format=ssh \
           -c "gpg.ssh.allowedSignersFile=${allowed}" \
           tag --verify "${TAG}"; then
        echo "verify-tag: ${TAG} verified against SSH key(s) in ${allowed}"
        verified=1
    fi
fi

if [ "${verified}" -eq 0 ]; then
    cat >&2 <<EOF
verify-tag: failed to verify ${TAG}.

A flowwarden release tag must be signed by a maintainer key committed
under ${KEY_DIR}/. See docs/RELEASING.md for the policy and
docs/maintainer-keys/README.md for the on-disk layout.
EOF
    exit 1
fi
