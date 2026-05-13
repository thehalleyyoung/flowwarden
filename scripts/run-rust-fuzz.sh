#!/usr/bin/env bash
# Run all flowwarden-core cargo-fuzz harnesses for a configurable budget.
#
# Usage:
#   scripts/run-rust-fuzz.sh                # 30 s per target
#   scripts/run-rust-fuzz.sh 600            # 10 min per target
#   scripts/run-rust-fuzz.sh 30 fw_policy_eval fw_markers_parse
#
# Requires nightly Rust and cargo-fuzz:
#   rustup install nightly
#   cargo install cargo-fuzz
#
# Implements §38 of 100_STEPS.md.

set -euo pipefail

PER_TARGET_SECONDS="${1:-30}"
shift || true

DEFAULT_TARGETS=(fw_markers_parse fw_markers_strip fw_policy_parse fw_policy_eval)
TARGETS=("${@:-${DEFAULT_TARGETS[@]}}")

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT/flowwarden-core"

if ! command -v cargo-fuzz >/dev/null 2>&1 && ! cargo fuzz --help >/dev/null 2>&1; then
  echo "cargo-fuzz is not installed. Install with: cargo install cargo-fuzz" >&2
  exit 2
fi

# Sync seeds from Python fuzzing if available.
if [[ -x "$REPO_ROOT/scripts/sync-fuzz-corpus.sh" ]]; then
  "$REPO_ROOT/scripts/sync-fuzz-corpus.sh" || true
fi

for target in "${TARGETS[@]}"; do
  echo "::group::cargo +nightly fuzz run $target (-max_total_time=$PER_TARGET_SECONDS)"
  cargo +nightly fuzz run "$target" -- -max_total_time="$PER_TARGET_SECONDS"
  echo "::endgroup::"
done
