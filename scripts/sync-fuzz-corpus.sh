#!/usr/bin/env bash
# Sync Python-side fuzz seeds into the Rust cargo-fuzz corpus directories so
# Rust libFuzzer mutates the same starting inputs that Hypothesis/atheris see.
#
# Sources:
#   tests/fuzz/seeds/markers/*           -> flowwarden-core/fuzz/corpus/fw_markers_parse/
#                                           flowwarden-core/fuzz/corpus/fw_markers_strip/
#   flowwarden/policies/**/*.fw          -> flowwarden-core/fuzz/corpus/fw_policy_parse/
#
# Idempotent: copies (not symlinks) so cargo-fuzz can mutate them in place
# without polluting the source tree.
#
# Implements the "Feed the same corpus as Python fuzzing" half of §38.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

MARKERS_PARSE="$REPO_ROOT/flowwarden-core/fuzz/corpus/fw_markers_parse"
MARKERS_STRIP="$REPO_ROOT/flowwarden-core/fuzz/corpus/fw_markers_strip"
POLICY_PARSE="$REPO_ROOT/flowwarden-core/fuzz/corpus/fw_policy_parse"

mkdir -p "$MARKERS_PARSE" "$MARKERS_STRIP" "$POLICY_PARSE"

# 1. Marker seeds (created by tests/fuzz/seeds/markers/, optional).
SEED_DIR="$REPO_ROOT/tests/fuzz/seeds/markers"
if [[ -d "$SEED_DIR" ]]; then
  count=0
  for f in "$SEED_DIR"/*; do
    [[ -f "$f" ]] || continue
    base="py_$(basename "$f")"
    cp -f "$f" "$MARKERS_PARSE/$base"
    cp -f "$f" "$MARKERS_STRIP/$base"
    count=$((count+1))
  done
  echo "Synced $count marker seed(s) from $SEED_DIR"
fi

# 2. Bundled .fw policies are realistic seeds for the policy parser.
POLICY_DIR="$REPO_ROOT/flowwarden/policies"
if [[ -d "$POLICY_DIR" ]]; then
  count=0
  while IFS= read -r -d '' fw; do
    rel="${fw#"$POLICY_DIR/"}"
    base="py_$(echo "$rel" | tr '/' '_')"
    cp -f "$fw" "$POLICY_PARSE/$base"
    count=$((count+1))
  done < <(find "$POLICY_DIR" -type f -name '*.fw' -print0)
  echo "Synced $count .fw policy seed(s) from $POLICY_DIR"
fi
