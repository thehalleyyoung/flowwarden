# cargo-fuzz harnesses for `flowwarden-core`

This directory implements step **§38** of [`100_STEPS.md`](../../100_STEPS.md):

> Add Rust `cargo fuzz` harnesses for `fw_markers` and `fw_policy` as soon
> as the Rust core parses anything. Feed the same corpus as Python fuzzing.

The Rust crates `fw_markers` and `fw_policy` ship deliberately conservative,
panic-free skeleton parsers (`parse_markers_lossy`, `strip_markers_lossy`,
`parse_policy_lossy`). They are **not** the FW-IFC reference parsers — the
Python implementations in `flowwarden/sidechannel.py` and
`flowwarden/policy.py` remain authoritative until conformance vectors prove
parity (see steps §22–§24, §39, §40).

The harnesses here exist now so that:

1. The fuzzers run in the nightly extended suite (step §51) and any new
   panic/UB introduced by future parser growth is caught immediately.
2. The corpus seeded from Python fuzzing (`tests/fuzz/`,
   `tests/test_sidechannel_fuzz.py`, `flowwarden/policies/*.fw`) is shared
   between Python and Rust fuzzers, satisfying §38's "Feed the same corpus"
   requirement.

## Layout

```
fuzz/
├── Cargo.toml              # standalone, NOT a workspace member
├── fuzz_targets/
│   ├── fw_markers_parse.rs # bytes -> parse_markers_lossy, panic check
│   ├── fw_markers_strip.rs # bytes -> strip_markers_lossy, idempotency
│   ├── fw_policy_parse.rs  # text  -> parse_policy_lossy, panic check
│   └── fw_policy_eval.rs   # arbitrary Policy+LabelSet -> deny-overrides
└── corpus/
    ├── fw_markers_parse/   # seeds extracted from Python fuzz cases
    ├── fw_markers_strip/
    ├── fw_policy_parse/    # seeded from flowwarden/policies/*.fw
    └── fw_policy_eval/
```

## Running locally

```bash
# One-time setup (requires nightly Rust):
rustup install nightly
cargo install cargo-fuzz

# Quick smoke run (≤ 30 s per target, the same budget CI uses):
cd flowwarden-core
cargo +nightly fuzz run fw_markers_parse -- -max_total_time=30
cargo +nightly fuzz run fw_markers_strip -- -max_total_time=30
cargo +nightly fuzz run fw_policy_parse  -- -max_total_time=30
cargo +nightly fuzz run fw_policy_eval   -- -max_total_time=30

# Nightly soak (e.g. 10 minutes per target):
for t in fw_markers_parse fw_markers_strip fw_policy_parse fw_policy_eval; do
  cargo +nightly fuzz run "$t" -- -max_total_time=600
done

# Reproduce a crash:
cargo +nightly fuzz run fw_policy_parse fuzz/artifacts/fw_policy_parse/crash-<hash>
```

The convenience script `scripts/run-rust-fuzz.sh` runs all four targets
with a configurable per-target budget; the GitHub Actions workflow
`.github/workflows/rust-fuzz.yml` invokes it nightly.

## Shared corpus with Python

Python fuzz seeds live under `tests/fuzz/seeds/` (visible-XML markers,
zero-width markers, and `.fw` policies). The script
`scripts/sync-fuzz-corpus.sh` symlinks/copies these into the
`flowwarden-core/fuzz/corpus/*` directories so libFuzzer mutates the same
inputs Hypothesis and atheris see, keeping coverage comparable across
parsers.
