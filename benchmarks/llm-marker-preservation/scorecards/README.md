# Marker-preservation scorecards

This directory holds the quarterly **marker-preservation scorecards** for
`flowwarden`'s `<fw:span>` sidechannel.  Each scorecard is a signed JSON
file summarising how well each frontier model class preserves (or allows
recovery of) `<fw:span>` markers across the canonical operation set.

## Files

| File | Description |
|------|-------------|
| `YYYY-QN.scorecard.json` | One scorecard per quarter |
| `leaderboard.json` | Compact index of all past scorecards, sorted newest-first |

## Scorecard format

```json
{
    "schema_version": "1",
    "quarter": "2026-Q2",
    "generated_at": "2026-05-11T21:50:00Z",
    "flowwarden_version": "0.0.1",
    "corpus_sha256": "sha256:<hex>",
    "rows": [
        {
            "model_class": "GPT-4-class",
            "task": "paraphrase",
            "n": 210,
            "preserved": 209,
            "recoverable": 0,
            "dropped": 1,
            "preservation_rate": 0.995238,
            "preservation_ci_lower": 0.973524,
            "preservation_ci_upper": 0.999159,
            "recovery_rate": 0.0,
            "total_recovery_rate": 0.995238,
            "total_recovery_ci_lower": 0.973524,
            "total_recovery_ci_upper": 0.999159,
            "drop_rate": 0.004762,
            "label_recall_rate": 0.995238
        },
        ...
    ],
    "per_class": [
        {
            "model_class": "GPT-4-class",
            "n": 1050,
            "preserved": 1048,
            "recoverable": 0,
            "dropped": 2,
            "preservation_rate": 0.998095,
            "total_recovery_rate": 0.998095,
            "label_recall_rate": 0.998095,
            "passes_v01_target": true
        },
        ...
    ],
    "signature_chain": [
        {
            "alg": "ed25519",
            "signer": "did:key:z6Mk…",
            "sig": "ed25519:<128-hex>",
            "prev": null
        }
    ]
}
```

Fields:

- **`rows`** — one row per `(model_class, task)` from `last.csv`; includes
  per-task 95 % Wilson-score confidence intervals.
- **`per_class`** — rolled-up per-model-class summary with the boolean
  `passes_v01_target` flag.
- **`signature_chain`** — Ed25519 chain (same format as
  `ProvenanceAttestation`; see `flowwarden/provenance/signing.py`).

## v0.1 quality targets

| Model class | Target metric | Threshold |
|-------------|---------------|-----------|
| GPT-4-class | `preservation_rate` | ≥ 0.995 |
| Claude-3-class | `preservation_rate` | ≥ 0.995 |
| Llama-70B-class | `total_recovery_rate` | ≥ 0.995 |

## Signing key

Scorecards are signed with an Ed25519 key stored at
`docs/maintainer-keys/scorecard-bootstrap.key.json`.  The bootstrap key
is a **public test/demo key** derived from a fixed phrase; it is not a
secret production key.  Production releases should use a key held by the
project's release manager.

## Generating a new scorecard

```sh
# Run the benchmark first to refresh last.csv:
python benchmarks/llm-marker-preservation/bench.py

# Then publish:
python scripts/publish_scorecard.py publish \
    --quarter 2026-Q3 \
    --key-file docs/maintainer-keys/scorecard-bootstrap.key.json
```

## Verifying a scorecard

```sh
# Check one quarter:
python scripts/publish_scorecard.py check 2026-Q2

# Verify all archived scorecards:
python scripts/publish_scorecard.py verify-all
```
