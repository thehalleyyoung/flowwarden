# Comet-Σ L1 runtime emission-latency bench

Step #6 of `COMET_SIGMA_1000.md`:

> Benchmark L1 emission latency for `flowwarden/runtime/__init__.py`
> runtime middleware and add p50/p95/p99 to bench-results.

Drives `flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`
directly with the same event mix the runtime middleware feeds it,
sampling three latencies in nanosecond resolution:

| Phase                    | Surface                                | Note |
| ------------------------ | -------------------------------------- | ---- |
| `observe_event_*`        | hot per-event ingest                   | bounds runtime overhead when `COMET_SIGMA_L1_TEMPORAL=on` |
| `feature_vector_*`       | full dense projection (1s/10s/1m/10m)  | sampled at checkpoint cadence |
| `to_auditable_artifact_*`| L1 → AuditableArtifact serialization   | paid each time L1 state is persisted (steps #3/#4/#7) |

## Run

```sh
python benchmarks/comet-sigma-l1-runtime/bench.py
```

With CI-style budgets and a results file (matches the
`nightly-extended` workflow `bench-results/` convention):

```sh
python benchmarks/comet-sigma-l1-runtime/bench.py \
    --iters 20000 \
    --observe-budget-us 50 \
    --projection-budget-ms 5 \
    --write-results bench-results/bench-comet-sigma-l1-runtime.json
```

## Output

JSON includes `observe_event_{p50,p95,p99,max}_{ms,us}`,
`feature_vector_{p50,p95,p99,max}_ms`,
`to_auditable_artifact_{p50,p95,p99,max}_ms`, plus a
`provenance` block with the bench `AuditableArtifact`
(real `comet_sigma.audit.AuditableArtifact` when the upstream package
is on `sys.path`, structurally-equivalent fallback otherwise) so the
report is itself a signed Comet-Σ artifact carrying its `src_sha256`.

CSV (`last.csv` by default, configurable via `--csv`) carries the
headline percentile metrics for the perf dashboard to track.
