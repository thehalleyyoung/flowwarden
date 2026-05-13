# L1 · `temporal_basis` for flowwarden runtime middleware

> **Status.** Step #1 of [`COMET_SIGMA_1000.md`](../../COMET_SIGMA_1000.md):
> *Wire `flowwarden/runtime/__init__.py` runtime middleware as a Comet-Σ
> L1 feature emitter producing temporal-basis features.*

## What it does

`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter` is the
Layer-1 feature substrate for the runtime middleware. It observes every
event flowing through an `AgentRun.runlog` and projects symbolic
temporal aggregates over a configurable grid of sliding windows
(default 1 s / 10 s / 1 min / 10 min — see step #2).

The emitter mirrors the aggregate library used by the upstream
`comet_sigma.l1.temporal_basis.TemporalBasisModule`, so artifacts it
produces interoperate with the rest of the Comet-Σ stack
(L2 governance, L3 uncertainty, L4 topology, L5 oversight, L6 audit
UI).

## Activation

The emitter is **off** by default. Two equivalent toggles activate it:

* `comet_sigma.flags.is_enabled("COMET_SIGMA_L1_TEMPORAL")` (the
  upstream sublayer flag), or
* the `COMET_SIGMA_L1_TEMPORAL=1` environment variable when
  `comet_sigma` isn't installed.

When enabled, `AgentRun.__post_init__` instantiates an emitter and
wraps `RunLog.append` so every event is observed exactly once. L1
emission errors are caught and discarded — the emitter must never
break the runtime hot path.

## Base features

The runtime emits the following per-event scalar increments (see
`BASE_FEATURE_NAMES`):

| Base feature        | Increment trigger                                  |
| ------------------- | -------------------------------------------------- |
| `events`            | every event                                        |
| `tool_calls`        | `event == "tool_call"`                             |
| `llm_calls`         | `event == "llm_call"`                              |
| `decisions`         | `event == "decision"`                              |
| `violations`        | `event == "violation"`                             |
| `redactions`        | `event == "redaction"`                             |
| `agent_events`      | `event == "agent_event"` (`AgentRun.declare_event`)|
| `forbid_decisions`  | decision events with `decision == "FORBID"`        |
| `redact_decisions`  | decision events with `decision == "REDACT"`        |
| `allow_decisions`   | decision events with `decision == "ALLOW"`         |
| `require_fail`      | decision events with `decision == "REQUIRE_FAIL"`  |

The list is **append-only** — the AuditableArtifact `src_sha256`
hashes over the schema, so any change spawns a new artifact identity.

## Aggregates and windows

For each base feature × window the emitter computes seven aggregates,
exactly matching `comet_sigma.l1.temporal_basis._AGGREGATES`:

`mean`, `slope`, `ewma` (α = 0.5), `range`, `std`, `last_minus_first`,
`last_minus_mean_prev`.

Windows default to 1 s, 10 s, 60 s, 600 s (configurable via the
`windows_seconds=` constructor arg). Feature names are deterministic:

```
feat_<base>_<aggregate>_w<seconds>s
```

## Reading the live vector

```python
from flowwarden.runtime import install
from flowwarden.policy import parse_policy

policy = parse_policy("forbid label(pii) flow_to tool(send_email).")

with install(policy) as run:               # COMET_SIGMA_L1_TEMPORAL=1
    run.declare_event("authority_check")
    # ... agent does work ...
    fv = run.l1_emitter.feature_vector()
    print(fv["feat_agent_events_mean_w10s"])
```

## Structured 1 s / 10 s / 1 m / 10 m projection (step #2)

Step #2 of `COMET_SIGMA_1000.md` adds an explicit, audited
**per-window** view on top of the flat feature vector. The
:class:`flowwarden.comet_sigma.l1_runtime_projection.TemporalProjection`
groups aggregates by window so downstream stages can ask
*"what does the 10 s window say about `forbid_decisions` right now?"*
without re-grouping a flat dict by suffix.

The standard window grid is pinned as
:data:`STANDARD_WINDOWS` = (`1s`, `10s`, `1m`, `10m`). The
`(label, seconds)` pairs are part of the audited contract — the
AuditableArtifact `src_sha256` covers the grid identity itself, so
swapping in a non-standard grid spawns a new artifact identity.

```python
with install(policy) as run:               # COMET_SIGMA_L1_TEMPORAL=1
    run.declare_event("authority_check")
    proj = run.l1_emitter.projection(run_id=run.run_id)

# Per-window snapshot, grouped by base feature.
wp_10s = proj.for_window("10s")
mean_forbid = wp_10s.get("forbid_decisions", "mean")

# Or directly:
proj.feature("agent_events", "ewma", "1m")

# Same shape as feature_vector() but rendered from the projection:
flat = proj.flat_vector()

# Persist as an AuditableArtifact (kind="feature",
# receipt_schema id "flowwarden_runtime_l1_temporal_projection_v1").
artifact = proj.to_auditable_artifact()
```

The convenience helper
:func:`flowwarden.comet_sigma.l1_runtime_projection.project_runtime_emitter`
performs the same projection in one call and is what the L6 audit UI
will call once step #38..#40 land.

## Persisting an `AuditableArtifact`

`run.l1_emitter.to_auditable_artifact(run_id=run.run_id)` returns a
`comet_sigma.audit.AuditableArtifact` (with provenance chain and
receipt schema `flowwarden_runtime_l1_temporal_basis_v1`) ready to be
appended to an audit pack. When `comet_sigma` isn't importable, a
structurally-equivalent local fallback is returned so audit-pack
serialisers keep working in CI without the dependency.

## L1 emission persistence (step #3)

> **Status.** Step #3 of [`COMET_SIGMA_1000.md`](../../COMET_SIGMA_1000.md):
> *Persist L1 emissions from `flowwarden/runtime/__init__.py` runtime
> middleware into an `AuditableArtifact` with provenance chain.*

The single-shot
[`RuntimeTemporalBasisEmitter.to_auditable_artifact`][to-art] only
captures the live snapshot at one moment. Step #3 introduces
`flowwarden.comet_sigma.l1_runtime_store.L1EmissionStore`, a
run-scoped *durable* container that:

1. Builds an `AuditableArtifact` from each emitter snapshot.
2. Extends a single, monotonically-growing
   [`comet_sigma.audit.ProvenanceChain`][prov-chain] across snapshots,
   so the chain records every persistence event (not just the last
   one) and is replayable from disk.
3. Serialises the snapshot stream to a JSONL file alongside the
   run-log: `<runlog>.l1.jsonl`.

### Activation

Two flags must both be ON:

| Flag                          | Purpose                          | Default |
| ----------------------------- | -------------------------------- | ------- |
| `COMET_SIGMA_L1_TEMPORAL`     | Enables the L1 emitter (step #1) | OFF     |
| `COMET_SIGMA_L1_PERSIST`      | Enables the L1 store (step #3)   | OFF     |

When the persist flag is OFF, `AgentRun.l1_store` stays `None` and
the runtime hot path is byte-identical to the legacy code path.

### Usage

```python
import os
os.environ["COMET_SIGMA_L1_TEMPORAL"] = "1"
os.environ["COMET_SIGMA_L1_PERSIST"]  = "1"

from flowwarden.runtime import install

with install(policy_text) as run:
    run.declare_event("alpha")
    # On-demand snapshot (extends the provenance chain).
    art = run.persist_l1_snapshot(note="mid-run")

# write_runlog() snapshots once more and writes <path>.l1.jsonl.
run.write_runlog("/tmp/trace.jsonl")
```

The resulting `/tmp/trace.jsonl.l1.jsonl` is append-only JSONL where
each row has the shape:

```json
{
  "schema": "flowwarden.comet_sigma.l1_runtime_store/v1",
  "run_id": "<hex>",
  "snapshot_index": 1,
  "artifact": { "kind": "feature", "name": "...", "src_sha256": "...",
                "payload": { ... }, "provenance": [ { "layer": "L1", ... } ] }
}
```

`L1EmissionStore.load_jsonl(path)` reconstructs a read-only store
from one of these files for offline replay (consumed downstream by L4
drift_versioning and the L6 audit UI).

### Failure semantics

Persistence is best-effort: any exception inside
`persist_l1_snapshot` or the implicit `write_runlog` flush is swallowed.
The runtime hot path must never break because audit storage failed.

[to-art]: ../../flowwarden/comet_sigma/l1_runtime.py
[prov-chain]: ../../../kitchensink/comet_sigma/audit.py

## Step #4 — historical run-log backfill

`flowwarden.comet_sigma.l1_runtime_backfill` lets you replay any
on-disk run-log JSONL produced by `flowwarden.runlog.RunLog.write`
into a fresh `L1EmissionStore` so historical traces (captured before
the L1 emitter shipped, or by deployments that ran with the flag off)
can be folded into the same provenance-chained artifact stream as
live captures.

### Activation

The backfill helpers are *opt-in by call* — invoking them never
touches the runtime hot path. A per-sublayer flag,
`COMET_SIGMA_L1_BACKFILL` (default OFF), additionally gates *implicit*
backfill behaviour for future CLI subcommands; it is honoured via
`comet_sigma.flags.is_enabled` when the upstream package is available
and via the same-named env-var otherwise.

### API

```python
from flowwarden.comet_sigma.l1_runtime_backfill import (
    backfill_runlog, backfill_directory, backfill_events, iter_runlog_events,
)

# One trace -> in-memory L1EmissionStore + report.
store, report = backfill_runlog("traces/run-abc.jsonl")

# Persist the resulting JSONL alongside the source.
store, report = backfill_runlog(
    "traces/run-abc.jsonl",
    persist_path="traces/l1/run-abc.l1.jsonl",
    snapshot_every=128,         # intermediate snapshots; default = final-only
)

# Fold an entire directory.
results = backfill_directory("traces/", persist_dir="traces/l1/")
```

### Determinism

The replay uses each event's recorded `ts` so projection windows
reflect the *historical* widths, not wall-clock at backfill time.
Re-replaying the same trace produces byte-identical artifact `src`
hashes and per-feature cumulative counts.

### Provenance distinguishability

Every backfilled snapshot's `ProvenanceEntry` carries a `note`
prefixed with `backfill:` (see
`flowwarden.comet_sigma.l1_runtime_backfill.BACKFILL_NOTE_PREFIX`).
This lets L4 drift_versioning and the L6 audit UI tell replayed
snapshots apart from live ones without inspecting timestamps.

### Equivalence with the live emitter

`tests/comet_sigma/test_l1_runtime_backfill.py::test_backfill_reproduces_live_runtime_capture`
proves that capturing a trace live (with `COMET_SIGMA_L1_TEMPORAL=1`)
and then replaying it via `backfill_runlog` yields the same
`_last_value` cumulative counts and the same feature-vector schema as
the live emitter — i.e. backfill is a faithful inverse of the live
emit path.

## Emission-latency bench (step #6)

`benchmarks/comet-sigma-l1-runtime/bench.py` measures the latency the
L1 emitter adds to the runtime middleware in three phases:

| Phase                    | What is timed                                           |
| ------------------------ | ------------------------------------------------------- |
| `observe_event_*`        | hot per-event ingest (called from `RunLog.append`)      |
| `feature_vector_*`       | full dense projection over the 1s/10s/1m/10m grid       |
| `to_auditable_artifact_*`| L1 → `AuditableArtifact` serialization (used by step #3)|

Each phase reports `p50`, `p95`, `p99`, and `max` (in both ms and µs)
in the JSON written to
`bench-results/bench-comet-sigma-l1-runtime.json` (the path the
nightly-extended workflow uploads as the `bench-results-*` artifact).
The JSON also embeds a Comet-Σ `AuditableArtifact` with `src_sha256`
+ `payload_sha256` so each bench run is itself a signed,
auditable provenance entry under
`flowwarden.runtime.temporal_basis.bench` at layer L1.

Run locally:

```sh
python benchmarks/comet-sigma-l1-runtime/bench.py \
    --iters 20000 \
    --observe-budget-us 50 \
    --projection-budget-ms 5 \
    --write-results bench-results/bench-comet-sigma-l1-runtime.json
```

## Step #7 — normative L1 feature schema

> **Status.** Step #7 of [`COMET_SIGMA_1000.md`](../../COMET_SIGMA_1000.md):
> *Document the `flowwarden/runtime/__init__.py` runtime middleware →
> L1 feature schema in `docs/comet_sigma/l1_flowwarden.md`.*

This section is the **normative** specification of the feature schema
emitted by
:class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`.
It is the single source of truth that downstream Comet-Σ layers
(L2 governance, L3 uncertainty, L4 topology, L5 oversight, L6 audit
UI) depend on, and is the contract hashed into the
:class:`comet_sigma.audit.AuditableArtifact`'s `src_sha256`.

The schema is **append-only**: any change to the base feature list,
the window grid, the aggregate library, the feature naming convention,
or the AuditableArtifact wrapper bumps the schema identity. Removals
and reorderings are forbidden. New base features are appended to the
end of `BASE_FEATURE_NAMES`. New aggregates are appended to the end of
`_AGGREGATES`. New windows are added in ascending order to
`STANDARD_WINDOWS`. Each such change spawns a new artifact
identity — the sha256 of the rendered `src` block (see
:func:`flowwarden.comet_sigma.l1_runtime._render_emitter_src`)
fingerprints `(BASE_FEATURES, WINDOWS_SECONDS, AGGREGATES)` jointly.

### Schema identity

| Property             | Value                                                      |
| -------------------- | ---------------------------------------------------------- |
| schema id            | `flowwarden_runtime_l1_temporal_basis_v1`                  |
| projection schema id | `flowwarden_runtime_l1_temporal_projection_v1`             |
| layer                | `L1`                                                       |
| module               | `flowwarden.runtime.temporal_basis`                        |
| artifact `kind`      | `feature`                                                  |
| artifact `name`      | `flowwarden_runtime_l1_temporal_basis_<run_id>`            |
| feature naming       | `feat_<base>_<aggregate>_w<width>s` (integer `<width>` when integral) |
| ordering             | base ASC → window ASC → aggregate index                    |

### Base features (11)

The 11 scalar base features extracted per `RunLog` event are exactly
:data:`flowwarden.comet_sigma.l1_runtime.BASE_FEATURE_NAMES`. The
mapping is computed by
:func:`flowwarden.comet_sigma.l1_runtime.base_feature_increments`.

| #  | Base feature        | Increment trigger                                    | RunLog source                                     |
| -- | ------------------- | ---------------------------------------------------- | ------------------------------------------------- |
| 1  | `events`            | every event                                          | any `RunLog.append`                               |
| 2  | `tool_calls`        | `event == "tool_call"`                               | `flowwarden.runtime.tool_call`                    |
| 3  | `llm_calls`         | `event == "llm_call"`                                | adapter shims (e.g. `adapters/openai`)            |
| 4  | `decisions`         | `event == "decision"`                                | policy admission gate                             |
| 5  | `violations`        | `event == "violation"`                               | datalog evaluator                                 |
| 6  | `redactions`        | `event == "redaction"`                               | redactor pipeline                                 |
| 7  | `agent_events`      | `event == "agent_event"`                             | `AgentRun.declare_event`                          |
| 8  | `forbid_decisions`  | decision events with `decision == "FORBID"`          | policy admission gate                             |
| 9  | `redact_decisions`  | decision events with `decision == "REDACT"`          | policy admission gate                             |
| 10 | `allow_decisions`   | decision events with `decision == "ALLOW"`           | policy admission gate                             |
| 11 | `require_fail`      | decision events with `decision == "REQUIRE_FAIL"`    | policy admission gate                             |

Notes:

* Decision events fan out: a single `event=="decision"` row increments
  both `decisions` and exactly one of the four
  `*_decisions`/`require_fail` mutually-exclusive counters.
* Unknown event names contribute only to `events` (preserving the
  invariant `events == sum_of_all_other_specific_counters` *only when*
  every event is one of the recognised kinds; in general
  `events ≥ Σ(specific)`).

### Aggregates (7)

For each base feature × window the emitter computes seven aggregates,
mirroring `comet_sigma.l1.temporal_basis._AGGREGATES`. They are
applied in this **stable, append-only** order; the index is part of
the schema and is hashed by `src_sha256`.

| Index | Aggregate              | Definition (over samples `x = [x₀, …, x_{n-1}]` in window) |
| ----- | ---------------------- | ----------------------------------------------------------- |
| 0     | `mean`                 | `Σx / n` — `0.0` if `n == 0`                                |
| 1     | `slope`                | OLS slope of `x` against index `i ∈ [0, n)`; `0.0` if `n < 2` or denominator vanishes |
| 2     | `ewma`                 | Exponentially-weighted moving average, `α = 0.5`, seeded at `x₀` |
| 3     | `range`                | `max(x) − min(x)`; `0.0` if empty                           |
| 4     | `std`                  | Population std-dev `√(Σ(x_i − μ)² / n)`; `0.0` if `n < 2`   |
| 5     | `last_minus_first`     | `x_{n-1} − x₀`; `0.0` if `n < 2`                            |
| 6     | `last_minus_mean_prev` | `|x_{n-1} − mean(x_{:n-1})|`; `0.0` if `n < 2`              |

### Window grid (4)

The default window grid is
:data:`flowwarden.comet_sigma.l1_runtime.DEFAULT_WINDOWS_SECONDS`
=`(1.0, 10.0, 60.0, 600.0)`. The structured projection (step #2) pins
the same grid as
:data:`flowwarden.comet_sigma.l1_runtime_projection.STANDARD_WINDOWS`
=`(("1s", 1.0), ("10s", 10.0), ("1m", 60.0), ("10m", 600.0))`.

| Label | Width (s) | Use                                                         |
| ----- | --------- | ----------------------------------------------------------- |
| `1s`  | 1         | hot-path twitch detection (e.g. tight FORBID burst)         |
| `10s` | 10        | tool-call salvo / adapter cascade                           |
| `1m`  | 60        | session-scale rate (admission-gate steady state)            |
| `10m` | 600       | run-scale drift baseline (used by L4 drift_versioning)      |

### Materialised feature set (308 dense features)

Cardinality is **deterministic**: `|base| × |windows| × |aggregates|`
= `11 × 4 × 7` = **308** dense features per `feature_vector()` call.
Names are produced in a sorted order — base ASC, then window ASC, then
aggregate index. As a worked example, the first three names emitted are:

```
feat_agent_events_mean_w1s
feat_agent_events_slope_w1s
feat_agent_events_ewma_w1s
```

…and the last:

```
feat_violations_last_minus_mean_prev_w600s
```

A full enumeration is generated on the fly by
`RuntimeTemporalBasisEmitter.feature_vector()`; downstream consumers
should treat the keyset as authoritative and never hard-code names.

### AuditableArtifact wrapper

`RuntimeTemporalBasisEmitter.to_auditable_artifact(run_id=…)` returns
an artifact with the following invariants:

| Field             | Value                                                                                                      |
| ----------------- | ---------------------------------------------------------------------------------------------------------- |
| `kind`            | `"feature"`                                                                                                |
| `name`            | `f"flowwarden_runtime_l1_temporal_basis_{run_id}"`                                                         |
| `src`             | rendered by `_render_emitter_src(base_features=…, windows_seconds=…)` — fingerprints schema identity        |
| `doc`             | human-readable summary of layer, module, base features, windows                                            |
| `receipt_schema`  | `{"id": "flowwarden_runtime_l1_temporal_basis_v1", "fields": {<feat>: "float", …}}`                        |
| `payload`         | `{"run_id", "windows_seconds", "base_features", "events_observed", "feature_vector"}`                      |
| provenance entry  | layer `L1`, module `flowwarden.runtime.temporal_basis`, note `events=<n>`                                  |

The persistent store wrapper (step #3,
:class:`flowwarden.comet_sigma.l1_runtime_store.L1EmissionStore`)
extends a single :class:`comet_sigma.audit.ProvenanceChain` across
snapshots; the JSONL line schema is
`flowwarden.comet_sigma.l1_runtime_store/v1` (see step #3 above).

### Schema versioning policy

1. **Append-only.** Adding a base feature, aggregate, or window is the
   only allowed shape change; everything else (rename, remove,
   reorder) is a **breaking** change and must bump the schema id from
   `…_v1` to `…_v2`.
2. **`src_sha256` is the canonical fingerprint.** Two emitters with
   the same `(BASE_FEATURES, WINDOWS_SECONDS, AGGREGATES)` produce the
   same `src_sha256`; downstream caches (L4 drift_versioning) key on
   it.
3. **`feature_vector()` is dense.** Even unset features are emitted as
   `0.0` — never `None`, never missing. Consumers may rely on the full
   keyset being present after `observe_event` has been called at
   least zero times.
4. **Backfilled snapshots are distinguishable.** Backfill (step #4)
   tags each `ProvenanceEntry.note` with the
   `flowwarden.comet_sigma.l1_runtime_backfill.BACKFILL_NOTE_PREFIX`
   prefix (`backfill:`). Live snapshots never carry that prefix.

### Doc-vs-code coupling

`tests/comet_sigma/test_l1_runtime_schema_doc.py` asserts that this
section enumerates every base feature, every aggregate, and every
window label currently exported by the emitter. If you add a new
entry to `BASE_FEATURE_NAMES`, `_AGGREGATES`, or `STANDARD_WINDOWS`,
the test will fail until you update the tables above and bump the
materialised cardinality count.

## CLI surface (step #8)

`flowwarden comet-sigma l1 runtime` prints the live L1 feature vector
for the runtime middleware. Events are sourced from a saved
`flowwarden.runlog.RunLog` JSONL file (`--runlog PATH`) or from stdin
(`--stdin`). The CLI replays them deterministically into a fresh
`RuntimeTemporalBasisEmitter` configured with the same
`(BASE_FEATURE_NAMES, DEFAULT_WINDOWS_SECONDS)` the in-process emitter
uses, so the offline vector is byte-equal to the live one at the same
trailing event timestamp (the deterministic-replay invariant shared
with `flowwarden.comet_sigma.l1_runtime_backfill`).

### Examples

```console
$ flowwarden comet-sigma l1 runtime --runlog runs/abc.jsonl
# flowwarden L1 temporal_basis feature vector
# run_id=abc source=runs/abc.jsonl events=42 flag=on
feat_agent_events_ewma_w10s   1.0
feat_agent_events_mean_w10s   1.0
...
```

```console
$ flowwarden comet-sigma l1 runtime --runlog runs/abc.jsonl \
    --projection --format json | jq '.projection.windows'
[{"label":"1s","seconds":1.0}, {"label":"10s","seconds":10.0},
 {"label":"1m","seconds":60.0}, {"label":"10m","seconds":600.0}]
```

### Flags

| Flag             | Effect                                                                   |
|------------------|--------------------------------------------------------------------------|
| `--runlog PATH`  | Read events from a `RunLog.write` JSONL file.                            |
| `--stdin`        | Read JSONL events from stdin (mutually exclusive with `--runlog`).       |
| `--run-id ID`    | Override the run id (default: from `run_start`, else file stem).         |
| `--projection`   | Print the structured 1 s / 10 s / 1 m / 10 m projection.                 |
| `--windows L,…`  | Restrict to a subset of `{1s,10s,1m,10m}`.                               |
| `--format ...`   | `table` (default) or `json`.                                             |
| `--top N`        | When `--format=table` and not `--projection`, only show the N rows with the largest \|value\|. |
| `--ignore-flag`  | Run even when `COMET_SIGMA_L1_TEMPORAL` is OFF.                          |
| `--persist PATH` | Forward the snapshot through `L1EmissionStore` and write JSONL (carries the upstream `comet_sigma.audit.ProvenanceChain` when the package is installed). |

### Flag gating

By default the command honours `COMET_SIGMA_L1_TEMPORAL`: when the
flag is OFF it emits a single informational notice on stderr and exits
0 without touching the event source — mirroring the zero-footprint
contract of the in-process emitter. Pass `--ignore-flag` to inspect
historical runlogs regardless of the live flag's value.

### JSON output schemas

- `flowwarden.comet_sigma.cli/l1_runtime_feature_vector.v1` —
  flat-vector form. Carries `run_id`, `source`, `events_observed`,
  `flag_enabled`, `windows`, and `feature_vector` (dense
  `{feat_<base>_<aggregate>_w<seconds>s: float}`).
- `flowwarden.comet_sigma.cli/l1_runtime_projection.v1` —
  structured form. Carries the same metadata plus a nested
  `projection` whose layout is `TemporalProjection.to_dict()`.

Both forms are deterministic and JSON-stable (sorted keys), suitable
for diffing across runs and for ingestion by L6 audit-UI tooling.

## Prometheus exposition (step #9)

Step #9 of `COMET_SIGMA_1000.md` exposes a **Prometheus gauge per L1
feature** derived from the runtime middleware. The exporter lives in
`flowwarden.comet_sigma.l1_runtime_prometheus` and is gated by the
new sublayer flag **`COMET_SIGMA_L1_PROMETHEUS`** (default OFF).

### Gauge family

The gauge family uses a **single metric name per
`(base_feature, aggregate)`** with the four `1s / 10s / 1m / 10m`
windows carried as a `window` label, so PromQL can group across
windows naturally:

```promql
sum by (window) (flowwarden_l1_temporal_basis_violations_mean)
```

For the default 11 base features × 7 aggregates × 4 windows that's
**308 timeseries** under **77 metric names**, plus three companion
metrics:

| Metric                                                   | Type  | Notes                                                                 |
| -------------------------------------------------------- | ----- | --------------------------------------------------------------------- |
| `flowwarden_l1_temporal_basis_<base>_<aggregate>`        | gauge | one timeseries per `window` label (`1s,10s,1m,10m`)                   |
| `flowwarden_l1_temporal_basis_events_observed`           | gauge | total events the emitter has consumed                                 |
| `flowwarden_l1_temporal_basis_last_update_timestamp_seconds` | gauge | unix time of the last `update_from_emitter` / `update_from_projection` |
| `flowwarden_l1_temporal_basis_info`                      | gauge | always `1`; carries `run_id`, `schema_id`, `schema_sha256`, `backend` labels for alerting against a pinned source-hash |

The metric prefix (`flowwarden_l1_temporal_basis`) is configurable via
the `namespace=` constructor argument and the `--namespace` CLI flag.

### Usage

```python
from flowwarden.comet_sigma.l1_runtime import RuntimeTemporalBasisEmitter
from flowwarden.comet_sigma.l1_runtime_prometheus import (
    RuntimePrometheusExporter,
    is_l1_prometheus_enabled,
)

if is_l1_prometheus_enabled():
    exporter = RuntimePrometheusExporter(run_id="run-A")
    exporter.update_from_emitter(emitter)
    print(exporter.render())  # Prometheus 0.0.4 text exposition
```

### Backend selection

The exporter is **dependency-optional**:

* If `prometheus_client` is installed it builds gauges on a private
  `CollectorRegistry` and renders via `prometheus_client.exposition`.
* Otherwise it uses an in-tree fallback registry that emits valid
  Prometheus 0.0.4 text exposition with the same `(name, labels,
  value)` semantics. This keeps flowwarden's CI green without an
  extra dependency.

In neither case does the exporter touch
`prometheus_client.REGISTRY` — flowwarden never registers gauges on
the global registry by import alone.

### CLI surface

```
flowwarden comet-sigma l1 runtime-metrics --runlog PATH [--ignore-flag]
                                          [--windows 1s,10s,1m,10m]
                                          [--namespace flowwarden_l1_temporal_basis]
                                          [--format prometheus|json]
                                          [--persist out.prom]
```

* `--format prometheus` (default): write the 0.0.4 text exposition to
  stdout.
* `--format json`: write a JSON envelope carrying the
  `AuditableArtifact` wrapper *and* the rendered exposition under
  schema `flowwarden.comet_sigma.cli/l1_runtime_prometheus.v1`.
* `--persist PATH`: also write the exposition text to `PATH` (useful
  for piping into a scrape-target file with the Prometheus
  `node_exporter` text-collector).
* `--ignore-flag`: bypass the `COMET_SIGMA_L1_PROMETHEUS` gate to
  inspect historical runlogs even when live exposition is OFF.

### AuditableArtifact

`RuntimePrometheusExporter.to_auditable_artifact()` produces an L1
artifact of `kind="metric"` whose `src_sha256` covers the
gauge-family schema (namespace, base features, aggregates, windows).
The `payload.exposition` field carries the rendered text verbatim, so
the L6 audit UI can reproduce the exact scrape that fed any alert
firing against the L1 gauges.

The `_info` gauge labels (`schema_id`, `schema_sha256`) make the
artifact identity scrapeable, so an Alertmanager rule can pin alerts
to a specific exporter source-hash and refuse to fire against an
unexpected schema.

## Fuzz hardening (step #10)

`RuntimeTemporalBasisEmitter.observe_event` is on the runtime
hot-path: every `RunLog.append` call funnels into it. To preserve the
runtime's *graceful-degradation* contract, the emitter is fuzzed in
`tests/comet_sigma/test_l1_runtime_fuzz.py` against:

* arbitrary, possibly-non-dict inputs;
* `event` / `decision` fields with the wrong type (int, list, dict,
  bytes, `None`);
* `ts` fields that are non-numeric strings, `None`, lists, dicts, or
  non-finite floats (`NaN`, `±Inf`, very large/small magnitudes);
* schema-collision attacks where the payload tries to inject reserved
  base-feature keys (`events`, `feature_vector`, …).

Hardening contract enforced by the fuzz suite:

1. `observe_event` never raises — non-dict / non-coercible inputs are
   silently dropped; bad `ts` falls back to the injected clock.
2. `feature_vector(...)` always returns finite floats and the
   cumulative bases stay non-negative.
3. The per-base `_last_value` map is monotone non-decreasing across
   *any* sequence of legal-or-malformed events.
4. The emitted `AuditableArtifact`'s `src_sha256` is payload-
   independent — the schema (base features, windows, aggregates) is
   the only thing it commits to, so malformed traffic cannot drift
   the artifact identity.
5. `to_auditable_artifact(...).to_dict()` is JSON-serialisable with
   `allow_nan=False`, so audit-pack consumers never see `NaN` /
   `Infinity` slip through.

The fuzz hardening directly supported a real fix in
`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter.observe_event`:
the previous implementation raised `ValueError` when `ts` was a
non-numeric string and would have crashed the agent hot-path on
adversarial input. The new `_coerce_ts(...)` helper coerces every
known-bad shape to a finite float (or falls back to the clock).
