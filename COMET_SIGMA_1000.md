# COMET_SIGMA_1000.md — Comet-Σ Roadmap for flowwarden

> **Purpose.** This document lists all 1 000 planned Comet-Σ integration
> steps for `flowwarden`, grouped by feature tier (L1 through L6). Each
> step is a single, reviewable unit of work. Steps within a tier are
> numbered sequentially; the tier letter and step number together form the
> canonical reference used in code docstrings (e.g. "step #4 of
> COMET_SIGMA_1000.md").
>
> **Status key.**
> - `[ ]` — not yet started
> - `[x]` — implemented (in-tree)
> - `[~]` — partially implemented / in progress
>
> **Tier overview.**
> | Tier | Name | Scope |
> |------|------|-------|
> | L1 | `temporal_basis` | Per-call sliding-window feature vectors from the runtime hot path |
> | L2 | `decision_basis` | Per-rule fired/not-fired counts and drift features |
> | L3 | `label_flow` | Label-source-to-sink paths from the provenance graph |
> | L4 | `topology` | Call-graph topology features (fan-in, fan-out, depth) |
> | L5 | `oversight` | Anomaly alerts, SARIF emission, human-in-the-loop triggers |
> | L6 | `audit_ui` | Read-only audit dashboard, replay, and evidence reports |

---

## L1 — `temporal_basis` (steps #1–#200)

> Expose sliding-window temporal-basis feature vectors from the
> `flowwarden` runtime middleware and marker sidechannel. One gauge per
> `(base_feature, aggregate, window)` triplet; four standard windows
> (1 s / 10 s / 1 min / 10 min).

### Implemented (shipped)

- [x] **#1** Wire `RuntimeTemporalBasisEmitter` into `AgentRun` in
  `flowwarden/runtime/__init__.py` — add `l1_emitter` attribute gated by
  `COMET_SIGMA_L1_TEMPORAL`; forward every `runlog.append` event.
  *Module: `flowwarden/comet_sigma/l1_runtime.py`*

- [x] **#2** Add structured 1 s / 10 s / 1 m / 10 m `TemporalProjection`
  on top of the flat feature vector.
  *Module: `flowwarden/comet_sigma/l1_runtime_projection.py`*

- [x] **#3** Persist L1 emissions via `L1EmissionStore` (gated by
  `COMET_SIGMA_L1_PERSIST`); append `AuditableArtifact` snapshots to a
  JSONL file with provenance chain entries.
  *Module: `flowwarden/comet_sigma/l1_runtime_store.py`*

- [x] **#4** Historical run-log backfill: `backfill_runlog` / `backfill_directory`
  replay saved JSONL traces deterministically through a fresh emitter.
  *Module: `flowwarden/comet_sigma/l1_runtime_backfill.py`*

- [x] **#5** `COMET_SIGMA_L1_TEMPORAL` flag semantics (default OFF,
  env-var override, upstream `comet_sigma.flags` delegation).

- [x] **#6** `L1EmissionStore.load_jsonl` round-trip reconstruction from
  on-disk JSONL for offline replay.

- [x] **#7** `SidechannelTemporalBasisEmitter` for the marker sidechannel
  (embed_marker, parsed_span, hmac_verify_ok/fail, rejected_span, …).
  *Module: `flowwarden/comet_sigma/l1_sidechannel.py`*

- [x] **#8** CLI `flowwarden comet-sigma l1 runtime` — print live L1
  feature vector from a runlog or stdin.
  *Module: `flowwarden/comet_sigma/cli_l1_runtime.py`*

- [x] **#9** CLI `flowwarden comet-sigma l1 runtime-metrics` — Prometheus
  exposition for the L1 runtime emitter.
  *Module: `flowwarden/comet_sigma/cli_l1_runtime_metrics.py`*

- [x] **#10** Fuzz tests for `RuntimeTemporalBasisEmitter.observe_event`
  (malformed dicts, NaN/Inf timestamps, pathological values).
  *Tests: `tests/comet_sigma/test_l1_runtime_fuzz.py`*

- [x] **#11** Sidechannel wiring: `attach_to_sidechannel` + `_emit` hooks
  in `embed_markers`, `parse_markers`, `Sidechannel.register/sign/verify`.

- [x] **#12** CLI `flowwarden comet-sigma l1 backfill` — replay historical
  runlogs into the L1 store.
  *Module: `flowwarden/comet_sigma/cli_l1_runtime_backfill.py`*

- [x] **#13** Temporal monotonicity property tests for all L1 aggregates
  (`ewma` non-decreasing; `mean` exact arithmetic mean for uniform stream).
  *Tests: `tests/comet_sigma/test_l1_runtime_monotonicity.py`*

- [x] **#14** Dynamic path extension via `COMET_SIGMA_PATH` env variable
  so external `comet_sigma` packages can be injected without site-wide
  install.
  *Module: `flowwarden/comet_sigma/_loader.py`*

### Planned

- [ ] **#15** `L1EmissionStore` migration path: upgrade on-disk JSONL from
  schema v0 to v1 without data loss.

- [ ] **#16** `L1EmissionStore.query(run_id, window, base_feature)` for
  point-in-time reconstruction of any historical window slice.

- [ ] **#17** CLI `flowwarden comet-sigma l1 store diff RUN_A RUN_B` —
  structural diff of two L1 JSONL stores.

- [ ] **#18** L1 Prometheus alert rules (`*.rules.yml`) with recommended
  thresholds for forbid_decisions rate, violation rate, and event rate;
  ship under `docs/comet_sigma/prometheus_alerts/`.

- [ ] **#19** L1 Grafana dashboard JSON (`docs/comet_sigma/grafana/`)
  with panels for each base feature × window.

- [ ] **#20** `L1EmissionStore` S3 backend (upload JSONL on flush).

- [ ] **#21** L1 OpenTelemetry bridge: emit each L1 feature vector as an
  OTLP gauge metric so deployments that already run an OTLP collector
  can ingest L1 data without Prometheus.

- [ ] **#22** L1 → L2 bridge: feed `forbid_decisions` and `violations`
  time-series into the L2 decision-basis emitter automatically.

- [ ] **#23** L1 rolling-window anomaly detector: CUSUM-based alert when
  the EWMA of `forbid_decisions` exceeds 3 σ over the trailing 10 m
  window; emit a structured `L1AnomalyEvent`.

- [ ] **#24** Per-tenant L1 partitioning: separate emitters keyed by
  `@tool(tenant=...)` so cross-tenant bleed is detectable at L1.

- [ ] **#25** L1 compression: CBOR encoding of JSONL snapshots for
  compact long-term storage (target ≥ 4× size reduction).

- [ ] **#26** L1 streaming ingestion: WebSocket endpoint that pushes L1
  feature vectors to a connected dashboard in real time.

- [ ] **#27** L1 replay determinism test: same trace + same clock →
  byte-identical feature vector.

- [ ] **#28** L1 emitter benchmarks: `≥ 100k observe_event() calls/s`
  (target from `benchmarks/comet-sigma-l1/last.csv`).

- [ ] **#29** L1 `to_sarif()` emitter: map temporal-anomaly thresholds to
  SARIF `result` entries (`note` severity) for CI integration.

- [ ] **#30** L1 schema documentation generator: emit Markdown table of
  `(base_feature, aggregate, window, description)` from the emitter's
  own metadata.

- [ ] **#31** L1 backfill CLI `--parallel N` flag: multi-process backfill
  of large directories.

- [ ] **#32** L1 retention policy: `L1EmissionStore.prune(older_than_days=N)`
  to enforce storage limits.

- [ ] **#33** L1 provenance chain integrity check: verify the SHA-256
  chain across all snapshots in a store.

- [ ] **#34** L1 → audit-pack integration: include L1 JSONL in
  `create_audit_pack()` output so regulators receive temporal-basis data.

- [ ] **#35** L1 sidechannel Prometheus exporter: `SidechannelPrometheusExporter`
  mirroring the runtime exporter for marker-sidechannel metrics.

- [ ] **#36** L1 sidechannel backfill from saved sidechannel event logs.

- [ ] **#37** L1 multi-run aggregation: `aggregate_stores(list[L1EmissionStore])`
  producing a merged snapshot for fleet-wide dashboards.

- [ ] **#38** L1 calibration: per-deployment θ calibration for the EWMA
  smoothing factor, persisted alongside the regular θ calibration.

- [ ] **#39** L1 policy integration: a `flowwarden policy` rule that fires
  when the L1 `forbid_decisions_mean` for a `1m` window exceeds a
  configurable threshold.

- [ ] **#40** L1 Comet-Σ upstream protocol: publish the L1 wire format
  (JSONL schema, AuditableArtifact layout) as an RFC in `rfcs/` so
  third-party emitters can interoperate.

- [ ] **#41–#200** *(Reserved for L1 deepening: additional base features,
  window grids, emitter variants, transport backends, and monitoring
  integrations as the deployment surface grows.)*

---

## L2 — `decision_basis` (steps #201–#400)

> Record per-rule fired/not-fired counts and derive policy-drift features
> from the runtime decision log.

### Planned

- [ ] **#201** `L2DecisionBasisEmitter` in `flowwarden/comet_sigma/l2_decisions.py`:
  per-rule `fired_count`, `not_fired_count`, `violation_count` scalars
  updated on every `guard()` call.

- [ ] **#202** Derived drift features: `rule_activation_rate` (fired /
  (fired + not_fired)), `violation_rate` (violations / fired), sliding
  over the standard 1 s / 10 s / 1 m / 10 m grid.

- [ ] **#203** `L2DecisionBasisEmitter` wired into `AgentRun` gated by
  `COMET_SIGMA_L2_DECISIONS` flag.

- [ ] **#204** CLI `flowwarden comet-sigma l2 decisions` — print per-rule
  counts from a runlog or stdin.

- [ ] **#205** L2 temporal-basis projection: same
  `TemporalProjection` machinery as L1 applied to L2 scalars.

- [ ] **#206** L2 Prometheus exporter: one gauge per `(rule_id, scalar)`
  with `window` label.

- [ ] **#207** L2 JSONL persistence via `L2EmissionStore` mirroring L1.

- [ ] **#208** L2 backfill from saved runlogs.

- [ ] **#209** L2 anomaly detector: alert when a previously-fired rule
  stops firing for ≥ 10 m (possible policy bypass).

- [ ] **#210** L2 Hypothesis property tests: rule activation rates in
  `[0, 1]`; violation rate ≤ activation rate.

- [ ] **#211–#400** *(Reserved for L2 deepening.)*

---

## L3 — `label_flow` (steps #401–#600)

> Extract label-source-to-sink paths from the provenance graph and derive
> flow-regularity features.

### Planned

- [ ] **#401** `L3LabelFlowEmitter` in `flowwarden/comet_sigma/l3_label_flow.py`:
  for each edge in the provenance graph, emit a `(source_label, sink_label,
  hop_count, decision)` record.

- [ ] **#402** Derived flow features: `unique_label_pairs_seen`,
  `forbidden_flow_fraction`, `avg_hop_count`, `max_depth`.

- [ ] **#403** CLI `flowwarden comet-sigma l3 flows` — print label-flow
  summary from a saved provenance graph.

- [ ] **#404** L3 wired into `AgentRun` (post-run, on graph finalisation)
  gated by `COMET_SIGMA_L3_LABEL_FLOW`.

- [ ] **#405** L3 Prometheus exporter for flow-regularity metrics.

- [ ] **#406** L3 JSONL persistence via `L3EmissionStore`.

- [ ] **#407** L3 anomaly: alert when a never-before-seen
  `(source_label, sink_label)` pair appears.

- [ ] **#408** L3 graph-topology summary: diameter, density, clustering
  coefficient of the label-flow DAG.

- [ ] **#409** Hypothesis property tests for L3 features (fractions in
  `[0,1]`; hop count ≥ 1 for every edge).

- [ ] **#410–#600** *(Reserved for L3 deepening.)*

---

## L4 — `topology` (steps #601–#750)

> Call-graph topology features: fan-in, fan-out, depth, and betweenness
> centrality of tool nodes in the provenance DAG.

### Planned

- [ ] **#601** `L4TopologyEmitter` in `flowwarden/comet_sigma/l4_topology.py`:
  compute `fan_in`, `fan_out`, `max_depth`, `betweenness` per tool node.

- [ ] **#602** CLI `flowwarden comet-sigma l4 topology` — print topology
  metrics from a saved graph.

- [ ] **#603** L4 wired into `AgentRun` gated by `COMET_SIGMA_L4_TOPOLOGY`.

- [ ] **#604** L4 Prometheus exporter.

- [ ] **#605** L4 JSONL persistence via `L4EmissionStore`.

- [ ] **#606** L4 anomaly: alert when a single tool node accumulates
  fan-in ≥ threshold (possible data-aggregation attack).

- [ ] **#607** L4 drift detection: compare topology metrics across runs
  and flag structural regressions.

- [ ] **#608** L4 → L3 bridge: correlate high fan-in nodes with forbidden
  label-flow paths.

- [ ] **#609** Hypothesis property tests for L4 (fan-in ≥ 0; depth ≥ 0).

- [ ] **#610–#750** *(Reserved for L4 deepening.)*

---

## L5 — `oversight` (steps #751–#900)

> Anomaly alerts, SARIF emission, and human-in-the-loop triggers derived
> from L1–L4 signals.

### Planned

- [ ] **#751** `L5OversightEmitter` in `flowwarden/comet_sigma/l5_oversight.py`:
  subscribe to L1–L4 anomaly events and derive combined risk scores.

- [ ] **#752** `TemporalProjection.to_sarif()` — map temporal-anomaly
  thresholds to SARIF `result` entries with `note`/`warning`/`error`
  severity.
  *Module: `flowwarden/comet_sigma/l1_runtime_projection.py`*

- [ ] **#753** CLI `flowwarden comet-sigma l5 alerts` — list active L5
  alerts from a saved store.

- [ ] **#754** L5 wired into `AgentRun` gated by `COMET_SIGMA_L5_OVERSIGHT`.

- [ ] **#755** L5 human-in-the-loop trigger: when a combined risk score
  exceeds a configurable threshold, `guard()` pauses and calls an
  `on_oversight_required` callback before proceeding.

- [ ] **#756** L5 SARIF output wired into `flowwarden static --sarif`.

- [ ] **#757** L5 JSONL persistence via `L5OversightStore`.

- [ ] **#758** L5 Hypothesis property tests (risk scores in `[0, 1]`;
  SARIF output is schema-valid).

- [ ] **#759** L5 CI integration: `flowwarden ci l5-gate` that exits
  non-zero if any L5 alert is `error`-severity.

- [ ] **#760–#900** *(Reserved for L5 deepening.)*

---

## L6 — `audit_ui` (steps #901–#1000)

> Read-only audit dashboard, replay, and evidence-report surfaces built
> on top of the L1–L5 stores.

### Planned

- [ ] **#901** `L6AuditReport` in `flowwarden/comet_sigma/l6_audit_ui.py`:
  HTML/JSON report aggregating L1–L5 data for a given run or time range.

- [ ] **#902** CLI `flowwarden comet-sigma l6 report` — generate an
  `L6AuditReport` from saved stores.

- [ ] **#903** L6 dashboard: interactive `flowwarden comet-sigma l6 serve`
  command launching a local HTTP server with live Prometheus scraping.

- [ ] **#904** L6 replay: re-run any historical trace through current
  policy + sidechannel calibration and render the diff.

- [ ] **#905** L6 evidence pack: bundle L1–L5 stores + L6 report + signed
  attestation into a single tarball for regulator hand-off.

- [ ] **#906** L6 SBOM merge: include L1–L5 data in the CycloneDX-AI BOM.

- [ ] **#907** L6 schema documentation generator (`schema_doc.py`):
  produce Markdown for every L1–L6 feature schema from registered emitters.

- [ ] **#908** L6 Grafana dashboard JSON including all L1–L5 panels.

- [ ] **#909** L6 Prometheus recording rules consolidating L1–L5 metrics
  into a single `flowwarden_risk_score` gauge.

- [ ] **#910** L6 OpenTelemetry integration: emit the L6 risk score as an
  OTLP gauge for fleet-level alerting.

- [ ] **#911–#1000** *(Reserved for L6 deepening: additional report
  formats, interactive visualisations, cross-run comparison, and
  regulator-tier integrations.)*

---

## Cross-cutting concerns

- [ ] All L1–L6 emitters must be **import-safe** (no hard dep on
  `comet_sigma` package; fallback to local shims when absent).
- [ ] All L1–L6 JSONL schemas must be versioned and validated against
  their respective JSON Schemas under `flowwarden/spec/schemas/`.
- [ ] All L1–L6 CLI subcommands must appear in `docs/cli-compatibility.md`
  and the golden snapshot tests in `tests/test_cli_golden_snapshots.py`.
- [ ] All L1–L6 features must be covered by the mutation-testing harness
  in `scripts/mutation_test_*.py`.

---

*Generated by flowwarden 100_STEPS iteration (step 178). Keep this file
up to date as steps land — update the status marker and add a reference
to the implementing module / test file.*
