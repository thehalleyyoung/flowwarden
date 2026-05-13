# Changelog

All notable changes to `flowwarden` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`flowwarden` adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries are grouped by version milestone. Steps in square brackets refer to
the corresponding entry in `100_STEPS.md`.

---

## [Unreleased]

### Added
- `CHANGELOG.md` covering milestones v0.1 through v1.1. [step 123]

---

## [1.1.0] — Planned (Round 2–4 deepening)

### Added
- **CLI ergonomics** – `flowwarden doctor` (human-readable + `--json` modes),
  `flowwarden init`, `flowwarden upgrade`, and `flowwarden completions` shell
  completion stubs for bash / zsh / fish. [step 105]
- **`audit-pack` / `audit-pack-verify` / `audit-pack open`** CLI subcommands
  wiring `create_audit_pack()` / `verify_audit_pack()` from
  `flowwarden/audit_pack.py`; golden snapshot tests added. [steps 107, 110, 113]
- **`flowwarden/visualize.py`** – `render_dag(graph, *, max_depth=10)` ASCII-tree
  renderer and `flowwarden trace --ascii` flag with golden snapshot test in
  `tests/test_visualize.py`. [step 112]
- **`flowwarden/evidence_report.py`** – `generate_evidence_report()` with HTML /
  PDF / JSON output modes; wired into `flowwarden attest --evidence-report`.
  [step 115]
- **`flowwarden/presets.py`** – `STARTER_POLICIES` dict mapping friendly names to
  bundled `.fw` file paths; surfaced in `flowwarden init`. [step 119]
- **`flowwarden policy check-coverage`** – lists uncovered sinks and emits SARIF
  `note` entries. [step 120]
- **`flowwarden/otel.py`** – `record_span()` integrated with `runtime.guard()` so
  every guarded call emits an OpenTelemetry trace span;
  `tests/test_otel_spans.py` added. [step 121]
- **`audit-pack diff PACK_A PACK_B`** – diff subcommand printing
  added / removed / re-attested runs. [step 118]
- **Benchmark corpus** – `benchmarks/llm-marker-preservation/corpus.jsonl`
  expanded to ≥ 1 000 deterministic entries per model class (GPT-4-class,
  Claude-3-class, Llama-70B-class) via `generate_corpus.py`. [steps 108, 111]
- **Public API additions** – `create_audit_pack`, `verify_audit_pack`,
  `open_audit_pack`, `AuditPackResult`, `MissingAttestationError` exported from
  `flowwarden` and `flowwarden.stable`. [step 109]
- **Custom pytest marks** – `soak`, `online`, `allow_network` registered in
  `pyproject.toml` to silence `PytestUnknownMarkWarning`. [step 114]
- **Mutation-testing gate** – `scripts/mutation_test_audit_pack.py` requiring
  ≥ 80 % mutant kill rate on `tests/test_audit_pack.py`. [step 116]
- **Property tests** – `tests/test_audit_pack_invariants.py` with Hypothesis
  tests covering manifest digest round-trips, path safety, orphan detection
  commutativity, and signed-then-verified idempotence. [step 117]
- **End-to-end CLI integration test** – `tests/test_cli_audit_pack_integration.py`
  (offline, uses only `tmp_path`). [step 122]
- **Embedding fallback events** – `embedding_fallback` runlog event emitted with
  `threshold` and `task` fields when marker-loss fallback fires. [step 106]
- **Round 2–4 collection-error fixes** – all re-emerged import errors resolved;
  2 615+ tests collect green. [steps 101–104]

### Fixed
- `LangChainToolBinding` missing `method_name`, `is_async_native`, `ainvoke`,
  proper `config` kwarg forwarding, `args_schema` validation, and blank-name
  rejection. [step 105]
- `ProvenanceAttestation` missing `label_coverage` field causing `AttributeError`
  in `canonical.py`. [step 104]
- `policy_version_string` missing from top-level `flowwarden` package. [step 104]

---

## [1.0.0] — Attestation, Signing & Supply Chain

### Added
- **CycloneDX-AI 1.0 BOM emitter** (`flowwarden/provenance/attestation.py`)
  validated against the official CycloneDX-AI JSON Schema in CI. [step 91]
- **Ed25519 signing** with key rotation, `did:key:` issuer field, and an
  offline-friendly key registry under `docs/maintainer-keys/`;
  `tests/test_ed25519_signature_chain.py` and `tests/test_release_signing.py`
  added. [step 92]
- **`flowwarden verify`** offline path: < 50 ms per attestation on the included
  corpus; benchmark pinned at `benchmarks/verify/last.csv`. [step 93]
- **Sigstore Rekor transparency-log anchoring** behind `--anchor sigstore` and
  hybrid post-quantum signature path (Ed25519 + ML-DSA) behind a feature flag
  for the regulator tier. [step 94]
- **SBOM-merge** for multi-run audit packs (`scripts/sbom/merge.py`,
  `tests/test_sbom_merge.py`). [step 95]
- **SLSA build-provenance (level 3)** on Python wheels, Rust binaries, and the
  npm package; in-toto attestations on every signed scorecard. [step 96]
- **Long-term custody bundle format** (signed tarball + transparency-log
  inclusion proof + key rotation manifest) with a 5-year forward-compatibility
  test. [step 97]
- **`docs/attestation.md`** – verifier algorithm, trust roots, and failure-mode
  taxonomy with stable error codes. [step 98]
- **Attestation conformance suite** (`tests/conformance/attestation/`) runnable
  by third-party verifiers without importing `flowwarden`. [step 99]
- **Release attestation pack** published under `releases/YYYY-QN/` containing
  wheels, binaries, SBOMs, signatures, and Rekor inclusion proofs. [step 100]

### Breaking Changes
- `flowwarden verify` now requires a `did:key:` issuer field in every attestation.
  Attestations produced before v1.0 must be re-signed. Use
  `flowwarden verify --legacy-issuer` to accept the old format during migration.

---

## [0.9.0] — Provenance Graph, Store & Explain

### Added
- **Pluggable store backends** – `MemoryStore`, `SqliteStore`, `S3Store` behind
  one `ProvenanceStore` Protocol; on-disk format v1 with JSON Schema. [step 81]
- **DAG invariants** enforced at write time (acyclic, `labels_in` references
  upstream `labels_out`, `byte_range` in-bounds);
  `tests/test_provenance_invariants.py`. [step 82]
- **Byte-range edge model** with O(log n) lookup; large-graph test (≥ 10⁵ nodes,
  < 200 ms median lookup). [step 83]
- **Compact CBOR encoding** ≥ 4× smaller on the included corpus with round-trip
  property test. [step 84]
- **`flowwarden trace --explain step:N:bytes:A-B`** printing the provenance
  subgraph as an ASCII tree, citing `policy.fw:line` per fired rule. [step 85]
- **Replay determinism** – same trace + policy + calibration → byte-identical
  attestation (`tests/test_replay_corpus.py`). [step 86]
- **`flowwarden trace diff RUN_A RUN_B`** structural DAG diff. [step 87]
- **Streaming ingestion** – provenance events emitted incrementally during long
  agent runs. [step 88]
- **`docs/provenance.md`** with worked end-to-end example and one-page
  visualisation (`flowwarden/visualize.py`). [step 89]
- **Multi-run audit-pack tool** (`flowwarden audit-pack ./logs/`) bundling runs,
  attestations, policy, and calibration into one signed tarball. [step 90]

---

## [0.8.0] — Sidechannel & Semantic Propagation

### Added
- **`<fw:span>` marker grammar** pinned in `grammar/marker.lark`, validated from
  `flowwarden/marker_grammar.py`, documented in `docs/marker-grammar.md` with
  all corner cases (nesting, escaping, unicode, whitespace). [step 71]
- **Marker-preservation benchmark** (`benchmarks/llm-marker-preservation/`) —
  CSV of preservation-rate per (model, op) over ≥ 1 000 operations with
  confidence intervals; v0.1 gate ≥ 99.5 % for GPT-4-class, Claude-3-class,
  Llama-70B-class. [step 72]
- **Embedding fallback** (`flowwarden/embedding.py`) with OpenAI,
  sentence-transformers, and deterministic-hash backends; backend-agnostic shape
  contract. [step 73]
- **Per-task θ calibration** (`flowwarden/calibration.py`) with confidence
  intervals on θ; `tests/test_calibration_per_task.py`. [step 74]
- **Embedding-fallback recall benchmark** (`benchmarks/semantic-propagation/`);
  v0.1 gate ≥ 92 % recall at θ = 0.78; reliability diagram published. [step 75]
- **Adversarial sidechannel mutation tests** covering marker tampering, forgery,
  unicode normalisation attacks, RTL overrides, and zero-width-joiner injection.
  [step 76]
- **Label-coverage metric in attestations** – `bytes_via_marker`,
  `bytes_via_fallback`, `bytes_unknown`, `confidence_lower_bound` per rule
  decision. [step 77]
- **Rust marker-parser port** in `flowwarden-core/` with fuzz harness under
  `flowwarden-core/fuzz/fuzz_targets/` and corpus-sync to OSS-Fuzz. [step 78]
- **`docs/embedding-backends.md`** – calibration math, failure modes, and
  "recalibrate θ for a new task in 30 minutes" recipe. [step 79]
- **Quarterly marker-preservation scorecard** – signed JSON + leaderboard entry
  archived under `benchmarks/llm-marker-preservation/scorecards/`. [step 80]

---

## [0.7.0] — Runtime Middleware & Adapters

### Added
- **`flowwarden.runtime.guard()` and `install(agent, policy=...)`** restored as
  public entry points; every README example runs end-to-end. [step 61]
- **OpenAI shim** (chat completions + responses + tools) – tags tool returns,
  injects `<fw:span>` markers, parses markers on response, enforces policy at
  sinks; `tests/test_adapters_e2e.py::test_openai_pii_to_email`. [step 62]
- **Anthropic shim** (with `thinking` block handling), **Bedrock shim**,
  **vLLM / generic OpenAI-compatible shim** – all four behind one
  `flowwarden.adapters.llm` interface with a shared marker injector. [step 63]
- **LangChain tool shim** wrapping `BaseTool.invoke` / `ainvoke`, **MCP server
  shim**, **CrewAI shim**, **AutoGen shim**; one e2e example per framework.
  [step 64]
- **p99 runtime overhead** < 8 ms on sidechannel benchmark; number published in
  `benchmarks/sidechannel-overhead/last.csv` with CI regression gate. [step 65]
- **Thread-safe reentrant `guard`** – `tests/test_runtime_concurrency.py`
  (10 threads × 1 k calls, no decision drift). [step 66]
- **Graceful degradation** – malformed policy fails closed; missing embedding
  backend falls back to marker-only mode with a logged warning; OOM in provenance
  store skips storage and surfaces a structured event. [step 67]
- **Adapter conformance matrix** (`docs/cli-compatibility.md`) covering tool-return
  tagging, marker injection, marker parse, policy enforcement, streaming, and
  structured errors. [step 68]
- **Adversarial integration tests** (`tests/test_adversarial_marker_strip.py`) –
  embedding fallback recovers labels with ≥ 92 % recall when markers are stripped.
  [step 69]
- **Certified-adapter program** – vendor-runnable conformance suite
  (`tests/conformance/`) with a published checklist; first four certified adapters:
  OpenAI, Anthropic, LangChain, MCP. [step 70]

---

## [0.6.0] — Policy DSL & Evaluator

### Added
- **Single Lark grammar** (`grammar/policy.lark`) as the sole source; all
  hand-rolled fallback paths removed from `flowwarden/policy.py`; round-trip
  parser/printer property `print(parse(s)) == s` pinned. [step 51]
- **Frozen dataclass AST nodes** with source-position tracking (`SrcPos`) so
  `--explain` cites `policy.fw:line:col` for every fired rule. [step 52]
- **Negative syntax tests** (`tests/test_policy_syntax_errors.py`) with stable
  caret positions and remediation text. [step 53]
- **`forbid … where …`** with arbitrary label-attr predicates
  (`AndCondition`, `OrCondition`, `NotCondition`, comparison ops); precedence
  table in `docs/policy-dsl.md`. [step 54]
- **`allow … if propagate(...)`** clauses evaluated against the actual provenance
  graph; `config embedding_theta = …` plumbing to the embedding fallback. [step 55]
- **Content-addressing** `policy.fw@sha256:` with documented canonicalisation rule
  (`docs/policy-content-addressing.md`) and snapshot tests for every starter
  policy. [step 56]
- **20-rule starter ruleset** in `flowwarden/policies/starter.fw` mapping to OWASP
  LLM Top 10 (LLM01, LLM02, LLM06, LLM08), PCI-DSS, HIPAA, GDPR, EU AI Act,
  and NIST AI RMF policy skeletons. [step 57]
- **Soufflé differential evaluator** CI cross-check
  (`tests/test_policy_souffle_differential.py`). [step 58]
- **`flowwarden policy lint`** – flags unused predicates, shadowed rules,
  unreachable `allow` clauses, label-name typos; pre-commit hook in
  `.pre-commit-hooks.yaml`. [step 59]
- **Rust evaluator** in `flowwarden-core/` (`policy::evaluate(graph, rules)`) with
  pyo3 binding; p99 < 1 ms on a 100-node provenance graph;
  `benchmarks/policy-eval/last.csv`. [step 60]

### Breaking Changes
- Policy files using the legacy hand-rolled syntax (not the Lark grammar) must be
  migrated. Run `flowwarden policy lint --migrate` to get a rewritten policy.
- `AndCondition` / `OrCondition` / `NotCondition` are now `@dataclass(frozen=True)`
  with a `src_pos` field; code constructing them directly must pass `src_pos=None`
  or a real `SrcPos`.

---

## [0.5.0] — Tool Annotations & Static Analyser

### Added
- **Strict `@tool` decorator** – `accepts=` keys must be real parameter names;
  raises at decoration time with a stable error code on typos. [step 41]
- **Typed `ToolResult`** – `returns=` callables receive a `ToolResult` with
  `args`, `result`, `kwargs`, `bound_signature` keyed access. [step 42]
- **`tool.declared_labels()` introspection** and `tool.expected_violations(policy)`
  helper for unit-testing annotations. [step 43]
- **Runtime `EXTERNAL` validation** – tools accepting `EXTERNAL` labels reject
  non-conforming label sets at runtime; `tests/test_runtime_policy_graceful.py`.
  [step 44]
- **Static-analyser public exports restored** – `build_call_graph`,
  `find_trivial_wrappers`, `StaticCache`, `load_static_report_schema`,
  `STATIC_REPORT_SCHEMA_VERSION`, `BasicBlock`, `DataflowFact`; all
  `tests/test_static_*.py` collect green. [step 45]
- **Import-style-agnostic AST walker** – discovers `@flowwarden.tool` regardless
  of import alias; snapshot test per style. [step 46]
- **Trivial-wrapper resolution** in the call graph (single-line
  `def f(*a, **kw): return g(*a, **kw)` chains are collapsed). [step 47]
- **`flowwarden static` JSON output schema v1** under
  `flowwarden/static/schemas/static_report_v1.schema.json`; SARIF 2.1.0 emitter
  with `--severity` knob. [step 48]
- **Golden static-report fixture suite** (`tests/fixtures/static_corpus/`) – PII →
  email, cross-tenant, secret → LLM, summariser, regulator; byte-identical
  reports on every commit. [step 49]
- **< 5 s static-analysis** on the 200-tool fixture with incremental `StaticCache`
  keyed on content-hash; `flowwarden static --check` exits non-zero on forbidden
  flows. [step 50]

### Breaking Changes
- `@tool(accepts={"x": ...})` now raises `InvalidToolDeclaration` at decoration
  time (not import time) if `"x"` is not a real parameter name of the decorated
  callable.

---

## [0.4.0] — Label & Lattice Model

### Added
- **Total order on `Label.level`** (`public < internal < confidential < restricted
  < secret`) enforced in lattice meet/join; Hypothesis property tests. [step 31]
- **Stable `Label.attrs` sort-order** on construction; equality and hashing are
  stable across origins. [step 32]
- **Empty/whitespace label name validation** – raises `InvalidLabelName` (error
  code `flowwarden.errors.InvalidLabelName`). [step 33]
- **`LabelSet.normalise()`** – collapses subsumed labels; algorithm documented in
  `docs/labels.md`. [step 34]
- **`LabelSet.json()` / `LabelSet.from_json()`** – deterministic round-trip with
  stable canonical key order. [step 35]
- **O(n) `LabelSet.matches_any`** benchmark proving linear complexity; results at
  `benchmarks/labelset-matches-any/last.csv`. [step 36]
- **`Label.parse_strict(spec)`** – rejects malformed specs; lenient `from_str`
  deprecated with `DeprecationWarning`. [step 37]
- **Per-tenant `@tool(tenant=...)`** helper and `LabelSet.tenant()` accessor for
  multi-tenant isolation. [step 38]
- **Label-coverage metric** (`flowwarden/canonical.py`, `docs/label-coverage.md`)
  measuring fraction of output bytes with known label provenance; surfaced in
  every attestation. [step 39]
- **`docs/labels.md`** – worked example, total-order table, one-page visual;
  doctest running under `pytest`. [step 40]

### Breaking Changes
- `Label(name="")` and `Label(name="  ")` now raise `InvalidLabelName` instead of
  silently creating an invalid label.
- `Label.from_str()` emits a `DeprecationWarning`. Switch to `Label.parse_strict()`.

---

## [0.3.0] — Test-Suite Hardening

### Added
- **Per-test wall-clock budgets** via `pytest-timeout` (default 60 s, `slow`
  marker 300 s); contract test proving a 5 s sleeper under 1 s budget fails with a
  `timeout` report. [step 21]
- **`online` marker** default-skipped, opt-in via `--run-online` or
  `FLOWWARDEN_RUN_ONLINE=1`; child-pytest contract test. [step 22]
- **Quarantine plugin** (`tests/_flowwarden_quarantine_plugin.py`) –
  `tests/QUARANTINE.toml` lists failing tests; CI job `pytest --run-quarantined`
  is required to drain the list to zero. [step 23]
- **Hypothesis property tests for lattice axioms** (idempotence, commutativity,
  associativity, absorption) and label-name validation under
  `tests/test_labels_hypothesis.py`. [step 24]
- **Hypothesis differential tests** fuzzing random rule + provenance-graph pairs
  and asserting byte-identical decisions between the Python and Rust evaluators.
  [step 25]
- **Mutation-testing gates** (`scripts/mutation_test_policy.py`,
  `scripts/mutation_test_sidechannel.py`) requiring ≥ N % mutant kill rate; CI
  regression gate. [step 26]
- **Soak test** (`tests/test_runtime_soak.py`) – 10⁴ instrumented LLM + tool
  calls; steady-state RSS within ±10 %. [step 27]
- **No-network plugin** (`tests/_flowwarden_no_network_plugin.py`) – monkeypatches
  `socket.socket` during the default suite; opt-out via `online` marker. [step 28]
- **Coverage gate** – ≥ 90 % line coverage on `flowwarden/labels.py`,
  `flowwarden/policy.py`, `flowwarden/sidechannel.py`,
  `flowwarden/provenance/store.py`; ≥ 80 % on the rest. [step 29]
- **CLI `--help` golden snapshots** (`tests/test_cli_golden_snapshots.py`) –
  accidental option-rename surfaces as a visible diff. [step 30]

---

## [0.2.0] — Public API Surface & Wire-Format SemVer

### Added
- **Curated `__all__`** in `flowwarden/__init__.py` (≤ 80 symbols: `Label`,
  `LabelSet`, `Lattice`, `tool`, `ToolResult`, `DeclaredLabels`, `install`,
  `guard`, `Policy`, `Rule`, `FlowViolation`, `ProvenanceGraph`, `ProvenanceNode`,
  `ProvenanceEdge`, `Attestation`, `sign`, `verify`, `errors`, …); legacy wide
  surface preserved as `_LEGACY_EXPORTS`. [step 11]
- **`flowwarden.stable`** – mirrors the curated surface; production code should
  `from flowwarden.stable import …` to pin the semver-covered tier. [step 12]
- **`scripts/regen_public_api_snapshot.py --check`** and CI job that fails on any
  accidental rename/removal; snapshot pinned at
  `tests/fixtures/public_api/snapshot.json`. [step 13]
- **`flowwarden/spec/__init__.py`** – `SPEC_VERSION = "1.0.0"`,
  `LABEL_TAXONOMY_SPEC`, `BUNDLE_WIRE_VERSIONS` table, `BUNDLE_COMPAT_RULES`
  table. [step 14]
- **JSON Schemas** for every wire format under
  `flowwarden/spec/schemas/v1/{provenance_graph,attestation,static_report,runlog,replay_trace}.schema.json`;
  mirrored in `flowwarden/spec/proto/v1/flowwarden.proto`. [step 15]
- **Golden round-trip fixtures** at `tests/fixtures/spec/v1/*.golden.json` pinned
  by the Python emitter and the Rust `flowwarden-core` validator. [step 16]
- **`IncompatibleSpecVersionError`** – carries `bundle`, `found`, `supported`,
  `rule`, and an actionable remediation message. [step 17]
- **`flowwarden spec` CLI group** (`list`, `schema BUNDLE`, `validate PATH …`) with
  pure-Python fallback validator. [step 18]
- **`flowwarden/_version.py`** as the single source of truth; `pyproject.toml`
  reads it dynamically; `scripts/sync_version.py` propagates to Cargo manifests,
  schema constants, and `CITATION.cff` with a CI drift-guard. [step 19]
- **Contract tests** `tests/test_public_api_contract.py` and
  `tests/test_spec_wire_versions.py`; both run under `pytest -q` in < 5 s. [step 20]

### Breaking Changes
- The wide-surface import pattern `from flowwarden import *` now imports only the
  curated `__all__` set. Code relying on the legacy symbols can use
  `from flowwarden._LEGACY_EXPORTS import <symbol>` during migration.

---

## [0.1.0] — Packaging, Hygiene & Install

### Added
- **Clean `pytest --collect-only` baseline** – fixed or stubbed every stale
  public-API import and shipped the missing `_flowwarden_no_network_plugin` and
  `_flowwarden_quarantine_plugin` modules; 1 545+ tests collect green. [step 1]
- **`.gitignore`** – added `copilot_autopilot_*.log`, `target/`, `*.egg-info/`,
  `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`; deleted the 33 stale log
  files. [step 2]
- **`internal/` tree** – the seven scratch dirs (`_agentless`, `_audit`, `_critic`,
  `_moa`, `_r2e`, `_textgrad`, `_logging`) moved under `internal/` so the sdist
  contains only shipping artifacts. [step 3]
- **`LICENSE`** (Apache-2.0) and **`CITATION.cff`** with stable contributor
  metadata; `pyproject.toml` `license` and `urls` updated to match. [step 4]
- **Framework extras** in `pyproject.toml` – `openai`, `anthropic`, `bedrock`,
  `vllm`, `langchain`, `mcp`, `crewai`, `autogen`, `all`; `dev` extra with
  `pytest`, `pytest-timeout`, `pytest-xdist`, `hypothesis`, `ruff`, `mypy`,
  `coverage`. [step 5]
- **`pyproject.toml` tool config** – `[tool.ruff]`, `[tool.mypy]`,
  `[tool.pytest.ini_options]`, `[tool.coverage.run]`; Python ≥ 3.10; classifiers
  for 3.10 / 3.11 / 3.12 / 3.13. [step 6]
- **CI matrix** (`.github/workflows/ci.yml`) – lint + type-check + test on Python
  3.10 / 3.11 / 3.12 / 3.13 × Ubuntu / macOS / Windows. [step 7]
- **Real URLs** in `pyproject.toml`, `SECURITY.md`, and README; `[project.urls]`
  entries for `Homepage`, `Repository`, `Issues`, `Documentation`, `Changelog`.
  [step 8]
- **`Makefile`** with `lint`, `typecheck`, `test`, `bench`, `docs`, `all` targets.
  [step 9]
- **Cargo workspace** (`Cargo.toml`) wiring `flowwarden-core/` and
  `flowwarden-proxy/`; `target/` directories gitignored. [step 10]

---

## [0.0.1] — Initial commit

First public snapshot of the repository skeleton: Python package layout,
Rust workspace stubs, grammar files, and placeholder test suite.

---

[Unreleased]: https://github.com/flowwarden/flowwarden/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/flowwarden/flowwarden/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/flowwarden/flowwarden/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/flowwarden/flowwarden/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/flowwarden/flowwarden/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/flowwarden/flowwarden/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/flowwarden/flowwarden/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/flowwarden/flowwarden/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/flowwarden/flowwarden/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/flowwarden/flowwarden/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/flowwarden/flowwarden/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/flowwarden/flowwarden/compare/v0.0.1...v0.1.0
[0.0.1]: https://github.com/flowwarden/flowwarden/releases/tag/v0.0.1
