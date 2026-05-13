# flowwarden — project architecture & repository layout

> **Step 6 of `docs/100_STEPS.md`.** This document describes the
> *real* project tree as it exists today (pre-v0). The high-level
> layout sketched in `README.md` is an aspirational roadmap; this
> file is the single source of truth for "where does the code that
> implements feature X actually live?".
>
> When you add a new top-level module or rearrange the package, update
> this file in the same change.

---

## 1. Repository topology (top level)

```
flowwarden/                       # ← the main Python package (this doc)
flowwarden-core/                  # ← Rust crate; high-perf core, wasm demo
flowwarden-proxy/                 # ← Rust crate; standalone proxy daemon
packages/flowwarden-js/           # ← JS/TS client bindings
specs/                            # ← language-agnostic specifications
docs/                             # ← prose docs (you are here)
examples/                         # ← runnable end-to-end examples 01–05
tests/                            # ← Python pytest suite
benchmarks/                       # ← fixture corpora + harnesses
scripts/                          # ← maintenance & release tooling
.github/workflows/                # ← CI (ci.yml, nightly-extended.yml, …)
pyproject.toml                    # ← Python build + tool config
README.md
```

The Python package is the **load-bearing v0.1 deliverable**. The Rust
crates and JS package are companion targets (proxy daemon, browser
sandbox, language-native clients) that consume the same on-disk
formats and policy DSL but are not on the v0.1 critical path.

---

## 2. The `flowwarden/` Python package

Every leaf below is either a single module file or a subpackage. The
right-hand column maps each entry to the phase / step of
`docs/100_STEPS.md` that owns its evolution.

```
flowwarden/
├── __init__.py             public API surface (`__all__`)         §2
├── __main__.py             `python -m flowwarden` entry-point    §87
├── cli.py                  argparse top-level CLI                §87, §93
│
├── labels.py               Label / LabelSet / lattice            §16–§25
├── tools.py                `@tool` decorator + introspection     §26–§32
├── errors.py               canonical exception hierarchy         §13
│
├── policy.py               Policy DSL parser + evaluator         §43–§55
├── policies/               bundled .fw rulesets
│   ├── starter.fw          starter ruleset (OWASP LLM Top 10)    §54
│   ├── owasp_llm_top10/    one .fw per OWASP LLM-1..10 mapping
│   ├── eu_ai_act/          EU AI Act regulator rules
│   ├── gdpr/               GDPR data-subject-rights mappings
│   ├── hipaa/              HIPAA PHI flow rules
│   ├── nist_ai_rmf/        NIST AI RMF crosswalk
│   └── pci_dss/            PCI-DSS card-data flow rules
│
├── static/                 AST-based offline analyser            §33–§42
│
├── runtime/                runtime middleware (`guard`)          §56–§66
│
├── adapters/               framework / vendor shims
│   ├── _common.py          shared marker plumbing
│   ├── openai.py           OpenAI tools shim                     §57
│   ├── llm.py              vendor-agnostic LLM shim              §60
│   ├── langchain.py        LangChain BaseTool wrapper            §61
│   ├── mcp.py              MCP resource/tool handler shim        §62
│   ├── crewai.py           CrewAI shim                           §63
│   └── autogen.py          AutoGen shim                          §63
│
├── sidechannel.py          `<fw:span …>` marker grammar +        §67–§72
│                           propagation through LLM rewrites
├── embedding.py            embedding-distance fallback           §69
├── calibration.py          per-task θ calibration                §70, §73
│
├── provenance/             content-addressed provenance graph    §74–§80
│   ├── graph.py            DAG types + invariants                §75, §76
│   ├── attestation.py      CycloneDX-AI BOM emitter              §81, §85
│   ├── ed25519.py          Ed25519 keypairs / verification       §82
│   └── signing.py          signing + did:key issuer              §82
│
├── transparency.py         Sigstore / Rekor anchoring            §84
├── canonical.py            deterministic canonical encodings     §80
├── replay.py               replay-determinism harness            §80
├── runlog.py               structured agent-run log
├── visualize.py            ASCII trace visualiser                §77
├── regression.py           perf / determinism regression checks  §40, §98
├── presets.py              tool-decoration & policy preset bundles
├── spec.py                 spec metadata helpers                 §53
├── spec_changelog.py       policy-version changelog generator    §53
│
├── ci/                     CI integration helpers
│   ├── sarif.py            SARIF 2.1.0 emitter                   §37, §38
│   ├── github_action.py    GitHub Action wrapper                 §89
│   └── templates/          GitLab CI / Action YAML templates     §89, §90
│
├── bench/                  in-tree micro-benchmark harnesses     §40, §64,
│                                                                  §98
├── experimental/           pre-stable APIs (feature-flagged)
│   ├── core.py
│   └── skeleton_policy.py
│
├── _testing/               internal pytest helpers (not public)
└── _corpora/               vendored fixture corpora used by tests
```

### 2.1 Public API contract

`flowwarden/__init__.py` exposes the supported surface via `__all__`.
The contract is locked by `tests/test_public_api_surface.py` and
`tests/test_public_api_contract.py` (Step 2). Any new public symbol
*must* be added to `__all__` in the same change as its module.

### 2.2 Errors

`flowwarden.errors` is the **single source** of exception types
(Step 13). All other modules raise `flowwarden.errors.*`; the top-
level package re-exports the canonical names.

### 2.3 The `runtime` package

`flowwarden.runtime.guard` is the public middleware entry point
(Step 56). Adapter shims under `flowwarden/adapters/` plug in
per-framework tagging/marker logic and call back into `runtime` to
tag tool returns, parse markers, and enforce policy at sinks.

### 2.4 Policy DSL

The `.fw` grammar is parsed by `flowwarden.policy`. Step 43 will move
the grammar into a committed `grammar/policy.lark` file; until then
the grammar is hand-rolled inside `policy.py`.

### 2.5 Provenance store

`flowwarden.provenance` provides an in-memory DAG model
(`graph.py`) and, as of Step 74, a content-addressed on-disk store
(`provenance/store.py`) backed by a v1 JSON Schema at
`flowwarden/provenance/schemas/provenance-graph-v1.schema.json`.

The store canonicalises graphs (sorted nodes/edges, deterministic
JSON), validates every object against the schema on read and write,
and verifies that retrieved bytes still hash to the requested
content id. `ProvenanceStore.open(path)` opens a filesystem store
laid out as `<root>/objects/<aa>/<rest>.json` plus an `index.json`
pinning the format and schema versions; `ProvenanceStore.in_memory()`
returns an ephemeral store backed by `InMemoryBackend`. Future
backends (sqlite, S3) plug in via the `StoreBackend` ABC; DAG
invariants and byte-range edges are scoped to Steps 75–76.

---

## 3. The `tests/` tree

```
tests/
├── conftest.py
├── _flowwarden_no_network_plugin.py     blocks accidental net I/O
├── _flowwarden_quarantine_plugin.py     §45 flake-quarantine policy
├── QUARANTINE.toml                      currently-quarantined tests
│
├── fixtures/                            shared test fixtures
│   ├── agent_app.py                     canonical "agent code" sample
│   ├── policy.fw                        canonical policy fixture
│   └── public_api_v0_1.json             frozen v0.1 API snapshot
│
├── golden/cli/                          CLI --help golden snapshots   §87
├── compat/                              cross-version artefact tests
├── conformance/                         conformance harness + suite
├── fuzz/                                atheris harnesses              §nightly
│
├── test_smoke.py                        per-Python-version smoke      §5
├── test_labels*.py / test_labels_hypothesis.py                        §16–§25
├── test_public_api_*.py                                                §2
├── test_runtime_*.py                                                   §56–§66
├── test_sidechannel_*.py                                               §67–§72
├── test_provenance_*.py                                                §74–§80
├── test_attestation*.py / test_ed25519_signature_chain.py             §81–§86
├── test_cli*.py / test_cli_compatibility_table.py                     §87, §94
├── test_ci.py                                                          CI helpers
├── test_e2e_*.py / test_examples_gallery.py                           §95
└── …                                    (see `pytest --collect-only`)
```

`tests/conftest.py` and the two `_flowwarden_*_plugin.py` files
register pytest plugins for offline-by-default runs and flake
quarantine. `tests/fixtures/` is the only directory test code is
allowed to write to.

---

## 4. The companion crates and packages

| Path                          | Language   | Purpose                                                  |
|-------------------------------|------------|----------------------------------------------------------|
| `flowwarden-core/`            | Rust       | High-performance core: marker parser, lattice, fuzz target. Compiles to wasm for `flowwarden-core/examples/wasm-demo/`. |
| `flowwarden-core/python/`     | Rust + py  | PyO3 bindings exposing the Rust core to Python.          |
| `flowwarden-core/fuzz/`       | Rust       | `cargo fuzz` harness; corpus shared with Python atheris harness via `scripts/sync-fuzz-corpus.sh`. |
| `flowwarden-proxy/`           | Rust       | Standalone proxy daemon enforcing policy at the wire.    |
| `packages/flowwarden-js/`     | TypeScript | JS/TS client bindings for browser & node agents.         |
| `specs/fw-ifc/`               | -          | Language-agnostic IFC vector spec; `tests/test_fw_ifc_vectors.py` consumes it. |

These targets share the on-disk formats (provenance graph v1, BOM,
attestation) defined by the Python package and the `specs/` tree;
they do not embed their own divergent schemas.

---

## 5. CI workflows

| Workflow                              | Triggers              | What it gates                |
|---------------------------------------|-----------------------|------------------------------|
| `.github/workflows/ci.yml`            | push, pull_request    | Smoke (3.10/3.11/3.12) + full pytest on 3.10. **Blocking.** |
| `.github/workflows/nightly-extended.yml` | cron, dispatch     | Soak, fuzz, benchmarks, optional-extras. Non-blocking. |
| `.github/workflows/nightly-quarantine.yml` | cron             | Re-runs `QUARANTINE.toml` flakes for triage. |
| `.github/workflows/release.yml`       | tag                   | Build wheels & publish.      |
| `.github/workflows/rust-fuzz.yml`     | schedule, dispatch    | `cargo fuzz` over `flowwarden-core/fuzz/`. |
| `.github/workflows/sbom.yml`          | schedule, dispatch    | SBOM emission + diff vs. baseline. |

The minimum-supported-Python contract — 3.10, 3.11, 3.12 — is
encoded in three places that **must stay in sync**:

1. `pyproject.toml` `requires-python` and `classifiers`,
2. the matrix in `.github/workflows/ci.yml`,
3. the constants in `tests/test_smoke.py`.

A failure in `tests/test_smoke.py::test_running_python_meets_minimum`
is the canary that one of those drifted.

---

## 6. Where to add a new …

| You want to add …                            | Put it under …                                                       |
|----------------------------------------------|----------------------------------------------------------------------|
| A new public symbol                          | the appropriate module **and** `flowwarden/__init__.py:__all__`      |
| A new `@tool`-shape adapter                  | `flowwarden/adapters/<vendor>.py`                                    |
| A new policy rule shipped by default         | `flowwarden/policies/<framework>/<rule>.fw`                          |
| A new CLI subcommand                         | `flowwarden/cli.py` (+ a `tests/golden/cli/` snapshot)               |
| A new attestation field                      | `flowwarden/provenance/attestation.py` (+ JSON Schema bump)          |
| A new exception type                         | `flowwarden/errors.py` (only)                                        |
| A new benchmark                              | `flowwarden/bench/` (in-tree harness) or `benchmarks/<name>/` (corpus) |
| A new test fixture                           | `tests/fixtures/`                                                    |
| A regulator-tier policy bundle               | `flowwarden/policies/<framework>/`                                   |

---

## 7. What is *not* yet in the tree

These are referenced by `100_STEPS.md` but do not exist as files yet.
They are tracked here so that newcomers do not assume they were
removed:

- `grammar/policy.lark` — Step 43.
- `flowwarden/provenance/store.py` — Step 74.
- `docs/labels.md`, `docs/tool-annotations.md`, `docs/policy-dsl.md`,
  `docs/runtime.md`, `docs/provenance.md`, `docs/attestation.md`,
  `docs/tutorial.md` — Steps 21, 32, 96, 97.
- `benchmarks/dashboard/` — Step 98.

When any of these lands, add it to the tree above in the same change.
