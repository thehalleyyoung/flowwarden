# 100 Steps to Fundamentally Improve flowwarden

This document is the canonical, ordered roadmap for taking flowwarden
from its current pre-v0 scaffold to a production-grade cross-tool
dataflow taint analyzer for LLM-agent toolchains, as specified in
`README.md`.

Each step is intended to be small enough to be completed in a focused
session, but large enough to deliver a real improvement in
correctness, performance, ergonomics, security, or operability.

A step is **Complete** only when (a) the change is in tree, (b) it has
test coverage where applicable, and (c) the existing test suite still
passes (or has improved).

Mark a step `*Complete*` by appending the literal token `*Complete*`
to its title line.

---

## Phase 1 — Foundations & hygiene (1–15)

1. **Restore a clean pytest collection baseline.** Fix every
   `ImportError` / `ModuleNotFoundError` surfaced by
   `pytest --collect-only`, so the suite at least collects without
   error. *Complete*
2. **Stabilise the public API surface in `flowwarden/__init__.py`.** Add
   a `__all__` enumerating supported names; add a regression test that
   `flowwarden.<name>` resolves for every entry. *Complete*
3. **Type-check the package with `mypy --strict` on `flowwarden/labels.py`,
   `flowwarden/tools.py`, `flowwarden/errors.py`.** Fix or
   `# type: ignore[code]` every diagnostic with a comment. *Complete*
4. **Adopt `ruff` config in `pyproject.toml` and fix the existing
   warnings** without altering behaviour. *Complete*
5. **Pin a minimum-supported-Python matrix (3.10, 3.11, 3.12) in CI**
   and add a smoke test under each. *Complete*
6. **Document the project layout in `docs/architecture.md`** matching the
   real tree (the README's tree is aspirational). *Complete*
7. **Move all log files (`copilot_autopilot_*.log`) into `.gitignore`**
   and remove from tree. *Complete*
8. **Add a `make` / `tox` entry-point** that runs lint + type + test in
   one command for contributors. *Complete*
9. **Add a `CHANGELOG.md`** seeded with v0.0.1. *Complete*
10. **Add `SECURITY.md`** describing how to report a vulnerability. *Complete*
11. **Normalise docstrings** in `flowwarden/labels.py` and
    `flowwarden/tools.py` to NumPy style; enforce via `pydocstyle`. *Complete*
12. **Replace ad-hoc `print` debugging** anywhere it remains with
    `logging` against a `flowwarden` logger. *Complete*
13. **Make `flowwarden.errors` the single source of exception types**;
    re-export from the top-level package. *Complete*
14. **Add a `py.typed` marker** so downstream type checkers see the
    package as typed. *Complete*
15. **Add coverage reporting** to the test command (target ≥ 85% on
    `flowwarden/labels.py`, `flowwarden/policy.py`). *Complete*

## Phase 2 — Label & lattice model (16–25)

16. **Implement total ordering on `Label.level`** and require the
    lattice meet/join to honour it (`level=secret` join `level=public`
    → `secret`). *Complete*
17. **Add `Label.with_attr(...)`** ergonomic constructor. *Complete*
18. **Canonicalise `Label.attrs`** sort-order on construction so
    equality and hashing are stable across origins. *Complete* *Complete*
19. **Reject empty / whitespace label names** with a precise error. *Complete*
20. **Add `LabelSet.normalise()`** to collapse subsumed labels (e.g.
    `pii[level=internal]` ⊑ `pii[level=secret]` collapses to the
    higher one). *Complete*
21. **Document the lattice in `docs/labels.md`** with a worked example. *Complete*
22. **Hypothesis property tests for lattice axioms** (idempotence,
    commutativity, associativity, absorption). *Complete*
23. **Implement `Label.parse_strict(spec)`** that rejects malformed
    specs that `from_str` currently silently accepts. *Complete*
24. **Add `LabelSet.json()` / `LabelSet.from_json()`** for
    deterministic round-trip. *Complete*
25. **Performance**: micro-benchmark `LabelSet.matches_any` and ensure
    it is O(n) in set size, not O(n·m). *Complete*

## Phase 3 — Tool annotations (26–32)

26. **Tighten the `@tool` decorator type** so `accepts=` keys must be
    real parameter names of the decorated callable; raise at decoration
    time on typos. *Complete*
27. **Allow `returns=` callables to receive a typed `ToolResult`** with
    `args`, `result`, and `kwargs` keyed access. *Complete*
28. **Surface a `tool.declared_labels()`** introspection helper used by
    the static analyser. *Complete*
29. **Add an `@tool(tenant=...)` shortcut** for the multi-tenant
    isolation pattern. *Complete*
30. **Validate that a tool flagged `accepts={"x": EXTERNAL}`** rejects
    label sets that include `EXTERNAL` at runtime, not just statically. *Complete*
31. **Snapshot the decorator's user-visible API** in a golden test. *Complete*
32. **Document `@tool` in `docs/tool-annotations.md`** with all
    examples from the README running as doctests. *Complete*

## Phase 4 — Static analyser (33–42)

33. **AST walker discovers `@flowwarden.tool` regardless of import
    style** (`from flowwarden import tool`,
    `import flowwarden as fw`, etc.). *Complete*
34. **Build the tool-call graph** from observed call sites within the
    analysed package. *Complete*
35. **Resolve indirect calls through trivial wrappers** (single-line
    `def f(*a,**kw): return g(*a,**kw)`). *Complete*
36. **Emit JSON output schema v1** for the static report and write a
    JSON Schema for it. *Complete*
37. **Emit SARIF 2.1.0** with one `result` per forbidden flow. *Complete*
38. **Add a `--severity` knob** to gate which rule levels become
    SARIF errors vs warnings. *Complete*
39. **Add a fixture suite** of small agent codebases (PII→email,
    cross-tenant, secret→llm, …) with golden static reports. *Complete*
40. **Performance**: static pass on a 200-tool fixture < 5s
    wall-clock (README target). *Complete*
41. **Incremental cache**: only re-analyse files whose mtime changed. *Complete*
42. **`flowwarden static --check` exit code** is non-zero iff any
    forbidden flow is found. *Complete*

## Phase 5 — Policy DSL (43–55)

43. **Lark grammar `grammar/policy.lark`** committed and used by the
    parser (replace the regex/hand-rolled paths if any). *Complete*
44. **Round-trip parser/printer** so `print(parse(s)) == s` modulo
    whitespace. *Complete*
45. **Fully typed AST** with `@dataclass(frozen=True)` nodes. *Complete*
46. **Source-position tracking** on every node for `--explain`. *Complete*
47. **`flowwarden policy lint`** flags unused predicates, shadowed
    rules, and unreachable `allow` clauses. *Complete*
48. **Negative tests** for every documented syntax error (caret
    positions stable). *Complete*
49. **`forbid label(X) flow_to sink(Y) where ...`** clause supports
    arbitrary label-attr predicates. *Complete*
50. **`allow … if propagate(...)`** clauses are evaluated against the
    actual provenance graph, not just statically. *Complete*
51. **`config embedding_theta = ... for task(...)`** is plumbed all
    the way to the embedding fallback. *Complete*
52. **Stable `policy.fw@sha256:` content addressing** for attestations. *Complete*
53. **Policy versioning + spec changelog** consumed by
    `spec_changelog.py`. *Complete*
54. **20-rule starter ruleset** in `flowwarden/policies/starter.fw`
    covers OWASP LLM Top 10 mappings. *Complete*
55. **Differential evaluator** (`pure-python` vs `souffle` if
    available) wired as a CI cross-check. *Complete*

## Phase 6 — Runtime middleware (56–66)

56. **Restore `flowwarden.runtime.guard`** as the public entry point;
    fix the broken imports surfaced by `test_runtime_concurrency.py`
    and `test_runtime_soak.py`. *Complete* *Complete*
57. **OpenAI shim**: tag tool returns, inject markers, parse markers,
    enforce policy at sinks. *Complete*
58. **Anthropic shim**: same surface, including thinking-block
    handling. *Complete*
59. **Bedrock shim**. *Complete*
60. **vLLM / generic OpenAI-compatible shim**. *Complete*
61. **LangChain tool shim** wrapping `BaseTool.invoke`. *Complete*
62. **MCP server shim** wrapping resource & tool handlers. *Complete*
63. **CrewAI / AutoGen shims** restored from existing `adapters/`. *Complete*
64. **p99 overhead < 8 ms** on the included sidechannel benchmark. *Complete*
65. **Concurrency safety**: `guard` is reentrant and thread-safe;
    soak test runs 10⁴ calls without leaks. *Complete*
66. **Graceful degradation**: when the policy file is malformed at
    runtime, fail closed and surface a single, actionable error. *Complete*

## Phase 7 — Sidechannel & semantic propagation (67–73)

67. **Marker grammar** (`<fw:span id="…" labels="…">…</fw:span>`)
    documented and validated by a lark grammar. *Complete*
68. **Marker preservation benchmark** under
    `benchmarks/llm-marker-preservation/` produces a CSV of
    preservation-rate per (model, op). *Complete*
69. **Embedding fallback** with a configurable backend (OpenAI,
    sentence-transformers, deterministic hash for tests). *Complete*
70. **Per-task θ calibration** writes to a versioned calibration file. *Complete*
71. **Adversarial marker-strip tests** (the LLM "edits out" the
    span tags) trigger the embedding fallback. *Complete*
72. **Coverage metric**: fraction of output bytes whose labels
    derived from a marker vs the fallback vs unknown; surfaced in the
    attestation. *Complete*
73. **Confidence intervals** on θ, not just point estimates. *Complete*

## Phase 8 — Provenance graph & store (74–80)

74. **Content-addressed store** (`provenance/store.py`) — currently
    missing per repo layout — with on-disk format v1 and JSON Schema. *Complete*
75. **DAG invariants** enforced at write time: acyclic, every
    `labels_in` references upstream `labels_out`. *Complete*
76. **Byte-range edge model** with O(log n) lookup by output byte. *Complete*
77. **`flowwarden trace --explain step:N:bytes:A-B`** prints the
    provenance subgraph as ASCII.
78. **Pluggable store backends**: in-memory, sqlite, S3.
79. **Compact binary format** (cbor) alongside JSON for big traces.
80. **Replay determinism**: same trace + same policy → byte-identical
    attestation.

## Phase 9 — Attestation & verification (81–86)

81. **CycloneDX-AI 1.0 BOM emitter** producing a schema-valid file.
82. **Ed25519 signing** with key rotation & a `did:key:` issuer field.
83. **`flowwarden verify`** offline path: < 50 ms per attestation
    (README target).
84. **Transparency log anchoring** (Sigstore Rekor compatible) optional
    flag.
85. **SBOM merge** for multi-run audit packs.
86. **Long-term custody format** (signed bundle) for the regulator
    tier.

## Phase 10 — CLI, CI, ergonomics (87–94)

87. **`flowwarden static`, `trace`, `policy`, `attest`, `verify`,
    `bench`, `doctor`** all documented with `--help` golden tests.
88. **Shell completion** (bash, zsh, fish) via `argcomplete` or
    `click`.
89. **GitHub Action wrapper** publishing SARIF.
90. **GitLab CI template**.
91. **Pre-commit hook** running `flowwarden policy lint` on changed
    `.fw` files.
92. **VS Code extension stub** (syntax highlighting for `.fw`).
93. **`flowwarden doctor`** diagnoses common misconfigurations.
94. **Compatibility table** (`docs/cli-compatibility.md`) regenerated
    from a single source of truth.

## Phase 11 — Examples, docs, release (95–100)

95. **Examples 01–05** (PII→email, secret→LLM, cross-tenant,
    summariser, regulator pack) all run end-to-end with
    `python -m examples.NN_*` and assert their expected outcomes.
96. **`docs/labels.md`, `docs/tool-annotations.md`,
    `docs/policy-dsl.md`, `docs/runtime.md`, `docs/provenance.md`,
    `docs/attestation.md`** all written.
97. **Tutorial** (`docs/tutorial.md`) walks a new user from `pip
    install` to a signed attestation in < 15 minutes.
98. **Performance dashboard** (`benchmarks/dashboard/`) checked in
    with last-known-good numbers; CI fails on ≥ 10% regression.
99. **v0.1 release**: tag, build wheels for Linux/macOS/Windows,
    publish to TestPyPI, smoke-test install.
100. **v1.0 readiness review**: confirm every README claim is backed
    by a passing test or a benchmark.
