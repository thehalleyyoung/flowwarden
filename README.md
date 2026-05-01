# flowwarden

**A cross-tool dataflow taint analyzer for LLM-agent toolchains, with
semantic taint propagation through LLM rewrites and proof-carrying
outputs.** flowwarden treats an agent run as a directed graph of tool
calls and LLM calls, tags every byte of every tool output with the
labels of the inputs that produced it, threads those labels *through*
LLM paraphrase / summarise / translate steps using a marker
sidechannel (with an embedding-distance fallback), and evaluates a
declarative policy DSL that forbids or permits specific labelled
flows from sources to sinks.

For each agent response, flowwarden emits a `provenance_graph` (a DAG
mapping each output byte to the tool calls that contributed to it)
and a signed `ProvenanceAttestation` (CycloneDX-AI compatible) that a
downstream auditor or regulator can verify against the same policy
without access to the agent's source code.

It is **not** a per-call policy engine ([toolwarden](../toolwarden/)).
It is **not** a prompt classifier (Lakera Guard, llm-guard,
PromptGuard). It is **not** a generic source-code SAST taint engine
(Bandit, Semgrep, CodeQL, FlowDroid). It is **not** an offline
trace-auditing research tool (NeuroTaint). It is **not** a fuzzer
(AgentFuzz). It is the runtime + static information-flow-control
layer for LLM agents that none of those tools provide.

---

## Status

Pre-v0. Active design + scaffolding. v0.1 target is the Python SDK
(label model, static analyser, runtime middleware with marker
sidechannel, provenance graph store, Datalog policy evaluator, and
attestation emitter) wired against OpenAI tools, LangChain tools, and
MCP servers.

---

## Why nothing else fills this gap

This is the load-bearing section. Every named tool below is a real,
shipping project (or a real published paper) as of May 2026.

- **llm-taint** (PyPI) — pure-Python single-process taint label
  tracking on Python values; raises if a tainted value reaches a
  sink. Does **not** survive LLM rewriting (paraphrase loses the
  label), no cross-process / cross-tool flow, no provenance graph,
  no policy DSL.

- **AgentFuzz** (LFYSec/AgentFuzz) — academic directed-greybox fuzzer
  for LLM agents using static taint. A *fuzzer* for offline bug
  discovery, not a runtime IFC layer; does not enforce flow rules in
  production.

- **FIDES** (research, defendai.blog) — published label-lattice IFC
  design for LLM agents. No production OSS code, no integration with
  any real agent framework, no shipping policy DSL.

- **NeuroTaint** (arXiv research) — semantic information-flow
  tracking; offline provenance auditing only, research-grade, no
  production library, no DSL, no attestation format.

- **OpenTaint** (opentaint.org) — generic Java/Kotlin taint engine
  for AI-era SAST. Analyses *code*, not *agent runs*; not LLM-aware,
  no agent-toolchain semantics, no propagation through LLM rewrites.

- **Microsoft Agent Governance Toolkit** (Apr 2026) — runtime policy
  engine for agent governance. Operates on policies, not on
  byte-level dataflow; does not track which output token came from
  which tool call, no provenance-graph or attestation primitive.

- **Lakera Guard / llm-guard / PromptGuard** — per-prompt classifiers
  (PII, jailbreak, toxicity) on input/output strings. Stateless
  across calls; no cross-tool flow, no labels, no provenance.

- **Bandit / PyT / Semgrep (taint mode) / CodeQL / Joern / FlowDroid**
  — general-purpose source-code SAST taint analysers. Do not model
  an LLM agent as a graph of tool calls plus non-deterministic LLM
  nodes, and cannot track flow that goes "through the LLM."

- **toolwarden** (sibling repo) — per-call policy enforcement and
  signed decision audit. Does not analyse cross-call dataflow and
  does not tag returned data with provenance labels.

- **OWASP LLM Top 10 (2025)** — explicitly recommends "cross-tool
  taint tracking and information-flow control for agent toolchains"
  in its prevention guidance for LLM-2 (Sensitive Information
  Disclosure) and LLM-6 (Excessive Agency), and notes that no
  shipping OSS implementation exists.

There is no production-grade open-source library that (a) tags every
byte produced by an LLM agent with the tools/inputs that contributed
to it, (b) propagates those labels semantically across LLM rewrites
(paraphrase, summarise, translate), (c) lets you write declarative
cross-tool flow rules ("no PII may flow from CRM tool to email tool,
regardless of how many LLM rewrites it passes through"), and (d)
ships a per-output provenance graph that downstream auditors can
verify. **flowwarden is that library.**

---

## What "specific" looks like

### 1. Tool annotations (the inference layer)

Annotations are read by both the static analyser and the runtime
middleware. They produce labels on tool returns and assert label
expectations on tool arguments.

```python
from flowwarden import tool, Label

PII      = Label("pii",      level="confidential")
SECRET   = Label("secret",   level="restricted")
EXTERNAL = Label("external", role="sink")

@tool(returns=PII, accepts={"customer_id": "internal"})
def lookup_customer(customer_id: str) -> dict: ...

@tool(returns=SECRET)
def read_api_key(name: str) -> str: ...

@tool(accepts={"to": EXTERNAL, "body": EXTERNAL})
def send_email(to: str, body: str) -> None: ...
```

`returns=` may be a single `Label`, a tuple, or a callable
`(args, result) -> set[Label]` for label-on-content (e.g. only label
fields whose key matches `email|phone|ssn`).

### 2. Static analysis pass

```
flowwarden static ./agent_app/ --policy policy.fw --sarif report.sarif
```

Walks the codebase with the Python AST, discovers all
`@tool`-decorated callables, builds the *tool-call graph* that any
plausible agent run could produce, and reports every flow violation
the policy DSL forbids. Output is a JSON report and a SARIF file for
CI integration. Static-only flows (source and sink decided at
definition time) are caught without any runtime trace.

### 3. Runtime instrumentation

For non-deterministic flows that static analysis cannot fully resolve
(LLM-chosen sequences, content-dependent labels, cross-process calls),
install a runtime middleware:

```python
from flowwarden.runtime import install

install(agent, policy="./policy.fw")
```

`install()` wraps every LLM call and every tool call. Tool returns
are tagged with the labels declared by their `@tool(returns=...)`
annotation. Labels are threaded through the LLM via the **label
sidechannel** below. At every sink, flowwarden either raises
`FlowViolation` or returns a redacted output, depending on policy.

### 4. The label sidechannel — the key technical idea

When a tool returns labelled data and that data is passed to the LLM:

1. **Marker substitution.** Labelled spans in the prompt are replaced
   with `<fw:span id="42" labels="pii,customer_data">...</fw:span>`.
   Marker IDs and label sets are stored in a per-call sidechannel
   table.
2. **LLM operates on placeholders.** Modern LLMs reliably preserve
   XML-like markers across paraphrase, summarise, translate, and
   format-conversion operations.
3. **Marker reconstruction.** flowwarden parses the markers in the
   response. Tokens *within* a `<fw:span>` inherit its labels
   directly. Tokens *adjacent to or derived from* a span (per the
   LLM's own description, e.g. "I summarised the customer record")
   are flagged for semantic-propagation review.
4. **Embedding fallback.** Where marker preservation is unreliable,
   flowwarden falls back to **embedding-distance label propagation**:
   it embeds each tool output and each output sentence; sentences
   with cosine similarity > θ to a labelled tool output inherit that
   label. Default θ is task-tuned and configurable in policy.
5. **Provenance graph emission.** Both modes produce a per-run DAG
   whose nodes are tool/LLM calls and whose edges are labelled
   byte-flows:

```json
{
  "run_id": "01JXR8K9...",
  "nodes": [
    {"id": "t1", "kind": "tool_call", "name": "lookup_customer",
     "labels_out": ["pii"], "byte_range": [0, 248]},
    {"id": "l1", "kind": "llm_call",  "model": "gpt-4o-2026-03",
     "markers_in": ["fw:42"], "markers_out": ["fw:42"]},
    {"id": "t2", "kind": "tool_call", "name": "send_email",
     "labels_in": ["pii"], "policy_decision": "forbid"}
  ],
  "edges": [
    {"from": "t1", "to": "l1", "labels": ["pii"], "channel": "marker:fw:42"},
    {"from": "l1", "to": "t2", "labels": ["pii"], "channel": "marker:fw:42"}
  ]
}
```

### 5. The policy DSL (`policy.fw`)

Datalog-flavoured. Predicates over labels, tools, sinks, calls, and
ordering. Compiled to a typed AST and evaluated against
provenance-graph facts.

```
# forbid pii leaving the org
forbid label(pii) flow_to sink(external).

# forbid secrets ever entering an LLM context window
forbid label(secret) flow_to llm_call(*).

# require explicit authority escalation for write tools after read tools
require authority_check before tool(write_*) when tool(read_*) preceded.

# any output crossing the agent → user boundary must be ≥ 95% covered
require provenance_coverage(0.95) at sink(user_response).

# cross-tenant isolation
forbid label(tenant=A) flow_to tool(*) where tool.tenant != "A".

# PII may pass through the summariser only if the summary is also pii-labelled
allow label(pii) flow_to tool(summariser) if propagate(label=pii) to_output.

# external untrusted inputs may not feed shell or sql tools
forbid label(external_input) flow_to tool(shell_*).
forbid label(external_input) flow_to tool(sql_execute).

# embedding-fallback θ for the customer-support task
config embedding_theta = 0.78 for task("customer-support").

# attestations on regulator-reachable responses must be verifier-signed
require attestation(signed=true) at sink(audit_export).
```

### 6. Proof-carrying outputs

Every agent response can be wrapped with a signed
`ProvenanceAttestation` (CycloneDX-AI compatible) so downstream
consumers can verify against the policy without access to the agent
code or LLM call records:

```json
{
  "schema": "cyclonedx-ai/1.0",
  "run_id": "01JXR8K9...",
  "response_hash": "sha256:9c4b...",
  "provenance_graph_hash": "sha256:1e72...",
  "label_inheritance": [
    {"output_bytes": [0, 96], "labels": ["pii"], "via": ["t1", "l1"]}
  ],
  "policy_version": "policy.fw@sha256:abcd...",
  "policy_decisions": [
    {"rule": "forbid pii flow_to sink(external)", "fired": false}
  ],
  "signer": "did:key:z6Mk...",
  "sig":    "ed25519:..."
}
```

### 7. CLI

```
flowwarden static ./agent_app/ --policy policy.fw --sarif report.sarif
flowwarden trace  ./logs/run-2026-04-12.jsonl --explain "step:174:output"
flowwarden policy lint policy.fw
flowwarden attest ./logs/run-2026-04-12.jsonl --output attestation.json
flowwarden verify attestation.json --policy policy.fw
flowwarden bench  --tools 50 --depth 8       # sidechannel preservation per LLM
```

### 8. The "explain" view

For any output byte range, `flowwarden trace ... --explain
"step:174:bytes:120-180"` prints the provenance subgraph as an ASCII
tree with rule references back into `policy.fw` (file:line):

```
step:174 bytes 120-180  "...ending in 4291, expires 08/27..."
  └─ labels: [pii, payment_card]
  └─ from llm_call l3 (gpt-4o-2026-03, marker:fw:88 preserved)
       └─ from tool_call t7 lookup_payment_method
            └─ labels declared at agent_app/tools/payments.py:22
  └─ rule fired:  forbid label(pii) flow_to sink(external)  [policy.fw:14]
  └─ decision:    FORBID
```

---

## Architecture

```
                ┌─────────────────────────────────────────────┐
   source code →│  Static Analyser                            │→ SARIF / JSON
                │  (Python AST + @tool inspection             │
                │   → tool-call graph → dataflow solver)      │
                └─────────────────────────────────────────────┘

                ┌─────────────────────────────────────────────┐
     agent run →│  Runtime Middleware                         │
                │   LLM shim (OpenAI/Anthropic/Bedrock/vLLM)  │
                │   Tool shim (LangChain/CrewAI/AutoGen/MCP)  │
                │   Label tagger + sidechannel injector       │
                │     (markers + embedding-distance fallback) │
                └────────────────────┬────────────────────────┘
                                     ▼
                ┌─────────────────────────────────────────────┐
                │  Provenance Store                           │
                │  per-run DAG, content-addressed,            │
                │  byte-flow edges + label sets               │
                └────────────────────┬────────────────────────┘
                                     ▼
                ┌─────────────────────────────────────────────┐
                │  Policy Engine                              │
                │  Datalog evaluator over provenance facts    │
                │  decision: allow / forbid / redact          │
                └────────────────────┬────────────────────────┘
                                     ▼
                ┌─────────────────────────────────────────────┐
                │  Attestation Signer                         │
                │  CycloneDX-AI BOM + Ed25519 (optional KMS)  │
                └────────────────────┬────────────────────────┘
                                     ▼
                       CLI / SARIF / GitHub Action / API
```

Hot path: tool return → tagger → sidechannel injection → LLM call →
marker parse → policy eval → next tool call. Target overhead < 8 ms
p99 on top of LLM latency.

---

## Repository layout (planned)

```
flowwarden/
├── flowwarden/
│   ├── labels/            # Label, Lattice, semantic-distance propagation
│   ├── static/            # AST walker, tool-graph builder, dataflow solver
│   ├── runtime/
│   │   ├── llm_shim.py    # OpenAI / Anthropic / Bedrock / vLLM
│   │   ├── tool_shim.py   # LangChain / CrewAI / AutoGen / MCP
│   │   ├── sidechannel.py # marker-preservation logic + embedding fallback
│   │   └── tagger.py
│   ├── policy/
│   │   ├── parser.py      # .fw DSL parser (Lark grammar)
│   │   ├── evaluator.py   # Datalog evaluator (souffle-style or pure Python)
│   │   └── lint.py
│   ├── provenance/
│   │   ├── graph.py       # DAG model
│   │   ├── store.py       # content-addressed store
│   │   └── attestation.py # CycloneDX-AI BOM emitter + signature
│   ├── explain/           # output-byte → provenance subgraph
│   ├── cli/
│   └── ci/                # SARIF emitter, GitHub Action wrapper
├── grammar/policy.lark
├── benchmarks/
│   ├── sidechannel-preservation/   # how reliably each LLM preserves <fw:span>
│   └── semantic-propagation/       # cosine-θ tuning per task
├── examples/
│   ├── 01-pii-from-crm-to-email.md
│   ├── 02-secret-into-llm-context.md
│   ├── 03-cross-tenant-isolation.md
│   ├── 04-summariser-label-propagation.md
│   └── 05-regulator-attestation-pack.md
├── ts/                    # TypeScript SDK
├── tests/
└── docs/
```

---

## Performance / accuracy targets

| Metric | Budget |
| --- | --- |
| Static pass on a 200-tool agent codebase | < 5 s wall-clock |
| Runtime per-call overhead on top of the LLM call | < 8 ms p99 |
| Sidechannel marker-preservation rate (GPT-4-class, Claude-3-class, Llama-70B-class) | ≥ 99.5% over 1k operations per LLM |
| Embedding-fallback label-recall at θ=0.78 on the included benchmark | ≥ 92% |
| Attestation size as fraction of agent-response bytes | < 4% |
| Policy evaluator throughput on a 100-node provenance graph | < 1 ms p99 |
| `flowwarden verify` on a single attestation (no graph fetch) | < 50 ms |

Benchmarks live under `benchmarks/` and are re-run on every release;
regressions block the release.

---

## Milestones

| Milestone | What works end-to-end |
| --- | --- |
| **m0 — scaffolding** | repo layout, CI, label model, `Lattice`, Lark grammar for the policy DSL, parser stub |
| **m1 — static analyser** | AST walker for OpenAI-tool / LangChain-tool decorators, tool-call graph builder, JSON + SARIF output |
| **m2 — runtime middleware** | LLM shim (OpenAI, Anthropic) + tool shim (LangChain, MCP) + marker-based sidechannel + tagger |
| **m3 — provenance** | content-addressed provenance graph store + `flowwarden trace ... --explain` CLI |
| **m4 — policy engine** | Datalog evaluator + 20-rule starter ruleset + `flowwarden policy lint` |
| **m5 — semantic propagation** | embedding-fallback label propagation + `benchmarks/sidechannel-preservation/` + `benchmarks/semantic-propagation/` |
| **m6 — attestation** | CycloneDX-AI emitter + `flowwarden attest` + `flowwarden verify` + Ed25519 signature chain |
| **m7 — CI integrations** | SARIF emitter polished, GitHub Action wrapper, GitLab CI template |
| **m8 — hosted team tier** | cross-run policy regression dashboard + multi-tenant attestation registry |

v1.0 = m0 through m6.

---

## Synergy with the wider stack

toolwarden and flowwarden are deliberately complementary:
**toolwarden** enforces *per-call* policy ("can this call happen,
given principal/action/resource?"); **flowwarden** enforces
*cross-call* dataflow policy ("regardless of what calls happen, can
this byte ever reach this sink?"). Their decision receipts and
provenance attestations are designed to be cross-referenced by run-id.

[stepback](../stepback/)'s recorded traces are a primary input to
flowwarden's runtime trace mode (`flowwarden trace ./logs/...jsonl`):
stepback gives flowwarden a deterministic replay; flowwarden adds
labels and policy decisions to that replay.
[ragdoctor](../ragdoctor/) consumes flowwarden's provenance graphs as
a regression signal — e.g. "trace coverage of labelled spans dropped
by 12% this week, investigate which retriever change caused the LLM
to stop preserving `<fw:span>` markers."

---

## Use cases

Each example below ships under `examples/` with a runnable agent, a
`policy.fw`, the captured provenance graph, and the resulting
attestation.

### 1. PII leaked from CRM to outbound email

`forbid label(pii) flow_to tool(send_email).`

```
FlowViolation: rule [policy.fw:1] forbid label(pii) flow_to tool(send_email)
  source:   tool_call lookup_customer (labels: pii)
  via:      llm_call gpt-4o-2026-03 (marker fw:42 preserved)
  sink:     tool_call send_email (arg: body)
  decision: FORBID
```

### 2. Customer-tenant isolation in a multi-tenant agent

`forbid label(tenant=A) flow_to tool(*) where tool.tenant != "A".`

A query labelled `tenant=acme` reached a `vector_search` whose
`tool.tenant == "globex"`. flowwarden blocks the call and emits the
cross-tenant edge in the provenance graph.

### 3. Authority escalation: read tool feeds into write tool

`require authority_check before tool(write_*) when tool(read_*) preceded.`

`read_user_profile` (scope `read:profile`) followed by
`write_billing_address` (scope `write:billing`) within the same agent
turn with no human-approval check — flowwarden raises before write.

### 4. LLM rewrite preserves PII labels through a summariser

`allow label(pii) flow_to tool(summariser) if propagate(label=pii) to_output.`

Markers `fw:42`, `fw:43` survive the rewrite intact; the resulting
summary inherits the `pii` label; downstream `send_email` is correctly
blocked by rule 1.

### 5. Regulator demands per-output provenance for every Q1 2026 response

```
flowwarden attest ./logs/2026-Q1/*.jsonl --output attestations/
flowwarden verify attestations/*.json --policy policy.fw@v1.4.2
```

Verification runs without access to the agent code, the LLM call
records, or the tool implementations.

---

## License

TBD — library + CLI Apache-2.0; hosted team-tier (cross-run policy
regression dashboard, multi-tenant attestation registry) and
regulator-tier (long-term attestation custody, transparency-log
anchoring) are commercial.

---

## Status of this README

This README is a *specification*, not a record of implementation.
Every section above describes the intended v0.1–v1.0 surface. Actual
build status will land in `MILESTONES.md` once code starts shipping.
