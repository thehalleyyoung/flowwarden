# flowwarden

flowwarden is a Python information-flow-control toolkit for LLM-agent
applications. It labels tool outputs, tracks how those labels move through
subsequent tool and LLM calls, evaluates declarative `.fw` policies over the
resulting flow, and can emit provenance graphs, run logs, SARIF reports, and
signed attestations for offline review.

## Motivation

LLM agents routinely move data across tools: CRM lookups feed prompts, prompts
feed model rewrites, rewrites feed email, shell, database, or ticketing tools.
Per-call authorization and prompt classification are useful, but they do not
answer the cross-call question: *which earlier data influenced this later sink?*

The hard part is that an LLM can paraphrase, summarize, translate, or reformat
sensitive text. flowwarden's runtime model treats labels as semantic taint: a
customer record labelled `pii` should still be treated as `pii` after it passes
through an LLM rewrite, even if the exact bytes change.

The implemented Python package focuses on four audit primitives: labelled tool
annotations, source-to-sink policy rules, provenance graphs that explain the
flow through tool and LLM nodes, and attestations whose signatures can be
checked without replaying the agent.

Compared with single-process taint libraries, fuzzers, prompt guards, and
source-code-only SAST tools, flowwarden is aimed at runtime and static dataflow
in agent toolchains. It is closest to an IFC layer for agent runs: labels attach
to data, policies say where those labels may flow, and run artifacts show what
happened.

## Technical ideas

### Label model and tool annotations

The label model lives in `flowwarden/labels.py`. A `Label` has a name, a
confidentiality level (`public`, `internal`, `confidential`, `restricted`, or
`secret`), an optional role, and arbitrary string attributes. `LabelSet` is an
immutable set with join/meet-style operations and pattern matching. `Lattice`
implements the level ordering used by `flows_to()`.

Tool declarations live in `flowwarden/tools.py`. The `@tool` decorator records a
`ToolSpec` in a registry and wraps the callable so an active `AgentRun` can
intercept the call. `returns=` may be a label, labels, strings, or a callable;
`accepts=` declares expected labels for sink arguments. `ToolResult` and
`DeclaredLabels` expose typed runtime/static metadata.

```python
from flowwarden import Label, tool

PII = Label("pii", level="confidential")

@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:
    return f"Customer {customer_id}: ssn 123-45-6789"

@tool(accepts={"body": "external"})
def send_email(to: str, body: str) -> None:
    ...
```

### Static analyser

`flowwarden/static/__init__.py` implements a Python AST analyser. It discovers
`@tool`-decorated functions, parses coarse label hints from `returns=` and
`accepts=`, and tracks intra-procedural flows through assignments, f-strings,
concatenation, `.format()`, and later tool calls. It emits JSON and SARIF via
`flowwarden static` / `flowwarden ci scan`.

The static analyser is intentionally Python-focused and intra-procedural in the
code read here. It is useful for patterns such as "tool A returns PII, the same
function passes that value to tool B," but it is not a whole-program,
multi-language taint engine.

### Runtime middleware and marker sidechannel

`flowwarden/runtime/__init__.py` provides `install(policy_source)`, which returns
an `AgentRun` context manager. While active, decorated tools route through
`AgentRun.invoke_tool()`, LLM calls can route through `AgentRun.llm_call()`, and
policy decisions are written to the run log and provenance graph.

`flowwarden/sidechannel.py` implements the marker sidechannel. Labelled prompt
segments can be wrapped as visible XML-like spans:

```xml
<fw:span id="1" labels="pii">Customer c-42: ssn 123-45-6789</fw:span>
```

`Sidechannel` stores `id -> labels`, `embed_markers()` injects markers,
`parse_markers()` reconstructs labels from model output, and `strip_markers()`
removes marker syntax from final text. The parser handles nested spans, unknown
attributes, optional HMAC marker MACs, and a zero-width "stealth" marker dialect.
The grammar is also documented in `grammar/marker.lark`, with validation helpers
in `flowwarden/marker_grammar.py`.

### Semantic fallback

When markers are lost, `flowwarden/sidechannel.py` includes
`approximate_label_recovery()` and related recovery helpers. A deterministic
embedding-style fallback is implemented in `flowwarden/embedding.py`: hashed
character n-gram embeddings, cosine similarity, sentence splitting,
`embedding_label_recovery()`, and pluggable backend protocols. Calibration code
lives in `flowwarden/calibration.py`, and benchmark/corpus directories exist
under `benchmarks/`.

The runtime code currently read calls the sidechannel's approximate recovery path
when no output markers survive. The embedding module is implemented and exposed,
but users should verify the exact runtime path they rely on before claiming a
model-specific preservation or recall rate.

### Policy DSL

Policies are `.fw` files. The grammar source is `grammar/policy.lark`; the main
parser/evaluator implementation is in `flowwarden/policy.py`, with formatting,
printing, linting, URI/content-address helpers, and bundled presets in adjacent
modules and `flowwarden/policies/`.

Implemented statement families include:

```fw
# Labelled data may not flow to a matching tool sink.
forbid label(pii) flow_to tool(send_email).

# Labelled data may be redacted instead of blocked.
redact label(phi) flow_to llm_call(*).

# Context predicates and boolean composition are supported.
forbid label(pii) flow_to tool(*) where tool.tenant != "acme".

# LLM and sink requirements are represented in the DSL.
require provenance_coverage(0.80) at sink(audit_export).
require attestation(signed=true) at sink(audit_export).

# Temporal rules over agent events/tool ordering are represented.
require authority_check before tool(write_*) when tool(read_*) preceded.

# Runtime/semantic-propagation configuration can live in policy.
config embedding_theta = 0.78.
```

The evaluator is pure Python in the main package. The Rust workspace contains a
smaller `fw_policy` skeleton/evaluator for core experiments, not a full
replacement for the Python DSL implementation.

### Provenance graph and store

The runtime records nodes and edges using `flowwarden/provenance/graph.py`:
`ProvenanceGraph`, `ProvenanceNode`, and `ProvenanceEdge`. Nodes represent tool
calls, LLM calls, inputs, or sinks; edges carry label sets and channels such as
`data` or `marker:...`. Graphs also carry `label_inheritance` byte ranges for
output coverage/explanation.

`flowwarden/provenance/store.py` implements canonical JSON serialization,
content IDs (`sha256:...`), schema validation, DAG invariant checks, filesystem
and in-memory backends, and a SQLite-backed store API. Visualization helpers
live in `flowwarden/visualize.py`; CLI graph rendering supports DOT, Mermaid,
Cytoscape JSON, and HTML for saved run logs.

### Attestations and signing

`flowwarden/provenance/attestation.py` defines `ProvenanceAttestation`. An
attestation records the run id, response hash, provenance graph hash,
label-inheritance entries, policy version, policy decisions, signer, schema, and
signature. It can be serialized directly or emitted as a CycloneDX 1.6-style AI
BOM with flowwarden properties.

Two signing paths are present:

- HMAC-SHA256 via `sign_attestation()` / `verify_attestation()` for
  dependency-light testing and symmetric deployments.
- Ed25519 signature chains via `flowwarden/provenance/signing.py`,
  `sign_attestation_ed25519()`, and `verify_attestation_ed25519()`.

Additional modules exist for transparency-log, release-pack, audit-pack,
post-quantum-signing experiments, and custody workflows. Treat those as separate
surfaces and verify the relevant module/tests before relying on them.

### Adapters

`flowwarden/adapters/` contains duck-typed wrappers rather than hard imports of
third-party SDKs:

- OpenAI tool schemas: `wrap_openai_tool()`, `wrap_openai_tools()`, and direct
  `dispatch_tool_call()` support (`flowwarden/adapters/openai.py`).
- LangChain-shaped tools: `wrap_langchain_tool()` and `wrap_langchain_tools()`
  (`flowwarden/adapters/langchain.py`).
- MCP-shaped clients/servers: `wrap_mcp_tool()` and `wrap_mcp_server()` over
  `list_tools()` / `call_tool()` (`flowwarden/adapters/mcp.py`).
- CrewAI and AutoGen tool shims (`flowwarden/adapters/crewai.py`,
  `flowwarden/adapters/autogen.py`).
- LLM shims for OpenAI chat completions, Anthropic Messages, Bedrock, and vLLM
  OpenAI-compatible clients (`flowwarden/adapters/llm.py`).

The wrappers route calls through an active `AgentRun`; outside an active run they
fall through to the original callable/client.

## How to use

### Install from this checkout

```bash
cd /path/to/flowwarden
python -m pip install -e .
```

`pyproject.toml` currently declares the package but no `[project.scripts]`
console entry point. The reliable local CLI invocation is therefore:

```bash
python -m flowwarden --help
```

If your environment supplies a `flowwarden` wrapper, the same subcommands are
available without `python -m`.

The Rust workspace can be checked or built separately:

```bash
cargo check --workspace
cargo build -p fwd
```

`flowwarden-proxy` builds a `fwd` binary, but its `src/main.rs` is a stub that
prints a placeholder message; it is not a working enforcement proxy yet.

### CLI examples

Create a starter policy:

```bash
python -m flowwarden init . --dry-run
python -m flowwarden init . --force
```

Run static analysis and write SARIF:

```bash
python -m flowwarden static examples --policy flowwarden/policies/starter.fw --sarif flowwarden.sarif --no-fail
```

Inspect and format policies:

```bash
python -m flowwarden policy lint flowwarden/policies/starter.fw
python -m flowwarden policy presets --framework all
python -m flowwarden policy show LLM01
python -m flowwarden policy format policy.fw --check
```

Work with run logs and graphs produced by the runtime:

```bash
python -m flowwarden trace show run.jsonl --summary
python -m flowwarden trace show run.jsonl --explain 'step:3:bytes:0-40'
python -m flowwarden graph run.jsonl --format dot --output graph.dot
python -m flowwarden redactions run.jsonl --json
```

Create and verify attestations:

```bash
export FLOWWARDEN_SIGNING_KEY='dev-secret'
python -m flowwarden attest run.jsonl --output attestation.json
python -m flowwarden verify attestation.json

python -m flowwarden keygen --output signer.json
python -m flowwarden attest run.jsonl --algo ed25519 --key signer.json --output attestation.ed25519.json
python -m flowwarden verify attestation.ed25519.json --algo ed25519
```

Run benchmark/diagnostic commands that are present in `flowwarden/cli.py`:

```bash
python -m flowwarden bench --tools 20 --depth 4 --seed 0
python -m flowwarden bench-semantic --cases
python -m flowwarden bench-overhead --iters 2000
python -m flowwarden doctor --output json
```

### Python API example

This is the same style used by `examples/01-pii-from-crm-to-email.py`:

```python
from flowwarden import FlowViolation, Label, install, tool
from flowwarden.tools import clear_registry

clear_registry()
PII = Label("pii", level="confidential")
POLICY = "forbid label(pii) flow_to tool(send_email).\n"

@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:
    return f"Customer {customer_id}: ssn 123-45-6789"

@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:
    return None

try:
    with install(POLICY) as run:
        record = lookup_customer("c-42")
        rewritten = run.llm_call(f"Draft an email body using: {record}")
        send_email(to="audit@example.com", body=rewritten)
except FlowViolation as exc:
    print(exc)
```

### Adapter examples

The repository includes runnable examples for the implemented adapters:

```bash
PYTHONPATH=. python examples/01-pii-from-crm-to-email.py
PYTHONPATH=. python examples/06-langchain-pii-guard.py
PYTHONPATH=. python examples/07-mcp-server-guard.py
PYTHONPATH=. python examples/08-crewai-pii-guard.py
PYTHONPATH=. python examples/09-autogen-pii-guard.py
```

Each example uses offline stubs/duck-typed objects rather than requiring the
upstream SDK at import time.

### Test suite

```bash
python -m pytest -q
python -m pytest --collect-only -q
make test
make check
```

The tree contains many focused tests under `tests/`, including labels, policy,
static analysis, runtime, sidechannel, adapters, provenance, attestations, CLI,
CI, and conformance-oriented fixtures. Some pytest helper plugins are exposed at
the repository root (`_flowwarden_no_network_plugin.py` and
`_flowwarden_quarantine_plugin.py`) as forwarding shims to `tests/`.

### GitHub Action

`action.yml` is a composite action. It installs Python, runs `pip install` on
the checked-out action source, then executes `flowwarden ci scan` and uploads
SARIF/artifacts. A local-repository usage looks like this:

```yaml
name: flowwarden
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./
        with:
          path: .
          policy: flowwarden/policies/starter.fw
          sarif-output: flowwarden.sarif
          min-level: warning
          fail-on-new: true
```

Note: the action currently invokes `flowwarden` as a console command, while the
read `pyproject.toml` does not declare a console script. If no wrapper is present
in the installed environment, the action needs a packaging fix or a wrapper that
delegates to `python -m flowwarden`.

## Status / scope

The implemented, public surface is primarily the Python package in `flowwarden/`:
labels, tool annotations, static analysis, runtime `AgentRun`, marker
sidechannel, policy parser/evaluator, provenance graph/store, attestations,
adapters, examples, tests, and CLI module.

The Rust workspace under `flowwarden-core/` is partial. `fw_labels`,
`fw_markers`, and `fw_policy` contain small native implementations and tests are
present, but they are not a full replacement for the Python runtime/policy
surface. `fw_attest` is a placeholder struct, `fw_ffi` re-exports core types,
`fw_pyo3` exposes bindings for the skeleton core, and `fw_wasm` exposes a small
policy-evaluation function.

`flowwarden-proxy/` is not a working multi-language enforcement proxy. Its `fwd`
binary is declared in Cargo and currently prints a stub message. The `_agentless`,
`_audit`, `_comet_sigma_loop`, `_critic`, `_moa`, `_r2e`, `_textgrad`, and
`internal/` trees are not documented here as end-user product surface; treat them
as internal/scaffolding unless a specific module says otherwise.

The DSL and adapters are useful today, but they are not a guarantee of complete
coverage for every framework feature. For example, streaming support and SDK
coverage vary by adapter, and model-specific marker-preservation/embedding-recall
numbers should be taken from the benchmark artifacts you run, not inferred from
this README.

## License

Apache-2.0. See `LICENSE`.
