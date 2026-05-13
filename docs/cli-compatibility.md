# CLI compatibility table — `flowwarden` (today) ↔ `fwd` (roadmap)

This document is the **single source of truth** for which CLI commands ship today
versus which are part of the FW-IFC reference-stack roadmap. It exists because
earlier README drafts documented `flowwarden` subcommands that did not exist as
written (see the audit findings in [`100_STEPS.md`](../100_STEPS.md)). Keeping
the table here — and asserting it against the live argparse tree from a test
(`tests/test_cli_compatibility_table.py`) — prevents that class of drift.

## Status legend

| Status | Meaning |
|---|---|
| **Shipping** | Implemented on the `flowwarden` CLI today. The exact invocation in the *Current* column works against the version installed from this checkout. |
| **Roadmap** | Planned for the cross-language `fwd` daemon/CLI in `flowwarden-proxy/`. **Not implemented yet.** Do not document these as if they ship. |
| **Removed** | Documented in earlier drafts, never shipped. Listed only so that stale links and copy-paste recipes can be located and corrected. |

The `fwd` binary built today (`flowwarden-proxy/`) is still the **skeleton**
described in step #15 of `100_STEPS.md`: it accepts `--listen`, `--config`,
`--help`, `--version`, and serves `/healthz` and a no-op pass-through HTTP
handler. None of the `fwd <subcommand>` rows below are wired up yet.

## 1. Static analysis

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden static <path> [--policy P] [--sarif OUT] [--no-fail] [--check] [--severity LEVEL]` | `fwd static <path>` | Same flags. `--check` is the CI-gate mode: exit non-zero iff a forbidden flow (FW0010) is found, regardless of `--severity`; `--no-fail` overrides. Rust port lives in `flowwarden-core/fw_policy` (planned). |

## 2. Policy

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden policy lint <path>` | `fwd policy lint <path>` | |
| Shipping → Roadmap | `flowwarden policy presets` | `fwd policy presets` | Lists bundled regulatory presets. |
| Shipping → Roadmap | `flowwarden policy show <preset>` | `fwd policy show <preset>` | |
| Shipping → Roadmap | `flowwarden policy compile <path> [--target json\|rego\|cedar\|wasm]` | `fwd policy compile <path> --target …` | The `json` target is stable today; `rego`, `cedar`, `wasm` lowerings are roadmap (steps #40, #136). |
| **Removed** | ~`flowwarden policy test`~ | — | Was in pre-audit drafts; never implemented. Use `flowwarden policy lint` plus `pytest`-driven flow fixtures instead. |

## 3. Run-log inspection

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden trace <runlog>` | `fwd trace <runlog>` | Pretty-print a JSONL run-log. |
| Shipping → Roadmap | `flowwarden graph <runlog>` | `fwd graph <runlog>` | DOT or Mermaid provenance graph. |
| Shipping → Roadmap | `flowwarden redactions <runlog>` | `fwd redactions <runlog>` | List label-driven redactions. |

## 4. Attestation & verification

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden attest <runlog>` | `fwd attest <runlog>` | Emit signed CycloneDX-AI attestation. |
| Shipping → Roadmap | `flowwarden verify <bundle>` | `fwd verify --bundle <bundle> [--log <url>]` | The `--log` flag (transparency-log inclusion check) is roadmap. |
| Shipping → Roadmap | `flowwarden keygen <out>` | `fwd key gen <out>` | Ed25519 signer keyfile. Subcommand will move under `fwd key`. |
| Shipping → Roadmap | `flowwarden countersign <bundle>` | `fwd key countersign <bundle>` | Append an Ed25519 counter-signature. |
| **Removed** | ~`flowwarden attest verify <bundle>`~ | — | Never existed as a single subcommand; today it is two top-level commands (`attest` and `verify`). |

## 5. Benchmarks

The current CLI uses dash-separated flat names (`bench-semantic`,
`bench-llm-replay`). The roadmap is a single `fwd bench` namespace with
hyphenated suite names that match the corpus directory under `benchmarks/`. The
flat names will be kept as deprecated aliases for one minor version after
`fwd bench` ships.

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden bench` | `fwd bench marker-preservation` | Sidechannel-preservation micro-benchmark. The legacy invocation `flowwarden bench marker-preservation` already works as a forward-compat alias (see `cmd_bench_corpus`). |
| Shipping → Roadmap | `flowwarden bench-semantic <corpus>` | `fwd bench semantic-propagation <corpus>` | Embedding-fallback recall/precision. Forward-compat alias `flowwarden bench semantic-propagation` already works. |
| Shipping → Roadmap | `flowwarden bench-llm-replay <corpus>` | `fwd bench llm-replay <corpus>` | Marker survival on recorded traces. |
| Shipping → Roadmap | `flowwarden bench-overhead` | `fwd bench overhead` | Runtime middleware per-call overhead. |
| Shipping → Roadmap | `flowwarden bench-attestation` | `fwd bench attestation` | Attestation/response byte ratio. |
| Shipping → Roadmap | `flowwarden calibrate-semantic <corpus>` | `fwd calibrate semantic <corpus>` | Threshold-sweep calibration. |
| Shipping → Roadmap | `flowwarden regression <baseline> <run>` | `fwd regression <baseline> <run>` | Cross-run regression dashboard. |
| **Removed** | ~`flowwarden bench semantic-propagation`~ (as the *only* form) | — | Misdocumented in earlier drafts. Real names today are `bench-semantic` (preferred) and the forward-compat `bench semantic-propagation` alias above. |
| **Removed** | ~`flowwarden bench marker-preservation`~ (as the *only* form) | — | Same: real name today is `bench` (or the alias `bench marker-preservation`). |

## 6. Transparency log

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden log anchor <bundle>` | `fwd log anchor <bundle>` | |
| Shipping → Roadmap | `flowwarden log verify-receipt <receipt>` | `fwd log verify-receipt <receipt>` | |
| Shipping → Roadmap | `flowwarden log root` | `fwd log root` | |
| Shipping → Roadmap | `flowwarden log consistency <old> <new>` | `fwd log consistency <old> <new>` | |

## 7. CI integration

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden ci scan <path>` | `fwd ci scan <path>` | SARIF scan. |
| Shipping → Roadmap | `flowwarden ci baseline <path>` | `fwd ci baseline <path>` | |
| Shipping → Roadmap | `flowwarden ci diff <baseline> <current>` | `fwd ci diff …` | |
| Shipping → Roadmap | `flowwarden ci pr-comment …` | `fwd ci pr-comment …` | |
| Shipping → Roadmap | `flowwarden ci gitlab-codequality …` | `fwd ci gitlab-codequality …` | |
| Shipping → Roadmap | `flowwarden ci print-template <name>` | `fwd ci print-template <name>` | Prints GitHub-Action / GitLab-CI workflow templates. |
| **Removed** | ~`flowwarden ci github-action`~ | — | Was in pre-audit drafts; the real entry point is `flowwarden ci print-template`. |
| **Removed** | ~`flowwarden ci sarif`~ | — | Was in pre-audit drafts; the real entry point is `flowwarden ci scan` (which writes SARIF). |

## 7a. FW-IFC conformance

These commands ship today on the Python CLI and will move under
`fwd spec` (or `fwd conformance`) when the cross-language daemon
lands. All of them accept a `--spec-version VER` flag (canonical
`fw-ifc-v0.1-draft` or any of the aliases in
`flowwarden.spec.SPEC_VERSION_ALIASES`) and a `--json` flag for
machine-readable output.

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden conformance versions [--spec-version VER]` | `fwd spec versions` | List supported FW-IFC spec versions and aliases. |
| Shipping → Roadmap | `flowwarden conformance negotiate <peer …> [--peer-versions-file F] [--spec-version VER]` | `fwd spec negotiate --peer …` | Spec-version negotiation against a peer's offered set. Wraps `flowwarden.spec.negotiate`. Exit code `3` if no mutually supported version. |
| Shipping → Roadmap | `flowwarden conformance vectors [--list] [--spec-version VER]` | `fwd spec conformance --suite fw-ifc-v0.1` | List or verify the golden vectors under `specs/fw-ifc/<ver>/vectors/`. |
| Shipping → Roadmap | `flowwarden conformance digests [--spec-version VER]` | `fwd spec digests` | Print canonical SHA-256 digests for every spec descriptor — the values cross-language bindings include in their conformance reports. |

## 7b. Audit packs

| Status | Current (`flowwarden …`) | Roadmap (`fwd …`) | Notes |
|---|---|---|---|
| Shipping → Roadmap | `flowwarden audit-pack <log_dir> [--output OUT] [--key KEY] [--allow-missing-attestations] [--verify]` | `fwd audit-pack <log_dir>` | Bundle a directory of run artefacts (run logs, attestations, policies, calibration files) into a signed `.tar.gz` audit pack. `--key` enables Ed25519 manifest signing. `--verify` round-trips the signature immediately after creation. |
| Shipping → Roadmap | `flowwarden audit-pack-verify <pack_path>` | `fwd audit-pack-verify <pack_path>` | Verify the Ed25519 signature chain embedded in an audit pack manifest. Exits 0 on success, 1 if the signature is absent or invalid. |
| Shipping → Roadmap | `flowwarden audit-pack-open <pack_path>` | `fwd audit-pack-open <pack_path>` | Unpack and pretty-print the manifest JSON from an audit pack tarball. |
| Shipping → Roadmap | `flowwarden audit-pack-diff <pack_a> <pack_b> [--json]` | `fwd audit-pack-diff <pack_a> <pack_b>` | Print added, removed, and re-attested runs between two audit pack files. Exits 0 if packs are identical, 1 if they differ. `--json` emits structured JSON. |

## 8. Roadmap-only `fwd` commands (no `flowwarden` equivalent today)

These are part of the FW-IFC reference-stack roadmap and intentionally have no
counterpart on the current Python CLI. They are listed here so contributors can
recognise that documenting them as shipping would be a regression.

| Status | Roadmap (`fwd …`) | Tracking step | Notes |
|---|---|---|---|
| Roadmap | `fwd proxy --listen :8080 --provider openai --policy ./policy.fw` | #15, #98–#118 | Enforcing HTTP proxy. Skeleton (no-op pass-through) is the only thing that runs today. |
| Shipping → Roadmap | `flowwarden doctor [--json]` | #30 | Environment / extras / backend / adapter / benchmark / spec-vector report. Will move under `fwd doctor` when the cross-language daemon lands. |
| Roadmap | `fwd compat replay <artifact>` | #32 | Replay artifacts produced by older versions. |
| Shipping → Roadmap | `flowwarden init [DIRECTORY] [--force] [--dry-run]` | `fwd init [DIRECTORY]` | Initialise a new project with a starter policy file. Copies ``starter.fw`` to ``policy.fw`` in the target directory; available presets listed in ``STARTER_POLICIES``. |
| **Removed** | ~`flowwarden run -- …`~ | — | Was in pre-audit drafts; the in-process API (`runtime.guard(...)`) is the supported entry point until `fwd proxy` lands. |

## 9. Migration policy

When a `fwd` command lands that has a `flowwarden` counterpart:

1. The `flowwarden` command keeps working **for one full minor release** after
   the `fwd` equivalent ships, with a deprecation warning printed on stderr.
2. The deprecation warning names the exact `fwd` invocation to use instead
   (the *Roadmap* column above is the contract).
3. The stable Python in-process API (`flowwarden.policy.compile`,
   `flowwarden.runtime.guard`, `flowwarden.sign_attestation`,
   `flowwarden.verify_attestation`, …) is **not** affected by CLI renames; see
   [`STABILITY.md`](../STABILITY.md) for the SemVer contract on the importable
   surface.
4. `tests/test_cli_compatibility_table.py` parses this file and asserts that
   every *Shipping* row resolves to a real argparse subparser. If you rename a
   command, update both the parser and this table in the same PR.

<!-- BEGIN ADAPTER CONFORMANCE -->
## § Adapter conformance matrix

This section is **auto-generated** from `flowwarden/adapters/_conformance.py` by `scripts/regen_adapter_conformance.py`. Edit the source module and re-run the script; never edit this block by hand.

flowwarden ships **10 adapters** (6 tool-invocation + 4 LLM-call shims), each verified against the six runtime capabilities below.

| Adapter | Type | Tool-return tagging | Marker injection | Marker parse | Policy enforcement at sinks | Streaming | Structured errors |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| OpenAI tool | tool | ✓ | — | — | ✓ | — | ✓ |
| LangChain tool | tool | ✓ | — | — | ✓ | — | ✓ |
| MCP server | tool | ✓ | — | — | ✓ | — | ✓ |
| MCP tool (single) | tool | ✓ | — | — | ✓ | — | ✓ |
| CrewAI tool | tool | ✓ | — | — | ✓ | — | ✓ |
| AutoGen tool | tool | ✓ | — | — | ✓ | — | ✓ |
| OpenAI chat completions | llm | — | ✓ | ✓ | ✓ | ✗ | ✓ |
| Anthropic Messages | llm | — | ✓ | ✓ | ✓ | ✗ | ✓ |
| AWS Bedrock | llm | — | ✓ | ✓ | ✓ | ✗ | ✓ |
| vLLM (OpenAI-compatible) | llm | — | ✓ | ✓ | ✓ | ✗ | ✓ |

**Notes:**

- **OpenAI tool**: Supports dispatch_tool_call() for direct wire-format dispatch.
- **LangChain tool**: Duck-typed; works with BaseTool, StructuredTool, and plain callables.
- **MCP server**: Async call_tool() is driven synchronously via asyncio.run.
- **MCP tool (single)**: Single-tool variant of wrap_mcp_server; same conformance.
- **CrewAI tool**: Supports BaseTool subclasses and @tool-decorated functions.
- **AutoGen tool**: Supports AutoGen 0.2 (pyautogen) and 0.4+ (autogen-core) shapes.
- **OpenAI chat completions**: Wraps client.chat.completions.create(). Streaming (stream=True) is not yet intercepted; roadmap.
- **Anthropic Messages**: Wraps client.messages.create(). thinking blocks are extracted alongside text blocks.
- **AWS Bedrock**: Wraps client.invoke_model(). Supports Claude-on-Bedrock, Titan, and generic prompt/completion shapes.
- **vLLM (OpenAI-compatible)**: Alias of wrap_openai_llm with ecosystem='vllm' for provenance tagging.

### Capability key

| Symbol | Meaning |
|:---:|:---|
| ✓ | Supported and tested |
| ✗ | Not yet implemented (roadmap) |
| — | Not applicable to this adapter type |

**Tool-return tagging**: The adapter attaches the declared `returns=` label set to the tool's return value in the provenance graph when an `AgentRun` is active. Applies to tool adapters only.

**Marker injection**: The shim injects `<fw:span id="…" labels="…">…</fw:span>` markers into outbound prompts before they reach the model. Applies to LLM shims only.

**Marker parse**: The shim parses `<fw:span>` markers from model responses and propagates the recovered labels through the provenance graph. Applies to LLM shims only.

**Policy enforcement at sinks**: Raises `FlowViolation` before the underlying call completes whenever a `forbid` rule in the active policy fires.

**Streaming**: Supports incremental streaming responses (SSE / async-generator). `✗` means the shim collects the complete response before returning; streaming interception is on the roadmap.

**Structured errors**: Policy-denial errors are structured `FlowViolation` instances carrying `rule`, `source`, `sink`, and `labels` fields — not plain `RuntimeError`. Note: adapter *setup* errors (bad schema etc.) are still `TypeError` / `ValueError`.


To regenerate after editing `_conformance.py`:

```bash
python scripts/regen_adapter_conformance.py
```

CI enforces freshness via:

```bash
python scripts/regen_adapter_conformance.py --check
```
<!-- END ADAPTER CONFORMANCE -->
