# Certified Adapter Program

flowwarden's **certified-adapter program** gives adapter implementors a
deterministic, vendor-runnable conformance suite and a clear certification
checklist. Any Python library that wraps an LLM or tool invocation can
become a certified adapter by satisfying the criteria below.

---

## Certification criteria

A certified adapter must pass all **applicable** scenarios from the
harness. "Applicable" depends on the adapter type:

| Scenario | Tool adapters | LLM adapters |
|---|:---:|:---:|
| `tool_return_tagging` | ✓ required | — N/A |
| `marker_injection` | — N/A | ✓ required |
| `marker_parse` | — N/A | ✓ required |
| `policy_enforcement` | ✓ required | ✓ required |
| `structured_errors` | ✓ required | ✓ required |

**Truthful capability declaration**: an adapter must also add a
[`ConformanceRow`](../flowwarden/adapters/_conformance.py) to
`flowwarden/adapters/_conformance.py` that accurately records each
capability as `"yes"`, `"no"`, or `"n/a"` (not `"yes"` for anything it
hasn't passed in the conformance suite). A `streaming="no"` claim is
**acceptable** — it means streaming is not yet intercepted, not that the
adapter is broken.

---

## Scenario definitions

### `tool_return_tagging` (tool adapters)

The adapter must register the tool's `ToolSpec` with the flowwarden
runtime and route calls through `AgentRun.invoke_tool`. The harness
verifies that `run.last_tool_labels` records the declared `returns=`
labels after the tool is invoked.

### `marker_injection` (LLM adapters)

When labelled data is present in the prompt, the adapter must call
`AgentRun.llm_call` via `_route_through_run`, which injects
`<fw:span id="…" labels="…">…</fw:span>` markers into the outbound
request before the underlying SDK call. The harness verifies that the
raw call (captured by a stub responder) contains `<fw:span` markers when
PII-labelled text is in the prompt.

If the runtime chooses the embedding-only fallback (no markers injected),
the scenario is still PASS — marker injection is best-effort when the
runtime determines embedding recovery is sufficient.

### `marker_parse` (LLM adapters)

The adapter must strip `<fw:span>` markers from the model's response
before returning it to the caller. The harness uses an echo responder
(returns the prompt as-is) and verifies that the final user-visible text
contains no `<fw:span` markup.

### `policy_enforcement` (all)

A forbidden flow must raise `flowwarden.FlowViolation` **before** the
underlying sink (tool callable or raw LLM call) executes. The harness:

- For tool adapters: pipes PII from a source tool through `llm_call`,
  then calls the email-sink tool; asserts `FlowViolation` is raised.
- For LLM adapters: uses a `secret`-labelled tool result as input to an
  LLM call forbidden by policy; asserts `FlowViolation` is raised.

### `structured_errors` (all)

The raised `FlowViolation` must carry four structured attributes:

| Attribute | Type | Description |
|---|---|---|
| `rule` | `flowwarden.policy.Rule` | The policy rule that fired. |
| `source` | `str` | Name of the labelled source tool. |
| `sink` | `str` | Name of the forbidden sink (tool name or `"llm_call"`). |
| `labels` | `flowwarden.LabelSet` | Label set that triggered the rule. |

---

## Certified adapters (v0.1)

The following adapters are certified as of the v0.1 release. They are
tested automatically in CI via
`tests/conformance/test_certified_adapters.py`.

| Ecosystem | Adapter IDs covered | Target class | Type |
|---|---|---|---|
| OpenAI (tool) | `openai_tool` | `OpenAIToolAdapterTarget` | tool |
| OpenAI (LLM) | `openai_llm` | `OpenAILLMAdapterTarget` | llm |
| Anthropic | `anthropic_llm` | `AnthropicLLMAdapterTarget` | llm |
| LangChain | `langchain` | `LangChainToolAdapterTarget` | tool |
| MCP | `mcp_server`, `mcp_tool` | `MCPAdapterTarget` | tool |

---

## Running the conformance suite

### Against the built-in certified adapters (CI)

```bash
pytest tests/conformance/test_certified_adapters.py -v
```

### Against a new adapter you are building

1. **Implement `AdapterConformanceTarget`** in your own package or test
   file:

   ```python
   from tests.conformance.adapter_harness import (
       AdapterConformanceTarget,
       run_adapter_conformance,
   )

   class MyToolAdapterTarget(AdapterConformanceTarget):
       name = "my-adapter-v1"
       language = "python"
       adapter_type = "tool"

       def make_pii_source_tool(self):
           import flowwarden
           return my_lib.wrap(
               my_pii_fn, returns=flowwarden.Label("pii", level="confidential")
           )

       def make_email_sink_tool(self):
           return my_lib.wrap(
               my_email_fn, accepts={"body": "external"}
           )

   report = run_adapter_conformance(MyToolAdapterTarget())
   assert report.is_clean, report.summary()
   ```

2. **Run the suite** and iterate until `report.is_clean`.

3. **Add a `ConformanceRow`** to
   `flowwarden/adapters/_conformance.py` accurately declaring all six
   capabilities.

4. **Open a PR** with your `AdapterConformanceTarget` subclass under
   `tests/conformance/certified_adapters.py` and your row in
   `_conformance.py`. CI will gate on the conformance suite passing.

### JSON plan / verify (non-Python adapters)

```bash
# Emit the adapter conformance test plan
python3 -m tests.conformance adapters plan > plan.json

# After your adapter writes report.json, verify it
python3 -m tests.conformance adapters verify --report report.json
```

---

## Checklist before submitting an adapter for certification

- [ ] `AdapterConformanceTarget` subclass runs clean (`report.is_clean`).
- [ ] All applicable scenarios pass — no FAIL, no ERROR.
- [ ] `ConformanceRow` added to `flowwarden/adapters/_conformance.py`.
- [ ] `ConformanceRow` status values are truthful (no over-claiming `"yes"`).
- [ ] `primary_wrap_fn` is importable and callable.
- [ ] Adapter does not import the wrapped SDK at module load (duck-typed).
- [ ] Outside of an `install()` context, the wrapped tool/client behaves
      identically to the unwrapped version.
- [ ] `test_adapter_conformance_matrix.py` still passes with the new row.
- [ ] Any new `wrap_*` symbol is listed in `flowwarden/adapters/__all__`.

---

## Capability flag reference

| Flag | Meaning |
|---|---|
| `"yes"` | Capability is fully implemented and passes the conformance scenario. |
| `"no"` | Capability is not yet implemented (e.g. streaming not intercepted). |
| `"n/a"` | Not applicable for this adapter type (e.g. tool adapters don't inject markers). |
