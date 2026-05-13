# Tool Annotations: the `@tool` decorator

This document is the canonical reference for flowwarden's `@tool`
decorator and is the single source of truth for step **32** of
[`docs/100_STEPS.md`](100_STEPS.md). Every README example involving
`@tool` is reproduced here as an executable doctest, so the prose and
the tested behaviour cannot drift apart.

The reference implementation lives in
[`flowwarden/tools.py`](../flowwarden/tools.py); the public surface is
re-exported from `flowwarden`.

> **How the doctests run.** `tests/test_docs_tool_annotations_doctest.py`
> feeds this file to the standard-library `doctest` module. Every
> `>>>` block below must keep passing for the test suite to be green.
> See the test for the option flags used (`ELLIPSIS`,
> `NORMALIZE_WHITESPACE`).

---

## 1. What `@tool` does

A `@tool`-decorated callable becomes a node in flowwarden's static
and runtime call graphs. Two annotations carry the information
flowwarden needs to track dataflow across the agent:

| Annotation         | Meaning                                                                 |
| ------------------ | ----------------------------------------------------------------------- |
| `returns=…`        | The labels that should be attached to *every byte the tool produces*.   |
| `accepts={p: lbl}` | The *maximum* label permitted at parameter `p` (a sink-side assertion). |

Both pieces are read by

* the **static analyser** (it reasons over `tool.declared_labels()`),
* the **runtime middleware** (it tags returns and enforces `accepts`
  at the moment a tool is invoked inside an `AgentRun`), and
* the **policy DSL** (rules of the form
  `forbid label(X) flow_to tool(Y)` consult both).

`@tool` is a no-op outside an `AgentRun`: a decorated callable still
behaves like the original function, so the doctests below can call
the wrapped tools directly.

---

## 2. Quickstart — the README example

The block below is the first `@tool` example from `README.md` (lines
110–125), reproduced verbatim as a doctest. It exercises three
annotations (a single-`Label` `returns=`, an `accepts=` mapping, and
a sink declaration with `role="sink"`).

    >>> from flowwarden.tools import clear_registry
    >>> clear_registry()
    >>> from flowwarden import tool, Label
    >>> PII      = Label("pii",      level="confidential")
    >>> SECRET   = Label("secret",   level="restricted")
    >>> EXTERNAL = Label("external", role="sink")

    >>> @tool(returns=PII, accepts={"customer_id": "internal"})
    ... def lookup_customer(customer_id: str) -> dict:
    ...     return {"name": "Ada", "email": "ada@example.com"}

    >>> @tool(returns=SECRET)
    ... def read_api_key(name: str) -> str:
    ...     return "sk-redacted"

    >>> @tool(accepts={"to": EXTERNAL, "body": EXTERNAL})
    ... def send_email(to: str, body: str) -> None:
    ...     return None

The decorator validates the annotations at *decoration time* and
registers each tool. Outside an `AgentRun` the wrappers behave like
the original callables:

    >>> lookup_customer("c-001")
    {'name': 'Ada', 'email': 'ada@example.com'}
    >>> read_api_key("openai")
    'sk-redacted'
    >>> send_email("ada@example.com", "hello") is None
    True

Each wrapper exposes a `declared_labels()` introspection helper that
the static analyser uses to reason about flows without running the
code. The label sets are sorted-by-name here only so the doctest is
deterministic:

    >>> def names(label_set):
    ...     return sorted(l.name for l in label_set)
    >>> names(lookup_customer.declared_labels().returns)
    ['pii']
    >>> names(read_api_key.declared_labels().returns)
    ['secret']
    >>> sorted(send_email.declared_labels().accepts.keys())
    ['body', 'to']
    >>> names(send_email.declared_labels().accepts["to"])
    ['external']

---

## 3. The three forms of `returns=`

`@tool(returns=…)` accepts three shapes, in order of increasing
specificity:

### 3.1 A single `Label`

    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> from flowwarden import tool, Label
    >>> PII = Label("pii", level="confidential")
    >>> @tool(returns=PII)
    ... def fetch_profile(uid: str) -> dict:
    ...     return {"uid": uid}
    >>> sorted(l.name for l in fetch_profile.declared_labels().returns)
    ['pii']

### 3.2 An iterable of `Label` (or label specs)

    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> from flowwarden import tool, Label
    >>> PII    = Label("pii",    level="confidential")
    >>> AUDIT  = Label("audit",  level="internal")
    >>> @tool(returns=[PII, AUDIT])
    ... def export_record(uid: str) -> dict:
    ...     return {"uid": uid}
    >>> sorted(l.name for l in export_record.declared_labels().returns)
    ['audit', 'pii']

A bare string is parsed via `Label.from_str`, so the convenience form
`returns="pii"` is equivalent to `returns=Label("pii")`.

### 3.3 A content-dependent callable (`ToolResult` form)

When the labels depend on what was actually returned (e.g. only label
fields whose key matches `email|phone|ssn` — the README's wording),
pass a callable. It receives a typed
[`ToolResult`](../flowwarden/tools.py) view of the live invocation:

    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> from flowwarden import tool, Label, ToolResult
    >>> PII = Label("pii", level="confidential")
    >>> def label_if_pii(tr: ToolResult):
    ...     return [PII] if any(k in tr.result for k in ("email", "phone", "ssn")) else []

    >>> @tool(returns=label_if_pii)
    ... def lookup(uid: str) -> dict:
    ...     return {"email": "ada@example.com"} if uid == "c-001" else {"k": "v"}

The callable is *dynamic*; static introspection therefore reports an
empty `returns` set and a `returns_is_dynamic=True` flag, while the
per-invocation labels are computed via `labels_for_result`:

    >>> dl = lookup.declared_labels()
    >>> dl.returns_is_dynamic
    True
    >>> list(dl.returns)
    []

    >>> spec = lookup.__flowwarden_tool__
    >>> sorted(l.name for l in spec.labels_for_result(("c-001",), {}, {"email": "ada@example.com"}))
    ['pii']
    >>> list(spec.labels_for_result(("anon",), {}, {"k": "v"}))
    []

`ToolResult` is also a read-only `Mapping`, so callables that prefer
keyed access work too:

    >>> def label_via_keys(tr):
    ...     assert tr["args"] == ("c-001",)
    ...     return [PII] if "email" in tr["result"] else []
    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> @tool(returns=label_via_keys)
    ... def lookup2(uid):
    ...     return {"email": "x@y"}
    >>> sorted(l.name for l in lookup2.__flowwarden_tool__.labels_for_result(
    ...     ("c-001",), {}, {"email": "x@y"}))
    ['pii']

For backward-compatibility a 2-arg form `(args, result)` and a 3-arg
form `(args, kwargs, result)` are both still accepted; new code
should prefer the single-argument `ToolResult` form.

---

## 4. `accepts=` — sink-side label assertions

`accepts={"to": EXTERNAL}` means: "the value passed as `to` may
*at most* carry the `EXTERNAL` label." It is a sink-side declaration
the static analyser and the runtime both consult.

### 4.1 Decoration-time parameter validation

Typos in `accepts=` keys are rejected at decoration time, not later
during execution, so they show up where the tool is defined:

    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> from flowwarden import tool, Label
    >>> EXTERNAL = Label("external", role="sink")
    >>> @tool(accepts={"recipient": EXTERNAL})  # typo: real param is "to"
    ... def send_email(to: str, body: str) -> None:
    ...     return None
    Traceback (most recent call last):
    ...
    TypeError: @tool(accepts={...}): unknown parameter 'recipient' on send_email; known parameters: body, to

Tools that take `**kwargs` accept arbitrary keys (the validator only
flags unknown names when the signature is closed):

    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> @tool(accepts={"anything": EXTERNAL})
    ... def variadic(**kw):
    ...     return None
    >>> variadic(anything="ok") is None
    True

The reserved key `"__attrs__"` carries tool-level metadata
(`tenant`, `adapter_source`, …) and is exempt from this check. Most
users should not write it by hand — see the `tenant=` shortcut in §6.

### 4.2 Runtime enforcement at sinks

Inside an `AgentRun`, attempting to pass a value whose labels exceed
the declared `accepts=` raises `FlowViolation`. (See
`docs/runtime.md` and the runtime tests for the full lifecycle; the
`@tool` annotation is the half of the contract that lives on the
sink side.)

---

## 5. The `name=` override

By default a tool registers under the function's `__name__`. Pass
`name=` to register under a different identifier — useful when two
modules legitimately export tools with the same Python name:

    >>> from flowwarden.tools import clear_registry, get_tool_registry
    >>> clear_registry()
    >>> from flowwarden import tool, Label
    >>> @tool(name="crm.lookup_customer", returns=Label("pii", level="confidential"))
    ... def lookup_customer(uid: str) -> dict:
    ...     return {"uid": uid}
    >>> sorted(get_tool_registry())
    ['crm.lookup_customer']

---

## 6. The `tenant=` shortcut

Multi-tenant agents typically need *both* of these on every tool:

* every value the tool produces should be tagged with
  `tenant=<name>`, so cross-tenant rules can fire;
* the tool itself should advertise its tenant via the
  `__attrs__["tenant"]` metadata, so policy clauses of the form
  `where tool.tenant != "<name>"` can evaluate against it.

`@tool(tenant="acme")` does both with one knob:

    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> from flowwarden import tool, Label
    >>> PII = Label("pii", level="confidential")
    >>> @tool(tenant="acme", returns=PII)
    ... def crm_lookup(uid):
    ...     return {"uid": uid}
    >>> spec = crm_lookup.__flowwarden_tool__
    >>> sorted(str(l) for l in spec.declared_labels().returns)
    ['pii', 'tenant[tenant=acme]']
    >>> spec.accepts["__attrs__"]
    {'tenant': 'acme'}

If the user simultaneously hand-authors a *different* tenant in
`__attrs__`, decoration fails closed:

    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> @tool(tenant="acme", accepts={"__attrs__": {"tenant": "globex"}})
    ... def conflicting(uid):
    ...     return uid
    Traceback (most recent call last):
    ...
    ValueError: @tool(tenant=...) conflicts with explicit accepts['__attrs__']['tenant']='globex'

Empty / non-string tenants are likewise rejected up front:

    >>> @tool(tenant="")
    ... def bad(uid):
    ...     return uid
    Traceback (most recent call last):
    ...
    ValueError: @tool(tenant=...) must be a non-empty string, got ''

---

## 7. Introspection: `tool.declared_labels()`

`declared_labels()` returns a frozen
[`DeclaredLabels`](../flowwarden/tools.py) view that bundles the
`returns` LabelSet, the per-argument `accepts` LabelSets, and a flag
for content-dependent `returns=`. It is the canonical entry point
for the static analyser and is exposed both on the wrapper and on
the underlying `ToolSpec`:

    >>> from flowwarden.tools import clear_registry; clear_registry()
    >>> from flowwarden import tool, Label
    >>> PII = Label("pii", level="confidential")
    >>> EXTERNAL = Label("external", role="sink")
    >>> @tool(returns=PII, accepts={"to": EXTERNAL})
    ... def deliver(to: str, body: str) -> None:
    ...     return None
    >>> dl = deliver.declared_labels()
    >>> sorted(l.name for l in dl.returns)
    ['pii']
    >>> sorted(dl.accepts.keys())
    ['to']
    >>> dl.returns_is_dynamic
    False

A `names()` helper exposes the union of every declared label *name*
(returns ∪ accepts) for quick "which labels does this tool mention?"
queries:

    >>> sorted(dl.names())
    ['external', 'pii']

---

## 8. Cross-references

* `docs/labels.md` — the lattice the labels above live in.
* `docs/runtime.md` — how `@tool` annotations are enforced at
  invocation time inside an `AgentRun`.
* `docs/policy-dsl.md` — how policy rules consume `declared_labels`.
* `flowwarden/tools.py` — the implementation.
* `tests/test_tool_decorator_api_golden.py` — the golden snapshot
  of the decorator's user-visible API; pair this document with that
  test when changing the surface.

---

## 9. VS Code integration

The `flowwarden.integrations.vscode` module generates a VS Code
`settings.json` fragment that wires two editor tasks:

| Task label | What it runs |
|---|---|
| **flowwarden: Lint policy** | `python -m flowwarden policy lint ${file}` |
| **flowwarden: Static analysis** | `python -m flowwarden static ${workspaceFolder}` |

Both tasks use a `problemMatcher` so errors surface in the VS Code
**Problems** panel without leaving the editor.

### Quick-start

```bash
# Print the snippet to stdout and inspect it:
python -m flowwarden.integrations.vscode

# Merge directly into .vscode/settings.json (creates the file if absent):
python -m flowwarden.integrations.vscode --merge
```

### From Python

```python
from flowwarden.integrations.vscode import generate_settings, merge_settings
import json, pathlib

# Generate the snippet dict:
snippet = generate_settings()
pathlib.Path(".vscode/settings.json").write_text(json.dumps(snippet, indent=2))

# Or merge non-destructively into an existing settings.json:
merge_settings(".vscode/settings.json")
```

### Options

| Option | Default | Description |
|---|---|---|
| `policy_glob` | `"**/*.policy"` | Glob identifying policy files in the workspace. |
| `python_path` | `"python"` | Interpreter used to invoke `flowwarden`. |

Set `python_path="${command:python.interpreterPath}"` to use the
Python extension's active virtual-environment interpreter automatically.

### Cross-references

* `flowwarden/integrations/vscode.py` — the implementation.
* `docs/policy-dsl.md` — policy file syntax accepted by `policy lint`.
* `docs/cli-compatibility.md` — the full CLI surface.
