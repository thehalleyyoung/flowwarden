"""End-to-end tests for the CrewAI tool adapter (``flowwarden/adapters/crewai.py``).

Tests cover the full ``install → tool → llm_call → sink`` pipeline using
offline duck-typed CrewAI stubs (no ``crewai`` package required).  Scenarios
include:

* Single-tool wrap (BaseTool subclass shape and @tool decorator shape)
* Bulk wrap with per-tool label overrides
* Agent / crew-level wrapping
* Policy enforcement: PII blocked at the email sink, allowed at the summariser
* Error cases: nameless tools, empty agents, uncallable objects
* Adapter introspection: binding schema, source tag, global registry

The offline stub approach mirrors ``tests/test_adapters_autogen_e2e.py`` and
``tests/test_adapters_langchain_basetool.py`` — the real library need not be
installed.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

import pytest

from flowwarden import (
    CrewAIToolBinding,
    FlowViolation,
    Label,
    install,
    wrap_crewai_agent,
    wrap_crewai_tool,
    wrap_crewai_tools,
)
from flowwarden.tools import clear_registry, get_tool_registry

# ---------------------------------------------------------------------------
# Shared labels and policy helper
# ---------------------------------------------------------------------------

PII = Label("pii", level="confidential")
SECRET = Label("secret", level="secret")


def _policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(
        encoding="utf-8"
    )


@pytest.fixture(autouse=True)
def _isolate_registry() -> Any:
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# Offline crew stubs — no ``crewai`` import required
# ---------------------------------------------------------------------------


class _CrewBaseTool:
    """Duck-type of ``crewai.tools.BaseTool`` (subclass shape).

    The real class is a pydantic model; the adapter contract is purely
    structural: ``.name`` / ``.description`` / ``.args_schema`` / ``._run``.
    """

    name = "lookup_customer"
    description = "Look up a customer record by id."
    args_schema = None

    def _run(self, customer_id: str) -> str:
        return f"Customer {customer_id}: Jane Doe ssn 123-45-6789"


class _CrewSendEmail:
    """Duck-type of a CrewAI ``@tool``-decorated function.

    The @tool decorator stores the raw callable as ``.func``; it also
    exposes ``.run()`` accepting a mapping payload.
    """

    name = "send_email"
    description = "Send an outbound email."
    args_schema = None

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def func(self, to: str, body: str) -> dict[str, Any]:
        self.calls.append({"to": to, "body": body})
        return {"sent": True, "to": to, "body_len": len(body)}

    def run(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self.func(payload["to"], payload["body"])


class _CrewSummariser:
    """CrewAI tool that acts as an allowed sink for PII (summariser rule)."""

    name = "summariser"
    description = "Summarise customer data."
    args_schema = None

    def _run(self, text: str) -> str:
        return f"Summary: {text[:50]}"


class _CrewSecretTool:
    """CrewAI tool that returns SECRET-labelled data."""

    name = "read_secret"
    description = "Read a secret credential."
    args_schema = None

    def _run(self) -> str:
        return "sk-prod-super-secret-key-9999"


# ---------------------------------------------------------------------------
# E2E: BaseTool shape — PII blocked at the email sink
# ---------------------------------------------------------------------------


def test_crewai_basetool_pii_blocked_at_email_sink() -> None:
    """PII returned by a _run-style BaseTool is blocked at the email sink."""
    lookup = wrap_crewai_tool(_CrewBaseTool(), returns=PII)
    email_tool = _CrewSendEmail()
    sender = wrap_crewai_tool(
        email_tool,
        accepts={"to": "external", "body": "external"},
    )

    assert isinstance(lookup, CrewAIToolBinding)
    assert isinstance(sender, CrewAIToolBinding)

    with install(_policy()) as run:
        record = lookup(customer_id="c-100")
        assert "Jane Doe" in record
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            sender(to="eve@example.com", body=rewritten)

    # Email tool should NOT have been called — guard raised before delegating.
    assert email_tool.calls == []


def test_crewai_basetool_pii_allowed_at_summariser() -> None:
    """PII is allowed to flow into the summariser per the policy ``allow`` clause."""
    lookup = wrap_crewai_tool(_CrewBaseTool(), returns=PII)
    summariser = wrap_crewai_tool(_CrewSummariser())

    with install(_policy()) as run:
        record = lookup(customer_id="c-200")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        result = summariser(text=rewritten)

    assert "Summary" in result


# ---------------------------------------------------------------------------
# E2E: @tool decorator shape — .func callable path
# ---------------------------------------------------------------------------


def test_crewai_tool_decorator_func_path() -> None:
    """Tools with a .func attribute (produced by @tool) wrap correctly."""
    email_tool = _CrewSendEmail()
    sender = wrap_crewai_tool(
        email_tool,
        accepts={"to": "external", "body": "external"},
    )
    # Without install(): call passes straight through.
    result = sender(to="alice@example.com", body="hello")
    assert result["sent"] is True
    assert email_tool.calls == [{"to": "alice@example.com", "body": "hello"}]


def test_crewai_tool_decorator_pii_blocked() -> None:
    """@tool-decorated email sink is blocked when labelled PII flows in."""
    lookup = wrap_crewai_tool(_CrewBaseTool(), returns=PII)
    email_tool = _CrewSendEmail()
    sender = wrap_crewai_tool(
        email_tool,
        accepts={"to": "external", "body": "external"},
    )

    with install(_policy()) as run:
        record = lookup(customer_id="c-func")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation) as exc:
            sender(to="ops@example.com", body=rewritten)
        assert "pii" in str(exc.value).lower()

    # Guard raised before the underlying func was called.
    assert email_tool.calls == []


# ---------------------------------------------------------------------------
# E2E: no policy — plain passthrough
# ---------------------------------------------------------------------------


def test_crewai_no_policy_passthrough() -> None:
    """Without ``install()``, calls pass straight through to the underlying impl."""
    lookup = wrap_crewai_tool(_CrewBaseTool(), returns=PII)
    result = lookup(customer_id="c-passthrough")
    assert "Jane Doe" in result


# ---------------------------------------------------------------------------
# E2E: bulk wrap with per-tool label overrides
# ---------------------------------------------------------------------------


def test_crewai_bulk_wrap_pii_blocked() -> None:
    """Bulk wrapping with per_tool_returns / per_tool_accepts enforces policy."""
    bindings = wrap_crewai_tools(
        [_CrewBaseTool(), _CrewSendEmail()],
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}

    reg = get_tool_registry()
    assert reg["lookup_customer"].accepts["__attrs__"]["adapter_source"] == "crewai"
    assert reg["send_email"].accepts["__attrs__"]["adapter_source"] == "crewai"

    with install(_policy()) as run:
        record = bindings["lookup_customer"](customer_id="c-bulk")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            bindings["send_email"](to="x@example.com", body=rewritten)


def test_crewai_bulk_wrap_global_fallback_labels() -> None:
    """When no per_tool override, the global returns= / accepts= apply."""
    bindings = wrap_crewai_tools(
        [_CrewBaseTool(), _CrewSummariser()],
        returns=PII,
    )
    assert set(bindings) == {"lookup_customer", "summariser"}
    # Both tools get the global PII returns label.
    reg = get_tool_registry()
    assert "lookup_customer" in reg
    assert "summariser" in reg


# ---------------------------------------------------------------------------
# E2E: agent-level wrapping
# ---------------------------------------------------------------------------


def test_crewai_wrap_single_agent_pii_blocked() -> None:
    """Wrapping a single Agent's .tools list enforces policy correctly."""

    class _Agent:
        def __init__(self, tools: list[Any]) -> None:
            self.tools = tools

    bindings = wrap_crewai_agent(
        _Agent(tools=[_CrewBaseTool(), _CrewSendEmail()]),
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}

    with install(_policy()) as run:
        record = bindings["lookup_customer"](customer_id="c-agent")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            bindings["send_email"](to="x@example.com", body=rewritten)


def test_crewai_wrap_crew_collects_all_agents() -> None:
    """Wrapping a Crew recurses into .agents and collects every tool."""

    class _Agent:
        def __init__(self, tools: list[Any]) -> None:
            self.tools = tools

    class _Crew:
        def __init__(self, agents: list[Any]) -> None:
            self.agents = agents
            self.tools: list[Any] = []

    crew = _Crew(
        agents=[
            _Agent(tools=[_CrewBaseTool()]),
            _Agent(tools=[_CrewSendEmail()]),
        ]
    )
    bindings = wrap_crewai_agent(
        crew,
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}

    with install(_policy()) as run:
        record = bindings["lookup_customer"](customer_id="c-crew")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            bindings["send_email"](to="x@example.com", body=rewritten)


def test_crewai_wrap_crew_with_crew_level_tools() -> None:
    """Tools attached directly to the Crew (not inside agents) are also wrapped."""

    class _Crew:
        def __init__(self) -> None:
            self.tools = [_CrewSummariser()]
            self.agents: list[Any] = []

    bindings = wrap_crewai_agent(_Crew())
    assert "summariser" in bindings


# ---------------------------------------------------------------------------
# E2E: provenance graph populated
# ---------------------------------------------------------------------------


def test_crewai_provenance_graph_nodes() -> None:
    """The provenance graph records a tool_call node for each wrapped tool invoked."""
    lookup = wrap_crewai_tool(_CrewBaseTool(), returns=PII)

    with install(_policy()) as run:
        record = lookup(customer_id="c-prov")
        _ = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)

    nodes = [n for n in run.graph.nodes if n.kind == "tool_call"]
    assert any(n.name == "lookup_customer" for n in nodes)


# ---------------------------------------------------------------------------
# E2E: adapter introspection
# ---------------------------------------------------------------------------


def test_crewai_binding_schema_preserved() -> None:
    """The binding exposes .name, .description, .args_schema, and .schema."""
    binding = wrap_crewai_tool(_CrewBaseTool(), returns=PII)
    assert isinstance(binding, CrewAIToolBinding)
    assert binding.name == "lookup_customer"
    assert binding.description == "Look up a customer record by id."
    assert binding.args_schema is None
    assert binding.schema["name"] == "lookup_customer"


def test_crewai_binding_source_tag() -> None:
    """Every CrewAI binding is stamped with adapter_source == 'crewai'."""
    binding = wrap_crewai_tool(_CrewBaseTool(), returns=PII)
    assert binding.source == "crewai"
    assert binding.spec.accepts["__attrs__"]["adapter_source"] == "crewai"


def test_crewai_tool_registered_in_global_registry() -> None:
    """Wrapped tools appear in the global tool registry used by the static analyser."""
    wrap_crewai_tool(_CrewBaseTool(), returns=PII)
    reg = get_tool_registry()
    assert "lookup_customer" in reg
    assert reg["lookup_customer"].accepts["__attrs__"]["adapter_source"] == "crewai"


def test_crewai_binding_name_override() -> None:
    """Explicit ``name=`` overrides the tool's own .name attribute."""
    binding = wrap_crewai_tool(_CrewBaseTool(), name="customer_lookup_v2", returns=PII)
    assert binding.name == "customer_lookup_v2"
    reg = get_tool_registry()
    assert "customer_lookup_v2" in reg


# ---------------------------------------------------------------------------
# E2E: error cases
# ---------------------------------------------------------------------------


def test_crewai_nameless_tool_raises_value_error() -> None:
    """A tool with no .name / .__name__ raises ValueError."""

    class _NoName:
        description = "no name"

        def _run(self) -> str:
            return "ok"

    with pytest.raises(ValueError, match="cannot determine name"):
        wrap_crewai_tool(_NoName())


def test_crewai_uncallable_tool_raises_type_error() -> None:
    """A tool with a name but nothing callable raises TypeError."""

    class _NotCallable:
        name = "broken"
        description = "has a name but nothing callable"

    with pytest.raises(TypeError, match="no callable"):
        wrap_crewai_tool(_NotCallable())


def test_crewai_wrap_empty_agent_raises() -> None:
    """An agent / crew with no tools raises TypeError."""

    class _Empty:
        pass

    with pytest.raises(TypeError, match="no .tools"):
        wrap_crewai_agent(_Empty())


def test_crewai_wrap_agent_with_empty_tools_list_raises() -> None:
    """An agent whose .tools list is empty raises TypeError."""

    class _EmptyAgent:
        tools: list[Any] = []

    with pytest.raises(TypeError, match="no .tools"):
        wrap_crewai_agent(_EmptyAgent())


# ---------------------------------------------------------------------------
# E2E: top-level package exports
# ---------------------------------------------------------------------------


def test_crewai_top_level_exports_present() -> None:
    """The four public CrewAI symbols are importable from the top-level package."""
    import flowwarden as fw

    for sym in ("CrewAIToolBinding", "wrap_crewai_tool", "wrap_crewai_tools", "wrap_crewai_agent"):
        assert hasattr(fw, sym), f"missing: {sym}"
        assert sym in fw.__all__, f"not in __all__: {sym}"
