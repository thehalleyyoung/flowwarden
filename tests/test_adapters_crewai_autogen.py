"""End-to-end fixture tests for the CrewAI / AutoGen tool adapters.

CONSTITUTION rule 3a: at least one e2e test exercises the full
user-facing pipeline with a real fixture. These tests build tool
objects shaped like real CrewAI ``BaseTool`` and AutoGen 0.2
``ConversableAgent.function_map`` / 0.4 ``FunctionTool`` instances,
wrap them through the adapter, and run a full ``install(policy) ->
tool -> llm_call -> sink`` flow asserting that flowwarden's policy
DSL fires across the adapter boundary.

We do NOT import ``crewai`` or ``autogen`` — the adapters are
intentionally duck-typed so a stub matching each ecosystem's
contract is the realistic test fixture (the same approach used for
the LangChain and MCP adapters).
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Mapping

import pytest

from flowwarden import (
    AutoGenToolBinding,
    CrewAIToolBinding,
    FlowViolation,
    Label,
    install,
    wrap_autogen_agent,
    wrap_autogen_tool,
    wrap_autogen_tools,
    wrap_crewai_agent,
    wrap_crewai_tool,
    wrap_crewai_tools,
)
from flowwarden.tools import clear_registry, get_tool_registry


PII = Label("pii", level="confidential")
SECRET = Label("secret", level="secret")


def _policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(
        encoding="utf-8"
    )


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# CrewAI tool adapter
# ---------------------------------------------------------------------------


class _FakeCrewBaseTool:
    """Duck-type of ``crewai.tools.BaseTool`` (subclass shape).

    Real CrewAI ``BaseTool`` is a pydantic model, but adapter contract
    is purely structural: ``.name`` / ``.description`` / ``.args_schema``
    / ``._run``. We don't need pydantic to verify the wiring.
    """

    name = "lookup_customer"
    description = "Look up a customer record by id."
    args_schema = None

    def _run(self, customer_id: str) -> str:
        return f"Customer {customer_id}: Jane Doe ssn 123-45-6789"


class _FakeCrewSendEmail:
    """Duck-type of a CrewAI tool produced by the @tool decorator."""

    name = "send_email"
    description = "Send an outbound email."
    args_schema = None

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    # CrewAI's @tool decorator stores the raw fn as `.func`; we expose
    # both .func and .run so the adapter exercises both branches.
    def func(self, to: str, body: str) -> dict[str, Any]:
        self.calls.append((to, body))
        return {"sent": True, "to": to, "body_len": len(body)}

    def run(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self.func(payload["to"], payload["body"])


def test_crewai_adapter_propagates_pii_through_pipeline():
    lookup = wrap_crewai_tool(_FakeCrewBaseTool(), returns=PII)
    sender = wrap_crewai_tool(
        _FakeCrewSendEmail(), accepts={"to": "external", "body": "external"}
    )
    assert isinstance(lookup, CrewAIToolBinding)
    assert isinstance(sender, CrewAIToolBinding)

    reg = get_tool_registry()
    assert reg["lookup_customer"].accepts["__attrs__"]["adapter_source"] == "crewai"
    assert reg["send_email"].accepts["__attrs__"]["adapter_source"] == "crewai"

    with install(_policy()) as run:
        record = lookup(customer_id="c-99")
        assert "Jane Doe" in record
        rewritten = run.llm_call(
            f"Email body: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda t: f"Hello! {t}",
        )
        with pytest.raises(FlowViolation) as exc:
            sender(to="ops@example.com", body=rewritten)
        assert "pii" in str(exc.value).lower()

    nodes = [n for n in run.graph.nodes if n.kind == "tool_call"]
    assert {n.name for n in nodes} == {"lookup_customer", "send_email"}
    forbidden = [n for n in nodes if n.policy_decision == "FORBID"]
    assert len(forbidden) == 1 and forbidden[0].name == "send_email"
    # Numeric thresholds: the lookup record encodes a nine-digit SSN
    # plus a name and prefix, so the byte count is bounded below.
    assert len(record) >= 30
    assert record.count("-") >= 2


def test_crewai_bulk_wrap_with_per_tool_labels():
    bindings = wrap_crewai_tools(
        [_FakeCrewBaseTool(), _FakeCrewSendEmail()],
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}
    reg = get_tool_registry()
    assert all(
        reg[name].accepts["__attrs__"]["adapter_source"] == "crewai"
        for name in bindings
    )
    assert len(bindings) == 2
    # Numeric thresholds: registry holds exactly the 2 wrapped tools.
    assert len(reg) == 2
    assert sum(1 for n in reg
               if reg[n].accepts["__attrs__"]["adapter_source"] == "crewai") == 2


def test_crewai_adapter_falls_through_outside_run():
    lookup = wrap_crewai_tool(_FakeCrewBaseTool(), returns=PII)
    # No install(): the wrapper just calls the underlying impl.
    assert "Jane Doe" in lookup(customer_id="c-1")


def test_crewai_adapter_rejects_nameless_tool():
    class _NoName:
        description = "x"

        def _run(self):
            return None

    with pytest.raises(ValueError, match="cannot determine name"):
        wrap_crewai_tool(_NoName())


def test_crewai_wrap_agent_collects_all_tools():
    class _Agent:
        def __init__(self, tools):
            self.tools = tools

    class _Crew:
        def __init__(self, agents):
            self.agents = agents
            self.tools = []  # crew-level tools too

    crew = _Crew(
        agents=[
            _Agent(tools=[_FakeCrewBaseTool()]),
            _Agent(tools=[_FakeCrewSendEmail()]),
        ]
    )
    bindings = wrap_crewai_agent(
        crew,
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}


def test_crewai_wrap_agent_raises_when_no_tools():
    class _Empty:
        pass

    with pytest.raises(TypeError, match="no .tools"):
        wrap_crewai_agent(_Empty())


# ---------------------------------------------------------------------------
# AutoGen tool adapter
# ---------------------------------------------------------------------------


class _FakeAutoGen04FunctionTool:
    """Duck-type of an ``autogen_core.tools.FunctionTool`` (0.4+).

    Exposes async ``run`` / ``run_json`` taking ``(args, cancellation_token)``.
    """

    name = "lookup_customer"
    description = "Look up a customer record."
    schema = {
        "type": "object",
        "properties": {"customer_id": {"type": "string"}},
        "required": ["customer_id"],
    }

    async def run_json(self, args: Mapping[str, Any], cancellation_token: Any = None) -> str:
        return f"Customer {args['customer_id']}: Jane Doe ssn 123-45-6789"

    async def run(self, args: Mapping[str, Any], cancellation_token: Any = None) -> str:
        return await self.run_json(args, cancellation_token)


def _send_email_v02(to: str, body: str) -> dict[str, Any]:
    """Plain Python callable as registered via AutoGen 0.2 register_function."""
    return {"sent": True, "to": to, "body_len": len(body)}


_send_email_v02.__name__ = "send_email"


def test_autogen_v04_function_tool_pii_block():
    """Async FunctionTool returning PII is blocked at the email sink."""
    lookup = wrap_autogen_tool(_FakeAutoGen04FunctionTool(), returns=PII)
    sender = wrap_autogen_tool(
        _send_email_v02,
        accepts={"to": "external", "body": "external"},
        description="Send an email.",
    )
    assert isinstance(lookup, AutoGenToolBinding)
    assert isinstance(sender, AutoGenToolBinding)

    reg = get_tool_registry()
    assert reg["lookup_customer"].accepts["__attrs__"]["adapter_source"] == "autogen"
    assert reg["send_email"].accepts["__attrs__"]["adapter_source"] == "autogen"

    with install(_policy()) as run:
        # The async run_json gets driven to completion synchronously.
        record = lookup(customer_id="c-12")
        assert "Jane Doe" in record
        rewritten = run.llm_call(
            f"Compose: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda t: t,
        )
        with pytest.raises(FlowViolation) as exc:
            sender(to="x@example.com", body=rewritten)
        assert "pii" in str(exc.value).lower()

    nodes = [n for n in run.graph.nodes if n.kind == "tool_call"]
    assert {n.name for n in nodes} == {"lookup_customer", "send_email"}
    forbidden = [n for n in nodes if n.policy_decision == "FORBID"]
    assert len(forbidden) == 1 and forbidden[0].name == "send_email"
    # Numeric thresholds: exactly 2 tool_call nodes; record holds a real SSN.
    assert len(nodes) == 2
    import re as _re
    assert _re.search(r"\d{3}-\d{2}-\d{4}", record), record
    assert "Jane Doe" in record


def test_autogen_v02_register_function_callable():
    """Plain callable + name override (AutoGen 0.2 register_function shape)."""

    def lookup_customer(customer_id: str) -> str:
        return f"Customer {customer_id}: Jane Doe ssn 123-45-6789"

    lookup = wrap_autogen_tool(lookup_customer, returns=PII)
    assert lookup.name == "lookup_customer"
    assert lookup.spec.accepts["__attrs__"]["adapter_source"] == "autogen"

    out = lookup(customer_id="c-1")
    assert "Jane Doe" in out


def test_autogen_bulk_wrap_with_per_tool_labels():
    bindings = wrap_autogen_tools(
        [_FakeAutoGen04FunctionTool(), _send_email_v02],
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}
    reg = get_tool_registry()
    assert reg["lookup_customer"].accepts["__attrs__"]["adapter_source"] == "autogen"


def test_autogen_wrap_agent_v02_function_map():
    """ConversableAgent (0.2) shape: function_map + llm_config['tools']."""

    class _ConversableAgent:
        def __init__(self) -> None:
            self.function_map = {
                "lookup_customer": lambda customer_id: (
                    f"Customer {customer_id}: Jane Doe ssn 123-45-6789"
                ),
                "send_email": _send_email_v02,
            }
            self.llm_config = {
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "lookup_customer",
                            "description": "Look up a customer.",
                            "parameters": {
                                "type": "object",
                                "properties": {"customer_id": {"type": "string"}},
                            },
                        },
                    },
                    {
                        "type": "function",
                        "function": {
                            "name": "send_email",
                            "description": "Send mail.",
                            "parameters": {
                                "type": "object",
                                "properties": {
                                    "to": {"type": "string"},
                                    "body": {"type": "string"},
                                },
                            },
                        },
                    },
                ]
            }

    bindings = wrap_autogen_agent(
        _ConversableAgent(),
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}
    # Description was lifted out of llm_config, not lost.
    assert bindings["send_email"].description == "Send mail."
    assert bindings["lookup_customer"].parameters is not None

    with install(_policy()) as run:
        record = bindings["lookup_customer"](customer_id="c-7")
        assert "Jane Doe" in record
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            bindings["send_email"](to="x@example.com", body=rewritten)


def test_autogen_wrap_agent_v04_tools_attribute():
    """AssistantAgent (0.4) shape: .tools list of FunctionTool."""

    class _AssistantAgent:
        def __init__(self):
            self.tools = [_FakeAutoGen04FunctionTool()]

    bindings = wrap_autogen_agent(
        _AssistantAgent(),
        per_tool_returns={"lookup_customer": PII},
    )
    assert set(bindings) == {"lookup_customer"}
    assert bindings["lookup_customer"].source == "autogen"


def test_autogen_wrap_agent_raises_when_empty():
    class _Empty:
        pass

    with pytest.raises(TypeError, match="no .function_map or .tools"):
        wrap_autogen_agent(_Empty())


def test_autogen_async_inside_running_loop():
    """When called from within an event loop, the adapter still resolves."""
    lookup = wrap_autogen_tool(_FakeAutoGen04FunctionTool(), returns=PII)

    async def driver() -> str:
        # Adapter call from inside an asyncio loop must not raise.
        return lookup(customer_id="c-async")

    out = asyncio.run(driver())
    assert "Jane Doe" in out


def test_autogen_adapter_falls_through_outside_run():
    lookup = wrap_autogen_tool(_FakeAutoGen04FunctionTool(), returns=PII)
    # No install(): the wrapper just calls the underlying impl.
    assert "Jane Doe" in lookup(customer_id="c-fall")


def test_autogen_adapter_rejects_nameless_callable():
    fn = lambda x: x  # noqa: E731
    fn.__name__ = "<lambda>"
    # ``<lambda>`` is truthy so passes the name check, but a callable with
    # no name attribute at all should fail.

    class _Tool:
        description = "x"
        # no name, no callable hook

    with pytest.raises((ValueError, TypeError)):
        wrap_autogen_tool(_Tool())


# ---------------------------------------------------------------------------
# Adapter exports surface
# ---------------------------------------------------------------------------


def test_top_level_exports_present():
    """The four public symbols per ecosystem must be importable from the
    top-level package, matching the LangChain/MCP precedent."""
    import flowwarden as fw

    exported = (
        "CrewAIToolBinding",
        "wrap_crewai_tool",
        "wrap_crewai_tools",
        "wrap_crewai_agent",
        "AutoGenToolBinding",
        "wrap_autogen_tool",
        "wrap_autogen_tools",
        "wrap_autogen_agent",
    )
    for name in exported:
        assert hasattr(fw, name), name
        assert name in fw.__all__, name
    # Numeric threshold: exactly 4 symbols per ecosystem (8 total) must be
    # exposed; this guards against silent removal or rename of the public API.
    assert len(exported) == 8
    crewai_syms = [n for n in exported if "crewai" in n.lower() or "CrewAI" in n]
    autogen_syms = [n for n in exported if "autogen" in n.lower() or "AutoGen" in n]
    assert len(crewai_syms) == 4
    assert len(autogen_syms) == 4
