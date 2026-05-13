"""End-to-end tests for the AutoGen tool adapter (``flowwarden/adapters/autogen.py``).

Tests cover both AutoGen lineages without importing ``autogen``
(duck-typed stubs), the full ``install → tool → llm_call → sink``
pipeline, policy enforcement, async resolution, and agent-level
wrapping.

Mirrors the shape of ``tests/test_adapters_e2e.py`` but focuses
exclusively on AutoGen.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Mapping

import pytest

from flowwarden import (
    AutoGenToolBinding,
    FlowViolation,
    Label,
    install,
    wrap_autogen_agent,
    wrap_autogen_tool,
    wrap_autogen_tools,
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
# Offline agent stubs — no autogen import required
# ---------------------------------------------------------------------------


class _AutoGen04LookupTool:
    """Duck-type of an ``autogen_core.tools.FunctionTool`` (0.4+).

    The real class is a pydantic model that exposes ``.name``,
    ``.description``, ``.schema``, ``.run_json(args, cancellation_token)``,
    and ``.run(args, cancellation_token)``.  Both are async.
    """

    name = "lookup_customer"
    description = "Retrieve customer record by id."
    schema = {
        "type": "object",
        "properties": {"customer_id": {"type": "string"}},
        "required": ["customer_id"],
    }

    async def run_json(self, args: Mapping[str, Any], cancellation_token: Any = None) -> str:
        cid = args.get("customer_id", "?")
        return f"Customer {cid}: Jane Doe ssn 123-45-6789"

    async def run(self, args: Any, cancellation_token: Any = None) -> str:
        payload = args if isinstance(args, Mapping) else {"customer_id": str(args)}
        return await self.run_json(payload)


class _AutoGen04SendEmailTool:
    """AutoGen 0.4 tool that acts as a sink (accepting external + PII inputs)."""

    name = "send_email"
    description = "Send an outbound email."

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def run_json(self, args: Mapping[str, Any], cancellation_token: Any = None) -> dict[str, Any]:
        self.calls.append(dict(args))
        return {"sent": True, "to": args.get("to"), "body_len": len(args.get("body", ""))}


class _AutoGen04SummariserTool:
    """AutoGen 0.4 tool that is allowed to receive PII (summariser rule)."""

    name = "summariser"
    description = "Summarise customer data."

    async def run_json(self, args: Mapping[str, Any], cancellation_token: Any = None) -> str:
        return f"Summary: {args.get('text', '')[:50]}"


def _v02_lookup(customer_id: str) -> str:
    """AutoGen 0.2 plain-callable tool (registered via register_function)."""
    return f"Customer {customer_id}: Bob Smith dob 1990-01-15"


def _v02_send_email(to: str, body: str) -> dict[str, Any]:
    return {"sent": True, "to": to, "body": body}


# ---------------------------------------------------------------------------
# E2E: AutoGen 0.4 — PII blocked at the email sink
# ---------------------------------------------------------------------------


def test_autogen_v04_pii_blocked_at_email_sink() -> None:
    """PII returned by an async 0.4 tool is blocked by the policy DSL."""
    lookup = wrap_autogen_tool(_AutoGen04LookupTool(), returns=PII)
    email_tool = _AutoGen04SendEmailTool()
    sender = wrap_autogen_tool(
        email_tool,
        accepts={"to": "external", "body": "external"},
    )

    assert isinstance(lookup, AutoGenToolBinding)
    assert isinstance(sender, AutoGenToolBinding)

    with install(_policy()) as run:
        record = lookup(customer_id="c-100")
        assert "Jane Doe" in record
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            sender(to="eve@example.com", body=rewritten)

    # Email tool should not have received the call.
    assert email_tool.calls == []


def test_autogen_v04_pii_allowed_at_summariser() -> None:
    """PII is allowed to flow into the summariser per the policy."""
    lookup = wrap_autogen_tool(_AutoGen04LookupTool(), returns=PII)
    summariser = wrap_autogen_tool(_AutoGen04SummariserTool())

    with install(_policy()) as run:
        record = lookup(customer_id="c-200")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        result = summariser(text=rewritten)
    assert "Summary" in result


# ---------------------------------------------------------------------------
# E2E: AutoGen 0.2 — plain callable tools
# ---------------------------------------------------------------------------


def test_autogen_v02_plain_callable_pii_blocked() -> None:
    """AutoGen 0.2 ``register_function``-style callables are wrapped correctly."""
    lookup = wrap_autogen_tool(_v02_lookup, returns=PII, name="lookup_customer")
    sender = wrap_autogen_tool(
        _v02_send_email,
        name="send_email",
        accepts={"to": "external", "body": "external"},
    )

    with install(_policy()) as run:
        record = lookup(customer_id="c-300")
        assert "Bob Smith" in record
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            sender(to="bob@example.com", body=rewritten)


def test_autogen_v02_no_policy_passthrough() -> None:
    """Without ``install()``, calls pass straight through to the underlying fn."""
    lookup = wrap_autogen_tool(_v02_lookup, returns=PII, name="lookup_customer")
    result = lookup(customer_id="c-passthrough")
    assert "Bob Smith" in result


# ---------------------------------------------------------------------------
# E2E: bulk wrap and per-tool overrides
# ---------------------------------------------------------------------------


def test_autogen_bulk_wrap_pii_blocked() -> None:
    bindings = wrap_autogen_tools(
        [_AutoGen04LookupTool(), _AutoGen04SendEmailTool()],
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    reg = get_tool_registry()
    assert reg["lookup_customer"].accepts["__attrs__"]["adapter_source"] == "autogen"
    assert reg["send_email"].accepts["__attrs__"]["adapter_source"] == "autogen"

    with install(_policy()) as run:
        record = bindings["lookup_customer"](customer_id="c-bulk")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            bindings["send_email"](to="x@example.com", body=rewritten)


# ---------------------------------------------------------------------------
# E2E: agent-level wrapping (0.2 ConversableAgent shape)
# ---------------------------------------------------------------------------


def test_autogen_wrap_agent_v02_pii_blocked() -> None:
    """Wrapping a ConversableAgent extracts its function_map correctly."""

    class _ConversableAgent:
        def __init__(self) -> None:
            self.function_map = {
                "lookup_customer": _v02_lookup,
                "send_email": _v02_send_email,
            }
            self.llm_config = {
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "lookup_customer",
                            "description": "Look up.",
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

    with install(_policy()) as run:
        record = bindings["lookup_customer"](customer_id="c-agent02")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            bindings["send_email"](to="x@example.com", body=rewritten)


def test_autogen_wrap_agent_v04_pii_blocked() -> None:
    """Wrapping an AssistantAgent (0.4) extracts its .tools list."""

    class _AssistantAgent:
        def __init__(self) -> None:
            self.tools = [_AutoGen04LookupTool(), _AutoGen04SendEmailTool()]

    bindings = wrap_autogen_agent(
        _AssistantAgent(),
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}

    with install(_policy()) as run:
        record = bindings["lookup_customer"](customer_id="c-agent04")
        rewritten = run.llm_call(record, model="gpt-4o-2026-03", rewrite=lambda t: t)
        with pytest.raises(FlowViolation):
            bindings["send_email"](to="x@example.com", body=rewritten)


# ---------------------------------------------------------------------------
# E2E: async tools from inside an event loop
# ---------------------------------------------------------------------------


def test_autogen_async_run_json_inside_event_loop() -> None:
    """Async ``run_json`` tools resolve correctly when called from an asyncio loop."""
    lookup = wrap_autogen_tool(_AutoGen04LookupTool(), returns=PII)

    async def _driver() -> str:
        return lookup(customer_id="c-async-e2e")

    out = asyncio.run(_driver())
    assert "Jane Doe" in out


# ---------------------------------------------------------------------------
# E2E: adapter introspection
# ---------------------------------------------------------------------------


def test_autogen_binding_schema_preserved() -> None:
    """The JSON schema from the tool is surfaced on the binding."""
    binding = wrap_autogen_tool(_AutoGen04LookupTool(), returns=PII)
    assert binding.schema["name"] == "lookup_customer"
    assert binding.description == "Retrieve customer record by id."
    assert isinstance(binding.parameters, Mapping)


def test_autogen_binding_source_tag() -> None:
    """Every AutoGen binding is stamped with adapter_source == 'autogen'."""
    binding = wrap_autogen_tool(_AutoGen04LookupTool(), returns=PII)
    assert binding.source == "autogen"
    assert binding.spec.accepts["__attrs__"]["adapter_source"] == "autogen"


def test_autogen_tool_registered_in_global_registry() -> None:
    """Wrapped tools appear in the global tool registry used by the static analyser."""
    wrap_autogen_tool(_AutoGen04LookupTool(), returns=PII)
    reg = get_tool_registry()
    assert "lookup_customer" in reg


# ---------------------------------------------------------------------------
# E2E: error cases
# ---------------------------------------------------------------------------


def test_autogen_nameless_tool_raises_value_error() -> None:
    class _ToolNoName:
        description = "no name here"

        def run_json(self, args: Any, ct: Any = None) -> str:
            return "ok"

    with pytest.raises(ValueError, match="name"):
        wrap_autogen_tool(_ToolNoName())


def test_autogen_uncallable_tool_raises_type_error() -> None:
    class _NotCallable:
        name = "broken"
        description = "has a name but nothing callable"

    with pytest.raises(TypeError):
        wrap_autogen_tool(_NotCallable())


def test_autogen_wrap_empty_agent_raises() -> None:
    class _EmptyAgent:
        pass

    with pytest.raises(TypeError, match="no .function_map or .tools"):
        wrap_autogen_agent(_EmptyAgent())
