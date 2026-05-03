"""End-to-end fixture tests for the OpenAI / LangChain / MCP adapters.

CONSTITUTION rule 3a: at least one e2e test exercises the full
user-facing pipeline with a real fixture. These tests build real
tool objects in each ecosystem's native shape, wrap them through
the adapter, and run a full ``install(policy) -> tool -> llm_call
-> sink`` flow asserting that flowwarden's policy DSL fires across
the adapter boundary.

We do NOT import ``openai``, ``langchain``, or any MCP SDK — the
adapters are intentionally duck-typed so a stub matching each
ecosystem's contract is the realistic test fixture.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Mapping

import pytest

from flowwarden import (
    FlowViolation,
    Label,
    install,
    wrap_langchain_tool,
    wrap_langchain_tools,
    wrap_mcp_server,
    wrap_mcp_tool,
    wrap_openai_tool,
    wrap_openai_tools,
    discover_openai_tools,
)
from flowwarden.adapters import (
    LangChainToolBinding,
    MCPToolBinding,
    OpenAIToolBinding,
)
from flowwarden.tools import clear_registry, get_tool_registry


PII = Label("pii", level="confidential")
SECRET = Label("secret", level="secret")


def _policy() -> str:
    return (Path(__file__).parent / "fixtures" / "policy.fw").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# OpenAI tool-calling adapter
# ---------------------------------------------------------------------------

OPENAI_LOOKUP_SCHEMA: Mapping[str, Any] = {
    "type": "function",
    "function": {
        "name": "lookup_customer",
        "description": "Look up a customer record by id.",
        "parameters": {
            "type": "object",
            "properties": {"customer_id": {"type": "string"}},
            "required": ["customer_id"],
        },
    },
}

OPENAI_SEND_EMAIL_SCHEMA: Mapping[str, Any] = {
    "type": "function",
    "function": {
        "name": "send_email",
        "description": "Send an email.",
        "parameters": {
            "type": "object",
            "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to", "body"],
        },
    },
}


def _impl_lookup(customer_id: str) -> str:
    return f"Customer {customer_id}: Jane Doe ssn 123-45-6789"


def _impl_send_email(to: str, body: str) -> dict[str, Any]:
    return {"sent": True, "to": to, "len": len(body)}


def test_openai_adapter_blocks_pii_via_dispatch_tool_call():
    bindings = wrap_openai_tools(
        [OPENAI_LOOKUP_SCHEMA, OPENAI_SEND_EMAIL_SCHEMA],
        impls={"lookup_customer": _impl_lookup, "send_email": _impl_send_email},
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    # Schemas can be passed straight back to the OpenAI SDK.
    schemas = discover_openai_tools(bindings)
    assert {s["function"]["name"] for s in schemas} == {"lookup_customer", "send_email"}

    # Both tools land in the global registry, tagged with adapter source.
    reg = get_tool_registry()
    assert reg["lookup_customer"].accepts["__attrs__"]["adapter_source"] == "openai"

    with install(_policy()) as run:
        # Simulate the OpenAI model emitting a tool_call wire dict.
        record = bindings["lookup_customer"].dispatch_tool_call({
            "id": "call_1",
            "type": "function",
            "function": {
                "name": "lookup_customer",
                "arguments": json.dumps({"customer_id": "c-7"}),
            },
        })
        assert "Jane Doe" in record
        # Round-trip through the LLM with the marker sidechannel.
        rewritten = run.llm_call(
            f"Draft an email body using this record: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda t: f"Sure! {t} (signed, agent)",
        )
        # Send-email is a forbidden sink for any pii flow.
        with pytest.raises(FlowViolation) as exc:
            bindings["send_email"].dispatch_tool_call({
                "id": "call_2",
                "type": "function",
                "function": {
                    "name": "send_email",
                    "arguments": json.dumps({"to": "x@example.com", "body": rewritten}),
                },
            })
        assert "pii" in str(exc.value)
    # Provenance graph saw both adapter-routed tool calls.
    nodes = [n for n in run.graph.nodes if n.kind == "tool_call"]
    assert {n.name for n in nodes} == {"lookup_customer", "send_email"}
    assert any(n.policy_decision == "FORBID" for n in nodes if n.name == "send_email")
    # Numeric-threshold bounds on the provenance graph and record content.
    assert len(nodes) == 2
    forbidden = [n for n in nodes if n.policy_decision == "FORBID"]
    assert len(forbidden) == 1 and forbidden[0].name == "send_email"
    assert len(record) >= 30  # "Customer c-7: Jane Doe ssn 123-45-6789"
    assert record.count("-") >= 2  # ssn has two dashes


def test_openai_adapter_rejects_mismatched_tool_call():
    binding = wrap_openai_tool(OPENAI_LOOKUP_SCHEMA, _impl_lookup, returns=PII)
    with pytest.raises(ValueError, match="does not match"):
        binding.dispatch_tool_call({"function": {"name": "wrong", "arguments": "{}"}})


def test_openai_adapter_validates_schema():
    with pytest.raises(ValueError, match="type='function'"):
        wrap_openai_tool({"type": "tool"}, _impl_lookup)
    with pytest.raises(ValueError, match="function.name"):
        wrap_openai_tool({"type": "function", "function": {}}, _impl_lookup)


# ---------------------------------------------------------------------------
# LangChain tool adapter
# ---------------------------------------------------------------------------

class _FakeLCTool:
    """Duck-type of a LangChain ``StructuredTool``."""

    name = "lookup_customer"
    description = "look up customer"

    def invoke(self, payload):
        if isinstance(payload, str):
            payload = {"customer_id": payload}
        return f"Customer {payload['customer_id']}: Jane Doe ssn 123-45-6789"


class _FakeLCEmail:
    name = "send_email"
    description = "send mail"

    def _run(self, to: str, body: str) -> dict[str, Any]:
        return {"sent": True, "to": to, "body_len": len(body)}


def test_langchain_adapter_propagates_pii_through_pipeline():
    lookup = wrap_langchain_tool(_FakeLCTool(), returns=PII)
    sender = wrap_langchain_tool(
        _FakeLCEmail(), accepts={"to": "external", "body": "external"}
    )
    assert isinstance(lookup, LangChainToolBinding)
    with install(_policy()) as run:
        record = lookup(customer_id="c-99")
        assert "Jane Doe" in record
        rewritten = run.llm_call(
            f"Email body: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda t: t,
        )
        with pytest.raises(FlowViolation):
            sender(to="ops@example.com", body=rewritten)


def test_langchain_bulk_wrap_with_per_tool_labels():
    bindings = wrap_langchain_tools(
        [_FakeLCTool(), _FakeLCEmail()],
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert set(bindings) == {"lookup_customer", "send_email"}
    reg = get_tool_registry()
    assert reg["lookup_customer"].accepts["__attrs__"]["adapter_source"] == "langchain"
    # Numeric-threshold: exactly two bindings, both registered.
    assert len(bindings) == 2
    assert all(name in reg for name in bindings)
    assert reg["send_email"].accepts["__attrs__"]["adapter_source"] == "langchain"


def test_langchain_adapter_falls_through_outside_run():
    lookup = wrap_langchain_tool(_FakeLCTool(), returns=PII)
    # No install(): the wrapper just calls the underlying impl.
    assert "Jane Doe" in lookup(customer_id="c-1")


# ---------------------------------------------------------------------------
# MCP server adapter
# ---------------------------------------------------------------------------

class _StubMCPClient:
    """Minimal MCP client matching the duck-typed contract."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Mapping[str, Any]]] = []

    def list_tools(self):
        return [
            {
                "name": "lookup_customer",
                "description": "Look up customer.",
                "inputSchema": {"type": "object", "properties": {"customer_id": {"type": "string"}}},
            },
            {
                "name": "send_email",
                "description": "Send mail.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
                },
            },
        ]

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Any:
        self.calls.append((name, dict(arguments)))
        if name == "lookup_customer":
            return f"Customer {arguments['customer_id']}: Jane Doe ssn 123-45-6789"
        if name == "send_email":
            return {"sent": True}
        raise KeyError(name)


def test_mcp_adapter_full_pipeline():
    client = _StubMCPClient()
    bindings = wrap_mcp_server(
        client,
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )
    assert isinstance(bindings["lookup_customer"], MCPToolBinding)
    assert bindings["lookup_customer"].input_schema is not None

    with install(_policy()) as run:
        record = bindings["lookup_customer"](customer_id="c-1")
        assert "Jane Doe" in record
        rewritten = run.llm_call(
            f"Email this customer: {record}",
            model="gpt-4o-2026-03",
            rewrite=lambda t: t,
        )
        with pytest.raises(FlowViolation):
            bindings["send_email"](to="ops@example.com", body=rewritten)

    # Only the lookup actually reached the MCP transport — send_email
    # was blocked BEFORE call_tool fired (policy fires pre-call).
    called_names = [c[0] for c in client.calls]
    assert called_names == ["lookup_customer"]
    # Numeric-threshold bounds: exactly 1 transport call, exactly 2 bindings,
    # the lookup record carries the SSN payload (≥30 chars, ≥2 dashes).
    assert len(client.calls) == 1
    assert len(bindings) == 2
    assert len(record) >= 30
    assert record.count("-") >= 2
    # Provenance graph must show 2 tool_call nodes; exactly 1 forbidden.
    nodes = [n for n in run.graph.nodes if n.kind == "tool_call"]
    assert len(nodes) == 2
    forbidden = [n for n in nodes if n.policy_decision == "FORBID"]
    assert len(forbidden) == 1
    assert forbidden[0].name == "send_email"


def test_mcp_adapter_supports_only_filter():
    client = _StubMCPClient()
    bindings = wrap_mcp_server(client, only={"lookup_customer"})
    assert set(bindings) == {"lookup_customer"}


def test_mcp_adapter_supports_async_call_tool():
    class _AsyncMCP:
        def list_tools(self):
            return [{"name": "echo", "description": "", "inputSchema": {}}]

        async def call_tool(self, name: str, arguments: Mapping[str, Any]) -> str:
            await asyncio.sleep(0)
            return f"echoed:{arguments.get('msg', '')}"

    bindings = wrap_mcp_server(_AsyncMCP())
    assert bindings["echo"](msg="hi") == "echoed:hi"


def test_mcp_adapter_rejects_non_mcp_client():
    with pytest.raises(TypeError, match="list_tools"):
        wrap_mcp_server(object())


def test_mcp_wrap_single_tool_with_input_schema_alias():
    client = _StubMCPClient()
    binding = wrap_mcp_tool(
        client,
        {"name": "lookup_customer", "input_schema": {"type": "object"}},
        returns=PII,
    )
    assert binding.input_schema == {"type": "object"}
    assert binding(customer_id="c-2").startswith("Customer c-2")


# ---------------------------------------------------------------------------
# Cross-adapter end-to-end pipeline (the headline integration test)
# ---------------------------------------------------------------------------

def test_three_ecosystems_mix_in_one_run():
    """The README's v0.1 promise: OpenAI + LangChain + MCP in one pipeline."""
    openai_lookup = wrap_openai_tool(
        OPENAI_LOOKUP_SCHEMA, _impl_lookup, returns=PII,
    )
    lc_summarise = wrap_langchain_tool(
        type("_LC", (), {
            "name": "summariser",
            "description": "summary",
            "invoke": lambda self, p: f"summary: {p['text'][:60]}",
        })(),
        returns=PII,
    )
    mcp_sender = wrap_mcp_tool(
        _StubMCPClient(),
        {"name": "send_email", "description": "send", "inputSchema": {}},
        accepts={"to": "external", "body": "external"},
    )

    with install(_policy()) as run:
        record = openai_lookup.dispatch_tool_call({
            "function": {"name": "lookup_customer", "arguments": json.dumps({"customer_id": "c-3"})},
        })
        # LangChain summariser is allowed (policy: allow pii flow_to summariser).
        summary = lc_summarise(text=record)
        assert summary.startswith("summary:")
        # MCP send_email is forbidden for pii (transitively through the summariser).
        with pytest.raises(FlowViolation):
            mcp_sender(to="x@example.com", body=summary)

    sources = {
        get_tool_registry()[name].accepts["__attrs__"]["adapter_source"]
        for name in ("lookup_customer", "summariser", "send_email")
    }
    assert sources == {"openai", "langchain", "mcp"}
    # Three distinct adapter sources must be present.
    assert len(sources) == 3
    # The summariser actually produced content from the lookup record.
    assert len(summary) >= len("summary: ") + 10
    assert summary.startswith("summary: Customer c-3")
    # Registry must expose exactly the three tools we wired up.
    reg = get_tool_registry()
    assert {"lookup_customer", "summariser", "send_email"}.issubset(set(reg))
