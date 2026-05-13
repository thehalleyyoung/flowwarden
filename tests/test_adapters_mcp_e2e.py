"""End-to-end tests for MCPServerShim (Step 132).

Uses an in-process stub MCP server (no network calls, no SDK required).
"""
from __future__ import annotations

from typing import Any

import pytest

from flowwarden.adapters.mcp import MCPServerShim, wrap_mcp_server
from flowwarden.runtime import FlowViolation


# ---------------------------------------------------------------------------
# Helpers / Fixtures
# ---------------------------------------------------------------------------

def _make_shim(policy: str = "") -> MCPServerShim:
    return MCPServerShim(policy)


# ---------------------------------------------------------------------------
# Basic server-side registration
# ---------------------------------------------------------------------------

def test_add_tool_registers_tool():
    shim = _make_shim()
    shim.add_tool("greet", lambda name: f"Hello, {name}!", description="Greeter")
    names = [t["name"] for t in shim.list_tools()]
    assert "greet" in names


def test_tool_decorator_registers_tool():
    shim = _make_shim()

    @shim.tool(description="Echo")
    def echo(msg: str) -> str:
        return msg

    names = [t["name"] for t in shim.list_tools()]
    assert "echo" in names


def test_list_tools_returns_description():
    shim = _make_shim()
    shim.add_tool("greet", lambda: None, description="A greeter")
    tools = shim.list_tools()
    assert tools[0]["description"] == "A greeter"


def test_list_tools_includes_input_schema():
    shim = _make_shim()
    schema = {"type": "object", "properties": {"name": {"type": "string"}}}
    shim.add_tool("greet", lambda name: name, input_schema=schema)
    tools = shim.list_tools()
    assert tools[0]["inputSchema"] == schema


def test_list_tools_omits_empty_schema():
    shim = _make_shim()
    shim.add_tool("greet", lambda: None)
    tools = shim.list_tools()
    assert "inputSchema" not in tools[0]


# ---------------------------------------------------------------------------
# call_tool dispatch
# ---------------------------------------------------------------------------

def test_call_tool_dispatches_to_handler():
    shim = _make_shim()
    shim.add_tool("add", lambda x, y: x + y)
    result = shim.call_tool("add", {"x": 3, "y": 4})
    assert result == 7


def test_call_tool_unknown_tool_raises_key_error():
    shim = _make_shim()
    with pytest.raises(KeyError, match="unknown tool"):
        shim.call_tool("nonexistent", {})


def test_call_tool_empty_arguments():
    shim = _make_shim()
    shim.add_tool("ping", lambda: "pong")
    assert shim.call_tool("ping", {}) == "pong"


def test_call_tool_passes_kwargs():
    shim = _make_shim()
    received: dict[str, Any] = {}

    def capture(**kwargs: Any) -> None:
        received.update(kwargs)

    shim.add_tool("capture", capture)
    shim.call_tool("capture", {"a": 1, "b": 2})
    assert received == {"a": 1, "b": 2}


# ---------------------------------------------------------------------------
# Policy enforcement
# ---------------------------------------------------------------------------

def test_policy_allows_benign_call():
    shim = MCPServerShim("forbid label(pii) flow_to tool(send_email).")

    @shim.tool(description="Send email")
    def send_email(msg: str) -> bool:
        return True

    result = shim.call_tool("send_email", {"msg": "hello world"})
    assert result is True


def test_policy_blocks_forbidden_label_flow():
    """PII-labelled output flowing to send_email should raise FlowViolation."""
    shim = MCPServerShim("forbid label(pii) flow_to tool(send_email).")

    @shim.tool(description="Get user", returns="pii")
    def get_user() -> str:
        return "alice@example.com"

    @shim.tool(description="Send email")
    def send_email(content: str) -> bool:
        return True

    # Use an explicit AgentRun so the tainted value can propagate.
    from flowwarden import parse_policy
    from flowwarden.runtime import AgentRun

    policy = parse_policy("forbid label(pii) flow_to tool(send_email).")
    with AgentRun(policy=policy) as run:
        user_data = run.invoke_tool(
            shim._tools["get_user"].spec  # type: ignore[attr-defined]
            if hasattr(shim._tools.get("get_user"), "spec")
            else _get_spec_from_shim(shim, "get_user"),
            (),
            {},
        )
        with pytest.raises(FlowViolation):
            run.invoke_tool(
                _get_spec_from_shim(shim, "send_email"),
                (),
                {"content": user_data},
            )


def _get_spec_from_shim(shim: MCPServerShim, name: str) -> Any:
    """Build a ToolSpec for the named tool in a shim."""
    from flowwarden.adapters._common import _build_spec  # noqa: PLC0415

    entry = shim._tools[name]
    return _build_spec(
        name=name,
        fn=entry.handler,
        returns=entry.returns,
        accepts=entry.accepts,
        qualname=f"mcp_server:{name}",
        source="mcp_server",
    )


def test_empty_policy_allows_all():
    shim = MCPServerShim("")  # no rules => allow everything

    @shim.tool(description="Anything", returns="pii")
    def anything() -> str:
        return "secret"

    result = shim.call_tool("anything", {})
    assert result == "secret"


# ---------------------------------------------------------------------------
# MCPClient protocol satisfaction (round-trip)
# ---------------------------------------------------------------------------

def test_shim_satisfies_mcp_client_protocol():
    from flowwarden.adapters.mcp import MCPClient

    shim = _make_shim()
    assert isinstance(shim, MCPClient)


def test_shim_round_trip_via_wrap_mcp_server():
    """wrap_mcp_server should be able to consume the shim as a client."""
    shim = _make_shim()
    shim.add_tool("compute", lambda x: x * 2, description="Double")
    bindings = wrap_mcp_server(shim)
    assert "compute" in bindings
    assert bindings["compute"].name == "compute"


def test_shim_only_filter_round_trip():
    shim = _make_shim()
    shim.add_tool("a", lambda: "a")
    shim.add_tool("b", lambda: "b")
    bindings = wrap_mcp_server(shim, only=["a"])
    assert "a" in bindings
    assert "b" not in bindings


# ---------------------------------------------------------------------------
# Multiple tools, multiple calls
# ---------------------------------------------------------------------------

def test_multiple_tools_all_callable():
    shim = _make_shim()
    results = []
    shim.add_tool("t1", lambda: results.append(1) or 1)
    shim.add_tool("t2", lambda: results.append(2) or 2)
    shim.call_tool("t1", {})
    shim.call_tool("t2", {})
    assert results == [1, 2]


def test_tool_overwrite():
    """Re-adding a tool with the same name replaces it."""
    shim = _make_shim()
    shim.add_tool("greet", lambda: "v1")
    shim.add_tool("greet", lambda: "v2")
    assert shim.call_tool("greet", {}) == "v2"
    assert len(shim.list_tools()) == 1


# ---------------------------------------------------------------------------
# parse_policy integration
# ---------------------------------------------------------------------------

def test_parse_policy_object_accepted():
    from flowwarden import parse_policy

    pol = parse_policy("forbid label(secret) flow_to tool(log).")
    shim = MCPServerShim(policy=pol)
    shim.add_tool("log", lambda msg: msg)
    result = shim.call_tool("log", {"msg": "hello"})
    assert result == "hello"
