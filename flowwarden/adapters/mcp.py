"""MCP (Model Context Protocol) server adapter.

MCP servers expose tools over a JSON-RPC transport. Concretely, every
MCP client SDK we've audited exposes (or can expose) two operations:

* ``list_tools()`` -> sequence of ``{"name", "description",
  "inputSchema"}`` dicts.
* ``call_tool(name, arguments)`` -> tool result (often a list of
  ``content`` blocks; we pass the result through unchanged so policy
  evaluation sees whatever the MCP tool returned).

We duck-type both. Anything with those two attributes works — the
official ``mcp`` python SDK ``ClientSession``, the ``fastmcp`` server
driver, or a hand-rolled in-process stub that flowwarden's tests use.
We do NOT import any MCP SDK; the user wires the transport.

Asynchronous SDKs are also supported: if ``call_tool`` returns an
awaitable, :func:`MCPToolBinding` invokes it via ``asyncio.run`` so
flowwarden's synchronous policy machinery still works.
"""
from __future__ import annotations

import asyncio
import inspect
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence, runtime_checkable

from ._common import _Binding, _build_spec, _resolve_label_spec, _wrap_invoke


@runtime_checkable
class MCPClient(Protocol):  # pragma: no cover - structural typing
    def list_tools(self) -> Sequence[Mapping[str, Any]]: ...
    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Any: ...


def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return asyncio.get_event_loop().run_until_complete(value) if _has_running_loop() else asyncio.run(value)
    return value


def _has_running_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def _build_caller(client: Any, tool_name: str) -> Callable[..., Any]:
    """Return ``(*args, **kwargs) -> Any`` that hits ``client.call_tool``."""

    def caller(*args: Any, **kwargs: Any) -> Any:
        if args and not kwargs and len(args) == 1 and isinstance(args[0], Mapping):
            payload: Mapping[str, Any] = args[0]
        elif kwargs and not args:
            payload = dict(kwargs)
        elif not args and not kwargs:
            payload = {}
        else:
            raise TypeError(
                f"MCP tool {tool_name!r} expects a single mapping or keyword args, "
                f"got args={args!r}, kwargs={kwargs!r}"
            )
        result = client.call_tool(tool_name, dict(payload))
        return _maybe_await(result)

    caller.__name__ = f"mcp_{tool_name}"
    return caller


@dataclass
class MCPToolBinding(_Binding):
    """Single MCP tool binding."""

    description: str = ""
    input_schema: Mapping[str, Any] | None = None


def wrap_mcp_tool(
    client: Any,
    tool_schema: Mapping[str, Any],
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
) -> MCPToolBinding:
    """Wrap a single MCP tool schema bound to ``client.call_tool``."""
    name = tool_schema.get("name")
    if not name:
        raise ValueError("MCP tool schema missing 'name'")
    description = tool_schema.get("description", "") or ""
    input_schema = tool_schema.get("inputSchema") or tool_schema.get("input_schema")
    raw_fn = _build_caller(client, name)
    spec = _build_spec(
        name=name,
        fn=raw_fn,
        returns=returns,
        accepts=accepts,
        qualname=f"mcp:{name}",
        source="mcp",
    )
    invoke = _wrap_invoke(spec, raw_fn)
    return MCPToolBinding(
        spec=spec,
        invoke=invoke,
        source="mcp",
        schema=dict(tool_schema),
        description=description,
        input_schema=input_schema,
    )


def wrap_mcp_server(
    client: Any,
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    per_tool_returns: Mapping[str, Any] | None = None,
    per_tool_accepts: Mapping[str, Mapping[str, Any]] | None = None,
    only: Iterable[str] | None = None,
) -> dict[str, MCPToolBinding]:
    """Discover all tools from an MCP client and wrap each.

    ``only`` optionally restricts wrapping to a subset of tool names.
    """
    if not hasattr(client, "list_tools") or not hasattr(client, "call_tool"):
        raise TypeError(
            f"MCP client {client!r} must expose list_tools() and call_tool(name, args)"
        )
    tools = _maybe_await(client.list_tools())
    if isinstance(tools, Mapping) and "tools" in tools:
        # MCP wire format wraps the list under {"tools": [...]}
        tools = tools["tools"]
    only_set = set(only) if only is not None else None
    bindings: dict[str, MCPToolBinding] = {}
    for schema in tools:
        name = schema.get("name")
        if not name:
            continue
        if only_set is not None and name not in only_set:
            continue
        bindings[name] = wrap_mcp_tool(
            client,
            schema,
            returns=_resolve_label_spec(name, per_tool_returns, returns),
            accepts=_resolve_label_spec(name, per_tool_accepts, accepts),
        )
    return bindings
