"""OpenAI tool-calling adapter.

OpenAI's chat-completions ``tools=`` parameter takes a list of dicts
of the form::

    {
      "type": "function",
      "function": {
         "name": "lookup_customer",
         "description": "...",
         "parameters": { "type": "object", "properties": {...} },
      }
    }

The model emits ``tool_calls`` referencing those names with JSON
arguments; the application then dispatches to a Python implementation
and feeds the result back. flowwarden wraps the Python implementation
so that, when invoked under an ``AgentRun``, the call passes through
:meth:`AgentRun.invoke_tool` and the policy DSL applies.

We do NOT depend on ``openai`` at import time. The schema dict is the
contract, and a JSON-encoded ``tool_call`` (matching the OpenAI
``ChatCompletionMessageToolCall`` shape) can be dispatched via
:func:`OpenAIToolBinding.dispatch_tool_call`.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from ._common import _Binding, _build_spec, _resolve_label_spec, _wrap_invoke


def _validate_openai_schema(schema: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
    if not isinstance(schema, Mapping):
        raise TypeError(f"OpenAI tool schema must be a mapping, got {type(schema)!r}")
    if schema.get("type") != "function":
        raise ValueError("OpenAI tool schema must have type='function'")
    fn = schema.get("function")
    if not isinstance(fn, Mapping) or "name" not in fn:
        raise ValueError("OpenAI tool schema missing function.name")
    return str(fn["name"]), fn


@dataclass
class OpenAIToolBinding(_Binding):
    """Single-tool binding produced by :func:`wrap_openai_tool`."""

    def dispatch_tool_call(self, tool_call: Mapping[str, Any]) -> Any:
        """Execute an OpenAI ``tool_call`` payload through flowwarden.

        Accepts both the wire dict form (``{"function": {"name", "arguments"}}``)
        and the SDK object form (anything with a ``.function.arguments``
        attribute).
        """
        if isinstance(tool_call, Mapping):
            fn_payload = tool_call.get("function", {})
            name = fn_payload.get("name")
            raw_args = fn_payload.get("arguments")
        else:  # SDK-style object
            fn_payload = getattr(tool_call, "function", tool_call)
            name = getattr(fn_payload, "name", None)
            raw_args = getattr(fn_payload, "arguments", None)
        if name != self.spec.name:
            raise ValueError(
                f"tool_call name {name!r} does not match this binding ({self.spec.name!r})"
            )
        if isinstance(raw_args, str):
            kwargs = json.loads(raw_args) if raw_args else {}
        elif isinstance(raw_args, Mapping):
            kwargs = dict(raw_args)
        elif raw_args is None:
            kwargs = {}
        else:
            raise TypeError(f"unsupported tool_call.arguments type: {type(raw_args)!r}")
        return self.invoke(**kwargs)


def wrap_openai_tool(
    schema: Mapping[str, Any],
    impl: Callable[..., Any],
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
) -> OpenAIToolBinding:
    """Wrap an OpenAI tool schema + implementation.

    The returned :class:`OpenAIToolBinding` is callable: invoking it
    executes the implementation under flowwarden if a run is active,
    or directly otherwise.
    """
    name, fn_payload = _validate_openai_schema(schema)
    spec = _build_spec(
        name=name,
        fn=impl,
        returns=returns,
        accepts=accepts,
        qualname=f"openai:{name}",
        source="openai",
    )
    invoke = _wrap_invoke(spec, impl)
    return OpenAIToolBinding(spec=spec, invoke=invoke, source="openai", schema=dict(schema))


def wrap_openai_tools(
    schemas: Sequence[Mapping[str, Any]],
    impls: Mapping[str, Callable[..., Any]],
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    per_tool_returns: Mapping[str, Any] | None = None,
    per_tool_accepts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, OpenAIToolBinding]:
    """Bulk-wrap a list of OpenAI tool schemas plus a name→impl map."""
    bindings: dict[str, OpenAIToolBinding] = {}
    for schema in schemas:
        name, _ = _validate_openai_schema(schema)
        if name not in impls:
            raise KeyError(f"no implementation supplied for OpenAI tool {name!r}")
        bindings[name] = wrap_openai_tool(
            schema,
            impls[name],
            returns=_resolve_label_spec(name, per_tool_returns, returns),
            accepts=_resolve_label_spec(name, per_tool_accepts, accepts),
        )
    return bindings


def discover_openai_tools(
    bindings: Mapping[str, OpenAIToolBinding],
) -> list[Mapping[str, Any]]:
    """Return the OpenAI tool-schema list to pass back to the SDK.

    Useful after wrapping: the bindings own the schemas, so callers
    don't need to plumb them separately.
    """
    return [b.schema for b in bindings.values()]
