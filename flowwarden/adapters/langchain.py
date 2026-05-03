"""LangChain tool adapter (no langchain import required).

LangChain ``BaseTool`` / ``StructuredTool`` instances expose:

* ``.name`` (str)
* ``.description`` (str)
* ``.args_schema`` (optional pydantic model) — we do not require it.
* one of ``.invoke(input, config=None)``, ``.run(tool_input)``, or
  ``._run(*args, **kwargs)`` to actually execute.

We duck-type the contract so a user can hand us either a real
LangChain tool, a custom ``StructuredTool``, or a tiny dataclass with
the same methods. The adapter routes through flowwarden the same way
the OpenAI adapter does.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from ._common import _Binding, _build_spec, _resolve_label_spec, _wrap_invoke


def _resolve_callable(lc_tool: Any) -> Callable[..., Any]:
    """Pick the best execution method from a LangChain-shaped tool."""
    for attr in ("invoke", "run", "_run", "func", "_call"):
        candidate = getattr(lc_tool, attr, None)
        if callable(candidate):
            return _adapt_callable(attr, candidate)
    if callable(lc_tool):
        return lc_tool
    raise TypeError(
        f"LangChain tool {lc_tool!r} has no callable .invoke/.run/._run/.func"
    )


def _adapt_callable(attr_name: str, raw: Callable[..., Any]) -> Callable[..., Any]:
    """Normalise LangChain's per-method conventions to (**kwargs)."""

    if attr_name in {"_run", "func", "_call"}:
        return raw

    # ``.invoke(input, config=None)`` and ``.run(tool_input)`` both take a
    # single positional argument that is either a dict of kwargs or a
    # single string. We accept both calling conventions from flowwarden's
    # side and translate.
    def adapter(*args: Any, **kwargs: Any) -> Any:
        if args and not kwargs and len(args) == 1:
            return raw(args[0])
        if kwargs and not args:
            return raw(dict(kwargs))
        if args and kwargs:
            payload = dict(kwargs)
            if len(args) == 1 and isinstance(args[0], Mapping):
                payload = {**args[0], **payload}
                return raw(payload)
        return raw(*args, **kwargs)

    return adapter


@dataclass
class LangChainToolBinding(_Binding):
    """Single-tool binding produced by :func:`wrap_langchain_tool`."""

    description: str = ""


def wrap_langchain_tool(
    lc_tool: Any,
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    name: str | None = None,
) -> LangChainToolBinding:
    """Wrap a LangChain-shaped tool object."""
    resolved_name = name or getattr(lc_tool, "name", None) or getattr(lc_tool, "__name__", None)
    if not resolved_name:
        raise ValueError(f"cannot determine name for LangChain tool {lc_tool!r}")
    description = getattr(lc_tool, "description", "") or ""
    raw_fn = _resolve_callable(lc_tool)
    spec = _build_spec(
        name=resolved_name,
        fn=raw_fn,
        returns=returns,
        accepts=accepts,
        qualname=f"langchain:{resolved_name}",
        source="langchain",
    )
    invoke = _wrap_invoke(spec, raw_fn)
    return LangChainToolBinding(
        spec=spec,
        invoke=invoke,
        source="langchain",
        schema={"name": resolved_name, "description": description},
        description=description,
    )


def wrap_langchain_tools(
    lc_tools: Iterable[Any],
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    per_tool_returns: Mapping[str, Any] | None = None,
    per_tool_accepts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, LangChainToolBinding]:
    """Bulk-wrap an iterable of LangChain tools."""
    bindings: dict[str, LangChainToolBinding] = {}
    for lc_tool in lc_tools:
        name = getattr(lc_tool, "name", None) or getattr(lc_tool, "__name__", "<anon>")
        bindings[name] = wrap_langchain_tool(
            lc_tool,
            returns=_resolve_label_spec(name, per_tool_returns, returns),
            accepts=_resolve_label_spec(name, per_tool_accepts, accepts),
        )
    return bindings
