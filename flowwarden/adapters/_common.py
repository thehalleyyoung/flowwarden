"""Shared helpers for the OpenAI / LangChain / MCP adapters."""
from __future__ import annotations

import functools
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from ..labels import Label, LabelSet
from ..tools import ToolSpec, _REGISTRY


@dataclass
class _Binding:
    """Common binding: a flowwarden ToolSpec plus the call wrapper."""

    spec: ToolSpec
    invoke: Callable[..., Any]
    source: str = "external"
    schema: Mapping[str, Any] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.spec.name

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.invoke(*args, **kwargs)


def _coerce_returns(returns: Any) -> Any:
    """Pass-through; ``ToolSpec`` already understands the same shapes."""
    return returns


def _coerce_accepts(accepts: Mapping[str, Any] | None) -> dict[str, Any]:
    return dict(accepts or {})


def _build_spec(
    *,
    name: str,
    fn: Callable[..., Any],
    returns: Any,
    accepts: Mapping[str, Any] | None,
    qualname: str | None = None,
    source: str = "external",
) -> ToolSpec:
    spec = ToolSpec(
        name=name,
        fn=fn,
        returns=_coerce_returns(returns),
        accepts=_coerce_accepts(accepts),
        qualname=qualname or name,
    )
    # Stamp the adapter source onto the accepts mapping so tests and
    # introspection can identify which ecosystem a registered tool came
    # from. Stored under the ``__attrs__`` key the runtime already reads.
    attrs = dict(spec.accepts.get("__attrs__", {}))
    attrs.setdefault("adapter_source", source)
    spec.accepts = {**spec.accepts, "__attrs__": attrs}
    _REGISTRY[name] = spec
    return spec


def _wrap_invoke(spec: ToolSpec, raw_fn: Callable[..., Any]) -> Callable[..., Any]:
    """Return a wrapper that routes through ``current_run`` if active."""

    @functools.wraps(raw_fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        from ..runtime import current_run

        run = current_run()
        if run is None:
            return raw_fn(*args, **kwargs)
        return run.invoke_tool(spec, args, kwargs)

    wrapper.__flowwarden_tool__ = spec  # type: ignore[attr-defined]
    return wrapper


def _resolve_label_spec(
    name: str,
    per_tool: Mapping[str, Any] | None,
    fallback: Any,
) -> Any:
    """Look up a per-tool override, else return the global fallback."""
    if per_tool and name in per_tool:
        return per_tool[name]
    return fallback
