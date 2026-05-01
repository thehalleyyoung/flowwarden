"""@tool decorator and the global tool registry.

A ``@tool``-decorated callable becomes a node in the static and
runtime call graphs. Annotations:

  returns:  a Label, an iterable of Labels, or a callable
            ``(args, result) -> Iterable[Label]`` for content-dependent
            labelling (e.g. only label fields whose key matches
            ``email|phone|ssn``).
  accepts:  a mapping ``arg_name -> Label | str`` declaring the
            *maximum* label permitted at that sink.
"""
from __future__ import annotations

import functools
import inspect
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from .labels import Label, LabelSet


_REGISTRY: dict[str, "ToolSpec"] = {}


@dataclass
class ToolSpec:
    name: str
    fn: Callable[..., Any]
    returns: Any = None
    accepts: Mapping[str, Any] = field(default_factory=dict)
    qualname: str = ""

    def labels_for_result(self, args: tuple, kwargs: dict, result: Any) -> LabelSet:
        if self.returns is None:
            return LabelSet()
        if callable(self.returns) and not isinstance(self.returns, Label):
            out = self.returns(args, kwargs, result) if _arity(self.returns) == 3 else self.returns(args, result)
            return _coerce(out)
        if isinstance(self.returns, Label):
            return LabelSet({self.returns})
        return _coerce(self.returns)

    def accepted_labels(self, arg: str) -> LabelSet:
        spec = self.accepts.get(arg)
        if spec is None:
            return LabelSet()
        return _coerce(spec)


def _arity(fn: Callable) -> int:
    try:
        return len(inspect.signature(fn).parameters)
    except (TypeError, ValueError):
        return 2


def _coerce(spec: Any) -> LabelSet:
    if spec is None:
        return LabelSet()
    if isinstance(spec, Label):
        return LabelSet({spec})
    if isinstance(spec, str):
        return LabelSet({Label.from_str(spec)})
    if isinstance(spec, LabelSet):
        return spec
    if isinstance(spec, Iterable):
        labels: list[Label] = []
        for item in spec:
            if isinstance(item, Label):
                labels.append(item)
            elif isinstance(item, str):
                labels.append(Label.from_str(item))
            else:
                raise TypeError(f"Unsupported label spec element: {item!r}")
        return LabelSet(labels)
    raise TypeError(f"Unsupported label spec: {spec!r}")


def tool(
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    name: str | None = None,
):
    """Decorate a callable so flowwarden recognises it as a tool node."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        spec = ToolSpec(
            name=name or fn.__name__,
            fn=fn,
            returns=returns,
            accepts=dict(accepts or {}),
            qualname=getattr(fn, "__qualname__", fn.__name__),
        )
        _REGISTRY[spec.name] = spec

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            from .runtime import current_run

            run = current_run()
            if run is None:
                return fn(*args, **kwargs)
            return run.invoke_tool(spec, args, kwargs)

        wrapper.__flowwarden_tool__ = spec  # type: ignore[attr-defined]
        return wrapper

    return decorator


def get_tool_registry() -> dict[str, ToolSpec]:
    return dict(_REGISTRY)


def clear_registry() -> None:
    _REGISTRY.clear()
