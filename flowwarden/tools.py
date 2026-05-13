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
import types
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Mapping

from .labels import Label, LabelSet


@dataclass(frozen=True)
class ToolResult:
    """Typed, read-only bundle passed to single-argument ``returns=`` callables.

    Supports both attribute access (``tr.args``) and mapping-style key access
    (``tr["result"]``) so callables can use whichever style is natural.
    """

    args: tuple
    kwargs: Mapping[str, Any]
    result: Any
    bound_signature: inspect.BoundArguments | None = None

    def __post_init__(self) -> None:
        # Snapshot kwargs as an immutable proxy so callers cannot mutate
        # the live invocation state and reads always see the snapshot.
        if not isinstance(self.kwargs, types.MappingProxyType):
            object.__setattr__(self, "kwargs", types.MappingProxyType(dict(self.kwargs)))

    # ------------------------------------------------------------------
    # Mapping protocol
    # ------------------------------------------------------------------

    _FIELDS = ("args", "kwargs", "result", "bound_signature")

    def __getitem__(self, key: str) -> Any:
        if key not in self._FIELDS:
            raise KeyError(key)
        return getattr(self, key)

    def __iter__(self) -> Iterator[str]:
        return iter(self._FIELDS)

    def __len__(self) -> int:
        return len(self._FIELDS)

    def keys(self):
        return list(self._FIELDS)

    def items(self):
        return [(k, self[k]) for k in self._FIELDS]

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default


@dataclass(frozen=True)
class DeclaredLabels:
    """Immutable snapshot of the label annotations declared on a tool.

    Attributes:
        returns:          Static label set produced by the tool.  Empty when
                          ``returns=`` was not set or when it is a dynamic
                          callable (check ``returns_is_dynamic``).
        returns_is_dynamic: True when ``returns=`` was given a callable rather
                            than a label literal; the runtime computes labels
                            per-call, so no static set is available.
        accepts:          Per-argument accepted label sets (from ``accepts=``).
    """

    returns: LabelSet
    returns_is_dynamic: bool
    accepts: dict[str, LabelSet]

    def names(self) -> set[str]:
        """Return the set of all label names declared on this tool."""
        result: set[str] = {lbl.name for lbl in self.returns}
        for ls in self.accepts.values():
            result.update(lbl.name for lbl in ls)
        return result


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
            arity = _arity(self.returns)
            if arity == 1:
                bound = _try_bind(self.fn, args, kwargs)
                tr = ToolResult(args=args, kwargs=kwargs, result=result, bound_signature=bound)
                out = self.returns(tr)
            elif arity == 3:
                out = self.returns(args, kwargs, result)
            else:
                out = self.returns(args, result)
            return _coerce(out)
        if isinstance(self.returns, Label):
            return LabelSet({self.returns})
        return _coerce(self.returns)

    def accepted_labels(self, arg: str) -> LabelSet:
        spec = self.accepts.get(arg)
        if spec is None:
            return LabelSet()
        return _coerce(spec)

    def declared_labels(self) -> DeclaredLabels:
        """Return a static snapshot of this tool's label annotations."""
        is_dynamic = callable(self.returns) and not isinstance(self.returns, Label)
        if is_dynamic:
            returns_ls = LabelSet()
        else:
            returns_ls = _coerce(self.returns) if self.returns is not None else LabelSet()
        accepts_map = {arg: _coerce(spec) for arg, spec in (self.accepts or {}).items()}
        return DeclaredLabels(
            returns=returns_ls,
            returns_is_dynamic=is_dynamic,
            accepts=accepts_map,
        )

    def expected_violations(
        self,
        policy: Any,
        *,
        sink_name: str | None = None,
        sink_kind: str = "tool",
    ) -> list[tuple[Any, Any]]:
        """Evaluate which policy decisions fire when this tool's labels flow to *sink*.

        Returns a list of ``(rule, Decision)`` pairs, mirroring
        ``Policy.evaluate_flow``.
        """
        decl = self.declared_labels()
        if not decl.returns or decl.returns_is_dynamic:
            return []
        name = sink_name or self.name
        return policy.evaluate_flow(decl.returns, kind=sink_kind, name=name)


def _arity(fn: Callable) -> int:
    try:
        return len(inspect.signature(fn).parameters)
    except (TypeError, ValueError):
        return 2


def _try_bind(fn: Callable, args: tuple, kwargs: dict) -> inspect.BoundArguments | None:
    """Try to bind *args*/*kwargs* to *fn*'s signature; return None on failure."""
    try:
        sig = inspect.signature(fn)
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
        return bound
    except TypeError:
        return None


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
        wrapper.declared_labels = spec.declared_labels  # type: ignore[attr-defined]
        wrapper.expected_violations = spec.expected_violations  # type: ignore[attr-defined]
        return wrapper

    return decorator


def get_tool_registry() -> dict[str, ToolSpec]:
    return dict(_REGISTRY)


def clear_registry() -> None:
    _REGISTRY.clear()
