"""CrewAI tool adapter (no ``crewai`` import required).

CrewAI ships two tool shapes that flowwarden needs to handle:

* ``crewai.tools.BaseTool`` subclasses — pydantic models that expose
  ``.name`` / ``.description`` / ``.args_schema`` and an abstract
  ``._run(*args, **kwargs)`` method, optionally a public ``.run()``
  wrapper that validates pydantic args.
* The ``crewai.tools.tool`` decorator — wraps a plain function in a
  ``Tool``-like object whose ``.name`` defaults to the function name
  and whose ``.func`` / ``._run`` / ``.run`` is the original callable.

We duck-type both. Anything with ``.name`` and one of
``run``/``_run``/``func``/``__call__`` works — a real CrewAI tool, a
hand-rolled subclass for unit tests, or a pydantic-free dataclass
mimicking the contract.

The adapter follows the same pattern as ``flowwarden.adapters.langchain``
and registers tools in the global registry tagged with
``adapter_source="crewai"`` so static analysis and the policy DSL see
CrewAI tools alongside ``@tool``-decorated Python tools.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from ._common import _Binding, _build_spec, _resolve_label_spec, _wrap_invoke


def _resolve_callable(crew_tool: Any) -> Callable[..., Any]:
    """Pick the best execution method from a CrewAI-shaped tool.

    Order matters: CrewAI's public surface is ``.run()`` (which may
    validate args via ``args_schema``); ``._run()`` is the abstract
    implementation hook that subclasses override; ``.func`` is set by
    the ``@tool`` decorator. We prefer ``_run`` because it is the
    method authors actually implement, sidestepping pydantic validation
    that would re-coerce keyword args we already normalised.
    """
    for attr in ("_run", "run", "func", "__call__"):
        candidate = getattr(crew_tool, attr, None)
        if attr == "__call__" and not callable(crew_tool):
            continue
        if callable(candidate):
            return _adapt_callable(attr, candidate, crew_tool)
    if callable(crew_tool):
        return crew_tool
    raise TypeError(
        f"CrewAI tool {crew_tool!r} has no callable .run/._run/.func"
    )


def _adapt_callable(
    attr_name: str, raw: Callable[..., Any], owner: Any
) -> Callable[..., Any]:
    """Normalise CrewAI's per-method conventions to ``(*args, **kwargs)``.

    ``.run()`` on a real CrewAI BaseTool accepts a JSON-serializable
    payload (string or mapping); ``._run()`` is called with kwargs
    matching ``args_schema``. ``__call__`` defers to ``run``. We accept
    either calling convention from flowwarden's side and translate
    intelligently.
    """
    if attr_name in {"_run", "func"}:
        return raw

    def adapter(*args: Any, **kwargs: Any) -> Any:
        if args and not kwargs and len(args) == 1:
            payload = args[0]
            if isinstance(payload, Mapping):
                try:
                    return raw(**payload)
                except TypeError:
                    return raw(payload)
            return raw(payload)
        if kwargs and not args:
            try:
                return raw(**kwargs)
            except TypeError:
                return raw(dict(kwargs))
        return raw(*args, **kwargs)

    adapter.__name__ = getattr(raw, "__name__", "crewai_run")
    return adapter


@dataclass
class CrewAIToolBinding(_Binding):
    """Single-tool binding produced by :func:`wrap_crewai_tool`."""

    description: str = ""
    args_schema: Any | None = None


def wrap_crewai_tool(
    crew_tool: Any,
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    name: str | None = None,
) -> CrewAIToolBinding:
    """Wrap a CrewAI-shaped tool object."""
    resolved_name = (
        name
        or getattr(crew_tool, "name", None)
        or getattr(crew_tool, "__name__", None)
    )
    if not resolved_name:
        raise ValueError(f"cannot determine name for CrewAI tool {crew_tool!r}")
    description = getattr(crew_tool, "description", "") or ""
    args_schema = getattr(crew_tool, "args_schema", None)
    raw_fn = _resolve_callable(crew_tool)
    spec = _build_spec(
        name=resolved_name,
        fn=raw_fn,
        returns=returns,
        accepts=accepts,
        qualname=f"crewai:{resolved_name}",
        source="crewai",
    )
    invoke = _wrap_invoke(spec, raw_fn)
    return CrewAIToolBinding(
        spec=spec,
        invoke=invoke,
        source="crewai",
        schema={"name": resolved_name, "description": description},
        description=description,
        args_schema=args_schema,
    )


def wrap_crewai_tools(
    crew_tools: Iterable[Any],
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    per_tool_returns: Mapping[str, Any] | None = None,
    per_tool_accepts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, CrewAIToolBinding]:
    """Bulk-wrap an iterable of CrewAI tools."""
    bindings: dict[str, CrewAIToolBinding] = {}
    for crew_tool in crew_tools:
        name = (
            getattr(crew_tool, "name", None)
            or getattr(crew_tool, "__name__", "<anon>")
        )
        bindings[name] = wrap_crewai_tool(
            crew_tool,
            returns=_resolve_label_spec(name, per_tool_returns, returns),
            accepts=_resolve_label_spec(name, per_tool_accepts, accepts),
        )
    return bindings


def wrap_crewai_agent(
    agent: Any,
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    per_tool_returns: Mapping[str, Any] | None = None,
    per_tool_accepts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, CrewAIToolBinding]:
    """Wrap every tool attached to a CrewAI ``Agent`` (or ``Crew``).

    Real CrewAI ``Agent`` and ``Crew`` objects expose ``.tools`` as a
    list of ``BaseTool`` instances. ``Crew`` objects also expose
    ``.agents``; we recurse so a single call wraps every tool in the
    crew. Duck-typed: any object with ``.tools`` (and optionally
    ``.agents``) works.
    """
    seen: dict[int, Any] = {}

    def _collect(obj: Any) -> list[Any]:
        if id(obj) in seen:
            return []
        seen[id(obj)] = obj
        out: list[Any] = []
        tools = getattr(obj, "tools", None)
        if tools:
            out.extend(tools)
        agents = getattr(obj, "agents", None)
        if agents:
            for sub in agents:
                out.extend(_collect(sub))
        return out

    collected = _collect(agent)
    if not collected:
        raise TypeError(
            f"CrewAI agent/crew {agent!r} exposes no .tools to wrap"
        )
    return wrap_crewai_tools(
        collected,
        returns=returns,
        accepts=accepts,
        per_tool_returns=per_tool_returns,
        per_tool_accepts=per_tool_accepts,
    )
