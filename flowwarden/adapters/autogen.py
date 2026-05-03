"""AutoGen tool adapter (no ``autogen`` import required).

AutoGen ships in two major lineages and we duck-type both:

* **AutoGen 0.2 / pyautogen** — tools are plain Python callables
  registered on a ``ConversableAgent`` via
  ``register_for_llm()`` + ``register_for_execution()`` or via the
  ``register_function`` helper. Each registered function carries a
  JSON-schema-like dict (under ``llm_config`` / ``function_map``) that
  describes ``name`` / ``description`` / ``parameters``.
* **AutoGen 0.4+ / autogen-core** — tools are ``BaseTool`` /
  ``FunctionTool`` instances with ``.name`` / ``.description`` /
  ``.schema`` and ``.run(args, cancellation_token)`` /
  ``.run_json(args, cancellation_token)`` methods, both async.

The adapter accepts any object with a name plus a callable execution
hook (``run`` / ``run_json`` / ``func`` / ``__call__``). For async
``run`` returns we transparently drive the coroutine with
``asyncio.run`` so flowwarden's synchronous policy engine sees a plain
value.

We do NOT import autogen — the contract is ``.name`` / ``.description``
plus a callable. A ``ConversableAgent``'s ``function_map`` (a
``dict[str, Callable]`` keyed by tool name) is also accepted via
:func:`wrap_autogen_agent`.
"""
from __future__ import annotations

import asyncio
import inspect
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from ._common import _Binding, _build_spec, _resolve_label_spec, _wrap_invoke


def _maybe_await(value: Any) -> Any:
    """Drive a coroutine to completion if AutoGen handed us one.

    When called from outside any event loop we use ``asyncio.run``.
    When called from within a running loop (rare but legal — e.g. an
    ``async def`` test that drives the synchronous adapter) we offload
    the coroutine onto a worker thread with its own loop so we never
    re-enter the caller's loop.
    """
    if not inspect.isawaitable(value):
        return value
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(value)
    import threading

    box: dict[str, Any] = {}

    def _runner() -> None:
        loop = asyncio.new_event_loop()
        try:
            box["result"] = loop.run_until_complete(value)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc
        finally:
            loop.close()

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    t.join()
    if "error" in box:
        raise box["error"]
    return box.get("result")


def _resolve_callable(ag_tool: Any) -> Callable[..., Any]:
    """Pick the best execution method from an AutoGen-shaped tool.

    For AutoGen 0.4 ``FunctionTool`` we prefer ``.run_json`` (which
    accepts a JSON-shaped mapping) over ``.run`` (which expects a
    pydantic args model). For 0.2 registered functions ``.func`` /
    ``__call__`` is the underlying Python callable.
    """
    for attr in ("func", "_func", "_call", "run_json", "run", "__call__"):
        candidate = getattr(ag_tool, attr, None)
        if attr == "__call__" and not callable(ag_tool):
            continue
        if callable(candidate):
            return _adapt_callable(attr, candidate)
    if callable(ag_tool):
        return ag_tool
    raise TypeError(
        f"AutoGen tool {ag_tool!r} has no callable .func/.run/.run_json"
    )


def _adapt_callable(attr_name: str, raw: Callable[..., Any]) -> Callable[..., Any]:
    """Normalise AutoGen's per-method conventions to ``(*args, **kwargs)``.

    * ``.func`` / ``_func`` / ``_call`` are plain Python callables —
      pass arguments straight through.
    * ``.run_json(args, cancellation_token=None)`` and
      ``.run(args, cancellation_token=None)`` accept a single mapping;
      we coerce kwargs into a dict and tolerate the extra
      ``cancellation_token`` argument by passing ``None``.
    * Either may be async; ``_maybe_await`` synchronises the result.
    """
    if attr_name in {"func", "_func", "_call"}:

        def direct(*args: Any, **kwargs: Any) -> Any:
            return _maybe_await(raw(*args, **kwargs))

        direct.__name__ = getattr(raw, "__name__", "autogen_func")
        return direct

    def adapter(*args: Any, **kwargs: Any) -> Any:
        if args and not kwargs and len(args) == 1:
            payload = args[0]
        elif kwargs and not args:
            payload = dict(kwargs)
        elif not args and not kwargs:
            payload = {}
        else:
            payload = dict(kwargs)
            if len(args) == 1 and isinstance(args[0], Mapping):
                payload = {**args[0], **payload}
        # Try the (args, cancellation_token) signature first; if the
        # underlying callable doesn't take a cancellation token, retry
        # with just the payload.
        try:
            result = raw(payload, None)
        except TypeError:
            result = raw(payload)
        return _maybe_await(result)

    adapter.__name__ = f"autogen_{attr_name}"
    return adapter


@dataclass
class AutoGenToolBinding(_Binding):
    """Single-tool binding produced by :func:`wrap_autogen_tool`."""

    description: str = ""
    parameters: Mapping[str, Any] | None = None


def _extract_parameters(ag_tool: Any) -> Mapping[str, Any] | None:
    """Pull a JSON-schema-ish ``parameters`` blob if AutoGen exposes one."""
    for attr in ("parameters", "schema", "input_schema", "args_schema"):
        value = getattr(ag_tool, attr, None)
        if isinstance(value, Mapping):
            return dict(value)
    return None


def wrap_autogen_tool(
    ag_tool: Any,
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    name: str | None = None,
    description: str | None = None,
) -> AutoGenToolBinding:
    """Wrap an AutoGen-shaped tool object or plain callable.

    For 0.2 plain callables that lack ``.name`` you may pass ``name=``
    explicitly; otherwise we fall back to ``__name__``.
    """
    resolved_name = (
        name
        or getattr(ag_tool, "name", None)
        or getattr(ag_tool, "__name__", None)
    )
    if not resolved_name:
        raise ValueError(f"cannot determine name for AutoGen tool {ag_tool!r}")
    desc = description if description is not None else (
        getattr(ag_tool, "description", "") or ""
    )
    parameters = _extract_parameters(ag_tool)
    raw_fn = _resolve_callable(ag_tool)
    spec = _build_spec(
        name=resolved_name,
        fn=raw_fn,
        returns=returns,
        accepts=accepts,
        qualname=f"autogen:{resolved_name}",
        source="autogen",
    )
    invoke = _wrap_invoke(spec, raw_fn)
    return AutoGenToolBinding(
        spec=spec,
        invoke=invoke,
        source="autogen",
        schema={
            "name": resolved_name,
            "description": desc,
            "parameters": parameters or {},
        },
        description=desc,
        parameters=parameters,
    )


def wrap_autogen_tools(
    ag_tools: Iterable[Any],
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    per_tool_returns: Mapping[str, Any] | None = None,
    per_tool_accepts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, AutoGenToolBinding]:
    """Bulk-wrap an iterable of AutoGen tools."""
    bindings: dict[str, AutoGenToolBinding] = {}
    for ag_tool in ag_tools:
        name = (
            getattr(ag_tool, "name", None)
            or getattr(ag_tool, "__name__", "<anon>")
        )
        bindings[name] = wrap_autogen_tool(
            ag_tool,
            returns=_resolve_label_spec(name, per_tool_returns, returns),
            accepts=_resolve_label_spec(name, per_tool_accepts, accepts),
        )
    return bindings


def wrap_autogen_agent(
    agent: Any,
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    per_tool_returns: Mapping[str, Any] | None = None,
    per_tool_accepts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, AutoGenToolBinding]:
    """Wrap every tool registered on an AutoGen agent.

    Supports both lineages:
    * 0.2 ``ConversableAgent`` exposes ``.function_map: dict[str, Callable]``
      (and an ``llm_config["tools"]`` list of OpenAI-style schemas).
    * 0.4 ``AssistantAgent`` exposes ``.tools: list[BaseTool]``.
    """
    collected: list[Any] = []
    schemas_by_name: dict[str, Mapping[str, Any]] = {}

    fmap = getattr(agent, "function_map", None)
    if isinstance(fmap, Mapping) and fmap:
        # AutoGen 0.2: function_map is name -> callable.
        # llm_config["tools"] (or llm_config["functions"]) carries the schema.
        llm_cfg = getattr(agent, "llm_config", None)
        if isinstance(llm_cfg, Mapping):
            for entry in llm_cfg.get("tools", []) or []:
                fn_def = entry.get("function") if isinstance(entry, Mapping) else None
                if isinstance(fn_def, Mapping) and "name" in fn_def:
                    schemas_by_name[fn_def["name"]] = fn_def
            for entry in llm_cfg.get("functions", []) or []:
                if isinstance(entry, Mapping) and "name" in entry:
                    schemas_by_name[entry["name"]] = entry
        for fname, fn in fmap.items():
            schema = schemas_by_name.get(fname, {})
            collected.append(_NamedCallable(
                name=fname,
                fn=fn,
                description=schema.get("description", "") if isinstance(schema, Mapping) else "",
                parameters=schema.get("parameters") if isinstance(schema, Mapping) else None,
            ))

    tools = getattr(agent, "tools", None)
    if tools:
        collected.extend(tools)

    if not collected:
        raise TypeError(
            f"AutoGen agent {agent!r} exposes no .function_map or .tools to wrap"
        )

    return wrap_autogen_tools(
        collected,
        returns=returns,
        accepts=accepts,
        per_tool_returns=per_tool_returns,
        per_tool_accepts=per_tool_accepts,
    )


class _NamedCallable:
    """Tiny shim that gives a 0.2 plain callable a ``.name`` etc.

    Lets :func:`wrap_autogen_tool` treat raw callables registered via
    ``register_function`` identically to 0.4 ``BaseTool`` instances.
    """

    def __init__(
        self,
        *,
        name: str,
        fn: Callable[..., Any],
        description: str = "",
        parameters: Mapping[str, Any] | None = None,
    ) -> None:
        self.name = name
        self.func = fn
        self.description = description
        self.parameters = dict(parameters) if isinstance(parameters, Mapping) else None

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.func(*args, **kwargs)
