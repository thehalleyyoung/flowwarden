"""Anthropic Messages tool-calling adapter with streaming support.

Anthropic's tool-use streaming protocol is event-based rather than
delta-based like OpenAI's.  The model emits a sequence of server-sent
events (SSEs) whose ``type`` field drives the accumulator state machine:

.. code-block:: text

    content_block_start   (index=N, content_block.type="tool_use",
                           content_block.id=..., content_block.name=...)
    content_block_delta   (index=N, delta.type="input_json_delta",
                           delta.partial_json="{...fragment...}")
    ...more input_json_delta...
    content_block_stop    (index=N)

A non-streaming response carries a ``content`` list of blocks, each block
being either ``{"type":"text","text":...}`` or
``{"type":"tool_use","id":...,"name":...,"input":{...}}``.

We do NOT import ``anthropic`` at module level. All types are accessed via
duck-typing / plain dicts so the adapter works offline and without the SDK.

**Usage (streaming)**::

    acc = AnthropicStreamingToolCallAccumulator()
    for event in stream:          # SSE events as dicts or SDK objects
        acc.feed(event)
    tool_calls = acc.finish()     # list of completed tool-call dicts

    for tc in tool_calls:
        result = bindings[tc["name"]].dispatch_tool_call(tc)

Each completed tool-call dict has the shape::

    {"id": "toolu_...", "name": "...", "input": {...}}

which matches the ``content`` block shape in a non-streaming Anthropic
response, so dispatching is identical in both paths.

**Usage (non-streaming)**::

    tool_calls = extract_tool_use_blocks(response)
    for tc in tool_calls:
        result = bindings[tc["name"]].dispatch_tool_call(tc)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

from ._common import _Binding, _build_spec, _resolve_label_spec, _wrap_invoke


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get(obj: Any, key: str, default: Any = None) -> Any:
    """Read a field from a dict or SDK object."""
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _get_type(event: Any) -> str:
    return str(_get(event, "type") or "")


def _get_index(event: Any) -> int | None:
    raw = _get(event, "index")
    if raw is None:
        return None
    return int(raw)


def _content_block_from_event(event: Any) -> Any:
    """Return the ``content_block`` from a ``content_block_start`` event."""
    cb = _get(event, "content_block")
    return cb


def _delta_from_event(event: Any) -> Any:
    """Return the ``delta`` sub-object from a ``content_block_delta`` event."""
    return _get(event, "delta")


# ---------------------------------------------------------------------------
# Binding
# ---------------------------------------------------------------------------

@dataclass
class AnthropicToolBinding(_Binding):
    """Single-tool binding produced by :func:`wrap_anthropic_tool`.

    Each tool-call block emitted by the model (streaming or not) can be
    dispatched via :meth:`dispatch_tool_call`.
    """

    def dispatch_tool_call(self, tool_call: Mapping[str, Any] | Any) -> Any:
        """Execute an Anthropic tool-use block through flowwarden.

        Accepts both the wire dict form
        ``{"id": "toolu_...", "name": "...", "input": {...}}``
        and SDK object form.
        """
        if isinstance(tool_call, Mapping):
            name = tool_call.get("name")
            raw_input = tool_call.get("input", {})
        else:
            name = getattr(tool_call, "name", None)
            raw_input = getattr(tool_call, "input", {}) or {}

        if name != self.spec.name:
            raise ValueError(
                f"tool_call name {name!r} does not match this binding ({self.spec.name!r})"
            )
        if isinstance(raw_input, str):
            kwargs = json.loads(raw_input) if raw_input else {}
        elif isinstance(raw_input, Mapping):
            kwargs = dict(raw_input)
        elif raw_input is None:
            kwargs = {}
        else:
            raise TypeError(f"unsupported tool_call.input type: {type(raw_input)!r}")
        return self.invoke(**kwargs)


def wrap_anthropic_tool(
    tool_def: Mapping[str, Any],
    impl: Callable[..., Any],
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
) -> AnthropicToolBinding:
    """Wrap an Anthropic tool definition + implementation.

    ``tool_def`` is a dict with at least ``"name"`` (and optionally
    ``"description"`` and ``"input_schema"``), matching the shape expected
    by ``anthropic.Anthropic().messages.create(tools=...)``.

    The returned :class:`AnthropicToolBinding` is callable: invoking it
    executes the implementation under flowwarden if a run is active, or
    directly otherwise.
    """
    name = tool_def.get("name") if isinstance(tool_def, Mapping) else getattr(tool_def, "name", None)
    if not name:
        raise ValueError("Anthropic tool definition must have a 'name' field")
    spec = _build_spec(
        name=str(name),
        fn=impl,
        returns=returns,
        accepts=accepts,
        qualname=f"anthropic:{name}",
        source="anthropic",
    )
    invoke = _wrap_invoke(spec, impl)
    return AnthropicToolBinding(spec=spec, invoke=invoke, source="anthropic", schema=dict(tool_def))


def wrap_anthropic_tools(
    tool_defs: Sequence[Mapping[str, Any]],
    impls: Mapping[str, Callable[..., Any]],
    *,
    returns: Any = None,
    accepts: Mapping[str, Any] | None = None,
    per_tool_returns: Mapping[str, Any] | None = None,
    per_tool_accepts: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, AnthropicToolBinding]:
    """Bulk-wrap a list of Anthropic tool definitions plus a name→impl map."""
    bindings: dict[str, AnthropicToolBinding] = {}
    for tool_def in tool_defs:
        name = tool_def.get("name") if isinstance(tool_def, Mapping) else getattr(tool_def, "name", None)
        if not name:
            raise ValueError("Anthropic tool definition must have a 'name' field")
        name = str(name)
        if name not in impls:
            raise KeyError(f"no implementation supplied for Anthropic tool {name!r}")
        bindings[name] = wrap_anthropic_tool(
            tool_def,
            impls[name],
            returns=_resolve_label_spec(name, per_tool_returns, returns),
            accepts=_resolve_label_spec(name, per_tool_accepts, accepts),
        )
    return bindings


def extract_tool_use_blocks(response: Any) -> list[dict[str, Any]]:
    """Extract completed tool-use blocks from a non-streaming Anthropic response.

    Returns a list of dicts ``{"id": ..., "name": ..., "input": {...}}``.
    Handles both the wire-dict form and SDK object form.
    """
    if isinstance(response, Mapping):
        content = response.get("content") or []
    else:
        content = getattr(response, "content", None) or []

    result: list[dict[str, Any]] = []
    for block in content:
        block_type = _get(block, "type")
        if block_type == "tool_use":
            block_id = _get(block, "id")
            name = _get(block, "name")
            raw_input = _get(block, "input") or {}
            if isinstance(raw_input, str):
                try:
                    parsed_input: Any = json.loads(raw_input) if raw_input else {}
                except json.JSONDecodeError:
                    parsed_input = {}
            else:
                parsed_input = dict(raw_input) if raw_input else {}
            result.append({"id": block_id, "name": name, "input": parsed_input})
    return result


# ---------------------------------------------------------------------------
# Streaming accumulator
# ---------------------------------------------------------------------------

@dataclass
class AnthropicStreamingToolCallAccumulator:
    """Accumulate incremental ``input_json_delta`` events from a streaming response.

    Anthropic streaming tool-use works via three event types:

    * ``content_block_start`` — opens a new content block.  When
      ``content_block.type == "tool_use"`` a new tool-call slot is
      created with ``id`` and ``name`` from the block.
    * ``content_block_delta`` — delivers incremental data.  When
      ``delta.type == "input_json_delta"`` the ``delta.partial_json``
      string is concatenated onto the accumulating arguments JSON.
    * ``content_block_stop`` — marks the block as complete.

    All other event types (``message_start``, ``message_delta``,
    ``message_stop``, ``ping``, text deltas, …) are silently ignored.

    Usage::

        acc = AnthropicStreamingToolCallAccumulator()
        for event in stream:
            acc.feed(event)
        for tc in acc.finish():
            result = bindings[tc["name"]].dispatch_tool_call(tc)

    .. note::
        Unlike the OpenAI accumulator, the slot key is ``index`` from the
        SSE, not an ID, because the ``id`` arrives in
        ``content_block_start`` rather than in each delta.
    """

    _slots: dict[int, dict[str, Any]] = field(default_factory=dict)
    _complete: set[int] = field(default_factory=set)

    def feed(self, event: Any) -> None:
        """Process one streaming event and update internal accumulator state."""
        event_type = _get_type(event)

        if event_type == "content_block_start":
            index = _get_index(event)
            if index is None:
                return
            cb = _content_block_from_event(event)
            if cb is None:
                return
            cb_type = _get(cb, "type")
            if cb_type == "tool_use":
                self._slots[index] = {
                    "id": _get(cb, "id"),
                    "name": _get(cb, "name") or "",
                    "_partial_json": "",
                }

        elif event_type == "content_block_delta":
            index = _get_index(event)
            if index is None or index not in self._slots:
                return
            slot = self._slots[index]
            delta = _delta_from_event(event)
            if delta is None:
                return
            delta_type = _get(delta, "type")
            if delta_type == "input_json_delta":
                fragment = _get(delta, "partial_json") or ""
                slot["_partial_json"] = slot["_partial_json"] + str(fragment)

        elif event_type == "content_block_stop":
            index = _get_index(event)
            if index is not None and index in self._slots:
                self._complete.add(index)

    def finish(self) -> list[dict[str, Any]]:
        """Return completed tool-call dicts sorted by index.

        Each dict has the shape::

            {"id": "toolu_...", "name": "...", "input": {...}}

        The ``input`` field is the parsed JSON object assembled from all
        ``input_json_delta`` fragments.  If the accumulated JSON is empty
        or unparseable, ``input`` is ``{}``.

        Slots that received a ``content_block_stop`` are returned; any
        unfinished slots (stream truncated) are also included with
        whatever JSON has accumulated so far.
        """
        result: list[dict[str, Any]] = []
        for idx in sorted(self._slots):
            slot = self._slots[idx]
            raw_json = slot.get("_partial_json", "")
            try:
                parsed_input: Any = json.loads(raw_json) if raw_json else {}
            except json.JSONDecodeError:
                parsed_input = {}
            result.append({
                "id": slot.get("id"),
                "name": slot.get("name", ""),
                "input": parsed_input,
            })
        return result

    def reset(self) -> None:
        """Clear all accumulated state so the accumulator can be reused."""
        self._slots.clear()
        self._complete.clear()


def collect_anthropic_streaming_tool_calls(events: Iterable[Any]) -> list[dict[str, Any]]:
    """Consume a streaming event iterable and return completed tool-call dicts.

    This is a convenience wrapper around
    :class:`AnthropicStreamingToolCallAccumulator` for the common blocking
    case where the full stream is already available::

        events = [...]  # pre-collected SSE events
        tool_calls = collect_anthropic_streaming_tool_calls(events)
        for tc in tool_calls:
            result = bindings[tc["name"]].dispatch_tool_call(tc)
    """
    acc = AnthropicStreamingToolCallAccumulator()
    for event in events:
        acc.feed(event)
    return acc.finish()


def dispatch_anthropic_streaming_tool_calls(
    events: Iterable[Any],
    bindings: Mapping[str, AnthropicToolBinding],
    *,
    on_unknown_tool: str = "raise",
) -> list[tuple[dict[str, Any], Any]]:
    """Accumulate streaming events and dispatch every completed tool call.

    Parameters
    ----------
    events:
        An iterable of SSE event objects (dict or SDK form).
    bindings:
        Name → :class:`AnthropicToolBinding` mapping as returned by
        :func:`wrap_anthropic_tools`.
    on_unknown_tool:
        What to do when a completed tool-call names a tool not present in
        ``bindings``.  ``"raise"`` (default) raises :exc:`KeyError`;
        ``"skip"`` silently omits it from the results.

    Returns
    -------
    list[tuple[dict, Any]]
        Pairs of ``(tool_call_dict, result)`` in index order.
    """
    tool_calls = collect_anthropic_streaming_tool_calls(events)
    results: list[tuple[dict[str, Any], Any]] = []
    for tc in tool_calls:
        name = tc.get("name") or ""
        if name not in bindings:
            if on_unknown_tool == "raise":
                raise KeyError(f"No binding for streaming tool call {name!r}")
            continue
        result = bindings[name].dispatch_tool_call(tc)
        results.append((tc, result))
    return results
