"""Tests for Anthropic streaming tool-call support.

All tests use offline fixtures of SSE-style events — no network calls are made.

Anthropic's streaming tool-use SSE protocol uses three event types:

* ``content_block_start`` with ``content_block.type == "tool_use"``
* ``content_block_delta`` with ``delta.type == "input_json_delta"``
* ``content_block_stop``

These tests exercise:
- Single tool call across multiple ``input_json_delta`` fragments
- Parallel tool calls (two tools in one stream)
- Non-streaming ``extract_tool_use_blocks``
- SDK-object form (attributes instead of dict keys)
- ``wrap_anthropic_tool`` / ``wrap_anthropic_tools`` dispatch
- ``dispatch_anthropic_streaming_tool_calls`` with ``on_unknown_tool``
- Empty stream / stream with no tool calls
- Truncated stream (no ``content_block_stop``)
- Accumulator ``reset()``
"""
from __future__ import annotations

import json
import pytest

from flowwarden.adapters.anthropic import (
    AnthropicStreamingToolCallAccumulator,
    AnthropicToolBinding,
    collect_anthropic_streaming_tool_calls,
    dispatch_anthropic_streaming_tool_calls,
    extract_tool_use_blocks,
    wrap_anthropic_tool,
    wrap_anthropic_tools,
)

# ---------------------------------------------------------------------------
# Offline fixtures
# ---------------------------------------------------------------------------

# Single tool call: get_weather(location="Paris", unit="celsius")
# Split across three input_json_delta events.
SINGLE_TOOL_EVENTS = [
    # 1. message_start — ignored
    {"type": "message_start", "message": {"id": "msg_01", "type": "message"}},
    # 2. content_block_start for a tool_use block
    {
        "type": "content_block_start",
        "index": 0,
        "content_block": {
            "type": "tool_use",
            "id": "toolu_01abc",
            "name": "get_weather",
        },
    },
    # 3. first input_json_delta fragment
    {
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "input_json_delta", "partial_json": '{"location":'},
    },
    # 4. second fragment
    {
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "input_json_delta", "partial_json": '"Paris", "unit":'},
    },
    # 5. final fragment
    {
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "input_json_delta", "partial_json": '"celsius"}'},
    },
    # 6. stop
    {"type": "content_block_stop", "index": 0},
    # 7. message_stop — ignored
    {"type": "message_stop"},
]

# Two parallel tool calls in one stream
TWO_TOOL_EVENTS = [
    {
        "type": "content_block_start",
        "index": 0,
        "content_block": {"type": "tool_use", "id": "toolu_aaa", "name": "tool_a"},
    },
    {
        "type": "content_block_start",
        "index": 1,
        "content_block": {"type": "tool_use", "id": "toolu_bbb", "name": "tool_b"},
    },
    # Interleaved deltas
    {
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "input_json_delta", "partial_json": '{"x": 1}'},
    },
    {
        "type": "content_block_delta",
        "index": 1,
        "delta": {"type": "input_json_delta", "partial_json": '{"y": 2}'},
    },
    {"type": "content_block_stop", "index": 0},
    {"type": "content_block_stop", "index": 1},
]

# Non-streaming response (content list)
NON_STREAMING_RESPONSE = {
    "id": "msg_02",
    "type": "message",
    "role": "assistant",
    "content": [
        {"type": "text", "text": "I'll look that up."},
        {
            "type": "tool_use",
            "id": "toolu_01abc",
            "name": "get_weather",
            "input": {"location": "Paris", "unit": "celsius"},
        },
    ],
}

# Stream with a text block interleaved before the tool_use block
TEXT_THEN_TOOL_EVENTS = [
    {
        "type": "content_block_start",
        "index": 0,
        "content_block": {"type": "text"},
    },
    {
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "text_delta", "text": "Sure, "},
    },
    {"type": "content_block_stop", "index": 0},
    {
        "type": "content_block_start",
        "index": 1,
        "content_block": {"type": "tool_use", "id": "toolu_99", "name": "search"},
    },
    {
        "type": "content_block_delta",
        "index": 1,
        "delta": {"type": "input_json_delta", "partial_json": '{"query":"flowwarden"}'},
    },
    {"type": "content_block_stop", "index": 1},
]

# Stream with no tool-use content blocks
NO_TOOL_EVENTS = [
    {
        "type": "content_block_start",
        "index": 0,
        "content_block": {"type": "text"},
    },
    {
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "text_delta", "text": "Hello!"},
    },
    {"type": "content_block_stop", "index": 0},
]

# Truncated stream — content_block_stop never arrives
TRUNCATED_EVENTS = [
    {
        "type": "content_block_start",
        "index": 0,
        "content_block": {"type": "tool_use", "id": "toolu_trunc", "name": "lookup"},
    },
    {
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "input_json_delta", "partial_json": '{"k": "v"}'},
    },
    # No content_block_stop
]


# ---------------------------------------------------------------------------
# Helper: SDK-style object stubs
# ---------------------------------------------------------------------------

class _Obj:
    """Stub that exposes a mapping as attributes."""
    def __init__(self, **kw: object) -> None:
        for k, v in kw.items():
            setattr(self, k, v)


def _make_sdk_start_event(index: int, block_id: str, name: str) -> _Obj:
    cb = _Obj(type="tool_use", id=block_id, name=name)
    return _Obj(type="content_block_start", index=index, content_block=cb)


def _make_sdk_delta_event(index: int, partial_json: str) -> _Obj:
    delta = _Obj(type="input_json_delta", partial_json=partial_json)
    return _Obj(type="content_block_delta", index=index, delta=delta)


def _make_sdk_stop_event(index: int) -> _Obj:
    return _Obj(type="content_block_stop", index=index)


# ---------------------------------------------------------------------------
# AnthropicStreamingToolCallAccumulator — dict form
# ---------------------------------------------------------------------------

class TestAccumulatorDictForm:
    def test_single_tool_collects_correct_name_and_id(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in SINGLE_TOOL_EVENTS:
            acc.feed(ev)
        result = acc.finish()
        assert len(result) == 1
        tc = result[0]
        assert tc["name"] == "get_weather"
        assert tc["id"] == "toolu_01abc"

    def test_single_tool_assembles_json_correctly(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in SINGLE_TOOL_EVENTS:
            acc.feed(ev)
        (tc,) = acc.finish()
        assert tc["input"] == {"location": "Paris", "unit": "celsius"}

    def test_two_parallel_tools_both_collected(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in TWO_TOOL_EVENTS:
            acc.feed(ev)
        result = acc.finish()
        assert len(result) == 2
        names = [tc["name"] for tc in result]
        assert "tool_a" in names
        assert "tool_b" in names

    def test_two_parallel_tools_correct_inputs(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in TWO_TOOL_EVENTS:
            acc.feed(ev)
        result = acc.finish()
        by_name = {tc["name"]: tc for tc in result}
        assert by_name["tool_a"]["input"] == {"x": 1}
        assert by_name["tool_b"]["input"] == {"y": 2}

    def test_two_parallel_tools_correct_ids(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in TWO_TOOL_EVENTS:
            acc.feed(ev)
        result = acc.finish()
        by_name = {tc["name"]: tc for tc in result}
        assert by_name["tool_a"]["id"] == "toolu_aaa"
        assert by_name["tool_b"]["id"] == "toolu_bbb"

    def test_text_block_ignored_tool_collected(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in TEXT_THEN_TOOL_EVENTS:
            acc.feed(ev)
        result = acc.finish()
        assert len(result) == 1
        assert result[0]["name"] == "search"
        assert result[0]["input"] == {"query": "flowwarden"}

    def test_no_tool_blocks_returns_empty(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in NO_TOOL_EVENTS:
            acc.feed(ev)
        assert acc.finish() == []

    def test_empty_stream_returns_empty(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        assert acc.finish() == []

    def test_truncated_stream_still_returns_accumulated(self) -> None:
        """Slots without content_block_stop are still returned."""
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in TRUNCATED_EVENTS:
            acc.feed(ev)
        result = acc.finish()
        assert len(result) == 1
        assert result[0]["name"] == "lookup"
        assert result[0]["input"] == {"k": "v"}

    def test_reset_clears_state(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in SINGLE_TOOL_EVENTS:
            acc.feed(ev)
        assert len(acc.finish()) == 1
        acc.reset()
        assert acc.finish() == []

    def test_ignored_event_types_do_not_raise(self) -> None:
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in [
            {"type": "ping"},
            {"type": "message_start"},
            {"type": "message_stop"},
            {"type": "unknown_future_type"},
        ]:
            acc.feed(ev)  # must not raise
        assert acc.finish() == []

    def test_results_sorted_by_index(self) -> None:
        # Emit index 1 before index 0 deliberately
        events = [
            {
                "type": "content_block_start",
                "index": 1,
                "content_block": {"type": "tool_use", "id": "id_b", "name": "b"},
            },
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "tool_use", "id": "id_a", "name": "a"},
            },
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": "{}"},
            },
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": "{}"},
            },
            {"type": "content_block_stop", "index": 0},
            {"type": "content_block_stop", "index": 1},
        ]
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in events:
            acc.feed(ev)
        result = acc.finish()
        assert result[0]["name"] == "a"
        assert result[1]["name"] == "b"

    def test_malformed_partial_json_yields_empty_input(self) -> None:
        events = [
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "tool_use", "id": "toolu_bad", "name": "bad"},
            },
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": "{INVALID}"},
            },
            {"type": "content_block_stop", "index": 0},
        ]
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in events:
            acc.feed(ev)
        (tc,) = acc.finish()
        assert tc["input"] == {}

    def test_empty_partial_json_yields_empty_input(self) -> None:
        events = [
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "tool_use", "id": "toolu_empty", "name": "empty_tool"},
            },
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": ""},
            },
            {"type": "content_block_stop", "index": 0},
        ]
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in events:
            acc.feed(ev)
        (tc,) = acc.finish()
        assert tc["input"] == {}

    def test_delta_without_matching_start_is_ignored(self) -> None:
        """Delta for an unknown index should not raise or create a slot."""
        acc = AnthropicStreamingToolCallAccumulator()
        acc.feed({
            "type": "content_block_delta",
            "index": 99,
            "delta": {"type": "input_json_delta", "partial_json": '{"x":1}'},
        })
        assert acc.finish() == []


# ---------------------------------------------------------------------------
# SDK-object form
# ---------------------------------------------------------------------------

class TestAccumulatorSdkObjectForm:
    def test_sdk_single_tool_call(self) -> None:
        events = [
            _make_sdk_start_event(0, "toolu_sdk", "sdk_tool"),
            _make_sdk_delta_event(0, '{"a":'),
            _make_sdk_delta_event(0, ' 1}'),
            _make_sdk_stop_event(0),
        ]
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in events:
            acc.feed(ev)
        (tc,) = acc.finish()
        assert tc["name"] == "sdk_tool"
        assert tc["id"] == "toolu_sdk"
        assert tc["input"] == {"a": 1}

    def test_sdk_two_parallel_tools(self) -> None:
        events = [
            _make_sdk_start_event(0, "id_x", "tool_x"),
            _make_sdk_start_event(1, "id_y", "tool_y"),
            _make_sdk_delta_event(0, '{"x": "hello"}'),
            _make_sdk_delta_event(1, '{"y": "world"}'),
            _make_sdk_stop_event(0),
            _make_sdk_stop_event(1),
        ]
        acc = AnthropicStreamingToolCallAccumulator()
        for ev in events:
            acc.feed(ev)
        result = acc.finish()
        assert len(result) == 2
        by_name = {tc["name"]: tc for tc in result}
        assert by_name["tool_x"]["input"] == {"x": "hello"}
        assert by_name["tool_y"]["input"] == {"y": "world"}


# ---------------------------------------------------------------------------
# collect_anthropic_streaming_tool_calls convenience function
# ---------------------------------------------------------------------------

class TestCollectStreamingToolCalls:
    def test_collect_returns_correct_tool_calls(self) -> None:
        result = collect_anthropic_streaming_tool_calls(SINGLE_TOOL_EVENTS)
        assert len(result) == 1
        assert result[0]["name"] == "get_weather"
        assert result[0]["input"] == {"location": "Paris", "unit": "celsius"}

    def test_collect_empty_stream(self) -> None:
        assert collect_anthropic_streaming_tool_calls([]) == []

    def test_collect_no_tools(self) -> None:
        assert collect_anthropic_streaming_tool_calls(NO_TOOL_EVENTS) == []


# ---------------------------------------------------------------------------
# extract_tool_use_blocks (non-streaming)
# ---------------------------------------------------------------------------

class TestExtractToolUseBlocks:
    def test_extracts_tool_use_from_content_list(self) -> None:
        result = extract_tool_use_blocks(NON_STREAMING_RESPONSE)
        assert len(result) == 1
        assert result[0]["name"] == "get_weather"
        assert result[0]["id"] == "toolu_01abc"
        assert result[0]["input"] == {"location": "Paris", "unit": "celsius"}

    def test_skips_text_blocks(self) -> None:
        result = extract_tool_use_blocks(NON_STREAMING_RESPONSE)
        for tc in result:
            assert tc.get("type") != "text"

    def test_empty_content_returns_empty(self) -> None:
        assert extract_tool_use_blocks({"content": []}) == []

    def test_missing_content_key_returns_empty(self) -> None:
        assert extract_tool_use_blocks({}) == []

    def test_sdk_object_response(self) -> None:
        block = _Obj(type="tool_use", id="toolu_obj", name="obj_tool", input={"z": 9})
        resp = _Obj(content=[block])
        result = extract_tool_use_blocks(resp)
        assert len(result) == 1
        assert result[0]["name"] == "obj_tool"
        assert result[0]["input"] == {"z": 9}

    def test_string_input_is_json_parsed(self) -> None:
        response = {
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_str",
                    "name": "str_tool",
                    "input": '{"key": "value"}',
                }
            ]
        }
        (tc,) = extract_tool_use_blocks(response)
        assert tc["input"] == {"key": "value"}


# ---------------------------------------------------------------------------
# wrap_anthropic_tool / AnthropicToolBinding.dispatch_tool_call
# ---------------------------------------------------------------------------

class TestWrapAnthropicTool:
    def test_wrap_and_dispatch_dict_form(self) -> None:
        def impl(location: str, unit: str = "celsius") -> str:
            return f"{location}:{unit}"

        binding = wrap_anthropic_tool(
            {"name": "get_weather", "description": "Get weather"},
            impl,
        )
        result = binding.dispatch_tool_call(
            {"id": "toolu_01", "name": "get_weather", "input": {"location": "Tokyo", "unit": "fahrenheit"}}
        )
        assert result == "Tokyo:fahrenheit"

    def test_dispatch_with_string_input(self) -> None:
        def impl(x: int) -> int:
            return x * 2

        binding = wrap_anthropic_tool({"name": "double"}, impl)
        result = binding.dispatch_tool_call(
            {"name": "double", "input": '{"x": 5}'}
        )
        assert result == 10

    def test_dispatch_with_none_input(self) -> None:
        def impl() -> str:
            return "ok"

        binding = wrap_anthropic_tool({"name": "noop"}, impl)
        result = binding.dispatch_tool_call({"name": "noop", "input": None})
        assert result == "ok"

    def test_wrong_name_raises_value_error(self) -> None:
        def impl() -> str:
            return ""

        binding = wrap_anthropic_tool({"name": "foo"}, impl)
        with pytest.raises(ValueError, match="does not match"):
            binding.dispatch_tool_call({"name": "bar", "input": {}})

    def test_missing_name_raises(self) -> None:
        with pytest.raises(ValueError, match="name"):
            wrap_anthropic_tool({"description": "no name"}, lambda: None)

    def test_callable(self) -> None:
        binding = wrap_anthropic_tool({"name": "add"}, lambda a, b: a + b)
        assert binding(a=1, b=2) == 3

    def test_binding_name_property(self) -> None:
        binding = wrap_anthropic_tool({"name": "my_tool"}, lambda: None)
        assert binding.name == "my_tool"


# ---------------------------------------------------------------------------
# wrap_anthropic_tools (bulk)
# ---------------------------------------------------------------------------

class TestWrapAnthropicTools:
    def test_bulk_wrap_returns_name_keyed_dict(self) -> None:
        tool_defs = [
            {"name": "alpha"},
            {"name": "beta"},
        ]
        impls = {
            "alpha": lambda: "a",
            "beta": lambda: "b",
        }
        bindings = wrap_anthropic_tools(tool_defs, impls)
        assert set(bindings.keys()) == {"alpha", "beta"}

    def test_bulk_wrap_missing_impl_raises(self) -> None:
        with pytest.raises(KeyError, match="gamma"):
            wrap_anthropic_tools([{"name": "gamma"}], {})

    def test_bulk_wrap_dispatch(self) -> None:
        bindings = wrap_anthropic_tools(
            [{"name": "square"}],
            {"square": lambda x: x ** 2},
        )
        result = bindings["square"].dispatch_tool_call({"name": "square", "input": {"x": 4}})
        assert result == 16


# ---------------------------------------------------------------------------
# dispatch_anthropic_streaming_tool_calls
# ---------------------------------------------------------------------------

class TestDispatchStreamingToolCalls:
    def test_dispatch_single_tool(self) -> None:
        calls: list[dict] = []

        def impl(location: str, unit: str = "celsius") -> str:
            calls.append({"location": location, "unit": unit})
            return f"{location}:{unit}"

        binding = wrap_anthropic_tool({"name": "get_weather"}, impl)
        results = dispatch_anthropic_streaming_tool_calls(
            SINGLE_TOOL_EVENTS,
            {"get_weather": binding},
        )
        assert len(results) == 1
        tc, rv = results[0]
        assert tc["name"] == "get_weather"
        assert rv == "Paris:celsius"

    def test_dispatch_two_parallel_tools(self) -> None:
        def a_impl(x: int) -> int:
            return x + 10

        def b_impl(y: int) -> int:
            return y + 20

        bindings = wrap_anthropic_tools(
            [{"name": "tool_a"}, {"name": "tool_b"}],
            {"tool_a": a_impl, "tool_b": b_impl},
        )
        results = dispatch_anthropic_streaming_tool_calls(TWO_TOOL_EVENTS, bindings)
        assert len(results) == 2
        by_name = {tc["name"]: rv for tc, rv in results}
        assert by_name["tool_a"] == 11
        assert by_name["tool_b"] == 22

    def test_on_unknown_tool_raise(self) -> None:
        binding = wrap_anthropic_tool({"name": "other"}, lambda: None)
        with pytest.raises(KeyError, match="get_weather"):
            dispatch_anthropic_streaming_tool_calls(
                SINGLE_TOOL_EVENTS,
                {"other": binding},
                on_unknown_tool="raise",
            )

    def test_on_unknown_tool_skip(self) -> None:
        binding = wrap_anthropic_tool({"name": "other"}, lambda: None)
        results = dispatch_anthropic_streaming_tool_calls(
            SINGLE_TOOL_EVENTS,
            {"other": binding},
            on_unknown_tool="skip",
        )
        assert results == []

    def test_empty_stream_no_dispatch(self) -> None:
        called = []
        binding = wrap_anthropic_tool({"name": "foo"}, lambda: called.append(1))
        results = dispatch_anthropic_streaming_tool_calls([], {"foo": binding})
        assert results == []
        assert called == []
