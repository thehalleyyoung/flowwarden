"""Tests for OpenAI streaming tool-call support.

All tests use offline fixtures of streaming delta chunks — no network
calls are made.
"""
from __future__ import annotations

import json
import pytest

from flowwarden.adapters.openai import (
    OpenAIToolBinding,
    StreamingToolCallAccumulator,
    collect_streaming_tool_calls,
    dispatch_streaming_tool_calls,
    wrap_openai_tool,
    wrap_openai_tools,
)

# ---------------------------------------------------------------------------
# Offline streaming fixtures
# ---------------------------------------------------------------------------

# Simulates a stream where the model calls lookup_customer(customer_id=42)
# split across three chunks.  The first chunk names the tool; subsequent
# chunks carry argument fragments.
SINGLE_TOOL_CHUNKS_DICT = [
    # chunk 0 – tool call opens, partial arguments
    {
        "choices": [{
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "id": "call_abc123",
                    "type": "function",
                    "function": {"name": "lookup_customer", "arguments": '{"cust'},
                }]
            }
        }]
    },
    # chunk 1 – more arguments
    {
        "choices": [{
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "function": {"arguments": 'omer_id'},
                }]
            }
        }]
    },
    # chunk 2 – arguments complete
    {
        "choices": [{
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "function": {"arguments": '": 42}'},
                }]
            }
        }]
    },
    # chunk 3 – empty/content delta (no tool_calls)
    {"choices": [{"delta": {}}]},
]

# Two parallel tool calls in a single stream (parallel function calling)
TWO_TOOL_CHUNKS_DICT = [
    {
        "choices": [{
            "delta": {
                "tool_calls": [
                    {
                        "index": 0,
                        "id": "call_aaa",
                        "type": "function",
                        "function": {"name": "tool_a", "arguments": '{"x":'},
                    },
                    {
                        "index": 1,
                        "id": "call_bbb",
                        "type": "function",
                        "function": {"name": "tool_b", "arguments": '{"y":'},
                    },
                ]
            }
        }]
    },
    {
        "choices": [{
            "delta": {
                "tool_calls": [
                    {"index": 0, "function": {"arguments": ' 1}'}},
                    {"index": 1, "function": {"arguments": ' 2}'}},
                ]
            }
        }]
    },
]

# Minimal single-chunk complete call (no fragmentation)
SINGLE_CHUNK_COMPLETE = [
    {
        "choices": [{
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "id": "call_xyz",
                    "type": "function",
                    "function": {"name": "ping", "arguments": "{}"},
                }]
            }
        }]
    }
]

# Chunks that carry no tool_calls at all (content-only stream)
CONTENT_ONLY_CHUNKS = [
    {"choices": [{"delta": {"content": "Hello"}}]},
    {"choices": [{"delta": {"content": " world"}}]},
]


# SDK-object shims (mimic openai library objects without importing it)

class _FunctionDelta:
    def __init__(self, name=None, arguments=None):
        self.name = name
        self.arguments = arguments


class _ToolCallDelta:
    def __init__(self, index, id=None, type=None, function=None):
        self.index = index
        self.id = id
        self.type = type
        self.function = function


class _Delta:
    def __init__(self, tool_calls=None):
        self.tool_calls = tool_calls or []


class _Choice:
    def __init__(self, delta):
        self.delta = delta


class _Chunk:
    def __init__(self, choices):
        self.choices = choices


SINGLE_TOOL_CHUNKS_SDK = [
    _Chunk([_Choice(_Delta([
        _ToolCallDelta(0, id="call_sdk1", type="function",
                       function=_FunctionDelta("lookup_customer", '{"cust')),
    ]))]),
    _Chunk([_Choice(_Delta([
        _ToolCallDelta(0, function=_FunctionDelta(None, 'omer_id": 1}')),
    ]))]),
    _Chunk([_Choice(_Delta([]))]),  # empty tool_calls list
]


# ---------------------------------------------------------------------------
# StreamingToolCallAccumulator unit tests
# ---------------------------------------------------------------------------

class TestStreamingToolCallAccumulator:
    def test_single_tool_dict_form(self):
        acc = StreamingToolCallAccumulator()
        for chunk in SINGLE_TOOL_CHUNKS_DICT:
            acc.feed(chunk)
        calls = acc.finish()
        assert len(calls) == 1
        tc = calls[0]
        assert tc["id"] == "call_abc123"
        assert tc["type"] == "function"
        assert tc["function"]["name"] == "lookup_customer"
        parsed = json.loads(tc["function"]["arguments"])
        assert parsed == {"customer_id": 42}

    def test_two_parallel_tools(self):
        acc = StreamingToolCallAccumulator()
        for chunk in TWO_TOOL_CHUNKS_DICT:
            acc.feed(chunk)
        calls = acc.finish()
        assert len(calls) == 2
        assert calls[0]["function"]["name"] == "tool_a"
        assert json.loads(calls[0]["function"]["arguments"]) == {"x": 1}
        assert calls[1]["function"]["name"] == "tool_b"
        assert json.loads(calls[1]["function"]["arguments"]) == {"y": 2}

    def test_single_chunk_complete(self):
        acc = StreamingToolCallAccumulator()
        for chunk in SINGLE_CHUNK_COMPLETE:
            acc.feed(chunk)
        calls = acc.finish()
        assert len(calls) == 1
        assert calls[0]["function"]["name"] == "ping"
        assert json.loads(calls[0]["function"]["arguments"]) == {}

    def test_content_only_stream_produces_empty(self):
        acc = StreamingToolCallAccumulator()
        for chunk in CONTENT_ONLY_CHUNKS:
            acc.feed(chunk)
        assert acc.finish() == []

    def test_sdk_object_form(self):
        acc = StreamingToolCallAccumulator()
        for chunk in SINGLE_TOOL_CHUNKS_SDK:
            acc.feed(chunk)
        calls = acc.finish()
        assert len(calls) == 1
        assert calls[0]["function"]["name"] == "lookup_customer"
        parsed = json.loads(calls[0]["function"]["arguments"])
        assert parsed == {"customer_id": 1}

    def test_finish_returns_sorted_by_index(self):
        """Out-of-order index fragments are still sorted in the output."""
        acc = StreamingToolCallAccumulator()
        # Feed index 1 before index 0
        acc.feed({"choices": [{"delta": {"tool_calls": [
            {"index": 1, "id": "c1", "type": "function",
             "function": {"name": "b_tool", "arguments": "{}"}},
        ]}}]})
        acc.feed({"choices": [{"delta": {"tool_calls": [
            {"index": 0, "id": "c0", "type": "function",
             "function": {"name": "a_tool", "arguments": "{}"}},
        ]}}]})
        calls = acc.finish()
        assert [c["function"]["name"] for c in calls] == ["a_tool", "b_tool"]

    def test_reset_clears_state(self):
        acc = StreamingToolCallAccumulator()
        for chunk in SINGLE_CHUNK_COMPLETE:
            acc.feed(chunk)
        assert len(acc.finish()) == 1
        acc.reset()
        assert acc.finish() == []

    def test_missing_index_fragment_skipped(self):
        """Fragments without an index field are silently skipped."""
        acc = StreamingToolCallAccumulator()
        acc.feed({"choices": [{"delta": {"tool_calls": [
            # No "index" key
            {"id": "cX", "function": {"name": "no_index", "arguments": "{}"}},
        ]}}]})
        assert acc.finish() == []

    def test_empty_stream(self):
        acc = StreamingToolCallAccumulator()
        assert acc.finish() == []

    def test_arguments_concatenated_correctly(self):
        """Ensure multi-fragment arguments reconstruct valid JSON."""
        acc = StreamingToolCallAccumulator()
        fragments = ['{"a":', ' 1,', ' "b":', ' "hello"}']
        for i, frag in enumerate(fragments):
            chunk_func = {"arguments": frag}
            if i == 0:
                chunk_func["name"] = "my_tool"
            extra = {}
            if i == 0:
                extra = {"id": "call_frag", "type": "function"}
            acc.feed({"choices": [{"delta": {"tool_calls": [
                {"index": 0, **extra, "function": chunk_func}
            ]}}]})
        calls = acc.finish()
        assert json.loads(calls[0]["function"]["arguments"]) == {"a": 1, "b": "hello"}


# ---------------------------------------------------------------------------
# collect_streaming_tool_calls convenience function
# ---------------------------------------------------------------------------

class TestCollectStreamingToolCalls:
    def test_basic(self):
        calls = collect_streaming_tool_calls(SINGLE_TOOL_CHUNKS_DICT)
        assert len(calls) == 1
        assert calls[0]["function"]["name"] == "lookup_customer"

    def test_empty_iterable(self):
        assert collect_streaming_tool_calls([]) == []

    def test_accepts_generator(self):
        def gen():
            yield from SINGLE_CHUNK_COMPLETE
        calls = collect_streaming_tool_calls(gen())
        assert len(calls) == 1


# ---------------------------------------------------------------------------
# dispatch_streaming_tool_calls integration with wrap_openai_tools
# ---------------------------------------------------------------------------

SCHEMA_LOOKUP = {
    "type": "function",
    "function": {
        "name": "lookup_customer",
        "description": "Looks up a customer by ID.",
        "parameters": {
            "type": "object",
            "properties": {"customer_id": {"type": "integer"}},
            "required": ["customer_id"],
        },
    },
}

SCHEMA_PING = {
    "type": "function",
    "function": {"name": "ping", "description": "ping", "parameters": {"type": "object", "properties": {}}},
}

SCHEMA_TOOL_A = {
    "type": "function",
    "function": {"name": "tool_a", "description": "", "parameters": {"type": "object", "properties": {"x": {"type": "integer"}}}},
}

SCHEMA_TOOL_B = {
    "type": "function",
    "function": {"name": "tool_b", "description": "", "parameters": {"type": "object", "properties": {"y": {"type": "integer"}}}},
}


class TestDispatchStreamingToolCalls:
    def _make_bindings(self):
        lookup_results = []

        def lookup_customer(customer_id: int) -> dict:
            lookup_results.append(customer_id)
            return {"name": "Alice", "id": customer_id}

        bindings = wrap_openai_tools(
            [SCHEMA_LOOKUP],
            {"lookup_customer": lookup_customer},
        )
        return bindings, lookup_results

    def test_single_tool_dispatched(self):
        bindings, seen = self._make_bindings()
        results = dispatch_streaming_tool_calls(SINGLE_TOOL_CHUNKS_DICT, bindings)
        assert len(results) == 1
        tc, result = results[0]
        assert tc["function"]["name"] == "lookup_customer"
        assert result == {"name": "Alice", "id": 42}
        assert seen == [42]

    def test_two_parallel_tools_dispatched(self):
        calls_a = []
        calls_b = []

        def tool_a(x: int) -> str:
            calls_a.append(x)
            return f"a={x}"

        def tool_b(y: int) -> str:
            calls_b.append(y)
            return f"b={y}"

        bindings = wrap_openai_tools(
            [SCHEMA_TOOL_A, SCHEMA_TOOL_B],
            {"tool_a": tool_a, "tool_b": tool_b},
        )
        results = dispatch_streaming_tool_calls(TWO_TOOL_CHUNKS_DICT, bindings)
        assert len(results) == 2
        assert results[0][1] == "a=1"
        assert results[1][1] == "b=2"

    def test_unknown_tool_raises_by_default(self):
        bindings, _ = self._make_bindings()
        bad_chunk = [{"choices": [{"delta": {"tool_calls": [{
            "index": 0, "id": "x", "type": "function",
            "function": {"name": "nonexistent", "arguments": "{}"},
        }]}}]}]
        with pytest.raises(KeyError, match="nonexistent"):
            dispatch_streaming_tool_calls(bad_chunk, bindings)

    def test_unknown_tool_skip(self):
        bindings, _ = self._make_bindings()
        bad_chunk = [{"choices": [{"delta": {"tool_calls": [{
            "index": 0, "id": "x", "type": "function",
            "function": {"name": "nonexistent", "arguments": "{}"},
        }]}}]}]
        results = dispatch_streaming_tool_calls(
            bad_chunk, bindings, on_unknown_tool="skip"
        )
        assert results == []

    def test_content_only_stream_no_dispatch(self):
        bindings, seen = self._make_bindings()
        results = dispatch_streaming_tool_calls(CONTENT_ONLY_CHUNKS, bindings)
        assert results == []
        assert seen == []

    def test_ping_no_args(self):
        called = []

        def ping() -> str:
            called.append(True)
            return "pong"

        bindings = wrap_openai_tools([SCHEMA_PING], {"ping": ping})
        results = dispatch_streaming_tool_calls(SINGLE_CHUNK_COMPLETE, bindings)
        assert len(results) == 1
        assert results[0][1] == "pong"
        assert called == [True]

    def test_sdk_object_chunks_dispatched(self):
        lookup_results = []

        def lookup_customer(customer_id: int) -> dict:
            lookup_results.append(customer_id)
            return {"name": "Bob", "id": customer_id}

        bindings = wrap_openai_tools(
            [SCHEMA_LOOKUP],
            {"lookup_customer": lookup_customer},
        )
        results = dispatch_streaming_tool_calls(SINGLE_TOOL_CHUNKS_SDK, bindings)
        assert len(results) == 1
        assert results[0][1]["id"] == 1
        assert lookup_results == [1]
