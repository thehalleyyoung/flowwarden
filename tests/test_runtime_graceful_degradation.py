"""Step 67 — graceful-degradation behaviour for the three documented cases.

Covers:

1. **Malformed policy** — already exhaustively tested in
   ``test_runtime_policy_graceful.py``; a smoke test here confirms the
   same contract for completeness.

2. **Missing embedding backend** — when ``embedding_theta`` is
   configured but the embedding backend raises, the runtime logs a
   ``embedding_fallback_error`` event and returns normally (marker-only
   mode) rather than crashing the agent.

3. **OOM in the provenance store** — when ``graph.add_node()`` or
   ``graph.add_edge()`` raises ``MemoryError``, the runtime skips the
   storage write, appends a ``provenance_store_oom`` event to the
   runlog, and continues returning the correct tool/LLM result.
"""
from __future__ import annotations

import sys
import types
import unittest.mock as mock

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.policy import parse_policy
from flowwarden.runtime import AgentRun, FlowViolation, guard, install
from flowwarden.errors import PolicyParseError


# ---------------------------------------------------------------------------
# 1. Malformed-policy smoke test
# ---------------------------------------------------------------------------

def test_malformed_policy_smoke():
    with pytest.raises(PolicyParseError) as ei:
        guard("forbid label(x) flow_to")  # truncated
    msg = str(ei.value)
    assert "fail-closed" in msg.lower() or "refusing" in msg.lower()
    assert "flowwarden policy lint" in msg


# ---------------------------------------------------------------------------
# 2. Missing embedding backend falls back to marker-only mode
# ---------------------------------------------------------------------------

_ALLOW_POL = parse_policy(
    "config embedding_theta = 0.30.\nallow label(pii) flow_to llm_call(*).\n"
)
_PII = LabelSet({Label("pii")})


def _strip_markers(text: str) -> str:
    import re
    return re.sub(r"</?fw:span[^>]*>", "", text)


def test_embedding_backend_error_falls_back_to_marker_only():
    """When ``embedding_label_recovery`` raises, the runtime logs
    ``embedding_fallback_error`` and returns normally without raising.
    """
    run = AgentRun(policy=_ALLOW_POL)
    secret = "Jane Doe 123 Main"
    prompt = "Summary: " + secret

    with mock.patch(
        "flowwarden.embedding.embedding_label_recovery",
        side_effect=RuntimeError("backend unavailable"),
    ):
        result = run.llm_call(
            prompt,
            model="stub",
            rewrite=_strip_markers,
            labelled_inputs=[(secret, _PII)],
        )

    # The call must succeed (no exception).
    assert isinstance(result, str)

    # A structured error event must have been logged.
    oom_events = [e for e in run.runlog.events if e["event"] == "embedding_fallback_error"]
    assert len(oom_events) == 1
    ev = oom_events[0]
    assert ev["threshold"] == 0.30
    assert "backend unavailable" in ev["error"]

    # No embedding_fallback success event (because it failed).
    assert not any(e["event"] == "embedding_fallback" for e in run.runlog.events)


def test_embedding_module_import_error_falls_back(monkeypatch):
    """ModuleNotFoundError during import of ``flowwarden.embedding``
    inside the fallback path is also handled gracefully.
    """
    run = AgentRun(policy=_ALLOW_POL)
    secret = "Confidential data"
    prompt = "Report: " + secret

    original_import = __builtins__.__import__ if hasattr(__builtins__, "__import__") else None  # type: ignore[union-attr]

    with mock.patch(
        "flowwarden.embedding.embedding_label_recovery",
        side_effect=ModuleNotFoundError("sentence_transformers not installed"),
    ):
        result = run.llm_call(
            prompt,
            model="stub",
            rewrite=_strip_markers,
            labelled_inputs=[(secret, _PII)],
        )

    assert isinstance(result, str)
    err_events = [e for e in run.runlog.events if e["event"] == "embedding_fallback_error"]
    assert len(err_events) == 1


# ---------------------------------------------------------------------------
# 3. OOM in the provenance store — tool call path
# ---------------------------------------------------------------------------

_SIMPLE_POL = parse_policy("allow label(pii) flow_to tool(*).\n")


def test_provenance_store_oom_on_add_node_tool_call_continues():
    """MemoryError from ``graph.add_node`` is caught; the tool result is
    returned and a ``provenance_store_oom`` event is logged.
    """
    import flowwarden

    @flowwarden.tool(returns=lambda *a, **kw: LabelSet({Label("pii")}))
    def fetch_record(id: str) -> str:
        return f"Record for {id}"

    run = AgentRun(policy=_SIMPLE_POL)

    with mock.patch.object(run.graph, "add_node", side_effect=MemoryError("out of memory")):
        result = run.invoke_tool(fetch_record.__flowwarden_tool__, ("42",), {})

    assert result == "Record for 42"
    oom_events = [e for e in run.runlog.events if e["event"] == "provenance_store_oom"]
    assert len(oom_events) >= 1
    assert oom_events[0]["skipped"] == "node"


def test_provenance_store_oom_on_add_edge_tool_call_continues():
    """MemoryError from ``graph.add_edge`` is caught; node is stored and
    a ``provenance_store_oom`` event with ``skipped="edge"`` is logged.
    """
    import flowwarden

    @flowwarden.tool(returns=lambda *a, **kw: LabelSet({Label("pii")}))
    def fetch_b(id: str) -> str:
        return f"Data {id}"

    run = AgentRun(policy=_SIMPLE_POL)
    # Prime a prior node so there is an edge to write.
    run._last_tool_node_id = "t0"  # type: ignore[assignment]

    with mock.patch.object(run.graph, "add_edge", side_effect=MemoryError("out of memory")):
        result = run.invoke_tool(fetch_b.__flowwarden_tool__, ("x",), {})

    assert result == "Data x"
    oom_events = [e for e in run.runlog.events if e["event"] == "provenance_store_oom"]
    assert any(ev["skipped"] == "edge" for ev in oom_events)


# ---------------------------------------------------------------------------
# 3b. OOM in the provenance store — LLM call path
# ---------------------------------------------------------------------------

def test_provenance_store_oom_on_llm_call_continues():
    """MemoryError from ``graph.add_node`` during an LLM call is caught;
    the clean response is returned and OOM event logged.
    """
    pol = parse_policy("allow label(pii) flow_to llm_call(*).\n")
    run = AgentRun(policy=pol)

    with mock.patch.object(run.graph, "add_node", side_effect=MemoryError("OOM")):
        result = run.llm_call("hello world", model="stub")

    assert isinstance(result, str)
    oom_events = [e for e in run.runlog.events if e["event"] == "provenance_store_oom"]
    assert len(oom_events) >= 1
    assert oom_events[0]["kind"] == "llm_call"
