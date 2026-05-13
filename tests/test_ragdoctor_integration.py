"""Tests for ``flowwarden.integrations.ragdoctor``.

``ragdoctor`` is mocked entirely so these tests run offline without a
ragdoctor install.  The conversion helpers are tested without any mock,
since they are dependency-free.
"""
from __future__ import annotations

import sys
import time
import uuid
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

import pytest

from flowwarden import Label, tool
from flowwarden.integrations.ragdoctor import (
    FLOWWARDEN_TRACE_SOURCE,
    RagdoctorAgentRun,
    compute_node_marker_preservation,
    marker_preservation_signals,
    metrics_to_trace,
    provenance_graph_to_trace,
    run_with_ragdoctor,
)
from flowwarden.policy import parse_policy
from flowwarden.provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge
from flowwarden.regression import RunMetrics
from flowwarden.runtime import FlowViolation
from flowwarden.tools import clear_registry


# ---------------------------------------------------------------------------
# Fixtures / constants
# ---------------------------------------------------------------------------

ALLOW_ALL = "allow label(*) flow_to tool(*).\nallow label(*) flow_to llm_call(*)."
FORBID_PII = "forbid label(pii) flow_to tool(send_email)."

PII = Label("pii", level="confidential")


@pytest.fixture(autouse=True)
def _clear_tools():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# Unit: compute_node_marker_preservation
# ---------------------------------------------------------------------------


class TestComputeNodeMarkerPreservation:
    """Covers the core preservation formula."""

    def _node(self, markers_in, markers_out):
        return ProvenanceNode(
            id="n1",
            kind="llm_call",
            name="summarise",
            markers_in=markers_in,
            markers_out=markers_out,
        )

    def test_all_preserved(self):
        n_in, n_pres, rate = compute_node_marker_preservation(
            self._node(["a", "b"], ["a", "b"])
        )
        assert n_in == 2
        assert n_pres == 2
        assert rate == 1.0

    def test_one_missing(self):
        n_in, n_pres, rate = compute_node_marker_preservation(
            self._node(["a", "b"], ["a"])
        )
        assert n_in == 2
        assert n_pres == 1
        assert rate == pytest.approx(0.5)

    def test_all_dropped(self):
        n_in, n_pres, rate = compute_node_marker_preservation(
            self._node(["a", "b"], [])
        )
        assert n_in == 2
        assert n_pres == 0
        assert rate == 0.0

    def test_no_input_markers(self):
        """Vacuously preserved when there are no input markers."""
        n_in, n_pres, rate = compute_node_marker_preservation(
            self._node([], [])
        )
        assert n_in == 0
        assert n_pres == 0
        assert rate == 1.0

    def test_extra_output_markers_do_not_inflate_rate(self):
        """Extra markers in output must not push rate above 1.0."""
        n_in, n_pres, rate = compute_node_marker_preservation(
            self._node(["a"], ["a", "b", "c"])
        )
        assert n_in == 1
        assert n_pres == 1
        assert rate == 1.0

    def test_duplicate_input_markers_counted_once(self):
        """Duplicate input markers are de-duplicated (set semantics)."""
        n_in, n_pres, rate = compute_node_marker_preservation(
            self._node(["a", "a", "b"], ["a", "b"])
        )
        assert n_in == 2  # set of {"a", "b"}
        assert n_pres == 2
        assert rate == 1.0

    def test_duplicate_output_markers_do_not_inflate_preserved_count(self):
        n_in, n_pres, rate = compute_node_marker_preservation(
            self._node(["a", "b"], ["a", "a", "a"])  # b dropped
        )
        assert n_in == 2
        assert n_pres == 1
        assert rate == pytest.approx(0.5)

    def test_completely_different_markers(self):
        """All replaced by different markers → 0% preservation."""
        n_in, n_pres, rate = compute_node_marker_preservation(
            self._node(["a", "b"], ["c", "d"])
        )
        assert n_in == 2
        assert n_pres == 0
        assert rate == 0.0


# ---------------------------------------------------------------------------
# Unit: provenance_graph_to_trace (dependency-free)
# ---------------------------------------------------------------------------


class TestProvenanceGraphToTrace:
    def _simple_graph(self, run_id: str = "run-1") -> ProvenanceGraph:
        g = ProvenanceGraph(run_id=run_id)
        g.add_node(
            ProvenanceNode(
                id="node-1",
                kind="llm_call",
                name="summarise",
                markers_in=["m1", "m2"],
                markers_out=["m1"],  # m2 dropped
            )
        )
        return g

    def test_returns_dict_with_required_keys(self):
        trace = provenance_graph_to_trace(self._simple_graph())
        assert "trace_id" in trace
        assert "attrs" in trace
        assert "spans" in trace

    def test_fw_source_attr(self):
        trace = provenance_graph_to_trace(self._simple_graph())
        assert trace["attrs"]["fw_source"] == FLOWWARDEN_TRACE_SOURCE

    def test_run_id_in_attrs(self):
        trace = provenance_graph_to_trace(self._simple_graph("run-42"))
        assert trace["attrs"]["fw_run_id"] == "run-42"

    def test_aggregate_marker_preservation_rate(self):
        trace = provenance_graph_to_trace(self._simple_graph())
        # 1 of 2 markers preserved → 0.5
        assert trace["attrs"]["fw_marker_preservation_rate"] == pytest.approx(0.5)
        assert trace["attrs"]["fw_marker_input_count"] == 2
        assert trace["attrs"]["fw_marker_preserved_count"] == 1

    def test_span_count_equals_node_count(self):
        g = ProvenanceGraph(run_id="r")
        g.add_node(ProvenanceNode(id="n1", kind="llm_call", name="step1"))
        g.add_node(ProvenanceNode(id="n2", kind="tool_call", name="fetch"))
        trace = provenance_graph_to_trace(g)
        assert len(trace["spans"]) == 2

    def test_span_has_marker_attrs(self):
        trace = provenance_graph_to_trace(self._simple_graph())
        span = trace["spans"][0]
        attrs = span["attrs"]
        assert attrs["fw_markers_in"] == ["m1", "m2"]
        assert attrs["fw_markers_out"] == ["m1"]
        assert attrs["fw_markers_missing"] == ["m2"]
        assert attrs["fw_markers_extra"] == []
        assert attrs["fw_marker_preservation_rate"] == pytest.approx(0.5)

    def test_span_name_includes_kind(self):
        trace = provenance_graph_to_trace(self._simple_graph())
        assert trace["spans"][0]["name"] == "llm_call:summarise"

    def test_explicit_trace_id_respected(self):
        trace = provenance_graph_to_trace(self._simple_graph(), trace_id="my-tid")
        assert trace["trace_id"] == "my-tid"

    def test_parent_id_set_via_edges(self):
        g = ProvenanceGraph(run_id="r")
        g.add_node(ProvenanceNode(id="n1", kind="input", name="query"))
        g.add_node(ProvenanceNode(id="n2", kind="llm_call", name="step"))
        g.add_edge(ProvenanceEdge(src="n1", dst="n2"))
        trace = provenance_graph_to_trace(g)
        spans_by_node = {
            s["attrs"]["fw_node_id"]: s for s in trace["spans"]
        }
        assert spans_by_node["n2"]["parent_id"] == spans_by_node["n1"]["span_id"]
        assert spans_by_node["n1"]["parent_id"] is None

    def test_multiple_parents_in_attrs(self):
        g = ProvenanceGraph(run_id="r")
        g.add_node(ProvenanceNode(id="n1", kind="input", name="a"))
        g.add_node(ProvenanceNode(id="n2", kind="input", name="b"))
        g.add_node(ProvenanceNode(id="n3", kind="llm_call", name="merge"))
        g.add_edge(ProvenanceEdge(src="n1", dst="n3"))
        g.add_edge(ProvenanceEdge(src="n2", dst="n3"))
        trace = provenance_graph_to_trace(g)
        n3_span = next(
            s for s in trace["spans"] if s["attrs"]["fw_node_id"] == "n3"
        )
        assert set(n3_span["attrs"]["fw_parent_node_ids"]) == {"n1", "n2"}

    def test_no_llm_calls_gives_perfect_aggregate_rate(self):
        g = ProvenanceGraph(run_id="r")
        g.add_node(ProvenanceNode(id="n1", kind="tool_call", name="fetch"))
        trace = provenance_graph_to_trace(g)
        assert trace["attrs"]["fw_marker_preservation_rate"] == 1.0
        assert trace["attrs"]["fw_marker_input_count"] == 0

    def test_base_ts_respected(self):
        t0 = 1_700_000_000.0
        g = self._simple_graph()
        trace = provenance_graph_to_trace(g, base_ts=t0)
        assert trace["spans"][0]["start_ts"] == pytest.approx(t0, abs=0.01)

    def test_graph_hash_in_attrs(self):
        trace = provenance_graph_to_trace(self._simple_graph())
        assert trace["attrs"]["fw_graph_hash"].startswith("sha256:")


# ---------------------------------------------------------------------------
# Unit: metrics_to_trace (dependency-free)
# ---------------------------------------------------------------------------


class TestMetricsToTrace:
    def _metrics(self) -> RunMetrics:
        return RunMetrics(
            run_id="r1",
            n_tool_calls=3,
            n_llm_calls=2,
            n_decisions=5,
            n_violations=1,
            marker_preservation_rate=0.97,
            label_coverage=0.99,
            policy_version="v1",
        )

    def test_returns_dict(self):
        trace = metrics_to_trace(self._metrics())
        assert isinstance(trace, dict)
        assert "spans" in trace
        assert len(trace["spans"]) == 1

    def test_span_name_is_fw_run(self):
        trace = metrics_to_trace(self._metrics())
        assert trace["spans"][0]["name"] == "fw_run"

    def test_preservation_rate_in_top_attrs(self):
        trace = metrics_to_trace(self._metrics())
        assert trace["attrs"]["fw_marker_preservation_rate"] == pytest.approx(0.97)

    def test_span_carries_all_metrics(self):
        trace = metrics_to_trace(self._metrics())
        attrs = trace["spans"][0]["attrs"]
        assert attrs["fw_n_tool_calls"] == 3
        assert attrs["fw_n_llm_calls"] == 2
        assert attrs["fw_n_violations"] == 1
        assert attrs["fw_marker_preservation_rate"] == pytest.approx(0.97)

    def test_explicit_trace_id(self):
        trace = metrics_to_trace(self._metrics(), trace_id="tid-99")
        assert trace["trace_id"] == "tid-99"

    def test_fw_source_attr(self):
        trace = metrics_to_trace(self._metrics())
        assert trace["attrs"]["fw_source"] == FLOWWARDEN_TRACE_SOURCE


# ---------------------------------------------------------------------------
# Unit: marker_preservation_signals (mocks file loading)
# ---------------------------------------------------------------------------


class TestMarkerPreservationSignals:
    def test_empty_paths_returns_empty_list(self):
        signals = marker_preservation_signals([])
        assert signals == []

    def test_missing_file_is_skipped(self, tmp_path, capsys):
        signals = marker_preservation_signals([str(tmp_path / "no_such_file.jsonl")])
        assert signals == []
        captured = capsys.readouterr()
        assert "skipping" in captured.err

    def test_valid_runlog_produces_trace(self, tmp_path):
        import json

        # Write a minimal run-log that summarize_runlog can parse.
        events = [
            {"event": "run_start", "run_id": "r1", "policy_version": "v1"},
            {"event": "run_end", "run_id": "r1"},
        ]
        log_file = tmp_path / "run.jsonl"
        log_file.write_text("\n".join(json.dumps(e) for e in events))

        signals = marker_preservation_signals([str(log_file)])
        assert len(signals) == 1
        assert signals[0]["attrs"]["fw_run_id"] == "r1"


# ---------------------------------------------------------------------------
# Integration: RagdoctorAgentRun (ragdoctor fully mocked)
# ---------------------------------------------------------------------------


class FakeTracer:
    """Minimal tracer stub for tests."""

    def __init__(self):
        self.recorded: list[dict] = []

    def record_trace(self, trace_dict: dict) -> None:
        self.recorded.append(trace_dict)


def _make_policy(text: str = ALLOW_ALL):
    return parse_policy(text)


class TestRagdoctorAgentRunBasic:
    """Tests that don't require ragdoctor to be installed."""

    def test_context_sets_ragdoctor_trace(self):
        policy = _make_policy()
        with RagdoctorAgentRun(policy=policy) as run:
            pass
        assert run.ragdoctor_trace is not None
        assert "spans" in run.ragdoctor_trace

    def test_run_id_in_trace(self):
        policy = _make_policy()
        with RagdoctorAgentRun(policy=policy) as run:
            pass
        assert run.ragdoctor_trace["attrs"]["fw_run_id"] == run.run_id

    def test_failed_run_flagged(self):
        policy = _make_policy()
        run = RagdoctorAgentRun(policy=policy)
        with pytest.raises(RuntimeError):
            with run:
                raise RuntimeError("agent error")
        assert run.ragdoctor_trace is not None
        assert run.ragdoctor_trace["attrs"]["fw_run_failed"] is True

    def test_tracer_receives_trace(self):
        tracer = FakeTracer()
        policy = _make_policy()
        with RagdoctorAgentRun(policy=policy, tracer=tracer) as run:
            pass
        assert len(tracer.recorded) == 1
        assert tracer.recorded[0] is run.ragdoctor_trace

    def test_tracer_record_trace_called_even_without_tool_calls(self):
        tracer = FakeTracer()
        policy = _make_policy()
        with RagdoctorAgentRun(policy=policy, tracer=tracer):
            pass
        assert len(tracer.recorded) == 1

    def test_tracer_error_on_successful_run_is_reraised(self):
        class BrokenTracer:
            def record_trace(self, trace):
                raise ValueError("tracer broken")

        policy = _make_policy()
        with pytest.raises(ValueError, match="tracer broken"):
            with RagdoctorAgentRun(policy=policy, tracer=BrokenTracer()):
                pass

    def test_tracer_error_on_failed_run_is_stashed(self):
        class BrokenTracer:
            def record_trace(self, trace):
                raise ValueError("tracer broken")

        policy = _make_policy()
        run = RagdoctorAgentRun(policy=policy, tracer=BrokenTracer())
        with pytest.raises(RuntimeError, match="agent error"):
            with run:
                raise RuntimeError("agent error")
        assert isinstance(run.ragdoctor_emit_error, ValueError)

    def test_run_with_ragdoctor_parses_string_policy(self):
        with run_with_ragdoctor(ALLOW_ALL) as run:
            pass
        assert run.ragdoctor_trace is not None

    def test_run_with_ragdoctor_accepts_policy_object(self):
        policy = _make_policy()
        with run_with_ragdoctor(policy) as run:
            pass
        assert run.ragdoctor_trace is not None


class TestRagdoctorAgentRunWithToolCalls:
    """Tests involving tool calls so provenance nodes are generated."""

    def test_llm_node_spans_in_trace(self):
        @tool(returns=lambda r: LabelSet())
        def noop() -> str:
            return "ok"

        policy = _make_policy()
        tracer = FakeTracer()
        with RagdoctorAgentRun(policy=policy, tracer=tracer) as run:
            run.llm_call("hello", model="stub")
        trace = tracer.recorded[0]
        # There should be at least one span for the llm_call node.
        assert any(
            "llm_call" in s["name"] for s in trace["spans"]
        )

    def test_marker_preservation_rate_present_in_trace_attrs(self):
        policy = _make_policy()
        with RagdoctorAgentRun(policy=policy) as run:
            run.llm_call("hello", model="stub")
        attrs = run.ragdoctor_trace["attrs"]
        assert "fw_marker_preservation_rate" in attrs
        assert 0.0 <= attrs["fw_marker_preservation_rate"] <= 1.0


# ---------------------------------------------------------------------------
# Integration: _inject_trace_to_tracer fallback paths
# ---------------------------------------------------------------------------


class TestInjectTraceToTracer:
    """Exercise the tracer injection fallback chain."""

    def test_record_trace_preferred(self):
        from flowwarden.integrations.ragdoctor import _inject_trace_to_tracer

        called = []

        class T:
            def record_trace(self, d):
                called.append(d)

            def emit(self, d):
                called.append(("emit", d))

        td = {"trace_id": "x", "spans": [], "attrs": {}}
        _inject_trace_to_tracer(T(), td)
        assert len(called) == 1
        assert called[0] is td

    def test_emit_fallback(self):
        from flowwarden.integrations.ragdoctor import _inject_trace_to_tracer

        called = []

        class T:
            def emit(self, d):
                called.append(d)

        td = {"trace_id": "x", "spans": [], "attrs": {}}
        _inject_trace_to_tracer(T(), td)
        assert called[0] is td

    def test_unknown_tracer_no_exception(self):
        from flowwarden.integrations.ragdoctor import _inject_trace_to_tracer

        class WeirdTracer:
            pass

        td = {"trace_id": "x", "spans": [], "attrs": {}}
        # Should not raise.
        _inject_trace_to_tracer(WeirdTracer(), td)


# ---------------------------------------------------------------------------
# Integration: lazy import fallback (no ragdoctor installed)
# ---------------------------------------------------------------------------


class TestLazyImportFallback:
    """When ragdoctor is absent, RagdoctorAgentRun must still work."""

    def test_works_without_ragdoctor_package(self, monkeypatch):
        # Hide ragdoctor from sys.modules.
        original = sys.modules.pop("ragdoctor", None)
        original_tracing = sys.modules.pop("ragdoctor.tracing", None)
        try:
            monkeypatch.setitem(
                sys.modules, "ragdoctor", None  # type: ignore[arg-type]
            )
            monkeypatch.setitem(
                sys.modules, "ragdoctor.tracing", None  # type: ignore[arg-type]
            )
            policy = _make_policy()
            with RagdoctorAgentRun(policy=policy) as run:
                pass
            # Should succeed, no live tracer.
            assert run.ragdoctor_trace is not None
            assert run.tracer is None
        finally:
            if original is not None:
                sys.modules["ragdoctor"] = original
            elif "ragdoctor" in sys.modules:
                del sys.modules["ragdoctor"]
            if original_tracing is not None:
                sys.modules["ragdoctor.tracing"] = original_tracing
            elif "ragdoctor.tracing" in sys.modules:
                del sys.modules["ragdoctor.tracing"]
