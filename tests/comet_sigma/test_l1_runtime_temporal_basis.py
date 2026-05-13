"""Tests for step #1 of COMET_SIGMA_1000.md.

Wire flowwarden/runtime/__init__.py runtime middleware as a Comet-Σ
L1 feature emitter producing temporal-basis features.
"""
from __future__ import annotations

import os

import pytest

from flowwarden.policy import parse_policy
from flowwarden.runtime import install
from flowwarden.comet_sigma.l1_runtime import (
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    RuntimeTemporalBasisEmitter,
    base_feature_increments,
    is_l1_temporal_enabled,
)


_POLICY = parse_policy("forbid label(pii) flow_to tool(send_email).")


@pytest.fixture(autouse=True)
def _clear_flag(monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    yield


# ---------------------------------------------------------------------------
# Default behaviour: feature flag OFF means zero footprint.
# ---------------------------------------------------------------------------

def test_l1_temporal_default_off():
    assert is_l1_temporal_enabled() is False
    with install(_POLICY) as run:
        assert run.l1_emitter is None
        run.declare_event("hello")
    # Pre-existing runtime invariants intact.
    assert any(e["event"] == "run_start" for e in run.runlog.events)
    assert any(e["event"] == "agent_event" for e in run.runlog.events)


def test_l1_temporal_flag_env(monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    assert is_l1_temporal_enabled() is True
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "0")
    assert is_l1_temporal_enabled() is False


# ---------------------------------------------------------------------------
# Base-feature event mapping is deterministic.
# ---------------------------------------------------------------------------

def test_base_feature_increments_basic():
    assert base_feature_increments({"event": "tool_call"}) == {
        "events": 1.0, "tool_calls": 1.0,
    }
    assert base_feature_increments({"event": "llm_call"}) == {
        "events": 1.0, "llm_calls": 1.0,
    }
    assert base_feature_increments({"event": "decision",
                                    "decision": "FORBID"}) == {
        "events": 1.0, "decisions": 1.0, "forbid_decisions": 1.0,
    }
    assert base_feature_increments({"event": "decision",
                                    "decision": "REDACT"}) == {
        "events": 1.0, "decisions": 1.0, "redact_decisions": 1.0,
    }
    assert base_feature_increments({"event": "violation"}) == {
        "events": 1.0, "violations": 1.0,
    }
    assert base_feature_increments({"event": "agent_event"}) == {
        "events": 1.0, "agent_events": 1.0,
    }
    assert base_feature_increments({"event": "unknown"}) == {"events": 1.0}


# ---------------------------------------------------------------------------
# Direct emitter API: feature_vector shape & values.
# ---------------------------------------------------------------------------

def test_emitter_feature_vector_shape_and_determinism():
    clk = iter([0.0, 0.1, 0.2, 0.3, 0.4, 0.5])
    em = RuntimeTemporalBasisEmitter(clock=lambda: next(clk))
    em.observe_event({"event": "tool_call",  "ts": 0.0})
    em.observe_event({"event": "llm_call",   "ts": 0.1})
    em.observe_event({"event": "decision", "decision": "FORBID", "ts": 0.2})
    fv = em.feature_vector(now=0.5)
    expected_features = (
        len(BASE_FEATURE_NAMES) * len(DEFAULT_WINDOWS_SECONDS) * 7
    )  # 7 aggregates
    assert len(fv) == expected_features
    # Cumulative count of "events" within the 1s window equals 3.
    assert fv["feat_events_range_w1s"] == 2.0  # values went 1,2,3 → range 2
    assert fv["feat_events_mean_w1s"] == 2.0
    # tool_calls appears exactly once → range 0 (single sample at value 1).
    assert fv["feat_tool_calls_range_w1s"] == 0.0
    # forbid_decisions saw a single sample at value 1.
    assert fv["feat_forbid_decisions_mean_w1s"] == 1.0


def test_emitter_window_sliding():
    """Old samples drop out of narrower windows."""
    em = RuntimeTemporalBasisEmitter(
        windows_seconds=(1.0, 10.0),
        clock=lambda: 100.0,
    )
    em.observe_event({"event": "tool_call", "ts": 0.0})    # very old
    em.observe_event({"event": "tool_call", "ts": 99.5})   # within 1s
    fv = em.feature_vector(now=100.0)
    # 1s window only sees the recent sample → mean = 2.0
    assert fv["feat_tool_calls_mean_w1s"] == 2.0
    # 10s window also only sees the recent sample (old one is 100s back)
    assert fv["feat_tool_calls_mean_w10s"] == 2.0


def test_emitter_monotone_under_replay():
    """Re-observing the same event sequence is deterministic."""
    seq = [
        {"event": "tool_call", "ts": 0.0},
        {"event": "llm_call",  "ts": 0.5},
        {"event": "decision",  "decision": "ALLOW", "ts": 1.0},
    ]
    a = RuntimeTemporalBasisEmitter(clock=lambda: 1.0)
    b = RuntimeTemporalBasisEmitter(clock=lambda: 1.0)
    for ev in seq:
        a.observe_event(ev)
        b.observe_event(ev)
    assert a.feature_vector(now=1.0) == b.feature_vector(now=1.0)


# ---------------------------------------------------------------------------
# AgentRun integration: events flow into the emitter when the flag is on.
# ---------------------------------------------------------------------------

def test_agent_run_wires_l1_emitter(monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    with install(_POLICY) as run:
        assert isinstance(run.l1_emitter, RuntimeTemporalBasisEmitter)
        # run_start event was emitted in __post_init__ before we even
        # enter this block.
        assert run.l1_emitter._events_observed >= 1
        run.declare_event("alpha")
        run.declare_event("beta")
    obs = run.l1_emitter._events_observed
    # run_start + 2 agent_events ≥ 3
    assert obs >= 3
    fv = run.l1_emitter.feature_vector()
    # agent_events cumulative is 2 → both 1s and 10s see value 2 at the head.
    assert fv["feat_agent_events_mean_w1s"] >= 1.0
    assert fv["feat_agent_events_last_minus_first_w10s"] >= 0.0


def test_agent_run_emits_auditable_artifact(monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    with install(_POLICY) as run:
        run.declare_event("x")
        art = run.l1_emitter.to_auditable_artifact(run_id=run.run_id)
    d = art.to_dict()
    assert d["kind"] == "feature"
    assert d["name"].startswith("flowwarden_runtime_l1_temporal_basis_")
    assert d["payload"]["run_id"] == run.run_id
    assert d["payload"]["events_observed"] >= 1
    assert "feature_vector" in d["payload"]
    # provenance chain has at least the L1 entry
    assert d["provenance"]
    assert d["provenance"][0]["layer"] == "L1"
    # src is hashed: re-rendering with same schema yields identical sha
    art2 = run.l1_emitter.to_auditable_artifact(run_id=run.run_id)
    assert art.src_sha256 == art2.src_sha256


def test_l1_emitter_does_not_break_runtime_when_disabled():
    # Without the flag, AgentRun behaves identically to legacy.
    with install(_POLICY) as run:
        run.declare_event("x")
    events = [e["event"] for e in run.runlog.events]
    assert "run_start" in events
    assert "agent_event" in events
    assert run.l1_emitter is None


def test_l1_emitter_observation_is_exception_safe(monkeypatch):
    """A broken emitter must not break the runtime hot path."""
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    with install(_POLICY) as run:
        # Sabotage the emitter: replace observe_event with a raiser.
        def _boom(_ev):
            raise RuntimeError("synthetic")
        run.l1_emitter.observe_event = _boom  # type: ignore[assignment]
        # Subsequent runlog appends must still succeed.
        run.declare_event("after_boom")
    assert any(e["event"] == "agent_event" for e in run.runlog.events)
