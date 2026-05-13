"""Tests for step #2 of COMET_SIGMA_1000.md.

Add a temporal-basis projection over events from
flowwarden/runtime/__init__.py runtime middleware (1s/10s/1m/10m
windows).
"""
from __future__ import annotations

import pytest

from flowwarden.policy import parse_policy
from flowwarden.runtime import install
from flowwarden.comet_sigma.l1_runtime import RuntimeTemporalBasisEmitter
from flowwarden.comet_sigma.l1_runtime_projection import (
    AGGREGATE_NAMES,
    STANDARD_WINDOWS,
    TemporalProjection,
    WINDOW_1M,
    WINDOW_10M,
    WINDOW_10S,
    WINDOW_1S,
    WindowProjection,
    WindowSpec,
    project_runtime_emitter,
)


_POLICY = parse_policy("forbid label(pii) flow_to tool(send_email).")


@pytest.fixture(autouse=True)
def _clear_flag(monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    yield


# ---------------------------------------------------------------------------
# Standard window grid is exactly 1s / 10s / 1m / 10m, in that order.
# ---------------------------------------------------------------------------


def test_standard_windows_pin_the_required_grid():
    assert STANDARD_WINDOWS == (WINDOW_1S, WINDOW_10S, WINDOW_1M, WINDOW_10M)
    assert [w.label for w in STANDARD_WINDOWS] == ["1s", "10s", "1m", "10m"]
    assert [w.seconds for w in STANDARD_WINDOWS] == [1.0, 10.0, 60.0, 600.0]


def test_window_spec_validates_inputs():
    with pytest.raises(ValueError):
        WindowSpec("", 1.0)
    with pytest.raises(ValueError):
        WindowSpec("0s", 0.0)
    with pytest.raises(ValueError):
        WindowSpec("neg", -1.0)


# ---------------------------------------------------------------------------
# from_emitter: structured per-window snapshot.
# ---------------------------------------------------------------------------


def test_projection_from_emitter_groups_by_window():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 1000.0)
    # Insert in chronological order so the cumulative running value
    # at each timestamp is well-defined.
    em.observe_event({"event": "tool_call", "ts": 500.0})  # within 10m
    em.observe_event({"event": "tool_call", "ts": 950.0})  # within 1m
    em.observe_event({"event": "tool_call", "ts": 995.0})  # within 10s
    em.observe_event({"event": "tool_call", "ts": 999.5})  # within 1s

    proj = TemporalProjection.from_emitter(em, run_id="r1", now=1000.0)

    assert isinstance(proj, TemporalProjection)
    assert proj.run_id == "r1"
    assert proj.now == 1000.0
    assert proj.events_observed == 4
    assert proj.windows == STANDARD_WINDOWS
    assert proj.aggregate_names == AGGREGATE_NAMES

    # Each window is its own WindowProjection; labels come through.
    labels = [p.window.label for p in proj.projections]
    assert labels == ["1s", "10s", "1m", "10m"]
    for p in proj.projections:
        assert isinstance(p, WindowProjection)
        assert "tool_calls" in p.aggregates
        assert set(p.aggregates["tool_calls"].keys()) == set(AGGREGATE_NAMES)

    # Cumulative tool_calls value rises monotonically: 1, 2, 3, 4.
    # 1s window sees only the most recent (value 4) → mean = 4.0
    # 10s window sees the last two (values 3, 4) → mean = 3.5
    # 1m window sees three (2, 3, 4) → mean = 3.0
    # 10m window sees all four (1, 2, 3, 4) → mean = 2.5
    assert proj.feature("tool_calls", "mean", "1s") == 4.0
    assert proj.feature("tool_calls", "mean", "10s") == 3.5
    assert proj.feature("tool_calls", "mean", "1m") == 3.0
    assert proj.feature("tool_calls", "mean", "10m") == 2.5


def test_projection_for_window_lookup_and_keyerror():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    proj = TemporalProjection.from_emitter(em, run_id="r2", now=0.0)
    w1 = proj.for_window("1s")
    assert w1.window == WINDOW_1S
    with pytest.raises(KeyError):
        proj.for_window("5s")
    with pytest.raises(KeyError):
        w1.get("nonexistent_base", "mean")


def test_projection_is_pure_does_not_mutate_emitter():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    em.observe_event({"event": "tool_call", "ts": 0.0})
    before_obs = em._events_observed
    before_samples = sum(len(d) for d in em._samples.values())
    TemporalProjection.from_emitter(em, run_id="r", now=0.0)
    TemporalProjection.from_emitter(em, run_id="r", now=0.0)
    assert em._events_observed == before_obs
    assert sum(len(d) for d in em._samples.values()) == before_samples


def test_projection_validates_inputs():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    with pytest.raises(ValueError):
        TemporalProjection.from_emitter(em, run_id="r", windows=())
    with pytest.raises(ValueError):
        TemporalProjection.from_emitter(em, run_id="r", base_features=[])


# ---------------------------------------------------------------------------
# flat_vector parity with RuntimeTemporalBasisEmitter.feature_vector.
# ---------------------------------------------------------------------------


def test_projection_flat_vector_matches_emitter_feature_vector():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 100.0)
    for ev in [
        {"event": "tool_call",  "ts": 99.7},
        {"event": "llm_call",   "ts": 99.9},
        {"event": "decision", "decision": "FORBID", "ts": 99.95},
        {"event": "decision", "decision": "ALLOW",  "ts": 50.0},
    ]:
        em.observe_event(ev)
    fv = em.feature_vector(now=100.0)
    proj = TemporalProjection.from_emitter(em, run_id="r3", now=100.0)
    flat = proj.flat_vector()
    assert flat == fv


# ---------------------------------------------------------------------------
# to_dict / AuditableArtifact emission.
# ---------------------------------------------------------------------------


def test_projection_to_dict_round_trips_schema():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    em.observe_event({"event": "tool_call", "ts": 0.0})
    proj = TemporalProjection.from_emitter(em, run_id="r4", now=0.0)
    d = proj.to_dict()
    assert d["run_id"] == "r4"
    assert d["windows"] == [
        {"label": "1s", "seconds": 1.0},
        {"label": "10s", "seconds": 10.0},
        {"label": "1m", "seconds": 60.0},
        {"label": "10m", "seconds": 600.0},
    ]
    assert d["events_observed"] == 1
    assert len(d["projections"]) == 4
    for p in d["projections"]:
        assert "window" in p and "aggregates" in p
        assert "tool_calls" in p["aggregates"]


def test_projection_to_auditable_artifact_has_provenance():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    em.observe_event({"event": "tool_call", "ts": 0.0})
    proj = TemporalProjection.from_emitter(em, run_id="r5", now=0.0)
    art = proj.to_auditable_artifact()
    d = art.to_dict()
    assert d["kind"] == "feature"
    assert d["name"] == "flowwarden_runtime_l1_temporal_projection_r5"
    assert d["payload"]["run_id"] == "r5"
    assert d["payload"]["windows"][0]["label"] == "1s"
    # Hash stability: same projection ⇒ same src_sha256.
    art2 = proj.to_auditable_artifact()
    assert art.src_sha256 == art2.src_sha256
    # Provenance chain has at least L1.
    assert d["provenance"]
    assert d["provenance"][0]["layer"] == "L1"
    assert "projection" in d["provenance"][0]["module"]


def test_projection_src_hash_changes_when_grid_changes():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    a = TemporalProjection.from_emitter(em, run_id="x", now=0.0)
    b = TemporalProjection.from_emitter(
        em, run_id="x", now=0.0,
        windows=(WINDOW_1S, WINDOW_10S),  # different grid
    )
    assert a.to_auditable_artifact().src_sha256 != b.to_auditable_artifact().src_sha256


# ---------------------------------------------------------------------------
# Emitter.projection() convenience + project_runtime_emitter helper.
# ---------------------------------------------------------------------------


def test_emitter_projection_method_uses_standard_grid():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    em.observe_event({"event": "tool_call", "ts": 0.0})
    proj = em.projection(run_id="rA", now=0.0)
    assert proj.windows == STANDARD_WINDOWS
    assert proj.run_id == "rA"


def test_project_runtime_emitter_helper():
    em = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    em.observe_event({"event": "tool_call", "ts": 0.0})
    proj = project_runtime_emitter(em, run_id="rB", now=0.0)
    assert isinstance(proj, TemporalProjection)
    assert proj.run_id == "rB"
    assert proj.windows == STANDARD_WINDOWS


# ---------------------------------------------------------------------------
# Integration: AgentRun emitter feeds the projection end-to-end.
# ---------------------------------------------------------------------------


def test_agent_run_projection_end_to_end(monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    with install(_POLICY) as run:
        run.declare_event("alpha")
        run.declare_event("beta")
        proj = run.l1_emitter.projection(run_id=run.run_id)
    assert proj.run_id == run.run_id
    assert proj.windows == STANDARD_WINDOWS
    assert proj.events_observed >= 3  # run_start + 2 declared
    # agent_events appears in every window because the events are
    # within the last second.
    for label in ("1s", "10s", "1m", "10m"):
        wp = proj.for_window(label)
        assert "agent_events" in wp.aggregates
        assert wp.get("agent_events", "mean") >= 1.0
