"""Tests for step #3 of COMET_SIGMA_1000.md.

Persist L1 emissions from flowwarden/runtime/__init__.py runtime
middleware into an AuditableArtifact with provenance chain.

Covers:

* The :class:`L1EmissionStore` API in isolation: snapshot recording,
  provenance chaining, JSONL round-trip.
* End-to-end wiring through :class:`flowwarden.runtime.AgentRun` when
  both ``COMET_SIGMA_L1_TEMPORAL`` and ``COMET_SIGMA_L1_PERSIST`` are
  enabled.
* Default-OFF semantics: with the flag off, persistence is a true
  no-op and the runtime hot path is byte-identical.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from flowwarden.policy import parse_policy
from flowwarden.runtime import install
from flowwarden.comet_sigma.l1_runtime import RuntimeTemporalBasisEmitter
from flowwarden.comet_sigma.l1_runtime_store import (
    L1EmissionStore,
    L1_PERSIST_FLAG,
    is_l1_persist_enabled,
)


_POLICY = parse_policy("forbid label(pii) flow_to tool(send_email).")


@pytest.fixture(autouse=True)
def _clear_flags(monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    monkeypatch.delenv(L1_PERSIST_FLAG, raising=False)
    yield


# ---------------------------------------------------------------------------
# Flag semantics
# ---------------------------------------------------------------------------


def test_persist_flag_default_off():
    assert is_l1_persist_enabled() is False


def test_persist_flag_env(monkeypatch):
    monkeypatch.setenv(L1_PERSIST_FLAG, "1")
    assert is_l1_persist_enabled() is True
    monkeypatch.setenv(L1_PERSIST_FLAG, "0")
    assert is_l1_persist_enabled() is False


# ---------------------------------------------------------------------------
# Store API in isolation
# ---------------------------------------------------------------------------


def _emitter_with_events(*evs: dict, clock_value: float = 1.0) -> RuntimeTemporalBasisEmitter:
    em = RuntimeTemporalBasisEmitter(clock=lambda: clock_value)
    for e in evs:
        em.observe_event(e)
    return em


def test_store_records_snapshot_and_chains_provenance():
    em = _emitter_with_events(
        {"event": "tool_call", "ts": 0.0},
        {"event": "decision", "decision": "FORBID", "ts": 0.5},
    )
    store = L1EmissionStore(run_id="run_xyz")

    a1 = store.record_snapshot(em, note="first")
    em.observe_event({"event": "llm_call", "ts": 0.6})
    a2 = store.record_snapshot(em, note="second")

    assert len(store) == 2
    assert store.latest() is a2

    # Each artifact carries an L1-rooted provenance chain. The second
    # snapshot's chain must be at least as long as the first's,
    # reflecting the appended store entry plus prior history.
    p1 = a1.to_dict()["provenance"]
    p2 = a2.to_dict()["provenance"]
    assert len(p1) >= 1
    assert len(p2) > len(p1)
    assert all(e["layer"] == "L1" for e in p2)

    # Payload reflects the underlying emitter snapshot.
    payload = a2.to_dict()["payload"]
    assert payload["run_id"] == "run_xyz"
    assert payload["events_observed"] == 3
    assert "feature_vector" in payload


def test_store_jsonl_roundtrip(tmp_path: Path):
    em = _emitter_with_events(
        {"event": "tool_call", "ts": 0.0},
        {"event": "agent_event", "ts": 0.1},
    )
    store = L1EmissionStore(run_id="run_rt")
    store.record_snapshot(em, note="s1")
    em.observe_event({"event": "decision", "decision": "ALLOW", "ts": 0.2})
    store.record_snapshot(em, note="s2")

    out = store.write_jsonl(tmp_path / "out.l1.jsonl")
    text = out.read_text(encoding="utf-8")
    rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    assert [r["snapshot_index"] for r in rows] == [1, 2]
    assert all(r["run_id"] == "run_rt" for r in rows)
    for r in rows:
        art = r["artifact"]
        assert art["kind"] == "feature"
        assert art["name"].startswith("flowwarden_runtime_l1_temporal_basis_")
        assert art["payload"]["run_id"] == "run_rt"
        assert art["provenance"]
        # src_sha256 deterministic across snapshots — schema is fixed.
    assert rows[0]["artifact"]["src_sha256"] == rows[1]["artifact"]["src_sha256"]

    # Reload preserves snapshot count and run_id.
    reloaded = L1EmissionStore.load_jsonl(out)
    assert reloaded.run_id == "run_rt"
    assert len(reloaded) == 2
    assert reloaded.latest().to_dict()["payload"]["events_observed"] == 3


def test_store_provenance_entries_flat():
    em = _emitter_with_events({"event": "tool_call", "ts": 0.0})
    store = L1EmissionStore(run_id="r")
    store.record_snapshot(em, note="a")
    store.record_snapshot(em, note="b")
    flat = store.provenance_entries()
    assert flat
    assert all(isinstance(e, dict) and e.get("layer") == "L1" for e in flat)


# ---------------------------------------------------------------------------
# AgentRun integration
# ---------------------------------------------------------------------------


def test_agent_run_persistence_default_off():
    """Without the persist flag, AgentRun.l1_store stays None even when
    the L1 emitter is active.
    """
    import os
    os.environ["COMET_SIGMA_L1_TEMPORAL"] = "1"
    try:
        with install(_POLICY) as run:
            run.declare_event("x")
        assert run.l1_emitter is not None
        assert run.l1_store is None
        # persist_l1_snapshot is a graceful no-op.
        assert run.persist_l1_snapshot() is None
    finally:
        del os.environ["COMET_SIGMA_L1_TEMPORAL"]


def test_agent_run_persistence_end_to_end(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    monkeypatch.setenv(L1_PERSIST_FLAG, "1")
    with install(_POLICY) as run:
        assert isinstance(run.l1_store, L1EmissionStore)
        run.declare_event("alpha")
        run.declare_event("beta")
        # Manual mid-run snapshot.
        art_mid = run.persist_l1_snapshot(note="mid")
        assert art_mid is not None
        assert len(run.l1_store) == 1

    # write_runlog snapshots once more and writes the sibling JSONL.
    runlog_path = tmp_path / "trace.jsonl"
    run.write_runlog(runlog_path, response_text="done")
    l1_path = Path(str(runlog_path) + ".l1.jsonl")
    assert l1_path.exists()
    rows = [json.loads(l) for l in l1_path.read_text("utf-8").splitlines() if l.strip()]
    assert len(rows) == 2
    # The final snapshot saw at least the run_start + 2 declare_events
    # + run_end events (≥ 4).
    final = rows[-1]["artifact"]
    assert final["payload"]["events_observed"] >= 4
    # The provenance chain grows monotonically (snapshot 2 ≥ snapshot 1).
    assert (
        len(rows[1]["artifact"]["provenance"])
        > len(rows[0]["artifact"]["provenance"])
    )
    # Every chain entry is rooted at L1.
    assert all(e["layer"] == "L1" for e in rows[1]["artifact"]["provenance"])


def test_agent_run_persistence_does_not_break_when_store_raises(monkeypatch, tmp_path):
    """Persistence errors must never break the runtime hot path."""
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    monkeypatch.setenv(L1_PERSIST_FLAG, "1")
    with install(_POLICY) as run:
        # Sabotage the store: force record_snapshot to raise.
        def _boom(*a, **kw):
            raise RuntimeError("synthetic")
        run.l1_store.record_snapshot = _boom  # type: ignore[assignment]
        run.declare_event("x")
        # persist_l1_snapshot must swallow the error and return None.
        assert run.persist_l1_snapshot() is None
    # write_runlog should still succeed.
    out = run.write_runlog(tmp_path / "t.jsonl")
    assert out.exists()


def test_agent_run_persistence_disabled_when_l1_off(monkeypatch, tmp_path):
    """Persist flag without L1 flag is inert (no emitter → no store)."""
    monkeypatch.setenv(L1_PERSIST_FLAG, "1")
    with install(_POLICY) as run:
        assert run.l1_emitter is None
        assert run.l1_store is None
    # write_runlog must still work without producing the .l1.jsonl sibling.
    out = run.write_runlog(tmp_path / "t.jsonl")
    assert out.exists()
    assert not (tmp_path / "t.jsonl.l1.jsonl").exists()
