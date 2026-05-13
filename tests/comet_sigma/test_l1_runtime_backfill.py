"""Tests for step #4 of COMET_SIGMA_1000.md.

Backfill historical flowwarden/runtime/__init__.py runtime middleware
traces into the L1 temporal basis store.

Covers:

* Iteration over the on-disk run-log JSONL produced by
  :meth:`flowwarden.runlog.RunLog.write` — order preserved, blank
  lines tolerated, malformed input flagged.
* Deterministic replay through a fresh
  :class:`RuntimeTemporalBasisEmitter` such that the historical
  ``ts`` field drives projection windows (not wall-clock at backfill
  time).
* Equivalence with the *live* path: replaying a trace that was
  produced by an in-process ``AgentRun`` reproduces a structurally
  identical L1 feature vector at end-of-run.
* Provenance chaining and JSONL persistence via
  :class:`L1EmissionStore`, including the ``backfill:`` note marker
  that distinguishes replayed snapshots from live ones.
* Default-OFF flag semantics, env-var override, and directory-level
  multi-run backfill.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.policy import parse_policy
from flowwarden.runlog import RunLog
from flowwarden.runtime import install
from flowwarden.comet_sigma.l1_runtime import (
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    RuntimeTemporalBasisEmitter,
)
from flowwarden.comet_sigma.l1_runtime_backfill import (
    BACKFILL_NOTE_PREFIX,
    BackfillReport,
    L1_BACKFILL_FLAG,
    backfill_directory,
    backfill_events,
    backfill_runlog,
    is_l1_backfill_enabled,
    iter_runlog_events,
)
from flowwarden.comet_sigma.l1_runtime_store import L1EmissionStore


_POLICY = parse_policy("forbid label(pii) flow_to tool(send_email).")


@pytest.fixture(autouse=True)
def _clear_flags(monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    monkeypatch.delenv("COMET_SIGMA_L1_PERSIST", raising=False)
    monkeypatch.delenv(L1_BACKFILL_FLAG, raising=False)
    yield


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _toy_events(*, run_id: str = "deadbeef", base_ts: float = 1_000.0) -> list[dict]:
    """A small, deterministic, schema-faithful run-log."""
    return [
        {"event": "run_start", "run_id": run_id, "policy_version": "p@v0",
         "ts": base_ts + 0.0},
        {"event": "tool_call", "step": 1, "name": "lookup", "ts": base_ts + 0.1},
        {"event": "llm_call", "step": 2, "model": "gpt", "ts": base_ts + 0.2},
        {"event": "decision", "step": 3, "rule": "r", "rule_line": 1,
         "fired": True, "decision": "FORBID", "ts": base_ts + 0.3},
        {"event": "violation", "step": 3, "rule_line": 1, "sink": "send_email",
         "ts": base_ts + 0.4},
        {"event": "decision", "step": 4, "rule": "r2", "rule_line": 2,
         "fired": True, "decision": "ALLOW", "ts": base_ts + 1.5},
        {"event": "tool_call", "step": 5, "name": "lookup2",
         "ts": base_ts + 2.0},
        {"event": "run_end", "run_id": run_id, "ts": base_ts + 2.5},
    ]


def _write_runlog(tmp_path: Path, name: str, events: list[dict]) -> Path:
    log = RunLog(events=list(events))
    return log.write(tmp_path / name)


# ---------------------------------------------------------------------------
# Flag semantics
# ---------------------------------------------------------------------------


def test_backfill_flag_default_off():
    assert is_l1_backfill_enabled() is False


def test_backfill_flag_env(monkeypatch):
    for v, expect in [("1", True), ("true", True), ("YES", True),
                      ("on", True), ("0", False), ("", False)]:
        if v:
            monkeypatch.setenv(L1_BACKFILL_FLAG, v)
        else:
            monkeypatch.delenv(L1_BACKFILL_FLAG, raising=False)
        assert is_l1_backfill_enabled() is expect


# ---------------------------------------------------------------------------
# iter_runlog_events
# ---------------------------------------------------------------------------


def test_iter_runlog_events_round_trips_runlog_write(tmp_path):
    events = _toy_events()
    p = _write_runlog(tmp_path, "rl.jsonl", events)
    got = list(iter_runlog_events(p))
    assert got == events


def test_iter_runlog_events_skips_blank_lines(tmp_path):
    p = tmp_path / "rl.jsonl"
    p.write_text(
        '\n{"event":"tool_call","ts":1.0}\n\n{"event":"llm_call","ts":2.0}\n\n',
        encoding="utf-8",
    )
    got = list(iter_runlog_events(p))
    assert [e["event"] for e in got] == ["tool_call", "llm_call"]


def test_iter_runlog_events_rejects_malformed(tmp_path):
    p = tmp_path / "rl.jsonl"
    p.write_text('{"event":"tool_call","ts":1.0}\nnot-json\n', encoding="utf-8")
    with pytest.raises(ValueError):
        list(iter_runlog_events(p))


# ---------------------------------------------------------------------------
# backfill_events: determinism and ts-driven projection
# ---------------------------------------------------------------------------


def test_backfill_events_uses_recorded_ts_for_windows():
    events = _toy_events(base_ts=10_000.0)
    store, emitter, report = backfill_events(events, run_id="r1")

    # The emitter's clock is the *historical* clock, not wall-clock.
    # The 1 s window at the very last event (ts=10_002.5) must have only
    # captured the events at ts >= 10_001.5 (decision ALLOW, tool_call,
    # run_end).
    vec_w1 = emitter._window("events", 1.0, now=10_002.5)
    assert vec_w1, "expected at least one event in the 1s window"
    # Counts are cumulative (the emitter keeps a running per-feature
    # counter), so the *last* sample inside the window is the cumulative
    # count at that instant. We assert monotonicity not the exact value.
    assert all(a <= b for a, b in zip(vec_w1, vec_w1[1:]))

    assert report.events_replayed == len(events)
    assert report.first_event_ts == 10_000.0
    assert report.last_event_ts == 10_002.5
    assert report.snapshots_recorded == 1  # final-only by default


def test_backfill_events_increments_match_live_emitter():
    """Backfilling a JSONL trace must reproduce the same per-feature
    cumulative counts as feeding the same events to a fresh live
    emitter."""
    events = _toy_events()

    live = RuntimeTemporalBasisEmitter(clock=lambda: 0.0)
    for ev in events:
        live.observe_event(ev)

    _store, replayed, _ = backfill_events(events, run_id="r")

    assert replayed._last_value == live._last_value
    # The events_observed counter must agree too.
    assert replayed._events_observed == live._events_observed


def test_backfill_events_snapshot_every_records_intermediate(tmp_path):
    events = _toy_events()
    store, _, report = backfill_events(events, run_id="r", snapshot_every=2)

    # 8 events / every-2 = 4 intermediate snapshots, plus a final.
    assert report.snapshots_recorded == 5
    assert len(store.snapshots) == 5
    # Provenance chains are append-only across snapshots.
    chain_lengths = [len(s.to_dict()["provenance"]) for s in store.snapshots]
    assert chain_lengths == sorted(chain_lengths)
    assert chain_lengths[0] >= 1
    assert chain_lengths[-1] >= chain_lengths[0]


def test_backfill_events_marks_snapshots_with_backfill_note():
    events = _toy_events()
    store, _, _ = backfill_events(events, run_id="r", snapshot_every=3)

    notes = [
        entry.get("note", "")
        for art in store.snapshots
        for entry in art.to_dict()["provenance"]
    ]
    assert any(n.startswith(BACKFILL_NOTE_PREFIX) for n in notes), notes


def test_backfill_events_handles_empty_input():
    store, emitter, report = backfill_events([], run_id="empty")
    assert report.events_replayed == 0
    assert report.first_event_ts is None
    # Always emits a final snapshot so even an empty trace produces one
    # provenance entry — the audit trail records "we tried, found 0".
    assert report.snapshots_recorded == 1
    assert len(store.snapshots) == 1


def test_backfill_events_skips_final_snapshot_when_disabled():
    store, _, report = backfill_events(
        _toy_events(), run_id="r", final_snapshot=False,
    )
    assert report.snapshots_recorded == 0
    assert store.snapshots == []


# ---------------------------------------------------------------------------
# backfill_runlog: file IO + run_id discovery + persistence
# ---------------------------------------------------------------------------


def test_backfill_runlog_resolves_run_id_from_run_start(tmp_path):
    src = _write_runlog(tmp_path, "rl.jsonl", _toy_events(run_id="abc123"))
    store, report = backfill_runlog(src)
    assert report.run_id == "abc123"
    assert store.run_id == "abc123"


def test_backfill_runlog_resolves_run_id_falls_back_to_stem(tmp_path):
    events = [e for e in _toy_events() if "run_id" not in e]
    src = _write_runlog(tmp_path, "fallback_run.jsonl", events)
    store, report = backfill_runlog(src)
    assert report.run_id == "fallback_run"
    assert store.run_id == "fallback_run"


def test_backfill_runlog_persists_to_jsonl(tmp_path):
    src = _write_runlog(tmp_path, "rl.jsonl", _toy_events())
    out = tmp_path / "out" / "rl.l1.jsonl"
    store, report = backfill_runlog(src, persist_path=out, snapshot_every=2)

    assert report.persist_path == out
    assert out.exists()
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == report.snapshots_recorded
    rows = [json.loads(l) for l in lines]
    # Every row carries the schema marker and the run_id from the trace.
    assert {r["schema"] for r in rows} == {
        "flowwarden.comet_sigma.l1_runtime_store/v1"
    }
    assert {r["run_id"] for r in rows} == {report.run_id}
    # And reload round-trips into a readable store.
    reloaded = L1EmissionStore.load_jsonl(out)
    assert len(reloaded) == report.snapshots_recorded
    assert reloaded.run_id == report.run_id


def test_backfill_report_to_dict_is_json_serialisable(tmp_path):
    src = _write_runlog(tmp_path, "rl.jsonl", _toy_events())
    _, report = backfill_runlog(src)
    blob = json.dumps(report.to_dict(), sort_keys=True)
    assert "flowwarden.comet_sigma.l1_runtime_backfill/v1" in blob


# ---------------------------------------------------------------------------
# backfill_directory: multi-run aggregation
# ---------------------------------------------------------------------------


def test_backfill_directory_processes_all_traces(tmp_path):
    _write_runlog(tmp_path, "a.jsonl", _toy_events(run_id="run-a"))
    _write_runlog(tmp_path, "b.jsonl", _toy_events(run_id="run-b"))
    out = tmp_path / "l1"
    result = backfill_directory(tmp_path, persist_dir=out)

    assert set(result.keys()) == {"run-a", "run-b"}
    for rid, (store, report) in result.items():
        assert store.run_id == rid
        assert report.events_replayed == 8
        assert report.persist_path is not None
        assert report.persist_path.exists()


def test_backfill_directory_disambiguates_run_id_collisions(tmp_path):
    _write_runlog(tmp_path, "a.jsonl", _toy_events(run_id="dup"))
    _write_runlog(tmp_path, "b.jsonl", _toy_events(run_id="dup"))
    result = backfill_directory(tmp_path)
    assert "dup" in result
    assert "dup#2" in result


# ---------------------------------------------------------------------------
# Equivalence with live AgentRun capture
# ---------------------------------------------------------------------------


def test_backfill_reproduces_live_runtime_capture(tmp_path, monkeypatch):
    """A trace captured live with COMET_SIGMA_L1_TEMPORAL=on, then
    written via RunLog.write and replayed via backfill_runlog, must
    yield the same per-feature cumulative counts as the live emitter."""
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")

    from flowwarden.runtime import AgentRun

    run = AgentRun(policy=_POLICY, run_id="xyz")
    assert run.l1_emitter is not None, "L1 emitter must wire when flag is on"
    # Manually push events through the same RunLog.append the runtime
    # uses; this is exactly what backfill will replay.
    for ev in _toy_events(run_id="xyz")[1:]:  # skip duplicate run_start
        run.runlog.append(**{k: v for k, v in ev.items() if k != "ts"})

    last_ts = run.runlog.events[-1]["ts"]
    live_vec = run.l1_emitter.feature_vector(now=last_ts)

    # Now write+replay.
    p = run.runlog.write(tmp_path / "live.jsonl")
    _store, report = backfill_runlog(p, run_id="xyz")
    _, replayed, _ = backfill_events(
        list(iter_runlog_events(p)), run_id="xyz",
    )
    assert replayed._last_value == run.l1_emitter._last_value
    assert report.run_id == "xyz"
    rep_vec = replayed.feature_vector(now=last_ts)
    assert set(rep_vec.keys()) == set(live_vec.keys())
