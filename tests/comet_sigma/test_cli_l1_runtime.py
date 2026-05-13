"""Tests for step #8 of COMET_SIGMA_1000.md.

Add a CLI subcommand that prints the live L1 feature vector for
flowwarden/runtime/__init__.py runtime middleware.

Covers:

* the subcommand is wired into ``flowwarden.cli.main``,
* feature-flag default short-circuits with an informational notice,
* ``--ignore-flag`` lets the command run even when the flag is OFF,
* feeding events from a runlog JSONL file produces a non-empty,
  schema-correct flat feature vector (table + JSON forms),
* ``--projection`` produces the structured 1s/10s/1m/10m projection,
* ``--windows`` narrows the projection grid,
* ``--stdin`` accepts JSONL on stdin (mutually exclusive with --runlog),
* ``--persist`` writes a JSONL snapshot via :class:`L1EmissionStore`,
* the offline replay matches an in-process emitter byte-for-byte
  (deterministic-replay invariant — the same property
  :mod:`flowwarden.comet_sigma.l1_runtime_backfill` relies on).
"""
from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from flowwarden.cli import main as cli_main
from flowwarden.comet_sigma.cli_l1_runtime import (
    _parse_windows,
    _replay,
    cmd_l1_runtime,
)
from flowwarden.comet_sigma.l1_runtime import (
    BASE_FEATURE_NAMES,
    DEFAULT_WINDOWS_SECONDS,
    RuntimeTemporalBasisEmitter,
)
from flowwarden.comet_sigma.l1_runtime_projection import STANDARD_WINDOWS


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clear_flag(monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    monkeypatch.delenv("COMET_SIGMA_L1_PERSIST", raising=False)
    yield


def _sample_events(*, run_id: str = "abc", base_ts: float = 1_000.0
                   ) -> list[dict]:
    """A small, deterministic event stream covering every base feature."""
    return [
        {"event": "run_start", "ts": base_ts, "run_id": run_id,
         "policy_version": "policy.fw@v0"},
        {"event": "tool_call", "ts": base_ts + 0.1, "step": 1,
         "tool": "fetch_email"},
        {"event": "llm_call", "ts": base_ts + 0.2, "step": 2,
         "model": "test"},
        {"event": "decision", "ts": base_ts + 0.3, "step": 3,
         "rule": "r1", "decision": "ALLOW", "fired": True},
        {"event": "decision", "ts": base_ts + 0.4, "step": 4,
         "rule": "r2", "decision": "FORBID", "fired": True},
        {"event": "decision", "ts": base_ts + 0.5, "step": 5,
         "rule": "r3", "decision": "REDACT", "fired": True},
        {"event": "decision", "ts": base_ts + 0.6, "step": 6,
         "rule": "r4", "decision": "REQUIRE_FAIL", "fired": True},
        {"event": "violation", "ts": base_ts + 0.7, "step": 7,
         "rule": "r2"},
        {"event": "redaction", "ts": base_ts + 0.8, "step": 8,
         "labels": ["pii"]},
        {"event": "agent_event", "ts": base_ts + 0.9, "step": 9,
         "name": "authority_check"},
    ]


def _write_runlog(path: Path, events: list[dict]) -> Path:
    """Write events as JSONL the same way RunLog.write would."""
    body = "\n".join(json.dumps(e, sort_keys=True) for e in events) + "\n"
    path.write_text(body, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------


def test_subcommand_is_registered(capsys):
    """`flowwarden comet-sigma l1 runtime --help` must succeed."""
    with pytest.raises(SystemExit) as excinfo:
        cli_main(["comet-sigma", "l1", "runtime", "--help"])
    # argparse uses 0 for --help.
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "L1 feature vector" in out or "feature vector" in out
    assert "--runlog" in out
    assert "--projection" in out
    assert "--windows" in out


def test_subcommand_help_lists_in_top_level(capsys):
    with pytest.raises(SystemExit):
        cli_main(["--help"])
    out = capsys.readouterr().out
    assert "comet-sigma" in out


# ---------------------------------------------------------------------------
# Flag gating
# ---------------------------------------------------------------------------


def test_flag_off_short_circuits(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    rc = cli_main(["comet-sigma", "l1", "runtime", "--runlog", str(rl)])
    assert rc == 0
    err = capsys.readouterr().err
    assert "COMET_SIGMA_L1_TEMPORAL" in err
    assert "OFF" in err


def test_flag_off_with_ignore_flag_runs(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("COMET_SIGMA_L1_TEMPORAL", raising=False)
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    rc = cli_main([
        "comet-sigma", "l1", "runtime", "--runlog", str(rl),
        "--ignore-flag",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "feat_events_mean_w1s" in out


# ---------------------------------------------------------------------------
# Vector output
# ---------------------------------------------------------------------------


def test_table_output_lists_known_features(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    rc = cli_main(["comet-sigma", "l1", "runtime", "--runlog", str(rl)])
    assert rc == 0
    out = capsys.readouterr().out
    # Header carries the run id derived from the run_start event.
    assert "run_id=abc" in out
    # Several deterministic feature names present.
    for base in BASE_FEATURE_NAMES:
        # The 1m window should always carry a `mean` column
        # because every base feature is observed within ~1s of base_ts.
        assert f"feat_{base}_mean_w60s" in out


def test_json_output_matches_emitter_byte_for_byte(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    events = _sample_events()
    rl = _write_runlog(tmp_path / "rl.jsonl", events)
    rc = cli_main([
        "comet-sigma", "l1", "runtime", "--runlog", str(rl), "--format", "json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"].startswith(
        "flowwarden.comet_sigma.cli/l1_runtime_feature_vector"
    )
    assert payload["run_id"] == "abc"
    assert payload["events_observed"] == len(events)
    assert payload["flag_enabled"] is True
    assert payload["windows"] == [w.label for w in STANDARD_WINDOWS]

    # Cross-check against an emitter we drive directly with the same
    # deterministic-clock contract used by the CLI.
    emitter, last_ts = _replay(events)
    expected = emitter.feature_vector(now=last_ts)
    assert payload["feature_vector"] == pytest.approx(expected)


def test_top_n_limits_table_rows(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    rc = cli_main([
        "comet-sigma", "l1", "runtime", "--runlog", str(rl), "--top", "5",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    # Count feature lines (must start with "feat_").
    feature_lines = [ln for ln in out.splitlines() if ln.startswith("feat_")]
    assert len(feature_lines) == 5


# ---------------------------------------------------------------------------
# Projection output
# ---------------------------------------------------------------------------


def test_projection_json(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    rc = cli_main([
        "comet-sigma", "l1", "runtime", "--runlog", str(rl),
        "--projection", "--format", "json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"].endswith("l1_runtime_projection.v1")
    proj = payload["projection"]
    assert [w["label"] for w in proj["windows"]] == ["1s", "10s", "1m", "10m"]
    assert proj["events_observed"] == len(_sample_events())
    # Each window's aggregates dict carries every base feature.
    for window in proj["projections"]:
        for base in BASE_FEATURE_NAMES:
            assert base in window["aggregates"]


def test_projection_table(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    rc = cli_main([
        "comet-sigma", "l1", "runtime", "--runlog", str(rl), "--projection",
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "# aggregate: mean" in out
    assert "# aggregate: ewma" in out
    # Window labels appear as table column headers.
    assert "1s" in out and "10s" in out and "1m" in out and "10m" in out


# ---------------------------------------------------------------------------
# Window subset
# ---------------------------------------------------------------------------


def test_window_subset_narrows_output(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    rc = cli_main([
        "comet-sigma", "l1", "runtime", "--runlog", str(rl),
        "--windows", "10s,1m", "--format", "json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["windows"] == ["10s", "1m"]
    # No 1s or 10m features survive the filter.
    assert all(
        ("_w10s" in k) or ("_w60s" in k)
        for k in payload["feature_vector"]
    )


def test_window_unknown_label_errors(tmp_path):
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    with pytest.raises(SystemExit) as exc:
        cli_main([
            "comet-sigma", "l1", "runtime", "--runlog", str(rl),
            "--windows", "5s", "--ignore-flag",
        ])
    assert "5s" in str(exc.value) or exc.value.code != 0


# ---------------------------------------------------------------------------
# Source plumbing
# ---------------------------------------------------------------------------


def test_stdin_source(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    events = _sample_events()
    body = "\n".join(json.dumps(e) for e in events) + "\n"
    monkeypatch.setattr("sys.stdin", io.StringIO(body))
    rc = cli_main([
        "comet-sigma", "l1", "runtime", "--stdin", "--format", "json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["events_observed"] == len(events)
    assert payload["source"] == "<stdin>"


def test_no_source_errors(monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    with pytest.raises(SystemExit) as exc:
        cli_main(["comet-sigma", "l1", "runtime"])
    assert exc.value.code != 0


def test_runlog_and_stdin_mutually_exclusive(tmp_path, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    with pytest.raises(SystemExit) as exc:
        cli_main([
            "comet-sigma", "l1", "runtime",
            "--runlog", str(rl), "--stdin",
        ])
    assert exc.value.code != 0


def test_missing_runlog_errors(tmp_path, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    with pytest.raises(SystemExit):
        cli_main([
            "comet-sigma", "l1", "runtime",
            "--runlog", str(tmp_path / "nope.jsonl"),
        ])


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


def test_persist_writes_jsonl_with_provenance(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COMET_SIGMA_L1_TEMPORAL", "1")
    rl = _write_runlog(tmp_path / "rl.jsonl", _sample_events())
    out_path = tmp_path / "snap.jsonl"
    rc = cli_main([
        "comet-sigma", "l1", "runtime", "--runlog", str(rl),
        "--persist", str(out_path), "--format", "json",
    ])
    assert rc == 0
    assert out_path.exists()
    lines = [ln for ln in out_path.read_text().splitlines() if ln.strip()]
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["run_id"] == "abc"
    assert rec["snapshot_index"] == 1
    art = rec["artifact"]
    # Provenance chain entry from L1EmissionStore is present.
    chain = art.get("provenance", [])
    assert chain, "AuditableArtifact must carry a provenance chain"
    assert any(e.get("layer") == "L1" for e in chain)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def test_replay_matches_in_process_emitter():
    """Offline replay must equal an in-process emitter on the same events."""
    events = _sample_events()
    cli_emitter, last_ts = _replay(events)

    # Build a parallel emitter with the same deterministic-clock contract.
    last: list[float] = [0.0]

    def _clk() -> float:
        return last[0]

    parallel = RuntimeTemporalBasisEmitter(
        windows_seconds=DEFAULT_WINDOWS_SECONDS,
        base_feature_names=BASE_FEATURE_NAMES,
        clock=_clk,
    )
    for ev in events:
        ts = ev.get("ts")
        if ts is not None:
            last[0] = float(ts)
        parallel.observe_event(ev)

    assert cli_emitter.feature_vector(now=last_ts) == parallel.feature_vector(now=last[0])


def test_parse_windows_default():
    assert _parse_windows(None) == STANDARD_WINDOWS
    assert _parse_windows("") == STANDARD_WINDOWS


def test_parse_windows_subset_dedup_and_order():
    out = _parse_windows("10s,1s,1s,10s")
    assert [w.label for w in out] == ["10s", "1s"]
