"""Tests for `flowwarden ci baseline --prune --older-than DAYS` (step 214)."""
from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest

from flowwarden.cli import main


def _write_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def _make_sarif(results: list[dict]) -> dict:
    return {
        "runs": [{"results": results}]
    }


def _make_baseline(entries: list[dict], schema: str = "flowwarden-ci-baseline") -> dict:
    return {
        "schema": schema,
        "version": 1,
        "tool": "flowwarden",
        "count": len(entries),
        "entries": entries,
    }


def _iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()


# ---------------------------------------------------------------------------
# Normal baseline extraction (no prune)
# ---------------------------------------------------------------------------

def test_baseline_from_sarif_creates_baseline(tmp_path, capsys):
    sarif = _make_sarif([{"ruleId": "FW-P02", "message": {"text": "test"}, "locations": []}])
    sarif_path = tmp_path / "run.sarif"
    _write_json(sarif_path, sarif)
    rc = main(["ci", "baseline", "--sarif", str(sarif_path)])
    assert rc == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["schema"] == "flowwarden-ci-baseline"
    assert len(payload["entries"]) == 1


def test_baseline_stamps_first_seen(tmp_path, capsys):
    sarif = _make_sarif([{"ruleId": "FW-P02", "message": {"text": "t"}, "locations": []}])
    sarif_path = tmp_path / "run.sarif"
    _write_json(sarif_path, sarif)
    main(["ci", "baseline", "--sarif", str(sarif_path)])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert "first_seen" in payload["entries"][0]


def test_baseline_output_file(tmp_path):
    sarif = _make_sarif([{"ruleId": "FW-P02", "message": {"text": "t"}, "locations": []}])
    sarif_path = tmp_path / "run.sarif"
    out_path = tmp_path / "baseline.json"
    _write_json(sarif_path, sarif)
    rc = main(["ci", "baseline", "--sarif", str(sarif_path), "--output", str(out_path)])
    assert rc == 0
    assert out_path.exists()


# ---------------------------------------------------------------------------
# Prune mode
# ---------------------------------------------------------------------------

def test_prune_removes_old_entries(tmp_path, capsys):
    entries = [
        {"fingerprint": "aaa", "ruleId": "FW-P02", "first_seen": _iso(10)},  # old
        {"fingerprint": "bbb", "ruleId": "FW-P02", "first_seen": _iso(1)},   # recent
    ]
    baseline = _make_baseline(entries)
    baseline_path = tmp_path / "baseline.json"
    _write_json(baseline_path, baseline)
    rc = main(["ci", "baseline", "--sarif", str(baseline_path), "--prune", "--older-than", "5"])
    assert rc == 0
    out = capsys.readouterr().out
    result = json.loads(out)
    assert result["count"] == 1
    remaining = result["entries"]
    assert len(remaining) == 1
    assert remaining[0]["fingerprint"] == "bbb"


def test_prune_keeps_recent_entries(tmp_path, capsys):
    entries = [
        {"fingerprint": "aaa", "ruleId": "FW-P02", "first_seen": _iso(1)},
        {"fingerprint": "bbb", "ruleId": "FW-P02", "first_seen": _iso(2)},
    ]
    baseline = _make_baseline(entries)
    baseline_path = tmp_path / "baseline.json"
    _write_json(baseline_path, baseline)
    main(["ci", "baseline", "--sarif", str(baseline_path), "--prune", "--older-than", "30"])
    out = capsys.readouterr().out
    result = json.loads(out)
    assert result["count"] == 2


def test_prune_all_old_entries(tmp_path, capsys):
    entries = [
        {"fingerprint": "aaa", "ruleId": "FW-P02", "first_seen": _iso(100)},
        {"fingerprint": "bbb", "ruleId": "FW-P02", "first_seen": _iso(200)},
    ]
    baseline = _make_baseline(entries)
    baseline_path = tmp_path / "baseline.json"
    _write_json(baseline_path, baseline)
    main(["ci", "baseline", "--sarif", str(baseline_path), "--prune", "--older-than", "7"])
    out = capsys.readouterr().out
    result = json.loads(out)
    assert result["count"] == 0
    assert result["entries"] == []


def test_prune_with_output_file(tmp_path):
    entries = [{"fingerprint": "aaa", "ruleId": "FW-P02", "first_seen": _iso(100)}]
    baseline = _make_baseline(entries)
    baseline_path = tmp_path / "baseline.json"
    out_path = tmp_path / "pruned.json"
    _write_json(baseline_path, baseline)
    rc = main(["ci", "baseline", "--sarif", str(baseline_path), "--prune",
               "--older-than", "7", "--output", str(out_path)])
    assert rc == 0
    assert out_path.exists()
    result = json.loads(out_path.read_text())
    assert result["count"] == 0


def test_prune_rejects_non_baseline_file(tmp_path, capsys):
    sarif = _make_sarif([])
    sarif_path = tmp_path / "run.sarif"
    _write_json(sarif_path, sarif)
    rc = main(["ci", "baseline", "--sarif", str(sarif_path), "--prune", "--older-than", "7"])
    assert rc != 0


def test_prune_entries_without_first_seen_are_kept(tmp_path, capsys):
    # Entries without first_seen default to "9999" so they're never pruned
    entries = [{"fingerprint": "aaa", "ruleId": "FW-P02"}]  # no first_seen
    baseline = _make_baseline(entries)
    baseline_path = tmp_path / "baseline.json"
    _write_json(baseline_path, baseline)
    main(["ci", "baseline", "--sarif", str(baseline_path), "--prune", "--older-than", "0"])
    out = capsys.readouterr().out
    result = json.loads(out)
    assert result["count"] == 1
