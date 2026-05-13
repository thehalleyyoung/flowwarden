"""Tests for ``flowwarden.ci.workflow_summary`` (step #200).

Covers:
- generate_summary() returns Markdown with expected sections
- generate_summary() with baseline annotates new/unchanged
- write_step_summary() writes to file path
- write_step_summary() writes to stdout when no path or env var
- compare_sarif() annotates baselineState correctly
- count_by_state() counts new/unchanged correctly
- CLI module main() entry point
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden.ci.workflow_summary import (
    compare_sarif,
    count_by_state,
    generate_summary,
    main,
    write_step_summary,
)


def _make_result(rule_id: str, *, msg: str = "msg", uri: str = "src/a.py", line: int = 1, source: str = "tool_a") -> dict:
    return {
        "ruleId": rule_id,
        "level": "error",
        "message": {"text": msg},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
        "properties": {"source_tool": source, "sink_tool": "sink_a", "label_set": ["pii"]},
    }


def _make_sarif(*results: dict) -> dict:
    return {"runs": [{"results": list(results)}]}


_R1 = _make_result("FW001", msg="pii leak", uri="src/a.py", source="fetch_pii")
_R2 = _make_result("FW002", msg="secret leak", uri="src/b.py", source="fetch_secret")


# ---------------------------------------------------------------------------
# generate_summary()
# ---------------------------------------------------------------------------


def test_generate_summary_returns_string():
    sarif = _make_sarif(_R1)
    result = generate_summary(sarif)
    assert isinstance(result, str)


def test_generate_summary_contains_header():
    sarif = _make_sarif(_R1)
    result = generate_summary(sarif)
    assert "flowwarden" in result.lower()


def test_generate_summary_contains_total_count():
    sarif = _make_sarif(_R1, _R2)
    result = generate_summary(sarif)
    assert "2" in result or "Total" in result


def test_generate_summary_empty_sarif():
    sarif = _make_sarif()
    result = generate_summary(sarif)
    assert isinstance(result, str)
    assert "0" in result or "Total" in result or "flowwarden" in result.lower()


def test_generate_summary_with_baseline_new_annotated():
    baseline = _make_sarif(_R1)
    current = _make_sarif(_R1, _R2)
    result = generate_summary(current, baseline)
    assert isinstance(result, str)
    assert "new" in result.lower() or "unchanged" in result.lower() or "baseline" in result.lower()


def test_generate_summary_no_baseline():
    sarif = _make_sarif(_R1)
    result_no_base = generate_summary(sarif)
    result_with_none = generate_summary(sarif, None)
    assert result_no_base == result_with_none


# ---------------------------------------------------------------------------
# compare_sarif()
# ---------------------------------------------------------------------------


def test_compare_sarif_new_result_annotated():
    baseline = _make_sarif(_R1)
    current = _make_sarif(_R1, _R2)
    annotated = compare_sarif(current, baseline)
    states = {r.get("baselineState") for run in annotated["runs"] for r in run.get("results", [])}
    assert "new" in states
    assert "unchanged" in states


def test_compare_sarif_all_new_when_empty_baseline():
    baseline = _make_sarif()
    current = _make_sarif(_R1, _R2)
    annotated = compare_sarif(current, baseline)
    states = {r.get("baselineState") for run in annotated["runs"] for r in run.get("results", [])}
    assert states == {"new"}


def test_compare_sarif_all_unchanged_when_same():
    sarif = _make_sarif(_R1, _R2)
    annotated = compare_sarif(sarif, sarif)
    states = {r.get("baselineState") for run in annotated["runs"] for r in run.get("results", [])}
    assert "new" not in states
    assert "unchanged" in states


# ---------------------------------------------------------------------------
# count_by_state()
# ---------------------------------------------------------------------------


def test_count_by_state_total():
    sarif = _make_sarif(_R1, _R2)
    counts = count_by_state(sarif)
    assert counts["total"] == 2


def test_count_by_state_after_compare():
    baseline = _make_sarif(_R1)
    current = _make_sarif(_R1, _R2)
    annotated = compare_sarif(current, baseline)
    counts = count_by_state(annotated)
    assert counts["total"] == 2
    assert counts["new"] == 1
    assert counts["unchanged"] == 1


def test_count_by_state_empty():
    counts = count_by_state(_make_sarif())
    assert counts["total"] == 0


# ---------------------------------------------------------------------------
# write_step_summary()
# ---------------------------------------------------------------------------


def test_write_step_summary_to_file(tmp_path: Path):
    sarif = _make_sarif(_R1)
    dest = tmp_path / "summary.md"
    rc = write_step_summary(sarif, output_path=str(dest))
    assert rc == 0
    assert dest.exists()
    content = dest.read_text(encoding="utf-8")
    assert "flowwarden" in content.lower()


def test_write_step_summary_appends(tmp_path: Path):
    sarif = _make_sarif(_R1)
    dest = tmp_path / "summary.md"
    dest.write_text("# Previous\n", encoding="utf-8")
    write_step_summary(sarif, output_path=str(dest))
    content = dest.read_text(encoding="utf-8")
    assert "# Previous" in content
    assert "flowwarden" in content.lower()


def test_write_step_summary_to_stdout_when_no_path(capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    sarif = _make_sarif(_R1)
    rc = write_step_summary(sarif, output_path=None)
    assert rc == 0
    out = capsys.readouterr().out
    assert "flowwarden" in out.lower()


def test_write_step_summary_uses_env_var(tmp_path: Path, monkeypatch):
    dest = tmp_path / "env_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(dest))
    sarif = _make_sarif(_R1)
    rc = write_step_summary(sarif)
    assert rc == 0
    assert dest.exists()


# ---------------------------------------------------------------------------
# CLI main()
# ---------------------------------------------------------------------------


def test_cli_main_basic(tmp_path: Path):
    sarif_path = tmp_path / "current.sarif.json"
    sarif_path.write_text(json.dumps(_make_sarif(_R1)), encoding="utf-8")
    out_path = tmp_path / "out.md"
    rc = main(["--sarif", str(sarif_path), "--output", str(out_path)])
    assert rc == 0
    content = out_path.read_text(encoding="utf-8")
    assert "flowwarden" in content.lower()


def test_cli_main_with_baseline(tmp_path: Path):
    baseline_path = tmp_path / "baseline.sarif.json"
    baseline_path.write_text(json.dumps(_make_sarif(_R1)), encoding="utf-8")
    current_path = tmp_path / "current.sarif.json"
    current_path.write_text(json.dumps(_make_sarif(_R1, _R2)), encoding="utf-8")
    out_path = tmp_path / "out.md"
    rc = main(["--sarif", str(current_path), "--baseline", str(baseline_path), "--output", str(out_path)])
    assert rc == 0
    content = out_path.read_text(encoding="utf-8")
    assert len(content) > 0


def test_cli_subprocess(tmp_path: Path):
    sarif_path = tmp_path / "s.sarif.json"
    sarif_path.write_text(json.dumps(_make_sarif(_R1)), encoding="utf-8")
    out_path = tmp_path / "out.md"
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden.ci.workflow_summary",
         "--sarif", str(sarif_path), "--output", str(out_path)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    assert out_path.exists()
