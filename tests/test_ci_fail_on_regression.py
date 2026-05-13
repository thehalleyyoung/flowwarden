"""Tests for `flowwarden ci diff --fail-on-regression` — step 234."""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from flowwarden.cli import main


def _make_sarif(results: list[dict]) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "flowwarden", "rules": []}},
                "results": results,
            }
        ],
    }


RESULT_A = {
    "ruleId": "FW0010",
    "message": {"text": "pii flows to send_email"},
    "level": "error",
    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "agent_a.py"}}}],
    "fingerprints": {"contentHash": "aaaa"},
    "properties": {"source_tool": "lookup", "sink_tool": "send_email", "labels": ["pii"]},
}

RESULT_B = {
    "ruleId": "FW0010",
    "message": {"text": "secret flows to log"},
    "level": "error",
    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "agent_b.py"}}}],
    "fingerprints": {"contentHash": "bbbb"},
    "properties": {"source_tool": "read_key", "sink_tool": "log", "labels": ["secret"]},
}


@pytest.fixture()
def baseline_sarif(tmp_path):
    p = tmp_path / "baseline.sarif"
    p.write_text(json.dumps(_make_sarif([RESULT_A])))
    return p


@pytest.fixture()
def head_sarif_new(tmp_path):
    """Head has one existing and one NEW violation."""
    p = tmp_path / "head.sarif"
    p.write_text(json.dumps(_make_sarif([RESULT_A, RESULT_B])))
    return p


@pytest.fixture()
def head_sarif_same(tmp_path):
    """Head has the same violations as baseline — no regression."""
    p = tmp_path / "head_same.sarif"
    p.write_text(json.dumps(_make_sarif([RESULT_A])))
    return p


def test_fail_on_regression_exits_1_on_new_violation(baseline_sarif, head_sarif_new, tmp_path):
    rc = main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_sarif),
        "--head-sarif", str(head_sarif_new),
        "--fail-on-regression",
    ])
    assert rc == 1


def test_fail_on_regression_exits_0_when_no_regression(baseline_sarif, head_sarif_same, tmp_path):
    rc = main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_sarif),
        "--head-sarif", str(head_sarif_same),
        "--fail-on-regression",
    ])
    assert rc == 0


def test_fail_on_new_still_works(baseline_sarif, head_sarif_new):
    rc = main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_sarif),
        "--head-sarif", str(head_sarif_new),
        "--fail-on-new",
    ])
    assert rc == 1


def test_no_flag_no_failure_on_new(baseline_sarif, head_sarif_new):
    """Without --fail-on-regression or --fail-on-new, exit 0 even with new violations."""
    rc = main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_sarif),
        "--head-sarif", str(head_sarif_new),
    ])
    assert rc == 0


def test_fail_on_regression_in_help():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["ci", "diff", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--fail-on-regression" in buf.getvalue()
