"""Tests for `flowwarden ci diff --baseline-sarif A --head-sarif B --output-md C` — step 225."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main


def _make_sarif(results: list[dict]) -> dict:
    return {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "flowwarden", "version": "0.0.1", "rules": []}},
                "results": results,
            }
        ],
    }


RESULT_A = {
    "ruleId": "FW001",
    "message": {"text": "pii flows to send_email"},
    "level": "error",
    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "agent.py"}}}],
    "fingerprints": {"contentHash": "aaaa"},
}

RESULT_B = {
    "ruleId": "FW002",
    "message": {"text": "secret flows to log"},
    "level": "warning",
    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "agent.py"}}}],
    "fingerprints": {"contentHash": "bbbb"},
}


@pytest.fixture()
def baseline_file(tmp_path):
    sarif = _make_sarif([RESULT_A])
    p = tmp_path / "baseline.sarif"
    p.write_text(json.dumps(sarif), encoding="utf-8")
    return p


@pytest.fixture()
def head_file(tmp_path):
    sarif = _make_sarif([RESULT_A, RESULT_B])
    p = tmp_path / "head.sarif"
    p.write_text(json.dumps(sarif), encoding="utf-8")
    return p


def test_ci_diff_md_creates_file(baseline_file, head_file, tmp_path, capsys):
    md_out = tmp_path / "comment.md"
    rc = main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_file),
        "--head-sarif", str(head_file),
        "--output-md", str(md_out),
    ])
    assert rc == 0
    assert md_out.exists()


def test_ci_diff_md_is_markdown(baseline_file, head_file, tmp_path, capsys):
    md_out = tmp_path / "comment.md"
    main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_file),
        "--head-sarif", str(head_file),
        "--output-md", str(md_out),
    ])
    content = md_out.read_text(encoding="utf-8")
    assert "#" in content  # Has markdown headings


def test_ci_diff_md_mentions_new_findings(baseline_file, head_file, tmp_path, capsys):
    md_out = tmp_path / "comment.md"
    main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_file),
        "--head-sarif", str(head_file),
        "--output-md", str(md_out),
    ])
    content = md_out.read_text(encoding="utf-8")
    assert "new" in content.lower() or "finding" in content.lower()


def test_ci_diff_no_changes_md(baseline_file, tmp_path, capsys):
    md_out = tmp_path / "same.md"
    main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_file),
        "--head-sarif", str(baseline_file),
        "--output-md", str(md_out),
    ])
    content = md_out.read_text(encoding="utf-8")
    assert "No changes" in content or "✅" in content or "unchanged" in content.lower()


def test_ci_diff_baseline_sarif_alias(baseline_file, head_file, capsys, tmp_path):
    md_out = tmp_path / "comment.md"
    rc = main([
        "ci", "diff",
        "--baseline-sarif", str(baseline_file),
        "--head-sarif", str(head_file),
        "--output-md", str(md_out),
    ])
    assert rc == 0


def test_ci_diff_sarif_flag_still_works(baseline_file, head_file, capsys):
    rc = main([
        "ci", "diff",
        "--sarif", str(head_file),
        "--baseline", str(baseline_file),
    ])
    assert rc == 0


def test_ci_diff_output_md_in_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["ci", "diff", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--output-md" in buf.getvalue()
    assert "--baseline-sarif" in buf.getvalue()
