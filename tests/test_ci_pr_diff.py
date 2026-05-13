"""Tests for flowwarden/ci/pr_diff_comment.py (Step 134)."""
from __future__ import annotations

import pytest

from flowwarden.ci.pr_diff_comment import (
    diff_stats,
    format_diff_comment,
    _index_sarif,
    _result_row,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_result(
    rule: str = "FW001",
    level: str = "error",
    msg: str = "violation",
    uri: str = "src/app.py",
    line: int = 1,
    source: str = "get_user",
    sink: str = "send_email",
    labels: list[str] | None = None,
) -> dict:
    return {
        "ruleId": rule,
        "level": level,
        "message": {"text": msg},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ],
        "properties": {
            "source_tool": source,
            "sink_tool": sink,
            "labels": labels or ["pii"],
        },
    }


def _make_sarif(*results: dict) -> dict:
    return {"runs": [{"results": list(results)}]}


_OLD = _make_result("FW001", msg="old bug", uri="src/a.py")
_NEW = _make_result("FW002", msg="new bug", uri="src/b.py", source="fetch_pii")
_SAME = _make_result("FW003", msg="unchanged", uri="src/c.py", source="read_db")


# ---------------------------------------------------------------------------
# diff_stats
# ---------------------------------------------------------------------------

def test_diff_stats_all_resolved():
    before = _make_sarif(_OLD)
    after = _make_sarif()
    stats = diff_stats(before, after)
    assert stats["resolved"] == 1
    assert stats["new"] == 0
    assert stats["unchanged"] == 0


def test_diff_stats_all_new():
    before = _make_sarif()
    after = _make_sarif(_NEW)
    stats = diff_stats(before, after)
    assert stats["new"] == 1
    assert stats["resolved"] == 0
    assert stats["unchanged"] == 0


def test_diff_stats_unchanged():
    before = _make_sarif(_SAME)
    after = _make_sarif(_SAME)
    stats = diff_stats(before, after)
    assert stats["unchanged"] == 1
    assert stats["new"] == 0
    assert stats["resolved"] == 0


def test_diff_stats_mixed():
    before = _make_sarif(_OLD, _SAME)
    after = _make_sarif(_NEW, _SAME)
    stats = diff_stats(before, after)
    assert stats["new"] == 1
    assert stats["resolved"] == 1
    assert stats["unchanged"] == 1


def test_diff_stats_empty_both():
    stats = diff_stats(_make_sarif(), _make_sarif())
    assert stats == {"new": 0, "resolved": 0, "unchanged": 0}


# ---------------------------------------------------------------------------
# format_diff_comment — basic structure
# ---------------------------------------------------------------------------

def test_format_diff_comment_contains_marker():
    md = format_diff_comment(_make_sarif(), _make_sarif())
    assert "<!-- flowwarden-pr-diff-comment -->" in md


def test_format_diff_comment_contains_title():
    md = format_diff_comment(_make_sarif(), _make_sarif())
    assert "flowwarden" in md
    assert "policy diff" in md.lower() or "diff" in md


def test_format_diff_comment_no_change_message():
    md = format_diff_comment(_make_sarif(_SAME), _make_sarif(_SAME))
    assert "no change" in md.lower() or "unchanged" in md.lower()


def test_format_diff_comment_new_section():
    before = _make_sarif(_OLD)
    after = _make_sarif(_OLD, _NEW)
    md = format_diff_comment(before, after)
    assert "New violations" in md or "new" in md.lower()
    assert "FW002" in md


def test_format_diff_comment_resolved_section():
    before = _make_sarif(_OLD, _SAME)
    after = _make_sarif(_SAME)
    md = format_diff_comment(before, after)
    assert "Resolved" in md or "resolved" in md.lower()
    assert "FW001" in md


def test_format_diff_comment_ends_with_newline():
    md = format_diff_comment(_make_sarif(), _make_sarif())
    assert md.endswith("\n")


def test_format_diff_comment_no_resolved_section_when_none():
    before = _make_sarif()
    after = _make_sarif(_NEW)
    md = format_diff_comment(before, after)
    assert "Resolved" not in md


def test_format_diff_comment_no_new_section_when_none():
    before = _make_sarif(_OLD)
    after = _make_sarif()
    md = format_diff_comment(before, after)
    assert "New violations" not in md


# ---------------------------------------------------------------------------
# format_diff_comment — table format
# ---------------------------------------------------------------------------

def test_format_diff_comment_table_header():
    before = _make_sarif()
    after = _make_sarif(_NEW)
    md = format_diff_comment(before, after)
    assert "| Rule |" in md or "Rule" in md
    assert "| Location |" in md or "Location" in md


def test_format_diff_comment_table_row_contains_rule_id():
    before = _make_sarif()
    after = _make_sarif(_NEW)
    md = format_diff_comment(before, after)
    assert "FW002" in md


def test_format_diff_comment_table_row_contains_uri():
    before = _make_sarif()
    after = _make_sarif(_NEW)
    md = format_diff_comment(before, after)
    assert "src/b.py" in md


def test_format_diff_comment_table_row_contains_message():
    before = _make_sarif()
    after = _make_sarif(_NEW)
    md = format_diff_comment(before, after)
    assert "new bug" in md


# ---------------------------------------------------------------------------
# show_unchanged flag
# ---------------------------------------------------------------------------

def test_show_unchanged_emits_details_block():
    before = _make_sarif(_SAME)
    after = _make_sarif(_SAME)
    md = format_diff_comment(before, after, show_unchanged=True)
    assert "<details>" in md
    assert "Unchanged" in md


def test_show_unchanged_false_hides_unchanged():
    before = _make_sarif(_SAME)
    after = _make_sarif(_SAME)
    md = format_diff_comment(before, after, show_unchanged=False)
    assert "<details>" not in md


# ---------------------------------------------------------------------------
# _result_row helper
# ---------------------------------------------------------------------------

def test_result_row_format():
    row = _result_row(_make_result("FW999", msg="test msg", uri="x.py", line=42))
    assert "FW999" in row
    assert "x.py:42" in row
    assert "test msg" in row
    assert "|" in row


def test_result_row_no_location():
    result = {"ruleId": "FW000", "level": "note", "message": {"text": "m"}}
    row = _result_row(result)
    assert "FW000" in row
    assert "—" in row


# ---------------------------------------------------------------------------
# _index_sarif
# ---------------------------------------------------------------------------

def test_index_sarif_returns_dict():
    index = _index_sarif(_make_sarif(_OLD))
    assert isinstance(index, dict)
    assert len(index) == 1


def test_index_sarif_empty():
    index = _index_sarif(_make_sarif())
    assert index == {}


# ---------------------------------------------------------------------------
# Public API: importable from flowwarden.ci
# ---------------------------------------------------------------------------

def test_importable_from_ci():
    from flowwarden.ci import format_diff_comment as fdc, diff_stats as ds
    assert callable(fdc)
    assert callable(ds)
