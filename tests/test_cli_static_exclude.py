"""Tests for `flowwarden static --exclude PATTERN` — step 216."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from flowwarden.static import analyse_flows


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_tool_file(directory: Path, filename: str, tool_name: str, label: str = "pii") -> Path:
    p = directory / filename
    p.write_text(
        textwrap.dedent(f"""\
        from flowwarden import tool, Label

        PII = Label("{label}", level="confidential")

        @tool(returns=PII)
        def {tool_name}(x: str) -> str:
            return x
        """),
        encoding="utf-8",
    )
    return p


# ---------------------------------------------------------------------------
# analyse_flows exclude parameter
# ---------------------------------------------------------------------------

def test_analyse_flows_no_exclude(tmp_path):
    _write_tool_file(tmp_path, "a.py", "tool_a")
    _write_tool_file(tmp_path, "b.py", "tool_b")
    result = analyse_flows(str(tmp_path))
    tool_names = {t.name for t in result.tools}
    assert "tool_a" in tool_names
    assert "tool_b" in tool_names


def test_analyse_flows_exclude_single_file(tmp_path):
    _write_tool_file(tmp_path, "a.py", "tool_a")
    _write_tool_file(tmp_path, "b.py", "tool_b")
    result = analyse_flows(str(tmp_path), exclude=["b.py"])
    tool_names = {t.name for t in result.tools}
    assert "tool_a" in tool_names
    assert "tool_b" not in tool_names


def test_analyse_flows_exclude_glob_star(tmp_path):
    subdir = tmp_path / "tests"
    subdir.mkdir()
    _write_tool_file(tmp_path, "main.py", "main_tool")
    _write_tool_file(subdir, "test_foo.py", "test_tool")
    result = analyse_flows(str(tmp_path), exclude=["tests/*"])
    tool_names = {t.name for t in result.tools}
    assert "main_tool" in tool_names
    assert "test_tool" not in tool_names


def test_analyse_flows_exclude_double_star(tmp_path):
    subdir = tmp_path / "nested" / "deep"
    subdir.mkdir(parents=True)
    _write_tool_file(tmp_path, "keep.py", "kept_tool")
    _write_tool_file(subdir, "skip.py", "skipped_tool")
    result = analyse_flows(str(tmp_path), exclude=["nested/**"])
    tool_names = {t.name for t in result.tools}
    assert "kept_tool" in tool_names
    assert "skipped_tool" not in tool_names


def test_analyse_flows_exclude_multiple_patterns(tmp_path):
    _write_tool_file(tmp_path, "a.py", "tool_a")
    _write_tool_file(tmp_path, "b.py", "tool_b")
    _write_tool_file(tmp_path, "c.py", "tool_c")
    result = analyse_flows(str(tmp_path), exclude=["a.py", "b.py"])
    tool_names = {t.name for t in result.tools}
    assert "tool_a" not in tool_names
    assert "tool_b" not in tool_names
    assert "tool_c" in tool_names


def test_analyse_flows_exclude_empty_list(tmp_path):
    _write_tool_file(tmp_path, "a.py", "tool_a")
    result = analyse_flows(str(tmp_path), exclude=[])
    tool_names = {t.name for t in result.tools}
    assert "tool_a" in tool_names


def test_analyse_flows_exclude_none(tmp_path):
    _write_tool_file(tmp_path, "a.py", "tool_a")
    result = analyse_flows(str(tmp_path), exclude=None)
    tool_names = {t.name for t in result.tools}
    assert "tool_a" in tool_names


def test_analyse_flows_exclude_wildcard_extension(tmp_path):
    _write_tool_file(tmp_path, "tool_pii.py", "tool_pii")
    _write_tool_file(tmp_path, "tool_other.py", "tool_other")
    result = analyse_flows(str(tmp_path), exclude=["tool_pii*"])
    tool_names = {t.name for t in result.tools}
    assert "tool_pii" not in tool_names
    assert "tool_other" in tool_names


# ---------------------------------------------------------------------------
# CLI --exclude flag
# ---------------------------------------------------------------------------

def test_cli_static_exclude_flag_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        from flowwarden.cli import main
        main(["static", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--exclude" in buf.getvalue()


def test_cli_static_exclude_omits_file(tmp_path):
    from flowwarden.cli import main
    import io, sys

    _write_tool_file(tmp_path, "real_tool.py", "real_tool")
    _write_tool_file(tmp_path, "skip_me.py", "skip_tool")

    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    rc = main(["static", str(tmp_path), "--exclude", "skip_me.py"])
    sys.stdout = old

    report = json.loads(buf.getvalue())
    tool_names = [t["name"] for t in report.get("tools", [])]
    assert "real_tool" in tool_names
    assert "skip_tool" not in tool_names


def test_cli_static_exclude_repeated(tmp_path):
    from flowwarden.cli import main
    import io, sys

    _write_tool_file(tmp_path, "a.py", "tool_a")
    _write_tool_file(tmp_path, "b.py", "tool_b")
    _write_tool_file(tmp_path, "c.py", "tool_c")

    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    rc = main(["static", str(tmp_path), "--exclude", "a.py", "--exclude", "b.py"])
    sys.stdout = old

    report = json.loads(buf.getvalue())
    tool_names = [t["name"] for t in report.get("tools", [])]
    assert "tool_a" not in tool_names
    assert "tool_b" not in tool_names
    assert "tool_c" in tool_names
