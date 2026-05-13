"""Tests for ``flowwarden policy check-coverage`` (100_STEPS §120).

Covers:
- All sinks covered → exit 0, "OK" message
- Uncovered sinks → exit 1, warning message listing them
- SARIF note output written when --sarif flag is set
- --quiet suppresses stdout
- Nonexistent policy file → exit 2 with error
- Wildcard forbid pattern covers multiple tools
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "flowwarden.cli", *args],
        cwd=cwd or REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _write_tool(directory: Path, name: str, tool_name: str) -> Path:
    """Write a minimal Python file with a single @tool definition."""
    p = directory / name
    p.write_text(
        textwrap.dedent(f"""\
            import flowwarden

            @flowwarden.tool(returns="pii")
            def {tool_name}(x: str) -> str:
                return x
        """),
        encoding="utf-8",
    )
    return p


def _write_policy(directory: Path, name: str, content: str) -> Path:
    p = directory / name
    p.write_text(content, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Unit-level tests via the Python API
# ---------------------------------------------------------------------------

class TestCmdPolicyCheckCoverageUnit:
    """Call the implementation directly rather than via subprocess."""

    def _invoke(self, path: str, policy: str, sarif: str | None = None, quiet: bool = False):
        import argparse
        from flowwarden.cli import cmd_policy_check_coverage

        ns = argparse.Namespace(path=path, policy=policy, sarif=sarif, quiet=quiet)
        return cmd_policy_check_coverage(ns)

    def test_no_tools_returns_zero(self, tmp_path):
        """An empty directory has no sinks → exit 0."""
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(*)\n")
        empty_dir = tmp_path / "src"
        empty_dir.mkdir()
        rc = self._invoke(str(empty_dir), str(pol))
        assert rc == 0

    def test_all_covered_returns_zero(self, tmp_path):
        """All tools matched by a wildcard forbid rule → exit 0."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(*)\n")
        rc = self._invoke(str(tmp_path), str(pol))
        assert rc == 0

    def test_uncovered_sink_returns_one(self, tmp_path):
        """A tool not matched by any forbid rule → exit 1."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(other_tool)\n")
        rc = self._invoke(str(tmp_path), str(pol))
        assert rc == 1

    def test_exact_name_match_covers_sink(self, tmp_path):
        """Exact pattern match covers the named tool."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(send_email)\n")
        rc = self._invoke(str(tmp_path), str(pol))
        assert rc == 0

    def test_prefix_wildcard_covers_sink(self, tmp_path):
        """Pattern ``send_*`` covers ``send_email``."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(send_*)\n")
        rc = self._invoke(str(tmp_path), str(pol))
        assert rc == 0

    def test_sink_kind_wildcard_covers_tool(self, tmp_path):
        """A ``sink(*)`` pattern should also cover tool sinks."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to sink(*)\n")
        rc = self._invoke(str(tmp_path), str(pol))
        assert rc == 0

    def test_only_allow_rule_does_not_cover(self, tmp_path):
        """An ``allow`` rule does not count as coverage — only ``forbid`` does."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "allow label(pii) flow_to tool(send_email)\n")
        rc = self._invoke(str(tmp_path), str(pol))
        assert rc == 1

    def test_bad_policy_returns_two(self, tmp_path):
        """Unparseable policy → exit 2."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "this is not valid policy syntax !!!\n")
        rc = self._invoke(str(tmp_path), str(pol))
        assert rc == 2

    def test_missing_policy_returns_two(self, tmp_path):
        """Non-existent policy file → exit 2."""
        _write_tool(tmp_path, "agent.py", "send_email")
        rc = self._invoke(str(tmp_path), str(tmp_path / "nonexistent.fw"))
        assert rc == 2

    def test_sarif_output_written(self, tmp_path):
        """SARIF file is written with note-level results for uncovered sinks."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(other)\n")
        sarif_out = str(tmp_path / "out.sarif.json")
        rc = self._invoke(str(tmp_path), str(pol), sarif=sarif_out)
        assert rc == 1
        sarif = json.loads(Path(sarif_out).read_text())
        assert sarif["version"] == "2.1.0"
        runs = sarif["runs"]
        assert len(runs) == 1
        results = runs[0]["results"]
        assert len(results) == 1
        assert results[0]["ruleId"] == "FW0020"
        assert results[0]["level"] == "note"
        assert "send_email" in results[0]["message"]["text"]

    def test_sarif_no_results_when_all_covered(self, tmp_path):
        """SARIF file has zero results when all tools are covered."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(*)\n")
        sarif_out = str(tmp_path / "out.sarif.json")
        rc = self._invoke(str(tmp_path), str(pol), sarif=sarif_out)
        assert rc == 0
        sarif = json.loads(Path(sarif_out).read_text())
        assert sarif["runs"][0]["results"] == []

    def test_quiet_suppresses_output(self, tmp_path, capsys):
        """``--quiet`` produces no stdout even when there are uncovered sinks."""
        _write_tool(tmp_path, "agent.py", "send_email")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(other)\n")
        rc = self._invoke(str(tmp_path), str(pol), quiet=True)
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""

    def test_multiple_uncovered_listed(self, tmp_path):
        """Multiple uncovered tools all appear in the return code (exit 1)."""
        for tname in ("send_email", "upload_file", "log_data"):
            _write_tool(tmp_path, f"{tname}.py", tname)
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(send_email)\n")
        rc = self._invoke(str(tmp_path), str(pol))
        assert rc == 1


# ---------------------------------------------------------------------------
# CLI subprocess tests
# ---------------------------------------------------------------------------

class TestCmdPolicyCheckCoverageCLI:
    def test_cli_help_exits_zero(self):
        proc = _run_cli(["policy", "check-coverage", "--help"])
        assert proc.returncode == 0
        assert "check-coverage" in proc.stdout or "path" in proc.stdout

    def test_cli_covered_exit_zero(self, tmp_path):
        _write_tool(tmp_path, "agent.py", "my_tool")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(*)\n")
        proc = _run_cli(["policy", "check-coverage", str(tmp_path),
                         "--policy", str(pol)])
        assert proc.returncode == 0
        assert "OK" in proc.stdout

    def test_cli_uncovered_exit_one(self, tmp_path):
        _write_tool(tmp_path, "agent.py", "my_tool")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(other)\n")
        proc = _run_cli(["policy", "check-coverage", str(tmp_path),
                         "--policy", str(pol)])
        assert proc.returncode == 1
        assert "my_tool" in proc.stdout

    def test_cli_sarif_flag(self, tmp_path):
        _write_tool(tmp_path, "agent.py", "my_tool")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(other)\n")
        sarif_out = tmp_path / "out.sarif.json"
        proc = _run_cli(["policy", "check-coverage", str(tmp_path),
                         "--policy", str(pol),
                         "--sarif", str(sarif_out)])
        assert proc.returncode == 1
        assert sarif_out.exists()
        sarif = json.loads(sarif_out.read_text())
        assert sarif["version"] == "2.1.0"

    def test_cli_quiet_no_stdout(self, tmp_path):
        _write_tool(tmp_path, "agent.py", "my_tool")
        pol = _write_policy(tmp_path, "pol.fw", "forbid label(pii) flow_to tool(other)\n")
        proc = _run_cli(["policy", "check-coverage", str(tmp_path),
                         "--policy", str(pol), "--quiet"])
        assert proc.returncode == 1
        assert proc.stdout == ""
