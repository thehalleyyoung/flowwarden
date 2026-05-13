"""Tests for ``flowwarden policy check-coverage --sarif`` (100_STEPS §188).

Covers:
- SARIF 2.1.0 structural shape ($schema, version, runs, tool driver, rules).
- results are note-level entries, one per uncovered sink.
- results are sorted alphabetically by sink name (determinism).
- rules section is empty when there are no uncovered sinks.
- locations populated from StaticToolDef.file / .line when available.
- locations absent when StaticToolDef.file is None.
- Golden fixture regression: byte-identical output for the canonical fixture.
- CLI integration: --sarif flag writes file and main command still exits 1.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
GOLDEN = REPO_ROOT / "tests" / "fixtures" / "policy_coverage_sarif" / "uncovered_sinks.golden.json"

# ---------------------------------------------------------------------------
# Import helpers
# ---------------------------------------------------------------------------

def _get_builder():
    from flowwarden.cli import _build_policy_coverage_sarif
    return _build_policy_coverage_sarif


def _make_tool(name: str, file: str | None = None, line: int | None = None):
    from flowwarden.static import StaticToolDef
    return StaticToolDef(name=name, file=file or "", line=line or 0)


# ---------------------------------------------------------------------------
# Structural / shape tests
# ---------------------------------------------------------------------------


class TestSarifShape:
    def test_schema_key_present(self):
        builder = _get_builder()
        sarif = builder([_make_tool("foo", "foo.py", 1)])
        assert "$schema" in sarif
        assert "sarif-schema-2.1.0" in sarif["$schema"]

    def test_version_is_2_1_0(self):
        builder = _get_builder()
        sarif = builder([_make_tool("foo", "foo.py", 1)])
        assert sarif["version"] == "2.1.0"

    def test_has_one_run(self):
        builder = _get_builder()
        sarif = builder([_make_tool("foo", "foo.py", 1)])
        assert len(sarif["runs"]) == 1

    def test_driver_name_is_flowwarden(self):
        builder = _get_builder()
        sarif = builder([_make_tool("foo", "foo.py", 1)])
        driver = sarif["runs"][0]["tool"]["driver"]
        assert driver["name"] == "flowwarden"

    def test_driver_has_information_uri(self):
        builder = _get_builder()
        sarif = builder([_make_tool("foo", "foo.py", 1)])
        driver = sarif["runs"][0]["tool"]["driver"]
        assert "informationUri" in driver

    def test_driver_has_rules(self):
        builder = _get_builder()
        sarif = builder([_make_tool("foo", "foo.py", 1)])
        driver = sarif["runs"][0]["tool"]["driver"]
        assert "rules" in driver

    def test_rule_fw0020_present_when_uncovered(self):
        builder = _get_builder()
        sarif = builder([_make_tool("foo", "foo.py", 1)])
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 1
        assert rules[0]["id"] == "FW0020"
        assert rules[0]["name"] == "UncoveredSink"
        assert "shortDescription" in rules[0]

    def test_rules_empty_when_all_covered(self):
        builder = _get_builder()
        sarif = builder([])
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert rules == []

    def test_results_empty_when_all_covered(self):
        builder = _get_builder()
        sarif = builder([])
        assert sarif["runs"][0]["results"] == []


# ---------------------------------------------------------------------------
# Result content
# ---------------------------------------------------------------------------


class TestResultContent:
    def test_single_uncovered_yields_one_result(self):
        builder = _get_builder()
        sarif = builder([_make_tool("send_email", "agent.py", 5)])
        results = sarif["runs"][0]["results"]
        assert len(results) == 1

    def test_result_rule_id_is_fw0020(self):
        builder = _get_builder()
        results = builder([_make_tool("send_email", "agent.py", 5)])["runs"][0]["results"]
        assert results[0]["ruleId"] == "FW0020"

    def test_result_level_is_note(self):
        builder = _get_builder()
        results = builder([_make_tool("send_email", "agent.py", 5)])["runs"][0]["results"]
        assert results[0]["level"] == "note"

    def test_result_message_contains_sink_name(self):
        builder = _get_builder()
        results = builder([_make_tool("send_email", "agent.py", 5)])["runs"][0]["results"]
        assert "send_email" in results[0]["message"]["text"]

    def test_multiple_uncovered_yield_multiple_results(self):
        builder = _get_builder()
        tools = [_make_tool("send_email"), _make_tool("log_data"), _make_tool("upload_file")]
        sarif = builder(tools)
        assert len(sarif["runs"][0]["results"]) == 3

    def test_results_sorted_alphabetically(self):
        builder = _get_builder()
        tools = [_make_tool("zebra"), _make_tool("alpha"), _make_tool("monkey")]
        results = builder(tools)["runs"][0]["results"]
        names = [r["message"]["text"].split(": ", 1)[1] for r in results]
        assert names == sorted(names)


# ---------------------------------------------------------------------------
# Locations
# ---------------------------------------------------------------------------


class TestLocations:
    def test_location_populated_when_file_and_line_present(self):
        builder = _get_builder()
        results = builder([_make_tool("send_email", "agent/email.py", 12)])["runs"][0]["results"]
        locs = results[0].get("locations", [])
        assert len(locs) == 1
        phys = locs[0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"] == "agent/email.py"
        assert phys["region"]["startLine"] == 12

    def test_location_uri_base_id_is_srcroot(self):
        builder = _get_builder()
        results = builder([_make_tool("send_email", "agent/email.py", 12)])["runs"][0]["results"]
        uri_base = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"]
        assert uri_base == "%SRCROOT%"

    def test_no_location_when_file_missing(self):
        builder = _get_builder()
        from flowwarden.static import StaticToolDef
        tool = StaticToolDef(name="anon_tool", file="", line=0)
        results = builder([tool])["runs"][0]["results"]
        assert "locations" not in results[0]


# ---------------------------------------------------------------------------
# Golden fixture regression
# ---------------------------------------------------------------------------


def _canonical_tools():
    from flowwarden.static import StaticToolDef
    return [
        StaticToolDef(name="send_email", file="agent/email.py", line=12, returns="pii"),
        StaticToolDef(name="log_data", file="agent/logger.py", line=7, returns=None),
    ]


def test_golden_sarif_snapshot():
    """Output must be byte-identical to the golden fixture.

    To regenerate after an intentional format change, run::

        python3 -c "
        import json, sys; sys.path.insert(0,'.')
        from tests.test_policy_coverage_sarif import _canonical_tools
        from flowwarden.cli import _build_policy_coverage_sarif
        out = json.dumps(_build_policy_coverage_sarif(_canonical_tools()), indent=2)
        open('tests/fixtures/policy_coverage_sarif/uncovered_sinks.golden.json', 'w').write(out + chr(10))
        "
    """
    builder = _get_builder()
    sarif = builder(_canonical_tools())
    golden = json.loads(GOLDEN.read_text())
    assert sarif == golden, (
        "SARIF output changed. If intentional, regenerate the golden fixture "
        "(see docstring above)."
    )


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


def _run_cli(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "flowwarden.cli", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _write_tool(directory: Path, tool_name: str) -> None:
    (directory / f"{tool_name}.py").write_text(
        textwrap.dedent(f"""\
            import flowwarden

            @flowwarden.tool(returns="pii")
            def {tool_name}(x: str) -> str:
                return x
        """),
        encoding="utf-8",
    )


def _write_policy(directory: Path, content: str) -> Path:
    p = directory / "pol.fw"
    p.write_text(content, encoding="utf-8")
    return p


class TestCLIIntegration:
    def test_sarif_flag_writes_file(self, tmp_path):
        _write_tool(tmp_path, "send_email")
        pol = _write_policy(tmp_path, "forbid label(pii) flow_to tool(other)\n")
        sarif_out = tmp_path / "out.sarif.json"
        proc = _run_cli([
            "policy", "check-coverage", str(tmp_path),
            "--policy", str(pol),
            "--sarif", str(sarif_out),
        ])
        assert proc.returncode == 1
        assert sarif_out.exists()

    def test_sarif_file_has_schema_and_version(self, tmp_path):
        _write_tool(tmp_path, "send_email")
        pol = _write_policy(tmp_path, "forbid label(pii) flow_to tool(other)\n")
        sarif_out = tmp_path / "out.sarif.json"
        _run_cli([
            "policy", "check-coverage", str(tmp_path),
            "--policy", str(pol),
            "--sarif", str(sarif_out),
        ])
        sarif = json.loads(sarif_out.read_text())
        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif

    def test_sarif_results_empty_when_all_covered(self, tmp_path):
        _write_tool(tmp_path, "send_email")
        pol = _write_policy(tmp_path, "forbid label(pii) flow_to tool(*)\n")
        sarif_out = tmp_path / "out.sarif.json"
        proc = _run_cli([
            "policy", "check-coverage", str(tmp_path),
            "--policy", str(pol),
            "--sarif", str(sarif_out),
        ])
        assert proc.returncode == 0
        sarif = json.loads(sarif_out.read_text())
        assert sarif["runs"][0]["results"] == []

    def test_sarif_note_entries_for_uncovered_sinks(self, tmp_path):
        _write_tool(tmp_path, "send_email")
        pol = _write_policy(tmp_path, "forbid label(pii) flow_to tool(other)\n")
        sarif_out = tmp_path / "out.sarif.json"
        _run_cli([
            "policy", "check-coverage", str(tmp_path),
            "--policy", str(pol),
            "--sarif", str(sarif_out),
        ])
        sarif = json.loads(sarif_out.read_text())
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["level"] == "note"
        assert results[0]["ruleId"] == "FW0020"
        assert "send_email" in results[0]["message"]["text"]

    def test_sarif_and_quiet_can_be_combined(self, tmp_path):
        _write_tool(tmp_path, "send_email")
        pol = _write_policy(tmp_path, "forbid label(pii) flow_to tool(other)\n")
        sarif_out = tmp_path / "out.sarif.json"
        proc = _run_cli([
            "policy", "check-coverage", str(tmp_path),
            "--policy", str(pol),
            "--sarif", str(sarif_out),
            "--quiet",
        ])
        assert proc.returncode == 1
        assert proc.stdout == ""
        assert sarif_out.exists()
