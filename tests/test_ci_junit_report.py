"""Tests for flowwarden/ci/junit_report.py (Step 239).

Covers:
* sarif_to_junit() correctness (XML structure, testcase counts)
* error/warning/note mapping
* min_level filtering
* CLI subcommand `flowwarden ci junit --input ... [--output ...]`
* importability from flowwarden.ci
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from flowwarden.ci.junit_report import sarif_to_junit


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_result(
    rule: str = "FW001",
    level: str = "error",
    msg: str = "PII flows to email",
    uri: str = "src/app.py",
    line: int = 10,
    source: str = "get_pii",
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


def _parse_xml(xml_str: str) -> ET.Element:
    return ET.fromstring(xml_str)


# ---------------------------------------------------------------------------
# Basic structure
# ---------------------------------------------------------------------------


def test_empty_sarif_produces_valid_xml():
    xml_str = sarif_to_junit(_make_sarif())
    root = _parse_xml(xml_str)
    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "0"
    assert root.attrib["failures"] == "0"


def test_xml_declaration_present():
    xml_str = sarif_to_junit(_make_sarif())
    assert "<?xml" in xml_str


def test_one_error_result_produces_one_testcase():
    sarif = _make_sarif(_make_result())
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    assert root.attrib["tests"] == "1"
    assert root.attrib["failures"] == "1"
    suites = root.findall("testsuite")
    assert len(suites) == 1
    testcases = suites[0].findall("testcase")
    assert len(testcases) == 1
    failures = testcases[0].findall("failure")
    assert len(failures) == 1


def test_one_note_result_produces_passing_testcase():
    sarif = _make_sarif(_make_result(level="note", rule="FW_NOTE"))
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    assert root.attrib["failures"] == "0"
    tc = root.find(".//testcase")
    assert tc is not None
    assert tc.find("failure") is None


def test_warning_result_produces_failure():
    sarif = _make_sarif(_make_result(level="warning", rule="FW_WARN"))
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    assert root.attrib["failures"] == "1"


def test_multiple_rules_produce_multiple_testsuites():
    sarif = _make_sarif(
        _make_result(rule="FW001"),
        _make_result(rule="FW002"),
        _make_result(rule="FW001"),
    )
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    suites = root.findall("testsuite")
    assert len(suites) == 2
    names = {s.attrib["name"] for s in suites}
    assert names == {"FW001", "FW002"}


def test_testsuite_counts_match_grouped_results():
    sarif = _make_sarif(
        _make_result(rule="FW001"),
        _make_result(rule="FW001"),
    )
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    suite = root.find("testsuite")
    assert suite is not None
    assert suite.attrib["tests"] == "2"
    assert suite.attrib["failures"] == "2"


# ---------------------------------------------------------------------------
# Testcase naming
# ---------------------------------------------------------------------------


def test_testcase_name_contains_uri_and_line():
    sarif = _make_sarif(_make_result(uri="src/foo.py", line=42))
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    tc = root.find(".//testcase")
    assert tc is not None
    assert "src/foo.py:42" in tc.attrib["name"]


def test_testcase_name_no_location():
    result = {"ruleId": "FW000", "level": "error", "message": {"text": "x"}}
    sarif = _make_sarif(result)
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    tc = root.find(".//testcase")
    assert tc is not None
    assert "no-location" in tc.attrib["name"]


def test_testcase_classname_equals_rule_id():
    sarif = _make_sarif(_make_result(rule="FW007"))
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    tc = root.find(".//testcase")
    assert tc is not None
    assert tc.attrib["classname"] == "FW007"


# ---------------------------------------------------------------------------
# Failure element content
# ---------------------------------------------------------------------------


def test_failure_message_attribute_contains_sarif_message():
    sarif = _make_sarif(_make_result(msg="PII flows to email sink"))
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    failure = root.find(".//failure")
    assert failure is not None
    assert "PII flows to email sink" in failure.attrib["message"]


def test_failure_type_attribute_equals_rule_id():
    sarif = _make_sarif(_make_result(rule="FW999"))
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    failure = root.find(".//failure")
    assert failure is not None
    assert failure.attrib["type"] == "FW999"


def test_failure_detail_contains_source_and_sink():
    sarif = _make_sarif(_make_result(source="get_user", sink="send_email"))
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    failure = root.find(".//failure")
    assert failure is not None
    text = failure.text or ""
    assert "get_user" in text
    assert "send_email" in text


def test_failure_detail_contains_labels():
    sarif = _make_sarif(_make_result(labels=["pii", "secret"]))
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    failure = root.find(".//failure")
    assert failure is not None
    text = failure.text or ""
    assert "pii" in text


# ---------------------------------------------------------------------------
# min_level filtering
# ---------------------------------------------------------------------------


def test_min_level_note_keeps_all():
    sarif = _make_sarif(
        _make_result(level="note"),
        _make_result(level="warning"),
        _make_result(level="error"),
    )
    xml_str = sarif_to_junit(sarif, min_level="note")
    root = _parse_xml(xml_str)
    assert root.attrib["tests"] == "3"


def test_min_level_warning_drops_notes():
    sarif = _make_sarif(
        _make_result(level="note", rule="FW_N"),
        _make_result(level="warning", rule="FW_W"),
        _make_result(level="error", rule="FW_E"),
    )
    xml_str = sarif_to_junit(sarif, min_level="warning")
    root = _parse_xml(xml_str)
    assert root.attrib["tests"] == "2"


def test_min_level_error_keeps_only_errors():
    sarif = _make_sarif(
        _make_result(level="note", rule="FW_N"),
        _make_result(level="warning", rule="FW_W"),
        _make_result(level="error", rule="FW_E"),
    )
    xml_str = sarif_to_junit(sarif, min_level="error")
    root = _parse_xml(xml_str)
    assert root.attrib["tests"] == "1"
    assert root.attrib["failures"] == "1"


def test_invalid_min_level_raises():
    with pytest.raises(ValueError, match="min_level"):
        sarif_to_junit(_make_sarif(), min_level="critical")


# ---------------------------------------------------------------------------
# suite_name parameter
# ---------------------------------------------------------------------------


def test_custom_suite_name():
    xml_str = sarif_to_junit(_make_sarif(), suite_name="my-ci-check")
    root = _parse_xml(xml_str)
    assert root.attrib["name"] == "my-ci-check"


# ---------------------------------------------------------------------------
# Multiple runs in SARIF
# ---------------------------------------------------------------------------


def test_multiple_sarif_runs_combined():
    sarif = {
        "runs": [
            {"results": [_make_result(rule="FW001")]},
            {"results": [_make_result(rule="FW002")]},
        ]
    }
    xml_str = sarif_to_junit(sarif)
    root = _parse_xml(xml_str)
    assert root.attrib["tests"] == "2"


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


def test_cli_junit_writes_to_output_file(tmp_path):
    from flowwarden.cli import main

    sarif_path = tmp_path / "run.sarif"
    out_path = tmp_path / "results.xml"
    sarif = _make_sarif(_make_result())
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")

    rc = main(["ci", "junit", "--input", str(sarif_path), "--output", str(out_path)])
    assert rc == 0
    assert out_path.exists()
    content = out_path.read_text(encoding="utf-8")
    assert "testsuites" in content
    assert "FW001" in content


def test_cli_junit_stdout(tmp_path, capsys):
    from flowwarden.cli import main

    sarif_path = tmp_path / "run.sarif"
    sarif = _make_sarif(_make_result(rule="FW_CLI"))
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")

    rc = main(["ci", "junit", "--input", str(sarif_path)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "testsuites" in captured.out
    assert "FW_CLI" in captured.out


def test_cli_junit_min_level_filters(tmp_path):
    from flowwarden.cli import main

    sarif_path = tmp_path / "run.sarif"
    sarif = _make_sarif(
        _make_result(level="note", rule="FW_NOTE"),
        _make_result(level="error", rule="FW_ERR"),
    )
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
    out_path = tmp_path / "results.xml"

    rc = main(["ci", "junit", "--input", str(sarif_path),
               "--output", str(out_path), "--min-level", "error"])
    assert rc == 0
    root = _parse_xml(out_path.read_text(encoding="utf-8"))
    assert root.attrib["tests"] == "1"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def test_importable_from_flowwarden_ci():
    from flowwarden.ci import sarif_to_junit as s2j  # noqa: F401
    assert callable(s2j)
