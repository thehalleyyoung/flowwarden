"""Tests for the v1 JSON report contract emitted by ``flowwarden static``.

Step 36 of ``docs/100_STEPS.md``: a stable JSON output schema for the
static report, with a JSON Schema describing it. These tests pin both
the producer (``to_json_report``) and the bundled schema, including a
runtime ``jsonschema`` validation of the emitted document.
"""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from flowwarden.static import (
    STATIC_REPORT_SCHEMA_VERSION,
    analyse_flows,
    load_static_report_schema,
    to_json_report,
)


FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def schema() -> dict:
    return load_static_report_schema()


@pytest.fixture
def fixture_report(tmp_path: Path) -> dict:
    src = (FIXTURES / "agent_app.py").read_text()
    (tmp_path / "agent.py").write_text(src)
    result = analyse_flows(tmp_path)
    return to_json_report(result, root=str(tmp_path))


def test_schema_is_well_formed(schema: dict) -> None:
    """Schema itself must be a valid JSON Schema Draft 2020-12 doc."""
    assert schema["$schema"].endswith("/2020-12/schema")
    # ``check_schema`` raises if the meta-schema is violated.
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["title"].startswith("Flowwarden Static Analysis Report")


def test_schema_version_constant_matches_schema(schema: dict) -> None:
    """Producer constant must match the schema's ``schema_version`` const."""
    expected = schema["properties"]["schema_version"]["const"]
    assert STATIC_REPORT_SCHEMA_VERSION == expected == "1.0"


def test_schema_file_is_packaged() -> None:
    """The schema ships next to the static module so it's importable from
    an installed wheel without the source tree."""
    import flowwarden.static as static_mod

    schema_path = (
        Path(static_mod.__file__).parent / "schemas" / "static-report-v1.schema.json"
    )
    assert schema_path.is_file()
    # Round-trip check.
    json.loads(schema_path.read_text(encoding="utf-8"))


def test_empty_tree_is_valid(tmp_path: Path, schema: dict) -> None:
    result = analyse_flows(tmp_path)
    report = to_json_report(result, root=str(tmp_path))
    jsonschema.validate(report, schema)
    assert report["schema_version"] == "1.0"
    assert report["tools"] == []
    assert report["flows"] == []
    assert report["violations"] == []
    assert report["summary"] == {
        "tool_count": 0,
        "flow_count": 0,
        "violation_count": 0,
        "error_count": 0,
        "warning_count": 0,
    }
    assert report["policy"] is None


def test_real_fixture_report_validates(fixture_report: dict, schema: dict) -> None:
    jsonschema.validate(fixture_report, schema)
    # Non-empty: agent_app.py defines 5 tools and at least 5 flows.
    assert fixture_report["summary"]["tool_count"] == 5
    assert fixture_report["summary"]["flow_count"] >= 5
    # Every tool entry exposes the new fields the v1 schema requires.
    for tool in fixture_report["tools"]:
        assert set(tool) == {
            "name",
            "file",
            "line",
            "returns",
            "accepts",
            "return_labels",
            "accept_labels",
        }
    for flow in fixture_report["flows"]:
        assert set(flow) >= {
            "source_tool",
            "sink_tool",
            "sink_arg",
            "labels",
            "via",
            "file",
            "line",
        }


def test_policy_metadata_pinning(tmp_path: Path, schema: dict) -> None:
    """Supplying policy bytes records a sha256 suitable for attestation."""
    src = (FIXTURES / "agent_app.py").read_text()
    (tmp_path / "agent.py").write_text(src)
    policy_bytes = b"forbid label(pii) flow_to tool(send_email)\n"
    policy_path = tmp_path / "p.fw"
    policy_path.write_bytes(policy_bytes)
    result = analyse_flows(tmp_path)
    report = to_json_report(
        result,
        root=str(tmp_path),
        policy_path=str(policy_path),
        policy_bytes=policy_bytes,
    )
    jsonschema.validate(report, schema)
    assert report["policy"] is not None
    assert report["policy"]["path"] == str(policy_path)
    # Hex sha256 of policy_bytes.
    import hashlib

    assert report["policy"]["sha256"] == hashlib.sha256(policy_bytes).hexdigest()


def test_summary_counts_match_lists(fixture_report: dict) -> None:
    s = fixture_report["summary"]
    assert s["tool_count"] == len(fixture_report["tools"])
    assert s["flow_count"] == len(fixture_report["flows"])
    assert s["violation_count"] == len(fixture_report["violations"])
    err = sum(1 for v in fixture_report["violations"] if v["level"] == "error")
    warn = sum(1 for v in fixture_report["violations"] if v["level"] == "warning")
    assert s["error_count"] == err
    assert s["warning_count"] == warn


def test_rejects_unknown_top_level_keys(fixture_report: dict, schema: dict) -> None:
    """Schema is strict at the top level: unknown keys must fail validation
    so that producers cannot silently drift from the contract."""
    bad = dict(fixture_report)
    bad["bogus"] = 1
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, schema)


def test_violation_rule_id_format(schema: dict) -> None:
    """Schema enforces the FW#### rule-ID format."""
    pattern = schema["$defs"]["violation"]["properties"]["rule_id"]["pattern"]
    import re

    assert re.match(pattern, "FW0010")
    assert re.match(pattern, "FW9999")
    assert not re.match(pattern, "FW010")
    assert not re.match(pattern, "fw0010")


def test_cli_static_emits_v1_report(tmp_path: Path, schema: dict, capsys) -> None:
    """End-to-end: ``flowwarden static`` stdout is a schema-valid v1 doc."""
    from flowwarden.cli import main

    src = (FIXTURES / "agent_app.py").read_text()
    (tmp_path / "agent.py").write_text(src)
    rc = main(["static", str(tmp_path)])
    assert rc in (0, 1)
    out = capsys.readouterr().out
    report = json.loads(out)
    jsonschema.validate(report, schema)
    assert report["schema_version"] == "1.0"
    assert report["root"] == str(tmp_path)
