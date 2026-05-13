"""Tests for `flowwarden policy check --against-schema` (step 236).

Validates that the subcommand:
  - exits 0 for valid .fw policy files whose parsed AST conforms to the
    published policy DSL JSON schema.
  - exits 1 for .fw files with parse errors or whose AST violates the schema.
  - exits 2 for missing files.
  - emits a human-readable "OK:" message on success.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main


# ---------------------------------------------------------------------------
# Sample policies
# ---------------------------------------------------------------------------

POLICY_SIMPLE = "forbid label(pii) flow_to tool(send_email).\n"

POLICY_MULTI = (
    "forbid label(pii) flow_to tool(send_email).\n"
    "allow label(public) flow_to tool(*).\n"
    "config embedding_theta = 0.75.\n"
    "require provenance_coverage(0.9) at tool(send_email).\n"
)

POLICY_TEMPORAL = (
    "require authority_check before tool(send_email).\n"
)

POLICY_CONDITIONAL = (
    'forbid label(secret) flow_to tool(llm) where tool.tenant != "trusted".\n'
)

POLICY_INVALID_SYNTAX = "forbid this is not valid policy syntax !!!\n"


def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Exit code tests
# ---------------------------------------------------------------------------


def test_check_schema_simple_policy_exits_0(tmp_path):
    fw = _write(tmp_path, "simple.fw", POLICY_SIMPLE)
    rc = main(["policy", "check", str(fw)])
    assert rc == 0


def test_check_schema_multi_policy_exits_0(tmp_path):
    fw = _write(tmp_path, "multi.fw", POLICY_MULTI)
    rc = main(["policy", "check", str(fw)])
    assert rc == 0


def test_check_schema_temporal_policy_exits_0(tmp_path):
    fw = _write(tmp_path, "temporal.fw", POLICY_TEMPORAL)
    rc = main(["policy", "check", str(fw)])
    assert rc == 0


def test_check_schema_conditional_policy_exits_0(tmp_path):
    fw = _write(tmp_path, "conditional.fw", POLICY_CONDITIONAL)
    rc = main(["policy", "check", str(fw)])
    assert rc == 0


def test_check_schema_invalid_syntax_exits_1(tmp_path):
    fw = _write(tmp_path, "bad.fw", POLICY_INVALID_SYNTAX)
    rc = main(["policy", "check", str(fw)])
    assert rc == 1


def test_check_schema_missing_file_exits_2(tmp_path):
    rc = main(["policy", "check", str(tmp_path / "nonexistent.fw")])
    assert rc == 2


# ---------------------------------------------------------------------------
# --against-schema flag is accepted (default; no-op)
# ---------------------------------------------------------------------------


def test_check_schema_against_schema_flag_accepted(tmp_path):
    fw = _write(tmp_path, "simple.fw", POLICY_SIMPLE)
    rc = main(["policy", "check", "--against-schema", str(fw)])
    assert rc == 0


# ---------------------------------------------------------------------------
# Output content tests
# ---------------------------------------------------------------------------


def test_check_schema_ok_output_contains_ok(tmp_path, capsys):
    fw = _write(tmp_path, "simple.fw", POLICY_SIMPLE)
    main(["policy", "check", str(fw)])
    out = capsys.readouterr().out
    assert "OK:" in out


def test_check_schema_ok_output_contains_schema_valid(tmp_path, capsys):
    fw = _write(tmp_path, "simple.fw", POLICY_SIMPLE)
    main(["policy", "check", str(fw)])
    out = capsys.readouterr().out
    assert "schema valid" in out


def test_check_schema_ok_output_contains_rule_count(tmp_path, capsys):
    fw = _write(tmp_path, "simple.fw", POLICY_SIMPLE)
    main(["policy", "check", str(fw)])
    out = capsys.readouterr().out
    assert "1 rule(s)" in out


def test_check_schema_invalid_syntax_writes_error_to_stderr(tmp_path, capsys):
    fw = _write(tmp_path, "bad.fw", POLICY_INVALID_SYNTAX)
    main(["policy", "check", str(fw)])
    err = capsys.readouterr().err
    assert "ERROR:" in err


def test_check_schema_missing_file_writes_error_to_stderr(tmp_path, capsys):
    main(["policy", "check", str(tmp_path / "nonexistent.fw")])
    err = capsys.readouterr().err
    assert "ERROR:" in err


# ---------------------------------------------------------------------------
# Schema round-trip: ensure schema file is well-formed JSON
# ---------------------------------------------------------------------------


def test_policy_dsl_schema_file_is_valid_json():
    schema_path = (
        Path(__file__).parent.parent
        / "flowwarden" / "spec" / "schemas" / "v1" / "policy_dsl.schema.json"
    )
    assert schema_path.exists(), f"Schema file not found: {schema_path}"
    data = json.loads(schema_path.read_text(encoding="utf-8"))
    assert data.get("$schema") is not None
    assert data.get("title") is not None
    assert "properties" in data


def test_policy_dsl_schema_has_required_top_level_fields():
    from pathlib import Path as _Path
    schema_path = (
        _Path(__file__).parent.parent
        / "flowwarden" / "spec" / "schemas" / "v1" / "policy_dsl.schema.json"
    )
    data = json.loads(schema_path.read_text(encoding="utf-8"))
    required = data.get("required", [])
    for field in ("version", "rules", "config", "temporal_rules"):
        assert field in required, f"Missing required field {field!r} in schema"


# ---------------------------------------------------------------------------
# Bundled preset files pass schema check
# ---------------------------------------------------------------------------


def test_check_schema_bundled_preset_llm01(tmp_path):
    """A bundled preset should parse and validate against the schema."""
    preset_dir = (
        Path(__file__).parent.parent
        / "flowwarden" / "policies" / "owasp_llm_top10"
    )
    fw_files = list(preset_dir.glob("*.fw"))
    if not fw_files:
        pytest.skip("no .fw presets found")
    rc = main(["policy", "check", str(fw_files[0])])
    assert rc == 0
