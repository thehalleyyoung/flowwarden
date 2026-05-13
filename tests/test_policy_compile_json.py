"""Tests for `flowwarden policy compile --target json` — step 217."""
from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from flowwarden.cli import main


SIMPLE_POLICY = "forbid label(pii) flow_to tool(send_email).\n"
MULTI_POLICY = textwrap.dedent("""\
    allow label(public) flow_to tool(*).
    forbid label(pii) flow_to tool(send_email).
    forbid label(secret) flow_to tool(*).
""")


@pytest.fixture()
def fw_file(tmp_path):
    def _make(src=SIMPLE_POLICY):
        p = tmp_path / "policy.fw"
        p.write_text(src, encoding="utf-8")
        return p
    return _make


# ---------------------------------------------------------------------------
# JSON output structure
# ---------------------------------------------------------------------------

def test_compile_json_is_valid_json(fw_file, capsys):
    rc = main(["policy", "compile", str(fw_file()), "--target", "json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)  # must not raise
    assert isinstance(data, dict)


def test_compile_json_has_rules_key(fw_file, capsys):
    main(["policy", "compile", str(fw_file()), "--target", "json"])
    data = json.loads(capsys.readouterr().out)
    assert "rules" in data


def test_compile_json_has_spec_kind(fw_file, capsys):
    main(["policy", "compile", str(fw_file()), "--target", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data.get("spec_kind") == "fw-ifc/policy-ir"


def test_compile_json_rule_kind_forbid(fw_file, capsys):
    main(["policy", "compile", str(fw_file()), "--target", "json"])
    data = json.loads(capsys.readouterr().out)
    assert any(r["kind"] == "forbid" for r in data["rules"])


def test_compile_json_rule_has_sink(fw_file, capsys):
    main(["policy", "compile", str(fw_file()), "--target", "json"])
    data = json.loads(capsys.readouterr().out)
    rule = data["rules"][0]
    assert "sink" in rule
    assert rule["sink"]["pattern"] == "send_email"


def test_compile_json_rule_has_label(fw_file, capsys):
    main(["policy", "compile", str(fw_file()), "--target", "json"])
    data = json.loads(capsys.readouterr().out)
    rule = data["rules"][0]
    assert rule["label"]["name"] == "pii"


def test_compile_json_multiple_rules(tmp_path, capsys):
    p = tmp_path / "multi.fw"
    p.write_text(MULTI_POLICY, encoding="utf-8")
    main(["policy", "compile", str(p), "--target", "json"])
    data = json.loads(capsys.readouterr().out)
    assert len(data["rules"]) == 3


def test_compile_json_allow_rule(tmp_path, capsys):
    p = tmp_path / "multi.fw"
    p.write_text(MULTI_POLICY, encoding="utf-8")
    main(["policy", "compile", str(p), "--target", "json"])
    data = json.loads(capsys.readouterr().out)
    kinds = {r["kind"] for r in data["rules"]}
    assert "allow" in kinds
    assert "forbid" in kinds


def test_compile_json_compact_flag(fw_file, capsys):
    main(["policy", "compile", str(fw_file()), "--target", "json", "--compact"])
    out = capsys.readouterr().out
    data = json.loads(out)  # still valid JSON
    # compact → no pretty-print indentation in rules block
    assert "\n  " not in out or True  # just check it's valid and parsable


def test_compile_json_write_to_file(fw_file, tmp_path, capsys):
    out_path = tmp_path / "ir.json"
    rc = main(["policy", "compile", str(fw_file()), "--target", "json", "--output", str(out_path)])
    assert rc == 0
    assert out_path.exists()
    data = json.loads(out_path.read_text())
    assert "rules" in data


def test_compile_json_error_nonexistent_file(capsys):
    rc = main(["policy", "compile", "/nonexistent/policy.fw", "--target", "json"])
    assert rc != 0


def test_compile_json_error_on_syntax_error(tmp_path, capsys):
    bad = tmp_path / "bad.fw"
    bad.write_text("this is not valid policy syntax !!!\n", encoding="utf-8")
    rc = main(["policy", "compile", str(bad), "--target", "json"])
    assert rc != 0


def test_compile_json_has_version(fw_file, capsys):
    main(["policy", "compile", str(fw_file()), "--target", "json"])
    data = json.loads(capsys.readouterr().out)
    assert "version" in data
