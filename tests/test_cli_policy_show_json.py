"""Tests for `flowwarden policy show --json` — step 222."""
from __future__ import annotations

import json

import pytest

from flowwarden.cli import main


def test_policy_show_json_is_valid_json(capsys):
    rc = main(["policy", "show", "LLM01", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data, dict)


def test_policy_show_json_has_rules(capsys):
    main(["policy", "show", "LLM01", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert "rules" in data
    assert isinstance(data["rules"], list)


def test_policy_show_json_has_spec_kind(capsys):
    main(["policy", "show", "LLM01", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data.get("spec_kind") == "fw-ifc/policy-ir"


def test_policy_show_json_rules_non_empty(capsys):
    main(["policy", "show", "LLM01", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert len(data["rules"]) > 0


def test_policy_show_json_rule_structure(capsys):
    main(["policy", "show", "LLM01", "--json"])
    data = json.loads(capsys.readouterr().out)
    rule = data["rules"][0]
    assert "kind" in rule
    assert "sink" in rule


def test_policy_show_without_json_returns_text(capsys):
    main(["policy", "show", "LLM01"])
    out = capsys.readouterr().out
    assert not out.strip().startswith("{")
    assert "forbid" in out or "allow" in out or "label" in out


def test_policy_show_json_llm02(capsys):
    rc = main(["policy", "show", "LLM02", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert "rules" in data


def test_policy_show_json_all(capsys):
    rc = main(["policy", "show", "all", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert "rules" in data


def test_policy_show_invalid_name(capsys):
    try:
        rc = main(["policy", "show", "NONEXISTENT_POLICY_XYZ", "--json"])
    except (KeyError, SystemExit):
        rc = 1  # Any error is acceptable for unknown preset
    assert rc != 0


def test_policy_show_json_in_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["policy", "show", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--json" in buf.getvalue()
