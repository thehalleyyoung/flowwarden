"""Tests for FlowViolation.as_dict() and AgentRun.violations_as_dicts() (step 211)."""
from __future__ import annotations

import pytest

from flowwarden import Label, install, tool, FlowViolation
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")
POLICY_FORBID = "forbid label(pii) flow_to tool(send_email).\n"


@pytest.fixture(autouse=True)
def _isolate():
    clear_registry()
    yield
    clear_registry()


@tool(returns=PII)
def fetch_pii(x: str) -> str:
    return f"pii:{x}"


@tool()
def send_email(body: str) -> str:
    return f"sent:{body}"


def _get_violation() -> FlowViolation:
    violations = []
    with install(POLICY_FORBID, on_violation=violations.append):
        data = fetch_pii("x")
        send_email(data)
    return violations[0]


# ---------------------------------------------------------------------------
# FlowViolation.as_dict()
# ---------------------------------------------------------------------------

def test_as_dict_returns_dict():
    v = _get_violation()
    assert isinstance(v.as_dict(), dict)


def test_as_dict_has_rule_key():
    d = _get_violation().as_dict()
    assert "rule" in d
    assert isinstance(d["rule"], str)
    assert "pii" in d["rule"]


def test_as_dict_has_sink_key():
    d = _get_violation().as_dict()
    assert "sink" in d
    assert d["sink"] == "send_email"


def test_as_dict_has_source_key():
    d = _get_violation().as_dict()
    assert "source" in d
    assert isinstance(d["source"], str)


def test_as_dict_has_labels_key():
    d = _get_violation().as_dict()
    assert "labels" in d
    assert isinstance(d["labels"], list)
    assert "pii" in d["labels"]


def test_as_dict_has_decision_key():
    d = _get_violation().as_dict()
    assert d["decision"] == "FORBID"


def test_as_dict_has_via_key():
    d = _get_violation().as_dict()
    assert "via" in d
    assert isinstance(d["via"], list)


def test_as_dict_is_json_serialisable():
    import json
    d = _get_violation().as_dict()
    serialised = json.dumps(d)
    assert isinstance(serialised, str)


def test_as_dict_labels_are_sorted():
    d = _get_violation().as_dict()
    assert d["labels"] == sorted(d["labels"])


# ---------------------------------------------------------------------------
# AgentRun.violations_as_dicts()
# ---------------------------------------------------------------------------

def test_violations_as_dicts_empty_when_no_violations():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        # Don't send to forbidden sink
    assert run.violations_as_dicts() == []


def test_violations_as_dicts_returns_list():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    result = run.violations_as_dicts()
    assert isinstance(result, list)


def test_violations_as_dicts_one_entry():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    assert len(run.violations_as_dicts()) == 1


def test_violations_as_dicts_each_entry_is_dict():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    for d in run.violations_as_dicts():
        assert isinstance(d, dict)


def test_violations_as_dicts_matches_as_dict():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    dicts = run.violations_as_dicts()
    violations = run.dry_run_violations
    assert dicts == [v.as_dict() for v in violations]
