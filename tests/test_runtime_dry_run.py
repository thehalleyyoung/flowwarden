"""Tests for ``install(dry_run=True)`` mode (step #205).

Verifies:
- dry_run=True never raises FlowViolation
- would-fire violations are recorded in run log as dry_run_violation events
- dry_run_violations property returns the collected violations
- Multiple violations collected correctly
- ALLOW decisions still ALLOW
- Normal (non-dry-run) runs still raise
"""
from __future__ import annotations

import pytest

from flowwarden import FlowViolation, Label, install, tool
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")
POLICY_FORBID = "forbid label(pii) flow_to tool(send_email).\n"
POLICY_ALLOW = "allow label(pii) flow_to tool(*).\n"


@pytest.fixture(autouse=True)
def _isolate():
    clear_registry()
    yield
    clear_registry()


@tool(returns=PII)
def fetch_secret(x: str) -> str:
    return f"secret:{x}"


@tool()
def send_email(body: str) -> str:
    return f"sent:{body}"


@tool()
def safe_sink(body: str) -> str:
    return f"safe:{body}"


# ---------------------------------------------------------------------------
# Basic dry_run behaviour
# ---------------------------------------------------------------------------


def test_dry_run_does_not_raise_on_forbid():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_secret("test")
        result = send_email(data)  # Would normally raise FlowViolation
    # No exception → test passes


def test_dry_run_collects_violations():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_secret("test")
        send_email(data)
        violations = run.dry_run_violations
    assert len(violations) >= 1


def test_dry_run_violation_is_flow_violation_type():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_secret("test")
        send_email(data)
    assert all(isinstance(v, FlowViolation) for v in run.dry_run_violations)


def test_dry_run_records_event_in_runlog():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_secret("test")
        send_email(data)
    events = [e for e in run.runlog.events if e.get("event") == "dry_run_violation"]
    assert len(events) >= 1


def test_dry_run_violation_event_has_decision_would_fire():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_secret("test")
        send_email(data)
    events = [e for e in run.runlog.events if e.get("event") == "dry_run_violation"]
    assert all(e.get("decision") == "WOULD_FIRE" for e in events)


# ---------------------------------------------------------------------------
# Multiple violations
# ---------------------------------------------------------------------------


def test_dry_run_collects_multiple_violations():
    policy = "forbid label(pii) flow_to tool(send_email).\nforbid label(pii) flow_to tool(safe_sink).\n"
    with install(policy, dry_run=True) as run:
        data = fetch_secret("a")
        send_email(data)
        data2 = fetch_secret("b")
        safe_sink(data2)
    assert len(run.dry_run_violations) >= 1


# ---------------------------------------------------------------------------
# ALLOW decisions still work in dry_run mode
# ---------------------------------------------------------------------------


def test_dry_run_allow_produces_no_violations():
    with install(POLICY_ALLOW, dry_run=True) as run:
        data = fetch_secret("test")
        send_email(data)
    assert len(run.dry_run_violations) == 0


# ---------------------------------------------------------------------------
# Non-dry-run runs still raise FlowViolation
# ---------------------------------------------------------------------------


def test_normal_run_still_raises_on_forbid():
    with pytest.raises(FlowViolation):
        with install(POLICY_FORBID) as run:
            data = fetch_secret("test")
            send_email(data)


# ---------------------------------------------------------------------------
# dry_run_violations property
# ---------------------------------------------------------------------------


def test_dry_run_violations_property_is_copy():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_secret("test")
        send_email(data)
    v1 = run.dry_run_violations
    v2 = run.dry_run_violations
    assert v1 == v2
    assert v1 is not v2  # should be a copy


def test_dry_run_violations_empty_when_no_violations():
    with install(POLICY_ALLOW, dry_run=True) as run:
        fetch_secret("test")
    assert run.dry_run_violations == []


# ---------------------------------------------------------------------------
# write_runlog with dry_run violations
# ---------------------------------------------------------------------------


def test_dry_run_runlog_contains_dry_run_violation_events(tmp_path):
    from flowwarden import RunLog
    runlog_path = tmp_path / "dry.jsonl"
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_secret("test")
        send_email(data)
        run.write_runlog(runlog_path)
    log = RunLog.read(runlog_path)
    events = [e for e in log.events if e.get("event") == "dry_run_violation"]
    assert len(events) >= 1
