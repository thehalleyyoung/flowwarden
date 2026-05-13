"""Tests for the ``flowwarden.testing`` public helpers module.

Step 209: Add flowwarden.testing module with fw_run(), assert_no_violations(),
assert_violation() pytest helpers.
"""
from __future__ import annotations

import pytest

from flowwarden import Label, tool
from flowwarden.tools import clear_registry
from flowwarden.testing import fw_run, assert_no_violations, assert_violation


PII = Label("pii", level="confidential")
POLICY_FORBID = "forbid label(pii) flow_to tool(send_email).\n"
POLICY_ALLOW = "allow label(pii) flow_to tool(*).\n"
POLICY_EMPTY = ""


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


@tool()
def safe_logger(msg: str) -> str:
    return f"logged:{msg}"


# ---------------------------------------------------------------------------
# fw_run() context manager
# ---------------------------------------------------------------------------

def test_fw_run_yields_agent_run():
    from flowwarden.runtime import AgentRun
    with fw_run(POLICY_ALLOW) as run:
        assert isinstance(run, AgentRun)


def test_fw_run_no_violation_on_allow_policy():
    with fw_run(POLICY_ALLOW) as run:
        data = fetch_pii("x")
        send_email(data)
    # No FlowViolation raised → pass


def test_fw_run_raises_on_forbid_policy():
    from flowwarden.runtime import FlowViolation
    with pytest.raises(FlowViolation):
        with fw_run(POLICY_FORBID) as run:
            data = fetch_pii("x")
            send_email(data)


def test_fw_run_dry_run_true_does_not_raise():
    with fw_run(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)  # Would normally raise; collected instead


def test_fw_run_dry_run_collects_violation():
    with fw_run(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    assert len(run.dry_run_violations) == 1


def test_fw_run_dry_run_no_violations_on_clean_flow():
    with fw_run(POLICY_ALLOW, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    assert run.dry_run_violations == []


def test_fw_run_on_violation_callback():
    captured = []
    with fw_run(POLICY_FORBID, on_violation=captured.append) as run:
        data = fetch_pii("x")
        send_email(data)
    assert len(captured) == 1


def test_fw_run_empty_policy_allows_all():
    with fw_run(POLICY_EMPTY) as run:
        data = fetch_pii("x")
        safe_logger(data)
    # No violation


# ---------------------------------------------------------------------------
# assert_no_violations()
# ---------------------------------------------------------------------------

def test_assert_no_violations_passes_when_no_violations():
    with fw_run(POLICY_ALLOW, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    assert_no_violations(run)  # should not raise


def test_assert_no_violations_raises_when_violations_exist():
    with fw_run(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    with pytest.raises(AssertionError, match="violation"):
        assert_no_violations(run)


def test_assert_no_violations_message_includes_count():
    with fw_run(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    with pytest.raises(AssertionError) as exc_info:
        assert_no_violations(run)
    assert "1" in str(exc_info.value)


# ---------------------------------------------------------------------------
# assert_violation()
# ---------------------------------------------------------------------------

def test_assert_violation_returns_first_match():
    with fw_run(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    v = assert_violation(run)
    assert v is not None


def test_assert_violation_no_violations_raises():
    with fw_run(POLICY_ALLOW, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    with pytest.raises(AssertionError, match="at least one"):
        assert_violation(run)


def test_assert_violation_sink_filter_matches():
    with fw_run(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    v = assert_violation(run, sink="send_email")
    assert v is not None


def test_assert_violation_sink_filter_no_match_raises():
    with fw_run(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("x")
        send_email(data)
    with pytest.raises(AssertionError):
        assert_violation(run, sink="nonexistent_tool")


# ---------------------------------------------------------------------------
# Module exports
# ---------------------------------------------------------------------------

def test_module_exports():
    import flowwarden.testing as ft
    assert hasattr(ft, "fw_run")
    assert hasattr(ft, "assert_no_violations")
    assert hasattr(ft, "assert_violation")
