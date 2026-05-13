"""Tests for AgentRun context-manager (__enter__/__exit__/finish()) — step 215."""
from __future__ import annotations

import pytest

from flowwarden import Label, install, tool
from flowwarden.tools import clear_registry
from flowwarden.runtime import AgentRun


POLICY_ALLOW = "allow label(pii) flow_to tool(*).\n"
POLICY_FORBID = "forbid label(pii) flow_to tool(send_email).\n"
PII = Label("pii", level="confidential")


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


# ---------------------------------------------------------------------------
# Context manager basics
# ---------------------------------------------------------------------------

def test_enter_returns_agent_run():
    run = install(POLICY_ALLOW)
    result = run.__enter__()
    run.__exit__(None, None, None)
    assert result is run


def test_with_install_yields_agent_run():
    with install(POLICY_ALLOW) as run:
        assert isinstance(run, AgentRun)


def test_with_install_as_target():
    with install(POLICY_ALLOW) as run:
        assert run is not None


def test_context_manager_allows_tool_calls():
    with install(POLICY_ALLOW) as run:
        data = fetch_pii("test")
        send_email(data)  # No violation expected


def test_context_manager_raises_on_forbid():
    from flowwarden.runtime import FlowViolation
    with pytest.raises(FlowViolation):
        with install(POLICY_FORBID) as run:
            data = fetch_pii("test")
            send_email(data)


# ---------------------------------------------------------------------------
# finish() method
# ---------------------------------------------------------------------------

def test_finish_returns_self():
    run = install(POLICY_ALLOW)
    result = run.finish()
    assert result is run


def test_finish_appends_run_end_event():
    run = install(POLICY_ALLOW)
    run.finish()
    events = [e for e in run.runlog.events if e.get("event") == "run_end"]
    assert len(events) == 1


def test_finish_is_idempotent():
    run = install(POLICY_ALLOW)
    run.finish()
    run.finish()
    run.finish()
    events = [e for e in run.runlog.events if e.get("event") == "run_end"]
    assert len(events) == 1


def test_finish_called_by_exit():
    with install(POLICY_ALLOW) as run:
        pass
    events = [e for e in run.runlog.events if e.get("event") == "run_end"]
    assert len(events) == 1


def test_finish_run_end_has_run_id():
    with install(POLICY_ALLOW) as run:
        pass
    run_end = next(e for e in run.runlog.events if e.get("event") == "run_end")
    assert run_end["run_id"] == run.run_id


def test_finish_run_end_has_policy_version():
    with install(POLICY_ALLOW) as run:
        pass
    run_end = next(e for e in run.runlog.events if e.get("event") == "run_end")
    assert "policy_version" in run_end


# ---------------------------------------------------------------------------
# Nested context managers
# ---------------------------------------------------------------------------

def test_nested_context_managers():
    with install(POLICY_ALLOW) as outer:
        with install(POLICY_FORBID, dry_run=True) as inner:
            data = fetch_pii("test")
            send_email(data)  # Collected in inner (dry_run)
        assert len(inner.dry_run_violations) == 1
    # outer had no forbidden flows
    assert len(outer.dry_run_violations) == 0


def test_context_manager_dry_run():
    with install(POLICY_FORBID, dry_run=True) as run:
        data = fetch_pii("test")
        send_email(data)
    assert len(run.dry_run_violations) == 1
    # run_end should also be present after exit
    events = [e for e in run.runlog.events if e.get("event") == "run_end"]
    assert len(events) == 1
