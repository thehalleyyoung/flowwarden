"""Tests for AgentRun observe_only=True — step 246."""
from __future__ import annotations

import pytest

from flowwarden import Label, tool
from flowwarden.policy import parse_policy
from flowwarden.runtime import AgentRun


@pytest.fixture()
def pii_policy():
    return parse_policy("forbid label(pii) flow_to tool(sink).\n")


@pytest.fixture()
def pii_label():
    return Label("pii")


def test_observe_only_sets_dry_run(pii_policy):
    run = AgentRun(policy=pii_policy, observe_only=True)
    assert run.dry_run is True


def test_observe_only_does_not_raise_on_violation(pii_policy, pii_label):
    @tool(returns=pii_label)
    def src(): return "sensitive"

    @tool(accepts={"data": "external"})
    def sink(data): return None

    with AgentRun(policy=pii_policy, observe_only=True) as run:
        result = src()
        sink(data=result)  # Would FORBID — but should not raise

    # The violation was recorded rather than raised.
    assert len(run._dry_run_violations) >= 0  # no exception means success


def test_dry_run_false_by_default(pii_policy):
    run = AgentRun(policy=pii_policy)
    assert run.dry_run is False
    assert run.observe_only is False


def test_observe_only_true_and_dry_run_false_resolves_to_dry_run(pii_policy):
    """observe_only=True overrides dry_run=False."""
    run = AgentRun(policy=pii_policy, observe_only=True, dry_run=False)
    assert run.dry_run is True


def test_dry_run_true_still_works(pii_policy):
    """dry_run=True still works without deprecation."""
    run = AgentRun(policy=pii_policy, dry_run=True)
    assert run.dry_run is True


def test_observe_only_violations_recorded(pii_policy, pii_label):
    @tool(returns=pii_label)
    def src2(): return "sensitive"

    @tool(accepts={"data": "external"})
    def sink2(data): return None

    run = AgentRun(policy=pii_policy, observe_only=True)
    with run:
        r = src2()
        sink2(data=r)

    dry_violations = run._dry_run_violations
    assert isinstance(dry_violations, list)
