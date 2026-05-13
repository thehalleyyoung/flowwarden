"""Tests for AgentRun on_allow callback — step 253."""
from __future__ import annotations

import pytest

from flowwarden import Label, tool
from flowwarden.policy import parse_policy
from flowwarden.runtime import AgentRun


@pytest.fixture()
def allow_policy():
    return parse_policy("allow label(pii) flow_to tool(sink).\n")


@pytest.fixture()
def pii_label():
    return Label("pii")


def test_on_allow_called_when_allow(allow_policy, pii_label):
    received = []

    @tool(returns=pii_label)
    def src3(): return "data"

    @tool(accepts={"data": "external"})
    def sink3(data): return None

    with AgentRun(policy=allow_policy, on_allow=received.append) as run:
        r = src3()
        sink3(data=r)

    assert len(received) >= 1


def test_on_allow_receives_dict(allow_policy, pii_label):
    received = []

    @tool(returns=pii_label)
    def src4(): return "data"

    @tool(accepts={"data": "external"})
    def sink4(data): return None

    with AgentRun(policy=allow_policy, on_allow=received.append) as run:
        r = src4()
        sink4(data=r)

    assert all(isinstance(d, dict) for d in received)


def test_on_allow_dict_has_event_key(allow_policy, pii_label):
    received = []

    @tool(returns=pii_label)
    def src5(): return "data"

    @tool(accepts={"data": "external"})
    def sink5(data): return None

    with AgentRun(policy=allow_policy, on_allow=received.append) as run:
        r = src5()
        sink5(data=r)

    assert all(d.get("event") == "allow" for d in received)


def test_on_allow_not_called_without_callback(allow_policy, pii_label):
    """No error when on_allow is None (default)."""
    @tool(returns=pii_label)
    def src6(): return "data"

    @tool(accepts={"data": "external"})
    def sink6(data): return None

    with AgentRun(policy=allow_policy) as run:
        r = src6()
        sink6(data=r)


def test_on_allow_exception_does_not_propagate(allow_policy, pii_label):
    """Exceptions in on_allow are swallowed."""
    def bad_callback(d):
        raise RuntimeError("callback error")

    @tool(returns=pii_label)
    def src7(): return "data"

    @tool(accepts={"data": "external"})
    def sink7(data): return None

    with AgentRun(policy=allow_policy, on_allow=bad_callback) as run:
        r = src7()
        sink7(data=r)  # Should not raise
