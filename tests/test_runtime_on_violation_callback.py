"""Unit tests for ``guard()`` / ``AgentRun`` ``on_violation=`` callback (step #189).

Covers:
- Default behaviour: FlowViolation is raised when on_violation=None
- Custom callback: called instead of raising
- guard() on_violation= parameter propagation
- install() on_violation= parameter propagation
- Callback receives the FlowViolation object
- Callback can suppress violations (no exception raised)
- Callback can re-raise (exception propagates)
"""
from __future__ import annotations

import pytest

from flowwarden.runtime import AgentRun, FlowViolation, guard, install
from flowwarden.policy import parse_policy
from flowwarden.tools import tool, clear_registry
from flowwarden.labels import LabelSet


_FORBID_POLICY = "forbid label(pii) flow_to tool(send)."


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# Tool definitions used in tests
# ---------------------------------------------------------------------------

@tool(returns="pii")
def fetch_pii() -> str:
    return "pii-data"


@tool()
def send(data: str) -> None:
    return None


# ---------------------------------------------------------------------------
# Default behaviour
# ---------------------------------------------------------------------------

class TestOnViolationDefault:
    def test_default_raises_flow_violation(self):
        """Without on_violation, FlowViolation must be raised."""
        with install(_FORBID_POLICY) as run:
            data = fetch_pii()
            with pytest.raises(FlowViolation):
                send(data)

    def test_none_on_violation_raises(self):
        """Explicit on_violation=None behaves the same as omitting it."""
        with install(_FORBID_POLICY, on_violation=None) as run:
            data = fetch_pii()
            with pytest.raises(FlowViolation):
                send(data)


# ---------------------------------------------------------------------------
# Custom callback
# ---------------------------------------------------------------------------

class TestOnViolationCallback:
    def test_callback_called_instead_of_raise(self):
        """When on_violation is set, the callback is called and no exception raises."""
        caught: list[FlowViolation] = []
        with install(_FORBID_POLICY, on_violation=caught.append) as run:
            data = fetch_pii()
            send(data)  # should NOT raise

        assert len(caught) == 1
        assert isinstance(caught[0], FlowViolation)

    def test_callback_receives_flow_violation_with_correct_sink(self):
        """The callback receives a FlowViolation with the correct sink."""
        caught: list[FlowViolation] = []
        with install(_FORBID_POLICY, on_violation=caught.append) as run:
            data = fetch_pii()
            send(data)

        assert caught[0].sink == "send"

    def test_callback_can_reraise(self):
        """A callback that re-raises still propagates the exception."""
        def reraise(exc: FlowViolation) -> None:
            raise exc

        with install(_FORBID_POLICY, on_violation=reraise) as run:
            data = fetch_pii()
            with pytest.raises(FlowViolation):
                send(data)

    def test_violation_has_label_info(self):
        """The FlowViolation carries the violating label."""
        caught: list[FlowViolation] = []
        with install(_FORBID_POLICY, on_violation=caught.append) as run:
            data = fetch_pii()
            send(data)

        assert caught
        violation = caught[0]
        assert "pii" in str(violation).lower() or "pii" in str(violation.labels).lower()

    def test_guard_callback_integration(self):
        """guard() with on_violation= callback works end-to-end."""
        caught: list[FlowViolation] = []
        with guard(_FORBID_POLICY, on_violation=caught.append) as run:
            data = fetch_pii()
            send(data)

        assert isinstance(caught[0], FlowViolation)


# ---------------------------------------------------------------------------
# install() / guard() propagation
# ---------------------------------------------------------------------------

class TestInstallOnViolation:
    def test_install_passes_on_violation(self):
        """install() on_violation= is forwarded to AgentRun."""
        caught: list[FlowViolation] = []
        cb = caught.append
        run = install(_FORBID_POLICY, on_violation=cb)
        assert run.on_violation is cb

    def test_guard_passes_on_violation(self):
        """guard() on_violation= is forwarded to AgentRun."""
        caught: list[FlowViolation] = []
        cb = caught.append
        run = guard(_FORBID_POLICY, on_violation=cb)
        assert run.on_violation is cb

    def test_install_default_no_on_violation(self):
        """install() without on_violation leaves it as None."""
        run = install(_FORBID_POLICY)
        assert run.on_violation is None

    def test_guard_default_no_on_violation(self):
        """guard() without on_violation leaves it as None."""
        run = guard(_FORBID_POLICY)
        assert run.on_violation is None


# ---------------------------------------------------------------------------
# _dispatch_violation direct tests
# ---------------------------------------------------------------------------

class TestDispatchViolationDirect:
    def _make_exc(self) -> FlowViolation:
        policy = parse_policy(_FORBID_POLICY)
        rule = policy.rules[0]
        return FlowViolation(rule, source="test", sink="send",
                             labels=LabelSet(), via=[])

    def test_dispatch_raises_when_no_callback(self):
        policy = parse_policy(_FORBID_POLICY)
        run = AgentRun(policy=policy)
        exc = self._make_exc()
        with pytest.raises(FlowViolation):
            run._dispatch_violation(exc)

    def test_dispatch_calls_callback_not_raise(self):
        policy = parse_policy(_FORBID_POLICY)
        caught: list = []
        run = AgentRun(policy=policy, on_violation=caught.append)
        exc = self._make_exc()
        run._dispatch_violation(exc)  # should NOT raise
        assert len(caught) == 1
        assert caught[0] is exc

    def test_dispatch_reraise_propagates(self):
        policy = parse_policy(_FORBID_POLICY)
        def reraise(e: FlowViolation) -> None:
            raise e
        run = AgentRun(policy=policy, on_violation=reraise)
        exc = self._make_exc()
        with pytest.raises(FlowViolation):
            run._dispatch_violation(exc)
