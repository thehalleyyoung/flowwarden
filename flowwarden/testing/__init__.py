"""Public testing helpers for flowwarden-instrumented agent code.

This module provides lightweight pytest-friendly utilities for writing tests
against flowwarden-instrumented agents.  It is part of the public API and
follows the same deprecation policy as the rest of the ``flowwarden`` package.

Typical usage::

    from flowwarden.testing import fw_run, assert_no_violations

    POLICY = '''
    forbid label(pii) flow_to tool(send_email).
    '''

    def test_pii_not_sent_to_email():
        with fw_run(POLICY) as run:
            my_agent()  # agent decorated with @tool

        assert_no_violations(run)


    def test_violation_is_raised():
        from flowwarden.errors import FlowViolation
        import pytest

        with pytest.raises(FlowViolation):
            with fw_run(POLICY):
                email_pii()


    # Or use dry_run=True to collect violations without raising:
    def test_violations_collected_dry_run():
        with fw_run(POLICY, dry_run=True) as run:
            email_pii()

        violations = run.dry_run_violations
        assert len(violations) == 1
"""
from __future__ import annotations

import contextlib
from typing import Generator

from ..runtime import AgentRun, install, FlowViolation


@contextlib.contextmanager
def fw_run(
    policy_source: str,
    *,
    dry_run: bool = False,
    on_violation=None,
) -> Generator[AgentRun, None, None]:
    """Context manager that installs a policy and returns the :class:`AgentRun`.

    Installs *policy_source* as the active flowwarden policy for the duration
    of the ``with`` block.  When the block exits (normally or via exception)
    the run is finalised.

    Args:
        policy_source: A ``.fw`` policy string (or ``Policy`` object).
        dry_run: If ``True``, violations are collected without raising
            :class:`~flowwarden.errors.FlowViolation`. Retrieve them via
            ``run.dry_run_violations`` after the block exits.
        on_violation: Optional callback ``(FlowViolation) -> None`` that is
            called instead of raising. Overrides ``dry_run``.

    Yields:
        The active :class:`~flowwarden.runtime.AgentRun` instance.

    Example::

        with fw_run("forbid label(pii) flow_to tool(send_email).") as run:
            agent_under_test()
        assert run.dry_run_violations == []
    """
    from ..policy import parse_policy
    policy = parse_policy(policy_source) if isinstance(policy_source, str) else policy_source
    run = AgentRun(
        policy=policy,
        dry_run=dry_run,
        on_violation=on_violation,
    )
    with run:
        yield run


def assert_no_violations(run: AgentRun) -> None:
    """Assert that *run* recorded zero violations.

    Works with both normal runs (``FlowViolation`` not raised because none
    occurred) and ``dry_run=True`` runs (violations collected silently).

    Raises:
        AssertionError: If any violations were recorded.

    Example::

        with fw_run(POLICY) as run:
            agent_under_test()
        assert_no_violations(run)  # raises AssertionError if any violations
    """
    violations = run.dry_run_violations
    if violations:
        msgs = "\n".join(f"  - {v}" for v in violations)
        raise AssertionError(
            f"Expected no flowwarden violations, but got {len(violations)}:\n{msgs}"
        )


def assert_violation(run: AgentRun, *, rule: str | None = None, sink: str | None = None) -> FlowViolation:
    """Assert that *run* recorded at least one violation, optionally matching
    a specific *rule* and/or *sink*.

    Only meaningful when ``dry_run=True`` was passed to :func:`fw_run`.

    Args:
        run: The :class:`~flowwarden.runtime.AgentRun` to inspect.
        rule: If given, the violation must reference this rule string.
        sink: If given, the violation must reference this sink name.

    Returns:
        The first matching :class:`~flowwarden.errors.FlowViolation`.

    Raises:
        AssertionError: If no matching violation was found.
    """
    violations = run.dry_run_violations
    if not violations:
        raise AssertionError("Expected at least one flowwarden violation, but none were recorded.")
    for v in violations:
        if rule is not None and getattr(v, "rule", None) != rule:
            continue
        if sink is not None and getattr(v, "sink", None) != sink:
            continue
        return v
    # Build a helpful message
    filters = []
    if rule is not None:
        filters.append(f"rule={rule!r}")
    if sink is not None:
        filters.append(f"sink={sink!r}")
    filter_str = ", ".join(filters)
    actual = "\n".join(f"  - rule={getattr(v,'rule',None)!r} sink={getattr(v,'sink',None)!r}" for v in violations)
    raise AssertionError(
        f"No violation matching {filter_str} found.\nActual violations:\n{actual}"
    )


__all__ = [
    "fw_run",
    "assert_no_violations",
    "assert_violation",
]
