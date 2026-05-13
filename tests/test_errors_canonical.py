"""Step 13: ``flowwarden.errors`` is the single source of exception types.

Regression tests:
* every documented public exception is reachable as ``flowwarden.<Name>``
  *and* identical to ``flowwarden.errors.<Name>``;
* legacy ``PolicySyntaxError`` is a subclass of the canonical
  :class:`flowwarden.errors.PolicyParseError`;
* :class:`flowwarden.FlowViolation` participates in the canonical
  hierarchy (i.e. is a :class:`flowwarden.errors.FlowwardenError`)
  while preserving its historical ``RuntimeError`` ancestry.
"""
from __future__ import annotations

import flowwarden
from flowwarden import errors as fw_errors


PUBLIC_ERRORS = [
    "FlowwardenError",
    "PolicyError",
    "PolicyParseError",
    "PolicyDeniedError",
    "MarkerVerificationError",
    "AttestationVerificationError",
    "ConformanceMismatchError",
]


def test_errors_module_is_canonical_source() -> None:
    for name in PUBLIC_ERRORS:
        assert hasattr(fw_errors, name), f"{name} missing from flowwarden.errors"
        assert hasattr(flowwarden, name), f"{name} not re-exported from flowwarden"
        assert getattr(flowwarden, name) is getattr(fw_errors, name), (
            f"flowwarden.{name} must be the same object as flowwarden.errors.{name}"
        )
        assert name in flowwarden.__all__, (
            f"{name} missing from flowwarden.__all__"
        )


def test_root_class_inherits_from_exception() -> None:
    assert issubclass(fw_errors.FlowwardenError, Exception)
    assert issubclass(fw_errors.PolicyError, fw_errors.FlowwardenError)
    assert issubclass(fw_errors.PolicyParseError, fw_errors.PolicyError)
    assert issubclass(fw_errors.PolicyParseError, SyntaxError)


def test_policy_syntax_error_is_canonical_subclass() -> None:
    from flowwarden.policy import PolicySyntaxError
    assert issubclass(PolicySyntaxError, fw_errors.PolicyParseError)
    # Backwards compatibility: still a SyntaxError.
    assert issubclass(PolicySyntaxError, SyntaxError)


def test_flow_violation_participates_in_hierarchy() -> None:
    from flowwarden.runtime import FlowViolation
    assert issubclass(FlowViolation, fw_errors.FlowwardenError)
    # Existing callers may catch RuntimeError — preserve that.
    assert issubclass(FlowViolation, RuntimeError)


def test_policy_parse_error_raised_by_parser() -> None:
    """Practical end-to-end: a malformed policy raises a canonical class."""
    import pytest
    from flowwarden import parse_policy
    with pytest.raises(fw_errors.PolicyParseError):
        parse_policy("forbid label(x) flow_to")  # truncated
