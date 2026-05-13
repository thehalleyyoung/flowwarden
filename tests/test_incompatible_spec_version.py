"""Tests for IncompatibleSpecVersionError (100_STEPS step 17).

Covers:
* The error is importable from flowwarden.errors, flowwarden.spec,
  and the top-level flowwarden package.
* It is a FlowwardenError subclass.
* The four required attributes (bundle, found, supported, rule) are
  always set on the raised exception.
* The default message contains both "upgrade" and "downgrade" guidance
  and the "≥" / "≤" Unicode arrows appropriate for the version skew
  direction.
* A custom message overrides the default without breaking the attrs.
* check_bundle_version() raises IncompatibleSpecVersionError for
  incompatible major versions and passes silently for compatible ones.
* check_bundle_version() raises KeyError for unknown bundle kinds.
"""
from __future__ import annotations

import pytest


# ---------------------------------------------------------------------------
# Import paths
# ---------------------------------------------------------------------------


def test_importable_from_errors() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError  # noqa: F401


def test_importable_from_spec() -> None:
    from flowwarden.spec import IncompatibleSpecVersionError  # noqa: F401


def test_importable_from_top_level() -> None:
    import flowwarden
    assert hasattr(flowwarden, "IncompatibleSpecVersionError")


def test_in_flowwarden_all() -> None:
    import flowwarden
    assert "IncompatibleSpecVersionError" in flowwarden.__all__


def test_in_errors_all() -> None:
    from flowwarden import errors
    assert "IncompatibleSpecVersionError" in errors.__all__


def test_in_spec_all() -> None:
    import flowwarden.spec as fw_spec
    assert "IncompatibleSpecVersionError" in fw_spec.__all__


# ---------------------------------------------------------------------------
# Hierarchy
# ---------------------------------------------------------------------------


def test_is_flowwarden_error_subclass() -> None:
    from flowwarden.errors import FlowwardenError, IncompatibleSpecVersionError
    assert issubclass(IncompatibleSpecVersionError, FlowwardenError)


def test_is_exception_subclass() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError
    assert issubclass(IncompatibleSpecVersionError, Exception)


# ---------------------------------------------------------------------------
# Attributes
# ---------------------------------------------------------------------------


def test_attributes_set_correctly() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError

    exc = IncompatibleSpecVersionError(
        bundle="provenance_graph",
        found="2.0.0",
        supported="1.0.0",
        rule="major-equal",
    )
    assert exc.bundle == "provenance_graph"
    assert exc.found == "2.0.0"
    assert exc.supported == "1.0.0"
    assert exc.rule == "major-equal"


# ---------------------------------------------------------------------------
# Default message — found_major > supported_major ("upgrade" direction)
# ---------------------------------------------------------------------------


def test_default_message_found_newer_contains_upgrade_hint() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError

    exc = IncompatibleSpecVersionError(
        bundle="attestation",
        found="2.3.0",
        supported="1.0.0",
        rule="major-equal",
    )
    msg = str(exc)
    assert "upgrade" in msg.lower(), f"Expected 'upgrade' in: {msg!r}"
    assert "downgrade" in msg.lower(), f"Expected 'downgrade' in: {msg!r}"
    # "≥ 2.3.0" — hint to upgrade to at least the found version
    assert "2.3.0" in msg, f"Expected found version in: {msg!r}"
    assert "≥" in msg, f"Expected '≥' in: {msg!r}"


def test_default_message_found_newer_contains_max_supported() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError

    exc = IncompatibleSpecVersionError(
        bundle="runlog",
        found="3.1.0",
        supported="1.5.2",
        rule="major-equal",
    )
    msg = str(exc)
    # Should mention downgrading producer to ≤ 1.x (the supported major)
    assert "≤" in msg, f"Expected '≤' in: {msg!r}"
    assert "1" in msg, f"Expected supported major in: {msg!r}"


# ---------------------------------------------------------------------------
# Default message — found_major < supported_major ("downgrade" direction)
# ---------------------------------------------------------------------------


def test_default_message_found_older_contains_upgrade_producer_hint() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError

    exc = IncompatibleSpecVersionError(
        bundle="static_report",
        found="1.0.0",
        supported="2.0.0",
        rule="major-equal",
    )
    msg = str(exc)
    assert "upgrade" in msg.lower() or "downgrade" in msg.lower(), (
        f"Expected remediation hint in: {msg!r}"
    )
    assert "≥" in msg or "≤" in msg, (
        f"Expected comparison operator in: {msg!r}"
    )


# ---------------------------------------------------------------------------
# Custom message overrides default
# ---------------------------------------------------------------------------


def test_custom_message_is_used() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError

    exc = IncompatibleSpecVersionError(
        "my custom message",
        bundle="replay_trace",
        found="5.0.0",
        supported="1.0.0",
        rule="major-equal",
    )
    assert str(exc) == "my custom message"
    # Attributes still set
    assert exc.bundle == "replay_trace"
    assert exc.found == "5.0.0"
    assert exc.supported == "1.0.0"
    assert exc.rule == "major-equal"


# ---------------------------------------------------------------------------
# Raise + catch
# ---------------------------------------------------------------------------


def test_can_be_caught_as_flowwarden_error() -> None:
    from flowwarden.errors import FlowwardenError, IncompatibleSpecVersionError

    with pytest.raises(FlowwardenError):
        raise IncompatibleSpecVersionError(
            bundle="provenance_graph",
            found="99.0.0",
            supported="1.0.0",
            rule="major-equal",
        )


def test_can_be_caught_as_itself() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError

    with pytest.raises(IncompatibleSpecVersionError) as exc_info:
        raise IncompatibleSpecVersionError(
            bundle="provenance_graph",
            found="99.0.0",
            supported="1.0.0",
            rule="major-equal",
        )
    assert exc_info.value.bundle == "provenance_graph"


# ---------------------------------------------------------------------------
# check_bundle_version helper
# ---------------------------------------------------------------------------


def test_check_bundle_version_passes_for_same_major() -> None:
    from flowwarden.spec import check_bundle_version

    # Should not raise — same major, different patch is fine.
    check_bundle_version("provenance_graph", "1.9.3")
    check_bundle_version("attestation", "1.0.0")


def test_check_bundle_version_passes_for_exact_match() -> None:
    from flowwarden.spec import BUNDLE_WIRE_VERSIONS, check_bundle_version

    for kind, ver in BUNDLE_WIRE_VERSIONS.items():
        check_bundle_version(kind, ver)  # must not raise


def test_check_bundle_version_raises_for_higher_major() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError
    from flowwarden.spec import check_bundle_version

    with pytest.raises(IncompatibleSpecVersionError) as exc_info:
        check_bundle_version("provenance_graph", "2.0.0")

    exc = exc_info.value
    assert exc.bundle == "provenance_graph"
    assert exc.found == "2.0.0"
    assert exc.rule == "major-equal"
    # Remediation hint should mention upgrading flowwarden
    assert "upgrade" in str(exc).lower()


def test_check_bundle_version_raises_for_lower_major() -> None:
    from flowwarden.errors import IncompatibleSpecVersionError
    from flowwarden.spec import check_bundle_version

    # BUNDLE_WIRE_VERSIONS currently ships "1.0.0"; simulate a bundle from
    # a pre-1.0 producer.  If supported ever changes, the test still works
    # because it only checks that major 0 != major of supported.
    from flowwarden.spec import BUNDLE_WIRE_VERSIONS

    supported = BUNDLE_WIRE_VERSIONS["attestation"]
    supported_major = int(supported.split(".")[0])

    if supported_major == 0:
        pytest.skip("supported is already major 0; can't go lower")

    with pytest.raises(IncompatibleSpecVersionError):
        check_bundle_version("attestation", "0.9.0")


def test_check_bundle_version_raises_key_error_for_unknown_kind() -> None:
    from flowwarden.spec import check_bundle_version

    with pytest.raises(KeyError):
        check_bundle_version("no_such_bundle", "1.0.0")


def test_check_bundle_version_error_attributes_populated() -> None:
    """The error carries all four attrs so callers can log structured data."""
    from flowwarden.errors import IncompatibleSpecVersionError
    from flowwarden.spec import BUNDLE_WIRE_VERSIONS, BUNDLE_COMPAT_RULES, check_bundle_version

    kind = "static_report"
    with pytest.raises(IncompatibleSpecVersionError) as exc_info:
        check_bundle_version(kind, "9.0.0")

    exc = exc_info.value
    assert exc.bundle == kind
    assert exc.found == "9.0.0"
    assert exc.supported == BUNDLE_WIRE_VERSIONS[kind]
    assert exc.rule == BUNDLE_COMPAT_RULES[kind]
