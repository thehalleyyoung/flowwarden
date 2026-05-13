"""Step 152: Every public exception in ``flowwarden.errors`` exposes the three
machine-readable contract fields: ``error_code``, ``message_template``, and
``remediation``.

Tests:

* Every class in ``flowwarden.errors.__all__`` has all three attributes as
  non-empty strings.
* ``error_code`` values are unique across all concrete error classes.
* ``error_code`` values follow the ``FW-[A-Z][0-9]{2}`` or ``FW-[0-9]{3}``
  naming convention.
* ``message_template`` contains at least one ``{placeholder}`` or is a
  standalone message (non-empty string check suffices here).
* ``remediation`` is a non-empty string.
* Instantiating each exception still works and ``str(exc)`` is non-empty.
* ``docs/errors.md`` exists and references every ``error_code``.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import flowwarden.errors as fw_errors


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _concrete_error_classes():
    """Return all public exception classes from ``flowwarden.errors``."""
    for name in fw_errors.__all__:
        cls = getattr(fw_errors, name)
        if isinstance(cls, type) and issubclass(cls, Exception):
            yield name, cls


# ---------------------------------------------------------------------------
# Parametric tests over all public error classes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,cls", list(_concrete_error_classes()))
def test_error_code_present_and_non_empty(name: str, cls: type) -> None:
    assert hasattr(cls, "error_code"), f"{name} missing error_code"
    assert isinstance(cls.error_code, str), f"{name}.error_code must be a str"
    assert cls.error_code, f"{name}.error_code must not be empty"


@pytest.mark.parametrize("name,cls", list(_concrete_error_classes()))
def test_message_template_present_and_non_empty(name: str, cls: type) -> None:
    assert hasattr(cls, "message_template"), f"{name} missing message_template"
    assert isinstance(cls.message_template, str), f"{name}.message_template must be a str"
    assert cls.message_template, f"{name}.message_template must not be empty"


@pytest.mark.parametrize("name,cls", list(_concrete_error_classes()))
def test_remediation_present_and_non_empty(name: str, cls: type) -> None:
    assert hasattr(cls, "remediation"), f"{name} missing remediation"
    assert isinstance(cls.remediation, str), f"{name}.remediation must be a str"
    assert cls.remediation, f"{name}.remediation must not be empty"


_ERROR_CODE_PATTERN = re.compile(r"^FW-[A-Z0-9][0-9]{2}$")


@pytest.mark.parametrize("name,cls", list(_concrete_error_classes()))
def test_error_code_matches_naming_convention(name: str, cls: type) -> None:
    assert _ERROR_CODE_PATTERN.match(cls.error_code), (
        f"{name}.error_code={cls.error_code!r} does not match FW-Xnn pattern"
    )


def test_error_codes_are_unique_across_concrete_classes() -> None:
    codes: dict[str, str] = {}
    for name, cls in _concrete_error_classes():
        code = cls.error_code
        assert code not in codes, (
            f"Duplicate error_code {code!r}: used by both "
            f"{codes[code]} and {name}"
        )
        codes[code] = name


# ---------------------------------------------------------------------------
# Instantiation smoke tests
# ---------------------------------------------------------------------------

def test_instantiate_invalid_label_name() -> None:
    exc = fw_errors.InvalidLabelName("  ")
    assert exc.error_code == "FW-L01"
    assert str(exc)
    assert exc.name == "  "


def test_instantiate_policy_parse_error() -> None:
    exc = fw_errors.PolicyParseError(
        "unexpected token", source_id="test.fw", line=3, col=7
    )
    assert exc.error_code == "FW-P01"
    assert exc.source_id == "test.fw"
    assert exc.line == 3
    assert exc.col == 7
    assert str(exc)


def test_instantiate_policy_denied_error() -> None:
    exc = fw_errors.PolicyDeniedError(
        "flow denied", sink_kind="tool", sink_name="send_email"
    )
    assert exc.error_code == "FW-P02"
    assert exc.sink_kind == "tool"
    assert exc.sink_name == "send_email"
    assert str(exc)


def test_instantiate_marker_verification_error() -> None:
    exc = fw_errors.MarkerVerificationError("bad mac", reason="bad_mac")
    assert exc.error_code == "FW-M01"
    assert exc.reason == "bad_mac"
    assert str(exc)


def test_instantiate_attestation_verification_error() -> None:
    exc = fw_errors.AttestationVerificationError("sig fail", reason="sig_mismatch")
    assert exc.error_code == "FW-A01"
    assert exc.reason == "sig_mismatch"
    assert str(exc)


def test_instantiate_conformance_mismatch_error() -> None:
    exc = fw_errors.ConformanceMismatchError(
        "mismatch", vector_id="v1", expected={"a": 1}, actual={"a": 2}
    )
    assert exc.error_code == "FW-C01"
    assert exc.vector_id == "v1"
    assert str(exc)


def test_instantiate_incompatible_spec_version_error() -> None:
    exc = fw_errors.IncompatibleSpecVersionError(
        bundle="provenance_graph",
        found="2.0.0",
        supported="1.3.0",
        rule="major-equal",
    )
    assert exc.error_code == "FW-S01"
    assert exc.bundle == "provenance_graph"
    assert exc.found == "2.0.0"
    assert exc.supported == "1.3.0"
    assert exc.rule == "major-equal"
    assert "2.0.0" in str(exc)


# ---------------------------------------------------------------------------
# docs/errors.md completeness check
# ---------------------------------------------------------------------------

_DOCS_PATH = Path(__file__).parent.parent / "docs" / "errors.md"


def test_errors_md_exists() -> None:
    assert _DOCS_PATH.exists(), "docs/errors.md is missing"


def test_errors_md_references_all_error_codes() -> None:
    content = _DOCS_PATH.read_text(encoding="utf-8")
    for name, cls in _concrete_error_classes():
        code = cls.error_code
        assert code in content, (
            f"docs/errors.md does not mention error code {code!r} "
            f"(from {name})"
        )


def test_errors_md_contains_hierarchy_diagram() -> None:
    content = _DOCS_PATH.read_text(encoding="utf-8")
    assert "FlowwardenError" in content
    assert "PolicyParseError" in content
    assert "InvalidLabelName" in content
