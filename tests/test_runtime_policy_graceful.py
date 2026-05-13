"""Step §66 — graceful degradation on malformed policy at runtime.

When ``flowwarden.guard()`` (and ``install()``) is invoked with a
malformed policy file or policy text, it must:

1. **Fail closed** — never return an AgentRun, never silently fall back
   to a permissive ("allow-all") policy.
2. Surface a **single** canonical exception
   (:class:`flowwarden.errors.PolicyParseError` /
   :class:`flowwarden.errors.PolicyError`).
3. The error message must be **actionable**: it names the source
   (path or ``<inline>``), pinpoints the line/column with a caret, and
   suggests the fix command (``flowwarden policy lint``).
"""
from __future__ import annotations

import pathlib
import re
import tempfile

import pytest

import flowwarden
from flowwarden.errors import PolicyError, PolicyParseError
from flowwarden.runtime import guard, install


MALFORMED = "forbid label(x) flow_to"  # truncated — missing sink predicate
VALID = "forbid label(secret) flow_to sink(network)\n"


def test_malformed_inline_raises_canonical_parse_error():
    with pytest.raises(PolicyParseError) as ei:
        guard(MALFORMED)
    msg = str(ei.value)
    assert "<inline>" in msg
    assert "1:24" in msg or re.search(r"line 1:|<inline>:1:", msg)
    # Carets in the rendered source line.
    assert "^" in msg
    # Actionable hint to the lint command.
    assert "flowwarden policy lint" in msg
    # Fail-closed contract surfaced in the message.
    assert "fail-closed" in msg.lower() or "refusing" in msg.lower()


def test_malformed_inline_does_not_create_an_agent_run():
    # Ensure no AgentRun was leaked into current_run().
    with pytest.raises(PolicyParseError):
        guard(MALFORMED)
    assert flowwarden.runtime.current_run() is None


def test_install_is_consistent_with_guard():
    with pytest.raises(PolicyParseError):
        install(MALFORMED)


def test_missing_policy_file_actionable_error(tmp_path: pathlib.Path):
    missing = tmp_path / "no_such.fw"
    with pytest.raises(PolicyError) as ei:
        guard(missing)
    msg = str(ei.value)
    assert str(missing) in msg
    assert "not found" in msg
    assert "fail-closed" in msg.lower() or "refusing" in msg.lower()
    # Not a generic FileNotFoundError leak — must be the canonical class.
    assert isinstance(ei.value, PolicyError)


def test_missing_policy_string_path_treated_as_path(tmp_path: pathlib.Path):
    # Strings ending in .fw must be treated as file paths so the user
    # gets "file not found" rather than a confusing parser error.
    missing = tmp_path / "ghost.fw"
    with pytest.raises(PolicyError) as ei:
        guard(str(missing))
    assert "not found" in str(ei.value)


def test_malformed_file_actionable_error(tmp_path: pathlib.Path):
    p = tmp_path / "bad.fw"
    p.write_text(MALFORMED, encoding="utf-8")
    with pytest.raises(PolicyParseError) as ei:
        guard(p)
    msg = str(ei.value)
    assert str(p) in msg
    assert ":1:" in msg
    assert "^" in msg
    assert "flowwarden policy lint" in msg


def test_valid_inline_still_works():
    run = guard(VALID)
    assert run.policy_source_id == "<inline>"
    with run:
        assert flowwarden.runtime.current_run() is run


def test_valid_file_records_source_id(tmp_path: pathlib.Path):
    p = tmp_path / "good.fw"
    p.write_text(VALID, encoding="utf-8")
    run = guard(p)
    assert run.policy_source_id == str(p)


def test_pathlike_accepted(tmp_path: pathlib.Path):
    p = tmp_path / "good.fw"
    p.write_text(VALID, encoding="utf-8")

    class _PL:
        def __fspath__(self) -> str:
            return str(p)

    run = guard(_PL())
    assert run.policy_source_id == str(p)


def test_unsupported_type_fails_closed():
    with pytest.raises(PolicyError):
        guard(12345)  # type: ignore[arg-type]


def test_policy_object_passthrough():
    pol = flowwarden.parse_policy(VALID)
    run = guard(pol)
    assert run.policy is pol


def test_parse_error_carries_structured_fields():
    with pytest.raises(PolicyParseError) as ei:
        guard(MALFORMED)
    err = ei.value
    # These attributes are part of the actionable contract: tooling
    # (e.g. CLI, IDE plugins) should be able to consume them without
    # re-parsing the rendered string.
    assert getattr(err, "source_id", None) == "<inline>"
    assert getattr(err, "line", None) == 1
    assert getattr(err, "col", 0) > 0
    assert "forbid" in getattr(err, "source_line", "")
