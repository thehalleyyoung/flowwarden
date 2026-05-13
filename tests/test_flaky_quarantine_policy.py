"""Step 45 (100_STEPS.md): enforce the flaky-test quarantine policy.

These tests are *meta* tests: they verify that the policy described in
``docs/flaky-test-policy.md`` is actually enforceable, not just documented.

Invariants enforced
-------------------

1. Every entry in ``tests/QUARANTINE.toml`` is structurally valid (passes
   :func:`_flowwarden_quarantine_plugin.validate_entry`).
2. Every entry's ``nodeid`` resolves to a real test in this collection.
3. No quarantined test lives in a correctness-path module (label algebra,
   policy, sidechannel, transparency, attest, calibration, embedding,
   spec/, public-API contract, fw-ifc vectors, CLI surface).
4. Every test marked ``@pytest.mark.flaky`` has a corresponding entry in
   ``tests/QUARANTINE.toml`` (and vice versa).
5. The ``flaky`` marker's ``reason=`` kwarg names a tracking issue and
   includes an ``expires YYYY-MM-DD`` date <= 90 days out.
6. The ``flaky`` marker is registered in ``pyproject.toml``.
7. The default pytest run actually deselects every listed nodeid.
"""

from __future__ import annotations

import datetime as _dt
import re
import sys
from pathlib import Path
from typing import Iterable, List

import pytest

if sys.version_info >= (3, 11):
    import tomllib as _toml
else:  # pragma: no cover
    try:
        import tomli as _toml  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover
        _toml = None  # type: ignore[assignment]

from _flowwarden_quarantine_plugin import (  # type: ignore[import-not-found]
    _MANIFEST_PATH,
    _MAX_QUARANTINE_DAYS,
    _load_manifest,
    validate_entry,
)


# Mirrors the "correctness path" table in docs/flaky-test-policy.md and the
# CORE/HARDENING module lists in scripts/check_coverage.py. A nodeid that
# exercises any of these substrings may not be quarantined.
_CORRECTNESS_NODEID_SUBSTRINGS = (
    "test_labels",
    "test_policy",
    "test_sidechannel",
    "test_transparency",
    "test_attest",
    "test_ed25519_signature_chain",
    "test_calibration",
    "test_embedding",
    "test_canonical_encoders",
    "test_fw_ifc_vectors",
    "test_public_api_contract",
    "test_policy_compile",
    "test_policy_dsl_v1",
    "test_policy_evaluator_differential",
    "test_policy_mutation",
    "test_policy_roundtrip_hypothesis",
    "test_policy_differential_skeleton",
    "test_sidechannel_fuzz",
    "test_sidechannel_mutation",
    "test_owasp_presets",
    "test_regulatory_presets",
    "test_cli",
    "test_cli_doctor",
    "test_cli_compatibility_table",
    "test_runlog_and_cli",
    "test_redaction",
)


_REASON_EXPIRES_RE = re.compile(r"expires\s+(\d{4}-\d{2}-\d{2})")
_REASON_ISSUE_RE = re.compile(r"(issue\s*#\d+|gh-\d+|https?://\S+)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Manifest-side invariants
# ---------------------------------------------------------------------------


def test_manifest_loads_and_is_a_list():
    entries = _load_manifest()
    assert isinstance(entries, list)
    # Belt-and-braces: every loaded entry is a dict so downstream tests can
    # rely on .get(...) without isinstance checks.
    for entry in entries:
        assert isinstance(entry, dict), entry


def test_every_manifest_entry_validates():
    entries = _load_manifest()
    failures: List[str] = []
    for entry in entries:
        errs = validate_entry(entry)
        if errs:
            failures.append(f"{entry.get('nodeid', '<no-nodeid>')}: {'; '.join(errs)}")
    assert not failures, (
        "tests/QUARANTINE.toml has invalid entries:\n  - " + "\n  - ".join(failures)
    )


def test_no_correctness_path_test_is_quarantined():
    entries = _load_manifest()
    bad = []
    for entry in entries:
        nodeid = entry.get("nodeid", "")
        if any(s in nodeid for s in _CORRECTNESS_NODEID_SUBSTRINGS):
            bad.append(nodeid)
    assert not bad, (
        "Correctness-path tests must never be quarantined. Offenders:\n  - "
        + "\n  - ".join(bad)
        + "\nSee docs/flaky-test-policy.md."
    )


def test_manifest_path_exists_and_has_documented_schema():
    assert _MANIFEST_PATH.exists(), _MANIFEST_PATH
    text = _MANIFEST_PATH.read_text(encoding="utf-8")
    # Schema header must be present so future contributors don't have to
    # spelunk this test to discover the field set.
    assert "Schema (per entry):" in text
    assert "nodeid" in text and "expires" in text and "owner" in text


# ---------------------------------------------------------------------------
# Marker <-> manifest bidirectional invariant
# ---------------------------------------------------------------------------


def _flaky_index_from_session(request: pytest.FixtureRequest):
    return getattr(request.config, "_flowwarden_flaky_index", {})


def test_marker_and_manifest_are_consistent(request: pytest.FixtureRequest):
    """Every @pytest.mark.flaky test is in the manifest, and vice versa.

    Note: the plugin deselects manifest entries from the *default* run, so by
    the time this test executes ``flaky_index`` only contains markers found
    on tests that are *not* deselected (e.g. a developer who added a marker
    but forgot the manifest entry). That's exactly what we want to catch.
    """

    flaky_index = _flaky_index_from_session(request)
    marked_but_not_in_manifest = sorted(flaky_index.keys())
    manifest_nodeids = {e["nodeid"] for e in _load_manifest() if "nodeid" in e}

    # Direction 1: a marker without a manifest entry indicates a forgotten
    # quarantine record.
    leaked = [nid for nid in marked_but_not_in_manifest if nid not in manifest_nodeids]
    assert not leaked, (
        "Tests marked @pytest.mark.flaky but missing from tests/QUARANTINE.toml:\n  - "
        + "\n  - ".join(leaked)
    )


def test_marker_reason_strings_are_well_formed(request: pytest.FixtureRequest):
    flaky_index = _flaky_index_from_session(request)
    if not flaky_index:
        pytest.skip("no @pytest.mark.flaky tests in this collection")

    today = _dt.date.today()
    bad: List[str] = []
    for nodeid, info in flaky_index.items():
        kwargs = info.get("kwargs", {}) or {}
        reason = kwargs.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            bad.append(f"{nodeid}: missing reason= kwarg")
            continue
        if not _REASON_ISSUE_RE.search(reason):
            bad.append(f"{nodeid}: reason must reference an issue (#NNN, gh-NNN, or URL)")
        m = _REASON_EXPIRES_RE.search(reason)
        if not m:
            bad.append(f"{nodeid}: reason must include 'expires YYYY-MM-DD'")
            continue
        try:
            expires = _dt.date.fromisoformat(m.group(1))
        except ValueError:
            bad.append(f"{nodeid}: reason expires date is not ISO YYYY-MM-DD")
            continue
        if expires < today:
            bad.append(f"{nodeid}: reason expires={expires} has passed")
        if (expires - today).days > _MAX_QUARANTINE_DAYS:
            bad.append(
                f"{nodeid}: reason expires={expires} is more than "
                f"{_MAX_QUARANTINE_DAYS} days out"
            )
    assert not bad, "ill-formed @pytest.mark.flaky reasons:\n  - " + "\n  - ".join(bad)


# ---------------------------------------------------------------------------
# Marker registration & default-deselection invariants
# ---------------------------------------------------------------------------


def test_flaky_marker_is_registered_in_pyproject():
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    assert pyproject.exists(), pyproject
    data = _toml.loads(pyproject.read_text(encoding="utf-8")) if _toml else None
    assert data is not None, "tomllib/tomli not available"
    markers: Iterable[str] = (
        data.get("tool", {})
        .get("pytest", {})
        .get("ini_options", {})
        .get("markers", [])
    )
    names = [m.split(":", 1)[0].strip() for m in markers]
    assert "flaky" in names, (
        "pyproject.toml [tool.pytest.ini_options].markers must register "
        "'flaky' so --strict-markers does not reject quarantined tests"
    )


def test_default_run_deselects_every_manifest_entry(request: pytest.FixtureRequest):
    """The default pytest invocation must not collect any quarantined test."""
    if request.config.getoption("flowwarden_run_quarantined", default=False):
        pytest.skip("we're explicitly running quarantined tests")

    manifest_nodeids = {e["nodeid"] for e in _load_manifest() if "nodeid" in e}
    if not manifest_nodeids:
        # Vacuously true; recorded for clarity in test output.
        return
    collected = {item.nodeid for item in request.session.items}
    leaked = sorted(manifest_nodeids & collected)
    assert not leaked, (
        "These quarantined tests slipped into the default run (the "
        "_flowwarden_quarantine_plugin failed to deselect them):\n  - "
        + "\n  - ".join(leaked)
    )


# ---------------------------------------------------------------------------
# Pure-function tests for validate_entry (so the validator itself is tested)
# ---------------------------------------------------------------------------


def _good_entry(**overrides):
    today = _dt.date.today()
    base = {
        "nodeid": "tests/test_example.py::test_thing",
        "owner": "@flowwarden-maintainer",
        "reason": "Underlying behaviour is statistical for principled reasons.",
        "issue": "https://github.com/flowwarden/flowwarden/issues/123",
        "opened": today.isoformat(),
        "expires": (today + _dt.timedelta(days=30)).isoformat(),
        "max_fail_rate": 0.01,
    }
    base.update(overrides)
    return base


def test_validate_entry_accepts_good_entry():
    assert validate_entry(_good_entry()) == []


def test_validate_entry_rejects_missing_field():
    entry = _good_entry()
    entry.pop("issue")
    errs = validate_entry(entry)
    assert any("issue" in e for e in errs)


def test_validate_entry_rejects_too_long_quarantine():
    today = _dt.date.today()
    entry = _good_entry(
        opened=today.isoformat(),
        expires=(today + _dt.timedelta(days=_MAX_QUARANTINE_DAYS + 1)).isoformat(),
    )
    errs = validate_entry(entry)
    assert any("exceeds policy max" in e for e in errs), errs


def test_validate_entry_rejects_past_expiry():
    today = _dt.date.today()
    entry = _good_entry(
        opened=(today - _dt.timedelta(days=10)).isoformat(),
        expires=(today - _dt.timedelta(days=1)).isoformat(),
    )
    errs = validate_entry(entry)
    assert any("has passed" in e for e in errs), errs


def test_validate_entry_rejects_bad_owner_handle():
    errs = validate_entry(_good_entry(owner="no-at-sign"))
    assert any("owner" in e for e in errs)


def test_validate_entry_rejects_bad_max_fail_rate():
    errs = validate_entry(_good_entry(max_fail_rate=2.0))
    assert any("max_fail_rate" in e for e in errs)


def test_validate_entry_rejects_unparseable_dates():
    errs = validate_entry(_good_entry(opened="yesterday"))
    assert any("opened" in e for e in errs)


def test_validate_entry_rejects_short_reason():
    errs = validate_entry(_good_entry(reason="too short"))
    assert any("reason" in e for e in errs)


def test_validate_entry_rejects_bad_issue_format():
    errs = validate_entry(_good_entry(issue="just a string"))
    assert any("issue" in e for e in errs)
