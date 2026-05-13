"""Snapshot test for the v0.1 public API surface.

Backstops 100_STEPS.md item 13. The snapshot lives at
``tests/fixtures/public_api/snapshot.json`` and pins:

* the exact set of names in ``flowwarden.STABLE_API``,
* the kind of each stable symbol (class / callable / constant), and
* the recorded signature of every stable callable / class.

If you intentionally extend or change the stable surface, regenerate
the snapshot with::

    python3 scripts/regen_public_api_snapshot.py

and review the diff in your PR. Any drift that is *not* an explicit,
reviewed change to the snapshot is a SemVer break per ``STABILITY.md``
and must fail CI.

This complements ``test_stable_api_contract.py`` (which pins behaviour
for a curated subset of stable names) by snapshotting the *whole*
stable surface at once.
"""
from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

import flowwarden


SNAPSHOT_PATH = Path(__file__).parent / "fixtures" / "public_api" / "snapshot.json"


def _kind_and_signature(name: str):
    obj = getattr(flowwarden, name)
    if inspect.isclass(obj):
        kind = "class"
    elif callable(obj):
        kind = "callable"
    else:
        kind = type(obj).__name__
    sig = None
    if kind in ("class", "callable"):
        try:
            sig = str(inspect.signature(obj))
        except (TypeError, ValueError):
            sig = None
    return kind, sig


@pytest.fixture(scope="module")
def snapshot() -> dict:
    assert SNAPSHOT_PATH.exists(), (
        f"Stable-API snapshot is missing at {SNAPSHOT_PATH}. "
        "Regenerate with scripts/regen_public_api_snapshot.py."
    )
    return json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))


def test_snapshot_spec_version(snapshot):
    assert snapshot.get("spec_version") == "0.1"


def test_stable_api_matches_snapshot(snapshot):
    """The snapshot records every name in ``STABLE_API`` exactly."""
    snap_names = set(snapshot["stable"].keys())
    live_names = set(flowwarden.STABLE_API)
    added = sorted(live_names - snap_names)
    removed = sorted(snap_names - live_names)
    assert not added and not removed, (
        "Stable public API drifted from snapshot. "
        f"added={added!r}; removed={removed!r}. "
        "If intentional, regenerate tests/fixtures/public_api/snapshot.json "
        "and bump the spec version per STABILITY.md."
    )


def test_stable_kinds_and_signatures_unchanged(snapshot):
    """Each stable name keeps its kind and recorded signature."""
    drift: list[str] = []
    for name, expected in sorted(snapshot["stable"].items()):
        if not hasattr(flowwarden, name):
            drift.append(f"{name}: missing from flowwarden")
            continue
        kind, sig = _kind_and_signature(name)
        if kind != expected["kind"]:
            drift.append(
                f"{name}: kind changed {expected['kind']!r} -> {kind!r}"
            )
        if expected.get("signature") is not None and sig != expected["signature"]:
            drift.append(
                f"{name}: signature changed "
                f"{expected['signature']!r} -> {sig!r}"
            )
    assert not drift, "Stable API drift:\n  " + "\n  ".join(drift)


def test_experimental_snapshot_is_subset_of_live(snapshot):
    """Experimental names recorded in the snapshot must still be exported.

    New experimental names are allowed to appear without a snapshot bump
    (the stable contract is what we pin); but removing or renaming a
    previously documented experimental name is a soft break that should
    be considered carefully.
    """
    snap_exp = set(snapshot.get("experimental", []))
    live_exp = set(flowwarden.EXPERIMENTAL_API)
    removed = sorted(snap_exp - live_exp)
    assert not removed, (
        f"Previously documented experimental names disappeared: {removed}. "
        "Rename / removal of experimental APIs requires a CHANGELOG entry "
        "and snapshot regeneration."
    )


def test_all_stable_names_are_actually_exported():
    """Every name in STABLE_API must be reachable as ``flowwarden.<name>``."""
    missing = [n for n in flowwarden.STABLE_API if not hasattr(flowwarden, n)]
    assert not missing, f"STABLE_API references unbound names: {missing}"


def test_stable_and_experimental_partition_all():
    """Mirror of the partition check, scoped to this snapshot test file."""
    all_names = set(flowwarden.__all__)
    assert flowwarden.STABLE_API.isdisjoint(flowwarden.EXPERIMENTAL_API)
    leftover = all_names - flowwarden.STABLE_API - flowwarden.EXPERIMENTAL_API
    assert not leftover, f"unclassified public names: {sorted(leftover)}"


def test_no_private_names_in_all():
    """``__all__`` must not leak underscore-prefixed helpers."""
    leaked = [n for n in flowwarden.__all__ if n.startswith("_")]
    assert not leaked, f"private helpers leaked into __all__: {leaked}"


def test_spec_api_matches_snapshot(snapshot):
    """``SPEC_API`` (FW-IFC wire-format surface) is pinned by snapshot."""
    snap_spec = set(snapshot.get("spec", []))
    live_spec = set(flowwarden.SPEC_API)
    added = sorted(live_spec - snap_spec)
    removed = sorted(snap_spec - live_spec)
    assert not added and not removed, (
        "SPEC_API drifted from snapshot. "
        f"added={added!r}; removed={removed!r}. "
        "Adding or removing a wire-format-bearing name is a spec-version "
        "event: bump specs/fw-ifc/ and regenerate the snapshot."
    )


def test_spec_api_is_subset_of_exports():
    """Every name in ``SPEC_API`` must be reachable as ``flowwarden.<name>``."""
    missing = [n for n in flowwarden.SPEC_API if not hasattr(flowwarden, n)]
    assert not missing, f"SPEC_API references unbound names: {missing}"
    leftover = sorted(flowwarden.SPEC_API - set(flowwarden.__all__))
    assert not leftover, (
        f"SPEC_API names must also appear in __all__: {leftover}"
    )


def test_spec_api_is_frozenset():
    """All three API tier markers are immutable frozensets."""
    assert isinstance(flowwarden.STABLE_API, frozenset)
    assert isinstance(flowwarden.EXPERIMENTAL_API, frozenset)
    assert isinstance(flowwarden.SPEC_API, frozenset)


def test_spec_api_contains_core_wire_format_anchors():
    """Sanity check: the four FW-IFC spec object anchors are present."""
    required = {
        # LabelLatticeSpec
        "Label", "LabelSet", "Lattice",
        # PolicyIRSpec
        "Policy", "Rule", "Decision", "parse_policy",
        # MarkerCodecSpec
        "Sidechannel", "MarkerSpan", "embed_markers", "parse_markers",
        # AttestationBundleSpec
        "ProvenanceAttestation",
        "sign_attestation", "verify_attestation",
        "attestation_digest",
    }
    missing = sorted(required - flowwarden.SPEC_API)
    assert not missing, (
        f"SPEC_API is missing FW-IFC wire-format anchors: {missing}"
    )


def test_all_is_sorted_or_deduplicated():
    """``__all__`` should not contain duplicates."""
    seen: dict[str, int] = {}
    dups: list[str] = []
    for n in flowwarden.__all__:
        seen[n] = seen.get(n, 0) + 1
        if seen[n] == 2:
            dups.append(n)
    assert not dups, f"duplicate entries in __all__: {dups}"


# ── Step-109: audit-pack exports ─────────────────────────────────────────────

_AUDIT_PACK_NAMES = [
    "AuditPackResult",
    "MissingAttestationError",
    "create_audit_pack",
    "open_audit_pack",
    "verify_audit_pack",
]


@pytest.mark.parametrize("name", _AUDIT_PACK_NAMES)
def test_audit_pack_symbol_in_all(name):
    """Each audit-pack name must appear in ``flowwarden.__all__``."""
    assert name in flowwarden.__all__, (
        f"{name!r} is missing from flowwarden.__all__"
    )


@pytest.mark.parametrize("name", _AUDIT_PACK_NAMES)
def test_audit_pack_symbol_accessible(name):
    """Each audit-pack name must be directly accessible as ``flowwarden.<name>``."""
    assert hasattr(flowwarden, name), (
        f"flowwarden.{name} is not accessible"
    )


def test_audit_pack_result_is_class():
    """``flowwarden.AuditPackResult`` is a dataclass with the documented fields."""
    import dataclasses
    cls = flowwarden.AuditPackResult
    assert inspect.isclass(cls), "AuditPackResult must be a class"
    field_names = {f.name for f in dataclasses.fields(cls)}
    required = {"pack_path", "pack_id", "run_count", "signed"}
    missing = required - field_names
    assert not missing, f"AuditPackResult is missing fields: {missing}"


def test_missing_attestation_error_is_value_error_subclass():
    """``flowwarden.MissingAttestationError`` must subclass ``ValueError``."""
    assert issubclass(flowwarden.MissingAttestationError, ValueError)


def test_missing_attestation_error_round_trip():
    """``MissingAttestationError`` can be raised and caught via its public name."""
    msg = "run-abc has no attestation"
    try:
        raise flowwarden.MissingAttestationError(msg)
    except flowwarden.MissingAttestationError as exc:
        assert str(exc) == msg
    except Exception as exc:  # pragma: no cover
        raise AssertionError(f"Wrong exception type: {type(exc)}") from exc


def test_create_audit_pack_is_callable():
    """``flowwarden.create_audit_pack`` must be callable with the documented signature."""
    import inspect
    sig = inspect.signature(flowwarden.create_audit_pack)
    params = set(sig.parameters)
    assert "log_dir" in params, "create_audit_pack must accept 'log_dir'"
    assert "output" in params, "create_audit_pack must accept 'output'"


def test_create_audit_pack_round_trip(tmp_path):
    """``create_audit_pack`` / ``open_audit_pack`` / ``verify_audit_pack`` end-to-end.

    Uses only tmp_path — no network calls.
    """
    log_dir = tmp_path / "logs"
    log_dir.mkdir()

    # Write a minimal runlog
    runlog_file = log_dir / "run-00000000-0000-0000-0000-000000000001.runlog.jsonl"
    runlog_file.write_text('{"event": "run_start", "run_id": "00000000-0000-0000-0000-000000000001"}\n',
                           encoding="utf-8")

    # Write a matching attestation
    att_file = log_dir / "run-00000000-0000-0000-0000-000000000001.attestation.json"
    att_file.write_text('{"run_id": "00000000-0000-0000-0000-000000000001", "labels": []}',
                        encoding="utf-8")

    pack_path = tmp_path / "audit.tar.gz"
    result = flowwarden.create_audit_pack(log_dir, pack_path)

    # Return type
    assert isinstance(result, flowwarden.AuditPackResult)
    assert result.pack_path == pack_path
    assert result.run_count >= 1
    assert result.signed is False  # no key supplied

    # open_audit_pack returns the manifest dict
    manifest = flowwarden.open_audit_pack(pack_path)
    assert "manifest" in manifest
    assert manifest["manifest"]["schema"] == "flowwarden.audit_pack.v1"

    # verify_audit_pack returns False for unsigned packs (no signature chain)
    # and True only when a valid Ed25519 chain is present.
    assert flowwarden.verify_audit_pack(pack_path) is False  # unsigned → no chain


def test_create_audit_pack_missing_attestation_raises(tmp_path):
    """``create_audit_pack`` raises ``MissingAttestationError`` for unattested runs."""
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    runlog_file = log_dir / "run-00000000-0000-0000-0000-000000000002.runlog.jsonl"
    runlog_file.write_text('{"event": "run_start", "run_id": "00000000-0000-0000-0000-000000000002"}\n',
                           encoding="utf-8")

    pack_path = tmp_path / "missing.tar.gz"
    with pytest.raises(flowwarden.MissingAttestationError):
        flowwarden.create_audit_pack(log_dir, pack_path)


def test_create_audit_pack_allow_missing(tmp_path):
    """``allow_missing_attestations=True`` lets unattested runs through."""
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    runlog_file = log_dir / "run-00000000-0000-0000-0000-000000000003.runlog.jsonl"
    runlog_file.write_text('{"event": "run_start", "run_id": "00000000-0000-0000-0000-000000000003"}\n',
                           encoding="utf-8")

    pack_path = tmp_path / "allowed.tar.gz"
    result = flowwarden.create_audit_pack(log_dir, pack_path, allow_missing_attestations=True)
    assert isinstance(result, flowwarden.AuditPackResult)
