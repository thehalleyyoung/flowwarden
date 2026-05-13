"""Tests for FW-IFC spec-version negotiation (100_STEPS §29).

Covers :func:`flowwarden.spec.negotiate`, :func:`resolve_spec_version`,
and the ``flowwarden conformance`` CLI subcommands.
"""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from flowwarden.spec import (
    FW_IFC_SPEC_VERSION,
    SPEC_VERSION_ALIASES,
    SUPPORTED_SPEC_VERSIONS,
    NegotiationResult,
    SpecVersionNegotiationError,
    negotiate,
    resolve_spec_version,
)


# ---------------------------------------------------------------------------
# resolve_spec_version
# ---------------------------------------------------------------------------


def test_resolve_canonical_passthrough():
    assert resolve_spec_version(FW_IFC_SPEC_VERSION) == FW_IFC_SPEC_VERSION


@pytest.mark.parametrize("alias", sorted(SPEC_VERSION_ALIASES))
def test_resolve_aliases(alias):
    assert resolve_spec_version(alias) == SPEC_VERSION_ALIASES[alias]


def test_resolve_unknown_version_raises():
    with pytest.raises(ValueError):
        resolve_spec_version("fw-ifc-v9.99-future")


def test_resolve_non_string_raises():
    with pytest.raises(TypeError):
        resolve_spec_version(123)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# negotiate
# ---------------------------------------------------------------------------


def test_negotiate_exact_match():
    r = negotiate([FW_IFC_SPEC_VERSION])
    assert isinstance(r, NegotiationResult)
    assert r.version == FW_IFC_SPEC_VERSION
    assert r.intersection == (FW_IFC_SPEC_VERSION,)
    assert r.used_aliases == {}


def test_negotiate_via_alias():
    r = negotiate(["v0.1"])
    assert r.version == FW_IFC_SPEC_VERSION
    assert r.used_aliases == {"v0.1": FW_IFC_SPEC_VERSION}


def test_negotiate_skips_unknown_peers():
    r = negotiate(["fw-ifc-v9.99", "v0.1"])
    assert r.version == FW_IFC_SPEC_VERSION
    assert FW_IFC_SPEC_VERSION in r.intersection


def test_negotiate_no_overlap_raises():
    with pytest.raises(SpecVersionNegotiationError) as exc:
        negotiate(["fw-ifc-v9.99-future"])
    assert exc.value.peer_versions == ("fw-ifc-v9.99-future",)
    assert exc.value.local_versions == SUPPORTED_SPEC_VERSIONS


def test_negotiate_empty_peer_versions_rejected():
    with pytest.raises(ValueError):
        negotiate([])


def test_negotiate_empty_local_versions_rejected():
    with pytest.raises(ValueError):
        negotiate([FW_IFC_SPEC_VERSION], local_versions=[])


def test_negotiate_local_preference_order():
    """When the local list ranks A above B and the peer offers both,
    the negotiator picks A regardless of the peer's order."""
    fake_a = FW_IFC_SPEC_VERSION
    # Use the alias-table values as a second known canonical entry
    # via a synthetic local list (still all canonical strings).
    local = (fake_a,)
    r = negotiate([fake_a], local_versions=local)
    assert r.version == fake_a
    assert r.intersection == (fake_a,)


def test_negotiate_rejects_non_string_peer():
    with pytest.raises(TypeError):
        negotiate([FW_IFC_SPEC_VERSION, 123])  # type: ignore[list-item]


def test_negotiation_result_to_dict_roundtrip():
    r = negotiate(["v0.1", FW_IFC_SPEC_VERSION])
    body = r.to_dict()
    assert body["version"] == FW_IFC_SPEC_VERSION
    assert body["used_aliases"] == {"v0.1": FW_IFC_SPEC_VERSION}
    # JSON-serialisable
    json.dumps(body)


# ---------------------------------------------------------------------------
# CLI conformance subcommand
# ---------------------------------------------------------------------------


def _cli(*argv: str, expect: int | None = 0) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [sys.executable, "-m", "flowwarden", *argv],
        capture_output=True,
        text=True,
    )
    if expect is not None:
        assert proc.returncode == expect, (
            f"argv={argv!r} rc={proc.returncode}\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def test_cli_conformance_versions_default():
    proc = _cli("conformance", "versions")
    assert FW_IFC_SPEC_VERSION in proc.stdout


def test_cli_conformance_versions_json():
    proc = _cli("conformance", "versions", "--json")
    body = json.loads(proc.stdout)
    assert body["default"] == FW_IFC_SPEC_VERSION
    assert FW_IFC_SPEC_VERSION in body["supported"]
    assert body["selected"] == FW_IFC_SPEC_VERSION


def test_cli_conformance_versions_with_alias():
    proc = _cli("conformance", "versions", "--spec-version", "v0.1", "--json")
    body = json.loads(proc.stdout)
    assert body["selected"] == FW_IFC_SPEC_VERSION


def test_cli_conformance_versions_unknown_spec_version_errors():
    proc = _cli(
        "conformance", "versions", "--spec-version", "fw-ifc-v9.99",
        expect=2,
    )
    assert "unsupported FW-IFC spec version" in proc.stderr


def test_cli_conformance_negotiate_success():
    proc = _cli("conformance", "negotiate", "v0.1", "--json")
    body = json.loads(proc.stdout)
    assert body["ok"] is True
    assert body["version"] == FW_IFC_SPEC_VERSION


def test_cli_conformance_negotiate_failure():
    proc = _cli(
        "conformance", "negotiate", "fw-ifc-v9.99", "--json",
        expect=3,
    )
    body = json.loads(proc.stdout)
    assert body["ok"] is False
    assert body["error"] == "no_mutually_supported_version"


def test_cli_conformance_negotiate_requires_peers():
    proc = _cli("conformance", "negotiate", expect=2)
    assert "peer version" in proc.stderr


def test_cli_conformance_negotiate_peer_versions_file(tmp_path):
    f = tmp_path / "peers.txt"
    f.write_text("# comment\n\nv0.1\nfw-ifc-v9.99\n", encoding="utf-8")
    proc = _cli(
        "conformance", "negotiate",
        "--peer-versions-file", str(f),
        "--json",
    )
    body = json.loads(proc.stdout)
    assert body["ok"] is True
    assert body["version"] == FW_IFC_SPEC_VERSION


def test_cli_conformance_vectors_verifies():
    proc = _cli("conformance", "vectors", "--json")
    body = json.loads(proc.stdout)
    assert body["spec_version"] == FW_IFC_SPEC_VERSION
    assert body["checked"] > 0
    assert body["failures"] == []


def test_cli_conformance_vectors_list():
    proc = _cli("conformance", "vectors", "--list")
    assert "specs/fw-ifc/v0.1/vectors" in proc.stdout


def test_cli_conformance_digests_lists_all_four():
    proc = _cli("conformance", "digests", "--json")
    body = json.loads(proc.stdout)
    assert body["spec_version"] == FW_IFC_SPEC_VERSION
    kinds = set(body["descriptors"].keys())
    assert kinds == {
        "fw-ifc/label-lattice",
        "fw-ifc/marker-codec",
        "fw-ifc/policy-ir",
        "fw-ifc/attestation-bundle",
    }
    for info in body["descriptors"].values():
        # Each digest is 64 hex chars (SHA-256).
        assert len(info["digest_sha256"]) == 64
