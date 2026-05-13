"""Tests for `flowwarden verify --chain-length N` — step 219."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main
from flowwarden.provenance.attestation import (
    ProvenanceAttestation,
    sign_attestation_ed25519,
)
from flowwarden.provenance.signing import SignerKey


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_attestation(tmp_path: Path, n_signers: int) -> Path:
    """Create a valid attestation JSON file with n_signers chain entries."""
    att = ProvenanceAttestation(
        run_id="run-001",
        response_hash="abc",
        provenance_graph_hash="def",
        label_inheritance=[],
        policy_version="v1",
        policy_decisions=[],
        signer="test",
        sig="hmac-sha256:dummy",
    )
    for _ in range(n_signers):
        key = SignerKey.generate()
        sign_attestation_ed25519(att, key)

    p = tmp_path / "test.attestation.json"
    p.write_text(json.dumps(att.to_json()), encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# --chain-length tests
# ---------------------------------------------------------------------------

def test_verify_chain_length_met(tmp_path, capsys):
    att = _make_attestation(tmp_path, n_signers=2)
    rc = main(["verify", str(att), "--algo", "ed25519", "--chain-length", "2"])
    assert rc == 0


def test_verify_chain_length_exceeded_ok(tmp_path, capsys):
    att = _make_attestation(tmp_path, n_signers=3)
    rc = main(["verify", str(att), "--algo", "ed25519", "--chain-length", "2"])
    assert rc == 0


def test_verify_chain_length_too_short_returns_3(tmp_path, capsys):
    att = _make_attestation(tmp_path, n_signers=1)
    rc = main(["verify", str(att), "--algo", "ed25519", "--chain-length", "2"])
    assert rc == 3


def test_verify_chain_length_zero_always_passes(tmp_path, capsys):
    att = _make_attestation(tmp_path, n_signers=1)
    rc = main(["verify", str(att), "--algo", "ed25519", "--chain-length", "0"])
    assert rc == 0


def test_verify_chain_length_one_with_one_signer(tmp_path, capsys):
    att = _make_attestation(tmp_path, n_signers=1)
    rc = main(["verify", str(att), "--algo", "ed25519", "--chain-length", "1"])
    assert rc == 0


def test_verify_chain_length_three_with_two_signers(tmp_path, capsys):
    att = _make_attestation(tmp_path, n_signers=2)
    rc = main(["verify", str(att), "--algo", "ed25519", "--chain-length", "3"])
    assert rc == 3


def test_verify_no_chain_length_flag_succeeds(tmp_path, capsys):
    att = _make_attestation(tmp_path, n_signers=1)
    rc = main(["verify", str(att), "--algo", "ed25519"])
    assert rc == 0


def test_verify_chain_length_error_message(tmp_path, capsys):
    att = _make_attestation(tmp_path, n_signers=1)
    main(["verify", str(att), "--algo", "ed25519", "--chain-length", "5"])
    err = capsys.readouterr().err
    assert "chain length" in err.lower() or "required" in err.lower()


def test_verify_chain_length_in_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["verify", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--chain-length" in buf.getvalue()
