"""Tests for `flowwarden verify --batch DIR/` — step 235."""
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


def _make_att_file(dir_path: Path, name: str, n_signers: int = 1) -> Path:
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
    p = dir_path / name
    p.write_text(json.dumps(att.to_json()), encoding="utf-8")
    return p


def test_batch_all_pass(tmp_path, capsys):
    _make_att_file(tmp_path, "a.att.json")
    _make_att_file(tmp_path, "b.att.json")
    rc = main(["verify", "--batch", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "2 verified" in out


def test_batch_table_printed(tmp_path, capsys):
    _make_att_file(tmp_path, "a.att.json")
    main(["verify", "--batch", str(tmp_path)])
    out = capsys.readouterr().out
    assert "a.att.json" in out
    assert "PASS" in out


def test_batch_empty_dir_returns_0(tmp_path, capsys):
    rc = main(["verify", "--batch", str(tmp_path)])
    assert rc == 0


def test_batch_corrupted_file_returns_1(tmp_path, capsys):
    (tmp_path / "bad.att.json").write_text("{invalid")
    rc = main(["verify", "--batch", str(tmp_path)])
    assert rc == 1


def test_batch_mixed_pass_fail(tmp_path, capsys):
    _make_att_file(tmp_path, "good.att.json")
    (tmp_path / "bad.att.json").write_text("{}")
    rc = main(["verify", "--batch", str(tmp_path)])
    assert rc == 1
    out = capsys.readouterr().out
    assert "1 verified" in out
    assert "1 failed" in out


def test_batch_nonexistent_dir(tmp_path, capsys):
    rc = main(["verify", "--batch", str(tmp_path / "nonexistent")])
    assert rc == 2


def test_batch_attestation_json_also_found(tmp_path, capsys):
    """*.attestation.json extension should also be picked up."""
    _make_att_file(tmp_path, "a.attestation.json")
    rc = main(["verify", "--batch", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "1 verified" in out
