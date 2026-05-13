"""Tests for `flowwarden keygen --export-public` flag (step 213)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main


# ---------------------------------------------------------------------------
# Ed25519 --export-public
# ---------------------------------------------------------------------------

def test_export_public_ed25519_writes_file(tmp_path):
    pub = tmp_path / "pub.json"
    priv = tmp_path / "priv.json"
    rc = main(["keygen", "--output", str(priv), "--export-public", str(pub)])
    assert rc == 0
    assert pub.exists()


def test_export_public_ed25519_no_seed_hex(tmp_path):
    pub = tmp_path / "pub.json"
    priv = tmp_path / "priv.json"
    main(["keygen", "--output", str(priv), "--export-public", str(pub)])
    body = json.loads(pub.read_text())
    assert "seed_hex" not in body


def test_export_public_ed25519_has_alg(tmp_path):
    pub = tmp_path / "pub.json"
    main(["keygen", "--output", str(tmp_path / "priv.json"), "--export-public", str(pub)])
    body = json.loads(pub.read_text())
    assert body["alg"] == "ed25519"


def test_export_public_ed25519_has_did(tmp_path):
    pub = tmp_path / "pub.json"
    main(["keygen", "--output", str(tmp_path / "priv.json"), "--export-public", str(pub)])
    body = json.loads(pub.read_text())
    assert body["did"].startswith("did:key:z")


def test_export_public_ed25519_has_pub_hex(tmp_path):
    pub = tmp_path / "pub.json"
    main(["keygen", "--output", str(tmp_path / "priv.json"), "--export-public", str(pub)])
    body = json.loads(pub.read_text())
    assert "pub_hex" in body
    assert len(bytes.fromhex(body["pub_hex"])) == 32


def test_export_public_only_no_output(tmp_path):
    pub = tmp_path / "pub.json"
    rc = main(["keygen", "--export-public", str(pub)])
    assert rc == 0
    assert pub.exists()


def test_export_public_did_matches_private(tmp_path):
    pub = tmp_path / "pub.json"
    priv = tmp_path / "priv.json"
    main(["keygen", "--output", str(priv), "--export-public", str(pub)])
    priv_body = json.loads(priv.read_text())
    pub_body = json.loads(pub.read_text())
    assert priv_body["did"] == pub_body["did"]


# ---------------------------------------------------------------------------
# ML-DSA-44 --export-public
# ---------------------------------------------------------------------------

def test_export_public_ml_dsa_writes_file(tmp_path):
    pub = tmp_path / "pub.json"
    priv = tmp_path / "priv.json"
    rc = main(["keygen", "--algorithm", "ml-dsa", "--output", str(priv), "--export-public", str(pub)])
    assert rc == 0
    assert pub.exists()


def test_export_public_ml_dsa_has_correct_alg(tmp_path):
    pub = tmp_path / "pub.json"
    main(["keygen", "--algorithm", "ml-dsa", "--output", str(tmp_path / "priv.json"),
          "--export-public", str(pub)])
    body = json.loads(pub.read_text())
    assert body["alg"] == "ml-dsa-44"


def test_export_public_ml_dsa_no_seed_hex_in_public_file(tmp_path):
    pub = tmp_path / "pub.json"
    main(["keygen", "--algorithm", "ml-dsa", "--output", str(tmp_path / "priv.json"),
          "--export-public", str(pub)])
    body = json.loads(pub.read_text())
    assert "seed_hex" not in body


def test_export_public_ml_dsa_pub_hex_is_1312_bytes(tmp_path):
    pub = tmp_path / "pub.json"
    main(["keygen", "--algorithm", "ml-dsa", "--output", str(tmp_path / "priv.json"),
          "--export-public", str(pub)])
    body = json.loads(pub.read_text())
    assert len(bytes.fromhex(body["pub_hex"])) == 1312


# ---------------------------------------------------------------------------
# Error: neither --output nor --export-public
# ---------------------------------------------------------------------------

def test_keygen_requires_output_or_export_public():
    rc = main(["keygen"])
    assert rc != 0
