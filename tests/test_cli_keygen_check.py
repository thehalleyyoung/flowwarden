"""Tests for `flowwarden keygen --check PATH` — step 256."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main


def _write_key(path: Path, seed_hex="aa" * 32, created_at=None):
    data = {"alg": "ed25519", "seed_hex": seed_hex}
    if created_at is not None:
        data["created_at"] = created_at
    path.write_text(json.dumps(data), encoding="utf-8")


def test_check_valid_key(tmp_path):
    p = tmp_path / "key.json"
    _write_key(p)
    rc = main(["keygen", "--check", str(p)])
    assert rc == 0


def test_check_missing_file(tmp_path):
    rc = main(["keygen", "--check", str(tmp_path / "missing.json")])
    assert rc == 1


def test_check_invalid_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("not-json")
    rc = main(["keygen", "--check", str(p)])
    assert rc == 1


def test_check_missing_required_fields(tmp_path):
    p = tmp_path / "empty.json"
    p.write_text(json.dumps({"alg": "ed25519"}))
    rc = main(["keygen", "--check", str(p)])
    assert rc == 1


def test_check_old_key_warns(tmp_path, capsys):
    p = tmp_path / "old.json"
    _write_key(p, created_at="2020-01-01T00:00:00Z")
    rc = main(["keygen", "--check", str(p)])
    assert rc == 0
    stderr = capsys.readouterr().err
    assert "WARN" in stderr or "warn" in stderr.lower()


def test_check_pub_only_key_valid(tmp_path):
    p = tmp_path / "pub.json"
    p.write_text(json.dumps({"alg": "ed25519", "pub_hex": "bb" * 32}))
    rc = main(["keygen", "--check", str(p)])
    assert rc == 0


def test_check_prints_ok(tmp_path, capsys):
    p = tmp_path / "k.json"
    _write_key(p)
    main(["keygen", "--check", str(p)])
    assert "OK" in capsys.readouterr().out
