"""Tests for `flowwarden doctor` key expiry check — step 243."""
from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest

from flowwarden.cli import main, _check_key_expiry


def _write_key(tmp_path: Path, created_at: str | None) -> Path:
    key = tmp_path / "test.key.json"
    body: dict = {
        "alg": "ed25519",
        "seed_hex": "a" * 64,
        "did": "did:key:z6Mk...",
    }
    if created_at is not None:
        body["created_at"] = created_at
    key.write_text(json.dumps(body))
    return key


def test_fresh_key_is_ok(tmp_path):
    now = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    key = _write_key(tmp_path, now)
    result = _check_key_expiry(str(key))
    assert result["status"] == "ok"


def test_expired_key_is_warn(tmp_path):
    old = (datetime.now(tz=timezone.utc) - timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
    key = _write_key(tmp_path, old)
    result = _check_key_expiry(str(key))
    assert result["status"] == "warn"
    assert result["age_days"] >= 400


def test_no_created_at_is_ok(tmp_path):
    key = _write_key(tmp_path, None)
    result = _check_key_expiry(str(key))
    assert result["status"] == "ok"
    assert "age unknown" in result["message"]


def test_doctor_key_flag_fresh_key_exits_0(tmp_path):
    now = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    key = _write_key(tmp_path, now)
    rc = main(["doctor", "--key", str(key)])
    assert rc == 0


def test_doctor_key_flag_expired_key_exits_1(tmp_path):
    old = (datetime.now(tz=timezone.utc) - timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
    key = _write_key(tmp_path, old)
    rc = main(["doctor", "--key", str(key)])
    assert rc == 1


def test_doctor_key_flag_expired_key_json(tmp_path, capsys):
    old = (datetime.now(tz=timezone.utc) - timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
    key = _write_key(tmp_path, old)
    main(["doctor", "--key", str(key), "--output", "json"])
    out = capsys.readouterr().out
    body = json.loads(out)
    key_checks = [c for c in body["checks"] if c["name"] == "key_expiry"]
    assert len(key_checks) == 1
    assert key_checks[0]["status"] == "warn"


def test_doctor_no_key_flag_still_runs(capsys):
    rc = main(["doctor"])
    assert rc == 0


def test_doctor_key_generates_created_at(tmp_path):
    from flowwarden.provenance.signing import SignerKey
    key = SignerKey.generate()
    key_path = tmp_path / "k.json"
    key.to_keyfile(str(key_path))
    body = json.loads(key_path.read_text())
    assert "created_at" in body
