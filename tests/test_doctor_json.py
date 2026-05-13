"""Tests for `flowwarden doctor --output json` — step 218."""
from __future__ import annotations

import json

import pytest

from flowwarden.cli import main


def test_doctor_json_is_valid_json(capsys):
    rc = main(["doctor", "--output", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data, dict)


def test_doctor_json_has_checks_list(capsys):
    main(["doctor", "--output", "json"])
    data = json.loads(capsys.readouterr().out)
    assert "checks" in data
    assert isinstance(data["checks"], list)


def test_doctor_json_checks_have_required_keys(capsys):
    main(["doctor", "--output", "json"])
    data = json.loads(capsys.readouterr().out)
    for check in data["checks"]:
        assert "name" in check, f"check missing 'name': {check}"
        assert "status" in check, f"check missing 'status': {check}"
        assert "message" in check, f"check missing 'message': {check}"


def test_doctor_json_all_checks_ok(capsys):
    main(["doctor", "--output", "json"])
    data = json.loads(capsys.readouterr().out)
    for check in data["checks"]:
        assert check["status"] == "ok", f"expected ok, got {check}"


def test_doctor_json_check_names_present(capsys):
    main(["doctor", "--output", "json"])
    data = json.loads(capsys.readouterr().out)
    names = {c["name"] for c in data["checks"]}
    assert "crypto" in names
    assert "spec" in names


def test_doctor_json_has_version(capsys):
    main(["doctor", "--output", "json"])
    data = json.loads(capsys.readouterr().out)
    assert "flowwarden_version" in data


def test_doctor_json_has_ok_field(capsys):
    main(["doctor", "--output", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data.get("ok") is True


def test_doctor_text_output_no_json(capsys):
    main(["doctor", "--output", "text"])
    out = capsys.readouterr().out
    # text output should not look like JSON
    assert not out.strip().startswith("{")
    assert "flowwarden" in out


def test_doctor_legacy_json_flag(capsys):
    main(["doctor", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert "checks" in data


def test_doctor_json_checks_non_empty(capsys):
    main(["doctor", "--output", "json"])
    data = json.loads(capsys.readouterr().out)
    assert len(data["checks"]) > 0


def test_doctor_json_check_message_is_string(capsys):
    main(["doctor", "--output", "json"])
    data = json.loads(capsys.readouterr().out)
    for check in data["checks"]:
        assert isinstance(check["message"], str)
        assert len(check["message"]) > 0
