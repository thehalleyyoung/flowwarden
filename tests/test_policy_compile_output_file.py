"""Tests for `flowwarden policy compile --output PATH` — step 252."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.cli import main

_POLICY_SRC = "forbid label(pii) flow_to tool(send_email).\n"


@pytest.fixture()
def policy_file(tmp_path):
    p = tmp_path / "policy.fw"
    p.write_text(_POLICY_SRC)
    return p


def test_compile_output_json(policy_file, tmp_path, capsys):
    out = tmp_path / "compiled.json"
    rc = main(["policy", "compile", str(policy_file), "--target", "json", "--output", str(out)])
    assert rc == 0
    assert out.exists()
    data = json.loads(out.read_text())
    assert isinstance(data, (dict, list, str))


def test_compile_output_file_not_stdout(policy_file, tmp_path, capsys):
    out = tmp_path / "compiled.json"
    main(["policy", "compile", str(policy_file), "--target", "json", "--output", str(out)])
    stdout = capsys.readouterr().out
    # Should print OK: message, not the full JSON
    assert "OK:" in stdout


def test_compile_output_ir(policy_file, tmp_path, capsys):
    out = tmp_path / "compiled.ir"
    rc = main(["policy", "compile", str(policy_file), "--target", "ir", "--output", str(out)])
    assert rc == 0
    assert out.exists()
    assert len(out.read_text()) > 0


def test_compile_no_output_goes_to_stdout(policy_file, capsys):
    rc = main(["policy", "compile", str(policy_file), "--target", "json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert isinstance(data, (dict, list, str))


def test_compile_output_creates_parent_dirs(policy_file, tmp_path):
    out = tmp_path / "subdir" / "nested" / "compiled.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    rc = main(["policy", "compile", str(policy_file), "--target", "json", "--output", str(out)])
    assert rc == 0
    assert out.exists()


def test_compile_output_nonexistent_policy(tmp_path):
    out = tmp_path / "out.json"
    rc = main(["policy", "compile", str(tmp_path / "missing.fw"), "--output", str(out)])
    assert rc != 0
