"""Tests for `flowwarden policy format --diff` — step 229."""
from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from flowwarden.cli import main

_CANONICAL = "allow label(public) flow_to tool(*).\n"
_UNFORMATTED = "allow  label(public)  flow_to  tool(*)\n"
_ALREADY_OK = "allow label(public) flow_to tool(*).\n"


@pytest.fixture()
def policy_file(tmp_path):
    p = tmp_path / "policy.fw"
    p.write_text(_UNFORMATTED)
    return p


@pytest.fixture()
def clean_policy(tmp_path):
    p = tmp_path / "policy.fw"
    p.write_text(_ALREADY_OK)
    return p


def _run(argv, capsys=None):
    rc = main(argv)
    return rc


def test_diff_returns_nonzero_when_changes_needed(policy_file):
    rc = _run(["policy", "format", "--diff", str(policy_file)])
    assert rc == 1


def test_diff_returns_zero_when_already_canonical(clean_policy):
    rc = _run(["policy", "format", "--diff", str(clean_policy)])
    assert rc == 0


def test_diff_prints_unified_diff(policy_file, capsys):
    rc = main(["policy", "format", "--diff", str(policy_file)])
    out = capsys.readouterr().out
    assert "---" in out and "+++" in out


def test_diff_shows_minus_and_plus_lines(policy_file, capsys):
    main(["policy", "format", "--diff", str(policy_file)])
    out = capsys.readouterr().out
    assert any(l.startswith("-") for l in out.splitlines())
    assert any(l.startswith("+") for l in out.splitlines())


def test_diff_does_not_modify_file(policy_file):
    original = policy_file.read_text()
    main(["policy", "format", "--diff", str(policy_file)])
    assert policy_file.read_text() == original


def test_diff_no_output_when_already_canonical(clean_policy, capsys):
    main(["policy", "format", "--diff", str(clean_policy)])
    out = capsys.readouterr().out
    assert "---" not in out


def test_diff_fromfile_tofile_labels(policy_file, capsys):
    main(["policy", "format", "--diff", str(policy_file)])
    out = capsys.readouterr().out
    assert "a/" in out and "b/" in out


def test_diff_help_mentions_flag():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["policy", "format", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--diff" in buf.getvalue()
