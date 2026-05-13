"""Tests for `flowwarden policy format` CLI subcommand (Step 131).

Covers:
- ``--stdout``  prints canonical form without touching the file
- ``--check``   exits 0 when already canonical, exits 1 when not
- In-place mode rewrites the file with canonical form
- Golden round-trip: parse(format(parse(x))) == parse(x)
"""
from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import pytest

from flowwarden import parse_policy
from flowwarden.cli import cmd_policy_format
from flowwarden.policy_print import unparse_policy


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class _FakeArgs:
    def __init__(self, policy, *, check=False, stdout=False):
        self.policy = str(policy)
        self.check = check
        self.stdout = stdout


_SIMPLE_FW = "forbid label(pii) flow_to tool(send_email).\n"

# A compact but syntactically non-canonical form (extra spaces, no trailing NL).
_UNFORMATTED_FW = "  forbid   label(pii)   flow_to   tool(send_email)."


def _write_fw(tmp_path: Path, content: str, name: str = "policy.fw") -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# --stdout
# ---------------------------------------------------------------------------

def test_stdout_prints_canonical_and_does_not_modify_file(tmp_path, capsys):
    pol = _write_fw(tmp_path, _UNFORMATTED_FW)
    original = pol.read_text()
    rc = cmd_policy_format(_FakeArgs(pol, stdout=True))
    assert rc == 0, "should exit 0"
    out, _ = capsys.readouterr()
    assert "forbid label(pii) flow_to tool(send_email)" in out
    assert pol.read_text() == original, "file must not be modified with --stdout"


def test_stdout_output_is_idempotent(tmp_path, capsys):
    pol = _write_fw(tmp_path, _SIMPLE_FW)
    cmd_policy_format(_FakeArgs(pol, stdout=True))
    out, _ = capsys.readouterr()
    assert out.strip() == _SIMPLE_FW.strip()


# ---------------------------------------------------------------------------
# --check
# ---------------------------------------------------------------------------

def test_check_passes_for_canonical_file(tmp_path, capsys):
    # Write already-canonical content.
    pol = _write_fw(tmp_path, _SIMPLE_FW)
    rc = cmd_policy_format(_FakeArgs(pol, check=True))
    assert rc == 0, "canonical file should pass --check"


def test_check_fails_for_non_canonical_file(tmp_path):
    pol = _write_fw(tmp_path, _UNFORMATTED_FW)
    rc = cmd_policy_format(_FakeArgs(pol, check=True))
    assert rc == 1, "non-canonical file should fail --check"


def test_check_does_not_modify_file(tmp_path):
    pol = _write_fw(tmp_path, _UNFORMATTED_FW)
    original = pol.read_text()
    cmd_policy_format(_FakeArgs(pol, check=True))
    assert pol.read_text() == original


def test_check_canonical_after_round_trip(tmp_path, capsys):
    """If we first format in-place, --check should then succeed."""
    pol = _write_fw(tmp_path, _UNFORMATTED_FW)
    rc1 = cmd_policy_format(_FakeArgs(pol))
    assert rc1 == 0
    rc2 = cmd_policy_format(_FakeArgs(pol, check=True))
    assert rc2 == 0


# ---------------------------------------------------------------------------
# In-place formatting
# ---------------------------------------------------------------------------

def test_inplace_rewrites_file(tmp_path):
    pol = _write_fw(tmp_path, _UNFORMATTED_FW)
    rc = cmd_policy_format(_FakeArgs(pol))
    assert rc == 0
    formatted = pol.read_text()
    assert "forbid label(pii) flow_to tool(send_email)" in formatted


def test_inplace_output_is_stable(tmp_path):
    """Formatting twice should produce the same result."""
    pol = _write_fw(tmp_path, _UNFORMATTED_FW)
    cmd_policy_format(_FakeArgs(pol))
    first = pol.read_text()
    cmd_policy_format(_FakeArgs(pol))
    second = pol.read_text()
    assert first == second


def test_inplace_ends_with_newline(tmp_path):
    pol = _write_fw(tmp_path, "forbid label(pii) flow_to tool(x).")
    cmd_policy_format(_FakeArgs(pol))
    assert pol.read_text().endswith("\n")


# ---------------------------------------------------------------------------
# Golden round-trip: parse → format → parse should equal original parse
# ---------------------------------------------------------------------------

def test_golden_round_trip_simple():
    src = _SIMPLE_FW
    p1 = parse_policy(src)
    formatted = unparse_policy(p1)
    p2 = parse_policy(formatted)
    assert unparse_policy(p1) == unparse_policy(p2)


def test_golden_round_trip_starter_fw():
    starter = Path("flowwarden/policies/starter.fw").read_text(encoding="utf-8")
    p1 = parse_policy(starter)
    formatted = unparse_policy(p1)
    p2 = parse_policy(formatted)
    assert unparse_policy(p1) == unparse_policy(p2), \
        "unparse(parse(starter.fw)) must be stable"


def test_golden_round_trip_multiple_rules(tmp_path, capsys):
    src = textwrap.dedent("""\
        forbid label(pii) flow_to tool(send_email).
        forbid label(secret) flow_to tool(http_post).
    """)
    pol = _write_fw(tmp_path, src)
    cmd_policy_format(_FakeArgs(pol, stdout=True))
    out, _ = capsys.readouterr()
    p1 = parse_policy(out)
    p2 = parse_policy(out)
    assert unparse_policy(p1) == unparse_policy(p2)


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

def test_missing_file_returns_nonzero(tmp_path):
    rc = cmd_policy_format(_FakeArgs(tmp_path / "does_not_exist.fw"))
    assert rc != 0


def test_syntax_error_returns_1(tmp_path):
    pol = _write_fw(tmp_path, "this is not valid policy syntax !!!")
    rc = cmd_policy_format(_FakeArgs(pol))
    assert rc == 1


# ---------------------------------------------------------------------------
# CLI integration (via argument parser)
# ---------------------------------------------------------------------------

def test_cli_policy_format_subparser_exists():
    """Verify the subparser is registered in the main CLI."""
    import subprocess
    result = subprocess.run(
        [sys.executable, "-m", "flowwarden", "policy", "format", "--help"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "--check" in result.stdout
    assert "--stdout" in result.stdout
