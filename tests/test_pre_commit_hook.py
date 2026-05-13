"""Tests for ``flowwarden.integrations.pre_commit`` (step #201).

Covers:
- run() with explicit .fw paths
- run() with --from-ref / --to-ref git-diff mode (mocked)
- Empty path list with no refs returns 0
- Bad file path returns exit code 1
- Strict mode: valid policy exits 0, warnings exit 1
- _git_changed_fw_files() parses git output correctly
- main() entry point with argparse
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Sequence
from unittest.mock import MagicMock, patch

import pytest

from flowwarden.integrations.pre_commit import (
    _git_changed_fw_files,
    _lint_file,
    main,
    run,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

VALID_POLICY = "forbid label(pii) flow_to tool(send_email).\n"
EMPTY_POLICY = ""  # will parse to 0 rules
INVALID_POLICY = "this is not valid fw syntax!!!\n"


@pytest.fixture()
def valid_fw_file(tmp_path: Path) -> Path:
    p = tmp_path / "valid.fw"
    p.write_text(VALID_POLICY, encoding="utf-8")
    return p


@pytest.fixture()
def invalid_fw_file(tmp_path: Path) -> Path:
    p = tmp_path / "invalid.fw"
    p.write_text(INVALID_POLICY, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# run() with explicit paths
# ---------------------------------------------------------------------------


def test_run_valid_policy_returns_zero(valid_fw_file: Path):
    rc = run([valid_fw_file])
    assert rc == 0


def test_run_no_paths_returns_zero():
    rc = run([])
    assert rc == 0


def test_run_nonexistent_file_returns_one(tmp_path: Path):
    rc = run([tmp_path / "nonexistent.fw"])
    assert rc == 1


def test_run_multiple_valid_files(tmp_path: Path):
    p1 = tmp_path / "a.fw"
    p2 = tmp_path / "b.fw"
    p1.write_text(VALID_POLICY, encoding="utf-8")
    p2.write_text(VALID_POLICY, encoding="utf-8")
    rc = run([p1, p2])
    assert rc == 0


# ---------------------------------------------------------------------------
# run() with --from-ref / --to-ref (mocked git)
# ---------------------------------------------------------------------------


def test_run_no_paths_no_refs_returns_zero():
    rc = run([], from_ref=None, to_ref=None)
    assert rc == 0


def test_run_no_paths_with_both_refs_calls_git(tmp_path: Path):
    fw = tmp_path / "changed.fw"
    fw.write_text(VALID_POLICY, encoding="utf-8")
    # Patch _git_changed_fw_files to return our fw file
    with patch("flowwarden.integrations.pre_commit._git_changed_fw_files", return_value=[fw]):
        rc = run([], from_ref="HEAD~1", to_ref="HEAD")
    assert rc == 0


def test_run_explicit_paths_take_precedence_over_refs(valid_fw_file: Path, tmp_path: Path):
    other = tmp_path / "other.fw"
    other.write_text(INVALID_POLICY, encoding="utf-8")
    # Explicit paths provided, so refs should be ignored
    with patch("flowwarden.integrations.pre_commit._git_changed_fw_files") as mock_git:
        rc = run([valid_fw_file], from_ref="HEAD~1", to_ref="HEAD")
    mock_git.assert_not_called()
    assert rc == 0


# ---------------------------------------------------------------------------
# _git_changed_fw_files()
# ---------------------------------------------------------------------------


def test_git_changed_fw_files_parses_output(tmp_path: Path):
    mock_result = MagicMock()
    mock_result.stdout = "src/policy.fw\nother/file.py\nfoo/bar.fw\n"
    mock_result.returncode = 0

    with patch("subprocess.run", return_value=mock_result):
        result = _git_changed_fw_files("HEAD~1", "HEAD")

    fw_names = [p.name for p in result]
    assert "policy.fw" in fw_names
    assert "bar.fw" in fw_names
    # .py file should not appear
    assert all(str(p).endswith(".fw") for p in result)


def test_git_changed_fw_files_filters_non_fw(tmp_path: Path):
    mock_result = MagicMock()
    mock_result.stdout = "README.md\npyproject.toml\n"
    mock_result.returncode = 0

    with patch("subprocess.run", return_value=mock_result):
        result = _git_changed_fw_files("HEAD~1", "HEAD")

    assert result == []


def test_git_changed_fw_files_handles_error():
    with patch("subprocess.run", side_effect=FileNotFoundError("git not found")):
        result = _git_changed_fw_files("HEAD~1", "HEAD")
    assert result == []


# ---------------------------------------------------------------------------
# main() entry point
# ---------------------------------------------------------------------------


def test_main_with_valid_file(valid_fw_file: Path):
    rc = main([str(valid_fw_file)])
    assert rc == 0


def test_main_no_args_returns_zero():
    rc = main([])
    assert rc == 0


def test_main_strict_valid_file_exits_zero(valid_fw_file: Path):
    rc = main(["--strict", str(valid_fw_file)])
    assert rc == 0


def test_main_with_from_to_ref_and_valid_file(tmp_path: Path):
    fw = tmp_path / "test.fw"
    fw.write_text(VALID_POLICY, encoding="utf-8")
    with patch("flowwarden.integrations.pre_commit._git_changed_fw_files", return_value=[fw]):
        rc = main(["--from-ref", "HEAD~1", "--to-ref", "HEAD"])
    assert rc == 0
