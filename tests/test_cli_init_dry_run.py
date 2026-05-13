"""Tests for `flowwarden init --dry-run` — step 242."""
from __future__ import annotations

from pathlib import Path

import pytest

from flowwarden.cli import main


def test_dry_run_returns_0(tmp_path, capsys):
    rc = main(["init", str(tmp_path), "--dry-run"])
    assert rc == 0


def test_dry_run_does_not_create_files(tmp_path, capsys):
    main(["init", str(tmp_path), "--dry-run"])
    # Only way to check: the policy.fw should not exist.
    assert not (tmp_path / "policy.fw").exists()


def test_dry_run_prints_what_would_be_created(tmp_path, capsys):
    main(["init", str(tmp_path), "--dry-run"])
    out = capsys.readouterr().out
    assert "policy.fw" in out or str(tmp_path) in out


def test_dry_run_with_template_minimal(tmp_path, capsys):
    rc = main(["init", str(tmp_path), "--dry-run", "--template", "minimal"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "minimal" in out


def test_dry_run_with_template_strict(tmp_path, capsys):
    rc = main(["init", str(tmp_path), "--dry-run", "--template", "strict"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "strict" in out


def test_dry_run_existing_file_not_overwritten(tmp_path, capsys):
    policy = tmp_path / "policy.fw"
    policy.write_text("existing content")
    main(["init", str(tmp_path), "--dry-run"])
    # File content must be unchanged.
    assert policy.read_text() == "existing content"


def test_dry_run_prints_would_create_label(tmp_path, capsys):
    main(["init", str(tmp_path), "--dry-run"])
    out = capsys.readouterr().out
    assert "would" in out.lower()
