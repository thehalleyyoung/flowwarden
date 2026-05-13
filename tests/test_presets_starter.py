"""Tests for STARTER_POLICIES and ``flowwarden init`` (100_STEPS step 119)."""

from __future__ import annotations

import sys
import subprocess
from pathlib import Path

import pytest

from flowwarden.presets import (
    STARTER_POLICIES,
    list_starter_policies,
    FRAMEWORKS,
)


# ---------------------------------------------------------------------------
# STARTER_POLICIES dict
# ---------------------------------------------------------------------------


def test_starter_policies_is_nonempty_dict():
    assert isinstance(STARTER_POLICIES, dict)
    assert len(STARTER_POLICIES) >= 1


def test_starter_policies_default_key():
    assert "starter" in STARTER_POLICIES


def test_starter_policies_all_paths_exist():
    for name, path in STARTER_POLICIES.items():
        assert isinstance(path, Path), f"{name}: expected Path, got {type(path)}"
        assert path.exists(), f"{name}: {path} does not exist"
        assert path.suffix == ".fw", f"{name}: expected .fw suffix, got {path.suffix}"


def test_starter_policies_covers_all_owasp_entries():
    owasp_keys = {k for k in STARTER_POLICIES if k.startswith("owasp-llm")}
    assert len(owasp_keys) == 10, (
        f"Expected 10 OWASP LLM Top 10 entries, got {len(owasp_keys)}: {owasp_keys}"
    )


def test_starter_policies_covers_regulatory_frameworks():
    """Every registered framework should have ≥ 1 entry in STARTER_POLICIES."""
    for fw in FRAMEWORKS.values():
        # Normalise: underscores and hyphens are equivalent in key names.
        short = fw.short.lower().replace("_", "-")
        matches = [k for k in STARTER_POLICIES if short in k.replace("_", "-")]
        assert matches, (
            f"No STARTER_POLICIES entry found for framework {fw.id!r} "
            f"(short={fw.short!r})"
        )


def test_list_starter_policies_returns_all_keys():
    assert set(list_starter_policies()) == set(STARTER_POLICIES.keys())


def test_starter_policies_default_readable():
    """The default 'starter' entry must be readable and non-empty."""
    content = STARTER_POLICIES["starter"].read_text(encoding="utf-8")
    assert len(content.strip()) > 0, "starter.fw is empty"


# ---------------------------------------------------------------------------
# flowwarden init CLI
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_init(*extra_args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "flowwarden.cli", "init", *extra_args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_init_dry_run_no_files_created(tmp_path: Path):
    result = _run_init("--dry-run", str(tmp_path / "newproject"))
    assert result.returncode == 0, result.stderr
    # No actual files should be created in dry-run mode.
    assert not (tmp_path / "newproject" / "policy.fw").exists()


def test_init_dry_run_lists_starter_policies(tmp_path: Path):
    result = _run_init("--dry-run", str(tmp_path / "proj"))
    assert result.returncode == 0, result.stderr
    for name in STARTER_POLICIES:
        assert name in result.stdout, f"Policy name {name!r} missing from dry-run output"


def test_init_creates_policy_file(tmp_path: Path):
    project = tmp_path / "myagent"
    result = _run_init(str(project))
    assert result.returncode == 0, result.stderr
    policy_file = project / "policy.fw"
    assert policy_file.exists(), "policy.fw was not created"
    # Content must be non-empty and match the bundled starter.
    created = policy_file.read_text(encoding="utf-8")
    expected = STARTER_POLICIES["starter"].read_text(encoding="utf-8")
    assert created == expected


def test_init_default_directory(tmp_path: Path):
    """init without a directory writes policy.fw to cwd."""
    result = subprocess.run(
        [sys.executable, "-m", "flowwarden.cli", "init"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "policy.fw").exists()


def test_init_refuses_overwrite_without_force(tmp_path: Path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "policy.fw").write_text("existing content")
    result = _run_init(str(project))
    assert result.returncode != 0
    # The original file must be unchanged.
    assert (project / "policy.fw").read_text() == "existing content"


def test_init_force_overwrites(tmp_path: Path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "policy.fw").write_text("old content")
    result = _run_init("--force", str(project))
    assert result.returncode == 0, result.stderr
    created = (project / "policy.fw").read_text(encoding="utf-8")
    expected = STARTER_POLICIES["starter"].read_text(encoding="utf-8")
    assert created == expected


def test_init_help_exits_zero():
    result = _run_init("--help")
    assert result.returncode == 0
    assert "directory" in result.stdout
    assert "--force" in result.stdout
    assert "--dry-run" in result.stdout
