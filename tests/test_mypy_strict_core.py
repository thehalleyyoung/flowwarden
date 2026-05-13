"""Regression test for 100_STEPS step 3.

Ensures that ``flowwarden/labels.py``, ``flowwarden/tools.py`` and
``flowwarden/errors.py`` continue to type-check cleanly under
``mypy --strict``. Skipped if mypy is not installed.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    REPO_ROOT / "flowwarden" / "labels.py",
    REPO_ROOT / "flowwarden" / "tools.py",
    REPO_ROOT / "flowwarden" / "errors.py",
]


@pytest.mark.skipif(shutil.which("mypy") is None, reason="mypy not installed")
def test_core_modules_pass_mypy_strict() -> None:
    result = subprocess.run(
        [
            "mypy",
            "--strict",
            "--follow-imports=silent",
            "--no-incremental",
            *(str(p) for p in TARGETS),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"mypy --strict reported errors:\n"
        f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    )
