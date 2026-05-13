"""Regression test for Step 11 of docs/100_STEPS.md.

Enforces NumPy-style docstrings on ``flowwarden/labels.py`` and
``flowwarden/tools.py`` via :mod:`pydocstyle`. The check is skipped
gracefully if ``pydocstyle`` is not installed in the environment so
that the broader test suite does not regress on minimal installs.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    REPO_ROOT / "flowwarden" / "labels.py",
    REPO_ROOT / "flowwarden" / "tools.py",
]


def _have_pydocstyle() -> bool:
    try:
        import pydocstyle  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        return False
    return True


@pytest.mark.skipif(not _have_pydocstyle(), reason="pydocstyle not installed")
def test_numpy_docstrings_clean() -> None:
    """``labels.py`` and ``tools.py`` pass ``pydocstyle --convention=numpy``."""
    for target in TARGETS:
        assert target.is_file(), f"missing target: {target}"
    proc = subprocess.run(
        [sys.executable, "-m", "pydocstyle", "--convention=numpy", *map(str, TARGETS)],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert proc.returncode == 0, (
        "pydocstyle reported NumPy-convention violations:\n"
        f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
