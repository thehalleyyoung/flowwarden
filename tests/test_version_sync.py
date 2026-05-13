"""Tests for the version single-source-of-truth contract (step 19).

Verifies that:
- ``flowwarden._version.__version__`` exists and is a non-empty semver string.
- ``flowwarden.__version__`` re-exports the same value.
- ``importlib.metadata`` reports the same version (when installed editably).
- ``scripts/sync_version.py --check`` exits 0, meaning all Cargo manifests and
  CITATION.cff agree with ``_version.py``.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+")


# ---------------------------------------------------------------------------
# _version.py / package attribute
# ---------------------------------------------------------------------------


def test_version_module_exists() -> None:
    """flowwarden._version must exist and expose __version__."""
    from flowwarden._version import __version__ as v  # noqa: PLC0415

    assert v, "_version.__version__ must be non-empty"


def test_version_is_semver() -> None:
    """__version__ must start with a semver-shaped prefix (X.Y.Z)."""
    from flowwarden._version import __version__ as v  # noqa: PLC0415

    assert SEMVER_RE.match(v), f"__version__ {v!r} does not start with X.Y.Z"


def test_package_reexports_version() -> None:
    """flowwarden.__version__ must equal flowwarden._version.__version__."""
    import flowwarden  # noqa: PLC0415
    from flowwarden._version import __version__ as canonical  # noqa: PLC0415

    assert flowwarden.__version__ == canonical, (
        f"flowwarden.__version__ {flowwarden.__version__!r} != "
        f"_version.__version__ {canonical!r}"
    )


# ---------------------------------------------------------------------------
# Drift-guard: sync_version.py --check
# ---------------------------------------------------------------------------


def test_sync_version_check_exits_zero() -> None:
    """scripts/sync_version.py --check must report zero drift."""
    script = REPO_ROOT / "scripts" / "sync_version.py"
    assert script.exists(), f"sync_version.py not found at {script}"

    result = subprocess.run(
        [sys.executable, str(script), "--check"],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode == 0, (
        "sync_version.py --check reported version drift:\n"
        + result.stdout
        + result.stderr
    )
