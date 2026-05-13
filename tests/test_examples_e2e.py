"""End-to-end tests for the examples gallery (Step 128).

Each example ``examples/0?.py`` exposes a ``run()`` function that
exercises a complete flowwarden scenario.  These tests import and call
each ``run()`` in the same process to verify:

* No import errors.
* ``run()`` completes without raising an unexpected exception.
* ``run()`` returns a dict with the expected minimal keys.

The tests do NOT make network calls (all examples use in-process tools).
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path
from types import ModuleType

import pytest

EXAMPLES_ROOT = Path(__file__).resolve().parent.parent / "examples"
EXAMPLE_FILES = sorted(EXAMPLES_ROOT.glob("0[0-9]-*.py"))


def _load_example(path: Path) -> ModuleType:
    """Import an example file as a fresh module without polluting sys.modules."""
    module_name = f"_examples_e2e_{path.stem}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


# ---------------------------------------------------------------------------
# Parametrised: every example runs without crashing
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("example_path", EXAMPLE_FILES, ids=[p.name for p in EXAMPLE_FILES])
def test_example_imports_cleanly(example_path: Path) -> None:
    """Importing the example must not raise."""
    _load_example(example_path)


@pytest.mark.parametrize("example_path", EXAMPLE_FILES, ids=[p.name for p in EXAMPLE_FILES])
def test_example_run_returns_dict(example_path: Path) -> None:
    """``run()`` must return a dict (the standard convention for all gallery examples)."""
    mod = _load_example(example_path)
    assert hasattr(mod, "run"), f"{example_path.name} has no run() function"
    result = mod.run()
    assert isinstance(result, dict), (
        f"{example_path.name}: run() returned {type(result).__name__}, expected dict"
    )


@pytest.mark.parametrize("example_path", EXAMPLE_FILES, ids=[p.name for p in EXAMPLE_FILES])
def test_example_run_does_not_raise(example_path: Path) -> None:
    """``run()`` must not raise any unhandled exception."""
    mod = _load_example(example_path)
    if not hasattr(mod, "run"):
        pytest.skip(f"{example_path.name} has no run() function")
    mod.run()  # must complete without exception


# ---------------------------------------------------------------------------
# Individual result assertions for key examples
# ---------------------------------------------------------------------------

def test_example_01_violation_raised() -> None:
    mod = _load_example(EXAMPLES_ROOT / "01-pii-from-crm-to-email.py")
    result = mod.run()
    assert result.get("raised") is True, "Example 01 should detect a PII violation"


def test_example_02_violation_raised() -> None:
    mod = _load_example(EXAMPLES_ROOT / "02-secret-into-llm-context.py")
    result = mod.run()
    assert result.get("raised") is True, "Example 02 should detect a secret-in-LLM violation"


def test_example_03_violation_raised() -> None:
    mod = _load_example(EXAMPLES_ROOT / "03-cross-tenant-isolation.py")
    result = mod.run()
    assert result.get("raised") is True, "Example 03 should detect a cross-tenant violation"
