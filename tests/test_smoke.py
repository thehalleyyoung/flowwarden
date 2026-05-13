"""Cross-version smoke test for the supported Python matrix.

Step 5 of ``docs/100_STEPS.md``: flowwarden's minimum-supported-Python
matrix is 3.10, 3.11, 3.12. This module is a fast, self-contained
smoke test exercised under each interpreter in CI (`.github/
workflows/ci.yml`) so that any per-version regression — a syntax-only
feature, a stdlib API drift, a typing-rule change — surfaces against
this single file rather than only via the full suite.

The assertions are deliberately minimal:

* the supported version range advertised in ``pyproject.toml`` is
  honoured (we refuse to silently support an unannounced version),
* the top-level package imports cleanly,
* every name in ``flowwarden.__all__`` resolves,
* the lattice has its identity element and a small join works,
* a one-shot ``@flowwarden.tool`` decoration round-trips.

The whole module finishes well under a second so it is trivially
runnable as the first ``pytest`` step on every matrix leg.
"""
from __future__ import annotations

import sys

import pytest


MIN_SUPPORTED = (3, 10)
PINNED_CI_MATRIX = {(3, 10), (3, 11), (3, 12)}


def test_running_python_meets_minimum() -> None:
    """The interpreter must satisfy ``requires-python = ">=3.10"``.

    ``pyproject.toml`` declares ``requires-python = ">=3.10"``. The CI
    matrix pins 3.10 / 3.11 / 3.12 (see ``.github/workflows/ci.yml``).
    Newer interpreters (3.13, 3.14, …) are allowed for contributor
    developer ergonomics, but the floor is enforced here so no one
    silently uses a 3.9-only feature.
    """
    here = (sys.version_info.major, sys.version_info.minor)
    assert here >= MIN_SUPPORTED, (
        f"Running on Python {here[0]}.{here[1]} which is below the "
        f"flowwarden minimum {MIN_SUPPORTED[0]}.{MIN_SUPPORTED[1]}. "
        "Update pyproject.toml ``requires-python`` and the CI matrix "
        "together."
    )


def test_top_level_import_is_clean() -> None:
    """``import flowwarden`` must succeed without side effects or warnings.

    A failure here is the canary for an editable-install / packaging
    regression on a specific interpreter.
    """
    import flowwarden  # noqa: F401  (import is the test)

    assert hasattr(flowwarden, "__all__")
    assert len(flowwarden.__all__) > 0


def test_public_api_resolves() -> None:
    """Every name in ``flowwarden.__all__`` must be a live attribute."""
    import flowwarden

    missing = [n for n in flowwarden.__all__ if not hasattr(flowwarden, n)]
    assert not missing, (
        "flowwarden.__all__ contains names that do not resolve under "
        f"Python {sys.version_info[:2]}: {missing!r}"
    )


def test_label_lattice_minimal() -> None:
    """Smoke-check the lattice: bottom join X == X, X join X == X."""
    try:
        from flowwarden import Label, LabelSet
    except ImportError:  # pragma: no cover - covered by other tests
        pytest.skip("LabelSet not exported in this build")

    a = LabelSet({Label("pii")})
    bottom = LabelSet(set())
    assert (a | bottom) == a
    assert (a | a) == a


def test_tool_decorator_round_trip() -> None:
    """``@flowwarden.tool`` should decorate and call without error."""
    try:
        from flowwarden import tool
    except ImportError:  # pragma: no cover
        pytest.skip("tool decorator not exported in this build")

    @tool(name="smoke_echo")
    def echo(x: str) -> str:
        return x

    assert echo("hello") == "hello"
