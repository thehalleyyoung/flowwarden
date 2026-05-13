"""Golden snapshot of the user-visible ``@tool`` decorator API surface.

This test pins the publicly observable contract of the decorator and
its accompanying types (``ToolSpec``, ``ToolResult``, ``DeclaredLabels``)
so that any change to the surface is an *intentional* update rather
than a silent regression.

Covered:

* ``flowwarden.tool`` factory signature.
* The set of attributes exposed by the wrapper a ``@tool``-decorated
  callable becomes (e.g. ``__flowwarden_tool__``, ``declared_labels``,
  ``__wrapped__``).
* The public attribute / method names of ``ToolSpec``, ``ToolResult``,
  ``DeclaredLabels``.
* Re-exports from the top-level ``flowwarden`` package related to
  ``@tool``.

To intentionally update the golden snapshot::

    UPDATE_GOLDENS=1 pytest tests/test_tool_decorator_api_golden.py
"""

from __future__ import annotations

import difflib
import inspect
import os
from pathlib import Path

import pytest

import flowwarden
from flowwarden.tools import (
    DeclaredLabels,
    ToolResult,
    ToolSpec,
    clear_registry,
    tool,
)


GOLDEN_PATH = (
    Path(__file__).resolve().parent
    / "golden"
    / "tool_decorator_api.txt"
)


def _public_members(obj: object) -> list[str]:
    """Return the sorted list of non-dunder, non-private names on *obj*."""
    return sorted(
        n
        for n in dir(obj)
        if not n.startswith("_")
    )


def _format_signature(target: object, name: str) -> str:
    sig = inspect.signature(target)  # type: ignore[arg-type]
    return f"{name}{sig}"


def _build_snapshot() -> str:
    lines: list[str] = []

    lines.append("# flowwarden @tool decorator -- user-visible API snapshot")
    lines.append("# This file is a golden snapshot. Update intentionally with")
    lines.append("# UPDATE_GOLDENS=1 pytest tests/test_tool_decorator_api_golden.py")
    lines.append("")

    lines.append("## flowwarden.tool factory")
    lines.append(_format_signature(tool, "tool"))
    lines.append("")

    # Decorate a representative function and snapshot the wrapper surface.
    clear_registry()

    @tool(returns="pii", accepts={"x": "external"}, name="snap_tool")
    def _snap(x: str, y: int = 0) -> str:
        """Snapshot tool docstring."""
        return f"{x}{y}"

    lines.append("## Wrapper attributes exposed on a @tool-decorated callable")
    wrapper_attrs = sorted(
        a for a in dir(_snap)
        if a in {
            "__flowwarden_tool__",
            "__wrapped__",
            "__name__",
            "__qualname__",
            "__doc__",
            "__module__",
            "declared_labels",
        }
    )
    for attr in wrapper_attrs:
        lines.append(f"- {attr}")
    lines.append("")

    spec = _snap.__flowwarden_tool__  # type: ignore[attr-defined]
    lines.append("## type(_snap.__flowwarden_tool__)")
    lines.append(type(spec).__name__)
    lines.append("")

    lines.append("## ToolSpec public members")
    for n in _public_members(ToolSpec):
        lines.append(f"- {n}")
    lines.append("")

    lines.append("## ToolSpec fields (dataclass)")
    for f in ToolSpec.__dataclass_fields__.values():  # type: ignore[attr-defined]
        lines.append(f"- {f.name}")
    lines.append("")

    lines.append("## ToolSpec method signatures")
    for method_name in (
        "declared_labels",
        "labels_for_result",
        "accepted_labels",
    ):
        method = getattr(ToolSpec, method_name)
        lines.append(_format_signature(method, f"ToolSpec.{method_name}"))
    lines.append("")

    lines.append("## ToolResult public members")
    for n in _public_members(ToolResult):
        lines.append(f"- {n}")
    lines.append("")

    lines.append("## ToolResult fields (dataclass-style)")
    for f in ToolResult.__dataclass_fields__.values():  # type: ignore[attr-defined]
        if f.name.startswith("_"):
            continue
        lines.append(f"- {f.name}")
    lines.append("")

    lines.append("## DeclaredLabels public members")
    for n in _public_members(DeclaredLabels):
        lines.append(f"- {n}")
    lines.append("")

    lines.append("## DeclaredLabels fields")
    for f in DeclaredLabels.__dataclass_fields__.values():  # type: ignore[attr-defined]
        lines.append(f"- {f.name}")
    lines.append("")

    lines.append("## Top-level re-exports relevant to @tool")
    relevant = sorted(
        n for n in flowwarden.__all__
        if n
        in {
            "tool",
            "ToolSpec",
            "ToolResult",
            "DeclaredLabels",
            "get_tool_registry",
        }
    )
    for n in relevant:
        lines.append(f"- flowwarden.{n}")
    lines.append("")

    clear_registry()

    return "\n".join(lines) + "\n"


def _check_golden(actual: str) -> None:
    if os.environ.get("UPDATE_GOLDENS") == "1":
        GOLDEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN_PATH.write_text(actual, encoding="utf-8")
        return
    assert GOLDEN_PATH.exists(), (
        f"Missing golden file {GOLDEN_PATH}; rerun with UPDATE_GOLDENS=1 "
        "to create it."
    )
    expected = GOLDEN_PATH.read_text(encoding="utf-8")
    if expected != actual:
        diff = "\n".join(
            difflib.unified_diff(
                expected.splitlines(),
                actual.splitlines(),
                fromfile="golden/tool_decorator_api.txt",
                tofile="actual",
                lineterm="",
            )
        )
        pytest.fail(
            "Decorator API surface drifted from the golden snapshot.\n"
            "Re-run with UPDATE_GOLDENS=1 if the change is intentional.\n\n"
            f"{diff}"
        )


def test_tool_decorator_api_snapshot() -> None:
    actual = _build_snapshot()
    _check_golden(actual)


def test_wrapper_preserves_callability_and_metadata() -> None:
    """Sanity: wrapper still callable and carries expected attributes.

    This is in addition to the textual snapshot so that a future
    refactor that *technically* keeps the same names on the wrapper
    can't accidentally break the decorator's runtime contract.
    """
    clear_registry()

    @tool(returns="pii")
    def my_tool(x: str) -> str:
        """My tool docstring."""
        return x.upper()

    assert my_tool("hi") == "HI"
    assert my_tool.__name__ == "my_tool"
    assert my_tool.__doc__ == "My tool docstring."
    assert my_tool.__wrapped__ is not my_tool  # functools.wraps target
    assert isinstance(my_tool.__flowwarden_tool__, ToolSpec)  # type: ignore[attr-defined]
    declared = my_tool.declared_labels()  # type: ignore[attr-defined]
    assert isinstance(declared, DeclaredLabels)
    assert "pii" in declared.names()
    clear_registry()
