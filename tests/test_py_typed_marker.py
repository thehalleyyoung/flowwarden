"""PEP 561 ``py.typed`` marker regression test.

Step 14 of ``docs/100_STEPS.md``: flowwarden ships inline type
annotations, and downstream type checkers honour them only when a
``py.typed`` marker is present *inside the installed package*. This
test pins three things so a future refactor cannot silently strip the
PEP 561 advertisement:

1. The marker exists at ``flowwarden/py.typed`` next to ``__init__.py``
   in the source tree (and therefore ships with both editable and
   wheel installs).
2. ``importlib.resources`` can locate it under the installed package
   name — the same code path mypy and pyright take.
3. The ``[tool.setuptools.package-data]`` entry in ``pyproject.toml``
   lists ``py.typed`` so the wheel-build step does not drop it.
"""
from __future__ import annotations

import pathlib
from importlib import resources

import flowwarden


def test_py_typed_marker_lives_next_to_package_init() -> None:
    pkg_dir = pathlib.Path(flowwarden.__file__).resolve().parent
    marker = pkg_dir / "py.typed"
    assert marker.is_file(), (
        f"PEP 561 marker missing at {marker}; downstream type checkers "
        "will treat flowwarden as untyped."
    )


def test_py_typed_marker_is_resource_addressable() -> None:
    # ``importlib.resources`` is the canonical lookup path used by
    # mypy / pyright when locating the marker in an installed wheel.
    files = resources.files("flowwarden")
    marker = files / "py.typed"
    assert marker.is_file(), "flowwarden/py.typed not addressable via importlib.resources"


def test_py_typed_listed_in_pyproject_package_data() -> None:
    # Walk up from the installed package to the repo root only when
    # running from a source checkout. In a wheel-only environment
    # ``pyproject.toml`` is absent and the resource check above is
    # already authoritative, so we silently skip.
    pkg_dir = pathlib.Path(flowwarden.__file__).resolve().parent
    repo_root = pkg_dir.parent
    pyproject = repo_root / "pyproject.toml"
    if not pyproject.is_file():
        return
    text = pyproject.read_text(encoding="utf-8")
    assert "py.typed" in text, (
        "pyproject.toml does not list py.typed in [tool.setuptools.package-data]; "
        "the marker will be dropped from wheel builds."
    )
