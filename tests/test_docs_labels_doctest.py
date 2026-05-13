"""Run the doctests embedded in ``docs/labels.md``.

Step **40** of ``docs/100_STEPS.md`` requires that every ``>>>`` block in
``docs/labels.md`` runs successfully under ``pytest``.  This test pipes the
Markdown file through the standard-library ``doctest`` module so prose and
behaviour cannot drift apart.
"""
from __future__ import annotations

import doctest
import os
from pathlib import Path

import pytest

DOC_PATH = Path(__file__).resolve().parent.parent / "docs" / "labels.md"


def test_labels_doc_exists() -> None:
    assert DOC_PATH.is_file(), f"missing {DOC_PATH}"


def test_labels_doctests() -> None:
    """Execute every ``>>>`` block in ``docs/labels.md``."""
    if not DOC_PATH.is_file():
        pytest.skip(f"{DOC_PATH} not present")

    failures, attempted = doctest.testfile(
        str(DOC_PATH),
        module_relative=False,
        optionflags=(
            doctest.ELLIPSIS
            | doctest.NORMALIZE_WHITESPACE
            | doctest.IGNORE_EXCEPTION_DETAIL
        ),
        verbose=False,
        report=False,
    )
    assert attempted > 0, "expected at least one doctest in labels.md"
    assert failures == 0, (
        f"{failures} doctest failure(s) in {DOC_PATH.name} "
        f"(of {attempted} attempted); re-run with "
        f"`python -m doctest {DOC_PATH} -v` for detail"
    )


def test_labels_doc_covers_key_concepts() -> None:
    """Sanity: key API names and concepts appear in the doc."""
    raw = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "Label",
        "LabelSet",
        "Lattice",
        "normalise",
        "flows_to",
        "matches_any",
        "level_value",
        "public",
        "internal",
        "confidential",
        "restricted",
        "secret",
    ):
        assert token in raw, f"key concept/API missing from labels.md: {token!r}"


if __name__ == "__main__":  # pragma: no cover - manual debugging entry point
    os.chdir(DOC_PATH.parent.parent)
    doctest.testfile(
        str(DOC_PATH),
        module_relative=False,
        optionflags=doctest.ELLIPSIS | doctest.NORMALIZE_WHITESPACE,
        verbose=True,
    )
