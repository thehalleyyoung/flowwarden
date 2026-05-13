"""Run the doctests embedded in ``docs/provenance.md``.

Step **89** of ``docs/100_STEPS.md`` requires documenting the provenance
graph format with a worked end-to-end example.  This test pipes the
Markdown file through the standard-library ``doctest`` module so prose
and behaviour cannot drift apart.
"""
from __future__ import annotations

import doctest
import os
from pathlib import Path

import pytest

DOC_PATH = Path(__file__).resolve().parent.parent / "docs" / "provenance.md"


def test_provenance_doc_exists() -> None:
    assert DOC_PATH.is_file(), f"missing {DOC_PATH}"


def test_provenance_doctests() -> None:
    """Execute every ``>>>`` block in ``docs/provenance.md``."""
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
    assert attempted > 0, "expected at least one doctest in provenance.md"
    assert failures == 0, (
        f"{failures} doctest failure(s) in {DOC_PATH.name} "
        f"(of {attempted} attempted); re-run with "
        f"`python -m doctest {DOC_PATH} -v` for detail"
    )


def test_provenance_doc_covers_key_concepts() -> None:
    """Sanity: key API names and concepts appear in the doc."""
    raw = DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "ProvenanceGraph",
        "ProvenanceNode",
        "ProvenanceEdge",
        "ProvenanceStore",
        "InMemoryBackend",
        "to_dot",
        "to_mermaid",
        "schema_version",
        "label_inheritance",
        "byte_range",
        "policy_decision",
        "FORBID",
        "coverage",
        "DAGInvariantError",
    ):
        assert token in raw, f"key concept/API missing from provenance.md: {token!r}"


if __name__ == "__main__":  # pragma: no cover - manual debugging entry point
    os.chdir(DOC_PATH.parent.parent)
    doctest.testfile(
        str(DOC_PATH),
        module_relative=False,
        optionflags=doctest.ELLIPSIS | doctest.NORMALIZE_WHITESPACE,
        verbose=True,
    )
