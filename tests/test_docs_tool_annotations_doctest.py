"""Run the doctests embedded in ``docs/tool-annotations.md``.

Step **32** of ``docs/100_STEPS.md`` requires that every ``@tool``
example from the README also runs as a doctest. The canonical home of
those examples is ``docs/tool-annotations.md``; this test pipes that
file through the standard-library ``doctest`` module so prose and
behaviour cannot drift apart.
"""
from __future__ import annotations

import doctest
import os
from pathlib import Path

import pytest

DOC_PATH = Path(__file__).resolve().parent.parent / "docs" / "tool-annotations.md"


def test_tool_annotations_doc_exists() -> None:
    assert DOC_PATH.is_file(), f"missing {DOC_PATH}"


def test_tool_annotations_doctests() -> None:
    """Execute every ``>>>`` block in ``docs/tool-annotations.md``."""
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
    assert attempted > 0, "expected at least one doctest in tool-annotations.md"
    assert failures == 0, (
        f"{failures} doctest failure(s) in {DOC_PATH.name} "
        f"(of {attempted} attempted); re-run with "
        f"`python -m doctest {DOC_PATH} -v` for detail"
    )


def test_tool_annotations_covers_readme_examples() -> None:
    """Sanity: the README's @tool example identifiers appear in the doc.

    A weak but cheap guard against the doc silently drifting away from
    the README snippet at lines 110-125.
    """
    import re
    raw = DOC_PATH.read_text(encoding="utf-8")
    text = re.sub(r"\s+", " ", raw)
    for token in (
        "lookup_customer",
        "read_api_key",
        "send_email",
        'Label("pii", level="confidential")',
        'Label("secret", level="restricted")',
        'Label("external", role="sink")',
    ):
        assert token in text, f"README example token missing from doc: {token!r}"


if __name__ == "__main__":  # pragma: no cover - manual debugging entry point
    os.chdir(DOC_PATH.parent.parent)
    doctest.testfile(
        str(DOC_PATH),
        module_relative=False,
        optionflags=doctest.ELLIPSIS | doctest.NORMALIZE_WHITESPACE,
        verbose=True,
    )
