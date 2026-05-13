"""Generate a GitHub Actions job-summary Markdown block from SARIF comparison.

Usage (standalone)::

    python -m flowwarden.ci.workflow_summary \\
        --sarif current.sarif.json \\
        [--baseline baseline.sarif.json] \\
        [--output GITHUB_STEP_SUMMARY]

The module also provides :func:`generate_summary` and
:func:`write_step_summary` for programmatic use inside the CI pipeline.

Integrates with ``action.yml`` via the ``flowwarden ci scan --step-summary``
flag (implemented in :mod:`flowwarden.ci.github_action`).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from .sarif import diff_against_baseline, extract_baseline, iter_results, summarise
from .github_action import to_step_summary


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def generate_summary(
    current_sarif: dict,
    baseline_sarif: dict | None = None,
    *,
    new_only: bool = False,
) -> str:
    """Return a Markdown job-summary block for *current_sarif*.

    If *baseline_sarif* is provided the results are annotated with
    ``baselineState`` (``new`` / ``unchanged`` / ``absent``) before
    rendering.  When *new_only* is ``True`` only new findings appear in
    the table.

    Args:
        current_sarif:  A SARIF 2.1.0 document (as a Python dict) produced
                        by the current run.
        baseline_sarif: Optional prior-run SARIF document to diff against.
        new_only:       When *True* and a baseline is provided, suppress
                        unchanged results from the rendered table.

    Returns:
        A Markdown string suitable for appending to ``$GITHUB_STEP_SUMMARY``.
    """
    sarif = current_sarif
    if baseline_sarif is not None:
        baseline_dict = extract_baseline(baseline_sarif)
        sarif = diff_against_baseline(sarif, baseline_dict, only_new=new_only)
    return to_step_summary(sarif)


def write_step_summary(
    current_sarif: dict,
    baseline_sarif: dict | None = None,
    *,
    new_only: bool = False,
    output_path: str | os.PathLike[str] | None = None,
) -> int:
    """Write the Markdown summary to *output_path* or ``$GITHUB_STEP_SUMMARY``.

    Args:
        current_sarif:  Current-run SARIF document.
        baseline_sarif: Optional baseline SARIF for diff.
        new_only:       Suppress unchanged results when *True*.
        output_path:    Destination file path.  Defaults to the value of the
                        ``GITHUB_STEP_SUMMARY`` environment variable.  If
                        neither is set, the summary is written to *stdout*.

    Returns:
        0 on success, 1 if no output path is available (written to stdout).
    """
    md = generate_summary(current_sarif, baseline_sarif, new_only=new_only)
    dest = output_path or os.environ.get("GITHUB_STEP_SUMMARY")
    if dest:
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "a", encoding="utf-8") as fh:
            fh.write(md)
        return 0
    sys.stdout.write(md)
    return 0


def compare_sarif(
    current_sarif: dict,
    baseline_sarif: dict,
    *,
    new_only: bool = False,
) -> dict:
    """Return a new SARIF document with ``baselineState`` annotations.

    Convenience wrapper around :func:`flowwarden.ci.sarif.diff_against_baseline`.

    Args:
        current_sarif:  Current-run SARIF document.
        baseline_sarif: Baseline SARIF document to compare against.
        new_only:       When *True* drop unchanged/absent results.

    Returns:
        Annotated SARIF dict.
    """
    return diff_against_baseline(current_sarif, extract_baseline(baseline_sarif), only_new=new_only)


def count_by_state(sarif: dict) -> dict[str, int]:
    """Return a dict of ``{new, unchanged, absent, total}`` counts.

    Args:
        sarif: SARIF document (optionally annotated with ``baselineState``).

    Returns:
        Dict with keys ``new``, ``unchanged``, ``absent``, ``total``.
    """
    counts: dict[str, int] = {"new": 0, "unchanged": 0, "absent": 0, "total": 0}
    for r in iter_results(sarif):
        state = r.get("baselineState", "new")
        counts[state] = counts.get(state, 0) + 1
        counts["total"] += 1
    return counts


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m flowwarden.ci.workflow_summary",
        description="Generate a GitHub Actions job-summary Markdown block from a SARIF comparison.",
    )
    p.add_argument("--sarif", required=True, help="Path to the current SARIF file.")
    p.add_argument("--baseline", default=None, help="Path to a baseline SARIF file for diff.")
    p.add_argument(
        "--new-only",
        action="store_true",
        default=False,
        help="When set, only new (not in baseline) findings are rendered.",
    )
    p.add_argument(
        "--output",
        default=None,
        help="Destination path (appended to).  Defaults to $GITHUB_STEP_SUMMARY or stdout.",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    current_sarif = json.loads(Path(args.sarif).read_text(encoding="utf-8"))
    baseline_sarif: dict | None = None
    if args.baseline:
        baseline_sarif = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    return write_step_summary(
        current_sarif,
        baseline_sarif,
        new_only=args.new_only,
        output_path=args.output,
    )


if __name__ == "__main__":
    raise SystemExit(main())
