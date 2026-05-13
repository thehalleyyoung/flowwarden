#!/usr/bin/env python3
"""Run the audit-pack mutation harness from the command line.

Usage::

    python scripts/mutation_test_audit_pack.py               # exit 0 iff ≥80% killed
    python scripts/mutation_test_audit_pack.py -v            # always print report
    python scripts/mutation_test_audit_pack.py --threshold 0.9  # stricter gate

This is a thin wrapper around ``flowwarden._testing.mutation_audit_pack``
— see that module for the mutation catalogue, killer fixtures, and
``tests/test_audit_pack_mutation.py`` for the in-suite assertion. The
CLI exists so a developer can quickly iterate on a new mutation without
spinning up pytest.

Exit codes
----------
0 — all mutations killed (or kill rate ≥ threshold) and no apply errors.
1 — one or more mutants survived, or apply errors were detected, or the
    kill rate fell below the configured threshold.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running from a checkout without ``pip install -e .``
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flowwarden._testing.mutation_audit_pack import (  # noqa: E402
    audit_pack_mutations,
    killer_fixtures,
    render_report,
    run_mutation_round,
)

_DEFAULT_THRESHOLD = 0.80


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="always print the full report (default: only on failure)",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=_DEFAULT_THRESHOLD,
        metavar="RATE",
        help=(
            "minimum kill rate to consider the suite passing "
            f"(default: {_DEFAULT_THRESHOLD})"
        ),
    )
    args = parser.parse_args(argv)

    reports = run_mutation_round()

    apply_errors = [r for r in reports if r.apply_error is not None]
    applied = [r for r in reports if r.apply_error is None]
    killed = [r for r in applied if r.killed]
    survivors = [r for r in applied if not r.killed]

    kill_rate = len(killed) / len(applied) if applied else 0.0

    failed = bool(apply_errors) or (kill_rate < args.threshold)

    if args.verbose or failed:
        print(render_report(reports))

    if apply_errors:
        print(
            f"\nFAIL: {len(apply_errors)} mutation(s) could not be applied "
            "(needle drifted — update the harness or fix the source).",
            file=sys.stderr,
        )

    if kill_rate < args.threshold:
        print(
            f"\nFAIL: kill rate {kill_rate:.0%} is below threshold "
            f"{args.threshold:.0%}. "
            f"{len(survivors)} mutant(s) survived: "
            + ", ".join(r.mutation.name for r in survivors),
            file=sys.stderr,
        )

    if failed:
        return 1

    print(
        f"OK: {len(killed)}/{len(applied)} mutations killed "
        f"(kill rate {kill_rate:.0%} ≥ {args.threshold:.0%})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
