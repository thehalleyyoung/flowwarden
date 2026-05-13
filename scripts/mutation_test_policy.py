#!/usr/bin/env python3
"""Run the policy-evaluator mutation harness from the command line.

Usage::

    python scripts/mutation_test_policy.py        # exit 0 iff all killed
    python scripts/mutation_test_policy.py -v     # always print the report

This is a thin wrapper around ``flowwarden._testing.mutation_policy`` —
see that module for the catalogue of mutations and killer fixtures, and
``tests/test_policy_mutation.py`` for the in-suite assertion. The CLI
exists so a developer can quickly iterate on a new mutation without
spinning up pytest.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running from a checkout without `pip install -e .`
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flowwarden._testing.mutation_policy import (  # noqa: E402
    render_report,
    run_mutation_round,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="always print the report (default: only on failure)")
    args = parser.parse_args(argv)

    reports = run_mutation_round()
    survivors = [r for r in reports if not r.killed and r.apply_error is None]
    apply_errors = [r for r in reports if r.apply_error is not None]
    failed = bool(survivors or apply_errors)

    if args.verbose or failed:
        print(render_report(reports))

    if failed:
        print(
            f"\nFAIL: {len(survivors)} surviving mutant(s), "
            f"{len(apply_errors)} apply error(s)",
            file=sys.stderr,
        )
        return 1

    print(f"OK: all {len(reports)} mutations killed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
