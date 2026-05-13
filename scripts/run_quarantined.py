#!/usr/bin/env python3
"""Nightly retry runner for quarantined tests.

Implements 100_STEPS.md §45. Reads ``tests/QUARANTINE.toml``, runs each
listed test up to ``FW_QUARANTINE_RUNS`` times (default: 100), and reports
the empirical failure rate alongside each entry's declared ``max_fail_rate``
budget. Intended to be wired into the §51 nightly extended CI job, but is
fully runnable on a developer machine:

    python scripts/run_quarantined.py
    python scripts/run_quarantined.py --runs 25
    python scripts/run_quarantined.py --report quarantine-report.json

Exit codes
----------

* ``0`` — every entry's empirical failure rate is at or below its declared
  budget AND no entry has expired.
* ``1`` — at least one entry exceeded its budget or has expired. The script
  always tries every entry before exiting (so a single bad entry doesn't
  hide others).
* ``2`` — the manifest itself failed to load or contained structural errors.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from _flowwarden_quarantine_plugin import (  # noqa: E402  type: ignore[import-not-found]
    _load_manifest,
    validate_entry,
)


@dataclass
class _Result:
    nodeid: str
    runs: int = 0
    failures: int = 0
    declared_max_fail_rate: float = 0.0
    expired: bool = False
    structural_errors: List[str] = field(default_factory=list)
    durations_s: List[float] = field(default_factory=list)

    @property
    def empirical_fail_rate(self) -> float:
        return (self.failures / self.runs) if self.runs else 0.0

    @property
    def passed_budget(self) -> bool:
        return (
            not self.expired
            and not self.structural_errors
            and self.empirical_fail_rate <= self.declared_max_fail_rate
        )

    def as_dict(self) -> dict:
        return {
            "nodeid": self.nodeid,
            "runs": self.runs,
            "failures": self.failures,
            "empirical_fail_rate": round(self.empirical_fail_rate, 6),
            "declared_max_fail_rate": self.declared_max_fail_rate,
            "expired": self.expired,
            "structural_errors": self.structural_errors,
            "passed_budget": self.passed_budget,
            "mean_duration_s": (
                round(sum(self.durations_s) / len(self.durations_s), 4)
                if self.durations_s
                else None
            ),
        }


def _run_one(nodeid: str, *, pytest_args: List[str]) -> tuple[bool, float]:
    """Run a single nodeid via pytest. Returns (passed, duration_seconds)."""
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "--run-quarantined",
        "-q",
        "--no-header",
        "--tb=no",
        nodeid,
        *pytest_args,
    ]
    start = _dt.datetime.now()
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    duration = (_dt.datetime.now() - start).total_seconds()
    return proc.returncode == 0, duration


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runs",
        type=int,
        default=int(os.environ.get("FW_QUARANTINE_RUNS", "100")),
        help="Number of times to invoke each quarantined test (default: 100).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=ROOT / "quarantine-report.json",
        help="Path to write the JSON summary report.",
    )
    parser.add_argument(
        "--pytest-arg",
        action="append",
        default=[],
        dest="pytest_args",
        help="Extra args to forward to pytest (repeatable).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=(
            "Override the manifest path (default: tests/QUARANTINE.toml). "
            "Useful for testing and for ad-hoc one-off retry runs."
        ),
    )
    args = parser.parse_args(argv)

    try:
        if args.manifest is not None:
            os.environ["FW_QUARANTINE_MANIFEST"] = str(args.manifest.resolve())
            entries = _load_manifest(args.manifest)
        else:
            entries = _load_manifest()
    except Exception as exc:
        print(f"FATAL: failed to load tests/QUARANTINE.toml: {exc}", file=sys.stderr)
        return 2

    today = _dt.date.today()
    results: List[_Result] = []
    overall_ok = True

    if not entries:
        report = {
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "runs_per_entry": args.runs,
            "entries": [],
            "summary": {"total": 0, "passed": 0, "failed": 0},
        }
        args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("No quarantined entries; nothing to do.")
        return 0

    for entry in entries:
        nodeid = entry.get("nodeid", "<no-nodeid>")
        result = _Result(
            nodeid=nodeid,
            declared_max_fail_rate=float(entry.get("max_fail_rate", 0.0)),
        )

        errs = validate_entry(entry, today=today)
        if errs:
            result.structural_errors = errs
            overall_ok = False
            results.append(result)
            print(f"[FAIL] {nodeid}: structural errors: {'; '.join(errs)}")
            continue

        # Already enforced by validate_entry, but track separately for the report.
        try:
            expires = _dt.date.fromisoformat(str(entry["expires"]))
            if expires < today:
                result.expired = True
                overall_ok = False
        except ValueError:
            pass

        if result.expired:
            results.append(result)
            print(f"[FAIL] {nodeid}: quarantine expired on {entry['expires']}")
            continue

        for _ in range(args.runs):
            passed, duration = _run_one(nodeid, pytest_args=args.pytest_args)
            result.runs += 1
            result.durations_s.append(duration)
            if not passed:
                result.failures += 1

        if not result.passed_budget:
            overall_ok = False
            print(
                f"[FAIL] {nodeid}: {result.failures}/{result.runs} failed "
                f"(empirical {result.empirical_fail_rate:.4f} > budget "
                f"{result.declared_max_fail_rate:.4f})"
            )
        else:
            print(
                f"[ OK ] {nodeid}: {result.failures}/{result.runs} failed "
                f"(empirical {result.empirical_fail_rate:.4f} <= budget "
                f"{result.declared_max_fail_rate:.4f})"
            )
        results.append(result)

    summary = {
        "total": len(results),
        "passed": sum(1 for r in results if r.passed_budget),
        "failed": sum(1 for r in results if not r.passed_budget),
    }
    report = {
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "runs_per_entry": args.runs,
        "entries": [r.as_dict() for r in results],
        "summary": summary,
    }
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nReport: {args.report} ({summary['passed']}/{summary['total']} ok)")
    return 0 if overall_ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
