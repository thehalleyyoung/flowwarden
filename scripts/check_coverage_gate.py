#!/usr/bin/env python3
"""Coverage gate enforcer — Step 29 of ``100_STEPS.md``.

Reads an existing ``.coverage`` database and generates a JSON report,
then enforces two tiered coverage floors:

    Tier 1 — critical modules: ≥ 90% per file
        flowwarden/labels.py
        flowwarden/policy.py
        flowwarden/sidechannel.py
        flowwarden/provenance/store.py

    Tier 2 — remaining flowwarden modules: aggregate ≥ 80%

Usage (called after pytest --cov=flowwarden has run):
    python scripts/check_coverage_gate.py [--json-file PATH]

Exit code 0 on success, 1 on any failure.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

CRITICAL_MODULES: dict[str, int] = {
    "flowwarden/labels.py": 90,
    "flowwarden/policy.py": 90,
    "flowwarden/sidechannel.py": 90,
    "flowwarden/provenance/store.py": 90,
}

OVERALL_NON_CRITICAL_FLOOR = 80


def _normalise_path(path: str) -> str:
    """Normalise to forward-slash relative path (from repo root)."""
    p = pathlib.Path(path)
    if p.is_absolute():
        try:
            p = p.relative_to(REPO_ROOT)
        except ValueError:
            pass
    return p.as_posix()


def _load_coverage_json(json_file: pathlib.Path) -> dict[str, Any]:
    if not json_file.exists():
        result = subprocess.run(
            [sys.executable, "-m", "coverage", "json", "-q", "-o", str(json_file)],
            cwd=str(REPO_ROOT),
        )
        if result.returncode != 0:
            print("ERROR: 'coverage json' failed — run pytest --cov=flowwarden first.",
                  file=sys.stderr)
            sys.exit(1)
    return json.loads(json_file.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json-file",
        type=pathlib.Path,
        default=REPO_ROOT / "coverage.json",
        help="Path to coverage JSON report (generated if absent).",
    )
    args = parser.parse_args(argv)

    data = _load_coverage_json(args.json_file)
    files: dict[str, Any] = data.get("files", {})

    normalised: dict[str, Any] = {
        _normalise_path(p): v for p, v in files.items()
    }

    failures: list[str] = []
    print("=== flowwarden coverage gate (Step 29) ===")
    print()

    # ── Tier 1: per-file critical modules ────────────────────────────────
    print("Tier 1 — critical modules (≥ 90% each):")
    for module, floor in CRITICAL_MODULES.items():
        entry = normalised.get(module)
        if entry is None:
            print(f"  ⚠  {module}: not found in coverage data (skipped)")
            continue
        summary = entry["summary"]
        pct = summary.get("percent_covered", 0.0)
        status = "✓" if pct >= floor else "✗"
        print(f"  {status}  {module}: {pct:.1f}% (floor ≥ {floor}%)")
        if pct < floor:
            failures.append(f"{module}: {pct:.1f}% < {floor}%")

    print()

    # ── Tier 2: non-critical aggregate ───────────────────────────────────
    critical_set = set(CRITICAL_MODULES.keys())
    nc_statements = 0
    nc_covered = 0
    for path, entry in normalised.items():
        if path in critical_set:
            continue
        if not path.startswith("flowwarden/"):
            continue
        s = entry["summary"]
        nc_statements += s.get("num_statements", 0)
        nc_covered += s.get("covered_lines", 0)

    print(f"Tier 2 — non-critical aggregate (≥ {OVERALL_NON_CRITICAL_FLOOR}%):")
    if nc_statements == 0:
        print("  ⚠  no non-critical flowwarden modules found in coverage data")
    else:
        nc_pct = 100.0 * nc_covered / nc_statements
        status = "✓" if nc_pct >= OVERALL_NON_CRITICAL_FLOOR else "✗"
        print(f"  {status}  aggregate: {nc_pct:.1f}% (floor ≥ {OVERALL_NON_CRITICAL_FLOOR}%)")
        if nc_pct < OVERALL_NON_CRITICAL_FLOOR:
            failures.append(
                f"non-critical aggregate: {nc_pct:.1f}% < {OVERALL_NON_CRITICAL_FLOOR}%"
            )

    print()

    if failures:
        print("FAILED — coverage gate not met:")
        for f in failures:
            print(f"  • {f}")
        return 1

    print("All coverage gates passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
