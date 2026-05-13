#!/usr/bin/env python3
"""Per-module coverage floor enforcement (100_STEPS.md §34).

``coverage.py``'s ``fail_under`` option enforces a single project-wide
threshold. The 100_STEPS roadmap calls for the *core* modules — label
algebra, marker codec, policy parser/evaluator, calibration, embedding,
transparency log, and attestation — to be held to a higher standard
(target: 90%) than the rest of the tree (CLI plumbing, optional
adapters, experimental wrappers).

This script reads a ``coverage.xml`` Cobertura report (which CI
already produces via ``coverage xml``) and verifies that:

1. Total coverage is at or above ``--total-floor`` (default 78%).
2. Every module listed in ``CORE_MODULES`` is at or above
   ``--core-floor`` (default 86%, target 90%).
3. Every module listed in ``HARDENING_MODULES`` is at or above
   ``--hardening-floor`` (default 80%) — modules that are core-adjacent
   and *should* hit 90% next quarter, but are not there yet.

Usage:
    python scripts/check_coverage.py [coverage.xml]
    python scripts/check_coverage.py --core-floor 92 coverage.xml

The exit status is non-zero if any floor is violated, and a human
readable report is printed to stdout in either case so CI logs are
useful.
"""
from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Modules whose correctness is load-bearing for FW-IFC. New core modules
# should be added here as they appear (e.g. once a Rust-shim module
# becomes part of the authoritative path). Keep this list short and
# meaningful — promoting a module to "core" is a commitment to keep it
# at >= core-floor coverage.
CORE_MODULES: tuple[str, ...] = (
    "flowwarden/labels.py",
    "flowwarden/policy.py",
    "flowwarden/sidechannel.py",
    "flowwarden/calibration.py",
    "flowwarden/embedding.py",
    "flowwarden/transparency.py",
    "flowwarden/canonical.py",
    "flowwarden/spec.py",
    "flowwarden/provenance/attestation.py",
    "flowwarden/provenance/ed25519.py",
    "flowwarden/provenance/graph.py",
    "flowwarden/provenance/policy_check.py",
)

# Adjacent surface that is on a glide path to >= core-floor but is not
# expected to clear it on every commit yet. Floor is intentionally
# lower; intent is to ratchet it upward as gaps are closed.
HARDENING_MODULES: tuple[str, ...] = (
    "flowwarden/runtime/__init__.py",
    "flowwarden/static/__init__.py",
    "flowwarden/regression.py",
    "flowwarden/replay.py",
    "flowwarden/runlog.py",
    "flowwarden/visualize.py",
    "flowwarden/presets.py",
    "flowwarden/spec_changelog.py",
    "flowwarden/provenance/signing.py",
)


def _load_file_rates(xml_path: Path) -> dict[str, float]:
    """Return ``{normalized_path: line_rate_percent}`` from Cobertura XML."""
    root = ET.parse(xml_path).getroot()
    rates: dict[str, float] = {}
    # Cobertura puts <package><classes><class filename="..." line-rate="..."/>
    for cls in root.iter("class"):
        filename = cls.get("filename") or ""
        line_rate = cls.get("line-rate")
        if not filename or line_rate is None:
            continue
        # ``coverage xml`` writes paths relative to the source root
        # configured under ``[tool.coverage.run] source``. With
        # ``source = ["flowwarden"]`` it strips the leading
        # ``flowwarden/``; re-add it so the lookup table matches the
        # human-readable identifiers in CORE_MODULES / HARDENING_MODULES.
        norm = filename.replace("\\", "/")
        if not norm.startswith("flowwarden/"):
            norm = f"flowwarden/{norm}"
        rates[norm] = float(line_rate) * 100.0
    return rates


def _check_floor(
    rates: dict[str, float], modules: tuple[str, ...], floor: float, label: str
) -> list[str]:
    """Return a list of human-readable violation messages (empty == OK)."""
    failures: list[str] = []
    for mod in modules:
        if mod not in rates:
            failures.append(
                f"  ! {label}: {mod} missing from coverage report "
                "(file removed? not exercised? source path mismatch?)"
            )
            continue
        pct = rates[mod]
        marker = "OK " if pct >= floor else "FAIL"
        line = f"  {marker} {label}: {mod}: {pct:5.1f}% (floor {floor:.1f}%)"
        print(line)
        if pct < floor:
            failures.append(line)
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "xml",
        nargs="?",
        default="coverage.xml",
        type=Path,
        help="Path to Cobertura coverage XML (default: coverage.xml).",
    )
    parser.add_argument("--total-floor", type=float, default=81.0)
    parser.add_argument(
        "--core-floor",
        type=float,
        default=86.0,
        help=(
            "Floor for CORE_MODULES. Initial baseline floor is 86% "
            "(set just below the lowest core module at the time the "
            "100_STEPS.md §34 work landed: flowwarden/policy.py at "
            "~87%). Ratchet upward toward 90% as gaps are closed. "
            "Bumping this *down* without recording why in CHANGELOG.md "
            "is a code smell."
        ),
    )
    parser.add_argument("--hardening-floor", type=float, default=80.0)
    args = parser.parse_args(argv)

    if not args.xml.exists():
        print(f"error: {args.xml} not found; run `coverage xml` first.", file=sys.stderr)
        return 2

    root = ET.parse(args.xml).getroot()
    total = float(root.get("line-rate", "0")) * 100.0
    rates = _load_file_rates(args.xml)

    print(f"== Coverage floors (100_STEPS.md §34) ==")
    print(f"Total: {total:5.1f}% (floor {args.total_floor:.1f}%)")
    print()
    print("Core modules (target 90%):")
    core_fail = _check_floor(rates, CORE_MODULES, args.core_floor, "core")
    print()
    print("Hardening modules (target 80%, ratcheting toward 90%):")
    hard_fail = _check_floor(rates, HARDENING_MODULES, args.hardening_floor, "hard")
    print()

    failures: list[str] = []
    if total < args.total_floor:
        failures.append(
            f"  ! TOTAL: {total:.1f}% < floor {args.total_floor:.1f}%"
        )
    failures.extend(core_fail)
    failures.extend(hard_fail)

    if failures:
        print("FAILED:")
        for f in failures:
            print(f)
        return 1
    print("All coverage floors satisfied.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
