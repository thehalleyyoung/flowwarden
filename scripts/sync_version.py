#!/usr/bin/env python3
"""Propagate the canonical version from ``flowwarden/_version.py`` to every
other place that needs it:

* ``Cargo.toml`` workspace members (all ``flowwarden-core/crates/*/Cargo.toml``
  and ``flowwarden-proxy/Cargo.toml``)
* ``CITATION.cff``  — the ``version:`` key

Usage
-----
Apply (rewrite all consumers)::

    python scripts/sync_version.py

Drift-guard (fail if any consumer is out of sync, no writes)::

    python scripts/sync_version.py --check

Exit codes
----------
0  All consumers are in sync (or were updated successfully).
1  One or more consumers were out of sync (--check mode only).
2  Unexpected error (e.g., file not found).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_canonical_version() -> str:
    """Read __version__ from flowwarden/_version.py without importing the package."""
    version_file = REPO_ROOT / "flowwarden" / "_version.py"
    text = version_file.read_text(encoding="utf-8")
    match = re.search(r'^__version__(?:\s*:\s*\w+)?\s*=\s*["\']([^"\']+)["\']', text, re.MULTILINE)
    if not match:
        sys.exit(f"ERROR: could not parse __version__ from {version_file}")
    return match.group(1)


def _patch_toml_version(path: Path, canonical: str, *, check: bool) -> bool:
    """Patch the first ``version = "…"`` line in a TOML file.

    Returns True if the file was already correct (no change needed).
    """
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(r'^(version\s*=\s*")[^"]+(")', re.MULTILINE)
    match = pattern.search(text)
    if not match:
        print(f"  SKIP  {path.relative_to(REPO_ROOT)} — no version field found")
        return True
    current = text[match.start(0):match.end(0)]
    expected = f'{match.group(1)}{canonical}{match.group(2)}'
    if current == expected:
        return True
    if check:
        print(f"  DRIFT {path.relative_to(REPO_ROOT)}: {current!r} != {expected!r}")
        return False
    new_text = pattern.sub(expected, text, count=1)
    path.write_text(new_text, encoding="utf-8")
    print(f"  OK    {path.relative_to(REPO_ROOT)} → {canonical}")
    return True


def _patch_citation_cff(path: Path, canonical: str, *, check: bool) -> bool:
    """Patch the ``version:`` key in CITATION.cff (YAML, not TOML)."""
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(r'^(version:\s*)[^\n]+', re.MULTILINE)
    match = pattern.search(text)
    if not match:
        print(f"  SKIP  {path.relative_to(REPO_ROOT)} — no version field found")
        return True
    current_line = match.group(0)
    expected_line = f"{match.group(1)}{canonical}"
    if current_line == expected_line:
        return True
    if check:
        print(f"  DRIFT {path.relative_to(REPO_ROOT)}: {current_line!r} != {expected_line!r}")
        return False
    new_text = pattern.sub(expected_line, text, count=1)
    path.write_text(new_text, encoding="utf-8")
    print(f"  OK    {path.relative_to(REPO_ROOT)} → {canonical}")
    return True


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 if any consumer is out of sync; do not write any files.",
    )
    args = parser.parse_args(argv)

    canonical = _load_canonical_version()
    print(f"Canonical version: {canonical}")

    consumers: list[tuple[Path, str]] = []

    # Rust crates
    for cargo_toml in sorted(REPO_ROOT.glob("flowwarden-core/crates/*/Cargo.toml")):
        consumers.append((cargo_toml, "toml"))
    proxy_cargo = REPO_ROOT / "flowwarden-proxy" / "Cargo.toml"
    if proxy_cargo.exists():
        consumers.append((proxy_cargo, "toml"))

    # CITATION.cff
    citation = REPO_ROOT / "CITATION.cff"
    if citation.exists():
        consumers.append((citation, "cff"))

    all_ok = True
    for path, kind in consumers:
        if kind == "toml":
            ok = _patch_toml_version(path, canonical, check=args.check)
        else:
            ok = _patch_citation_cff(path, canonical, check=args.check)
        if not ok:
            all_ok = False

    if not all_ok:
        print("\nVersion drift detected. Run `python scripts/sync_version.py` to fix.")
        return 1

    if args.check:
        print("All consumers are in sync.")
    else:
        print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
