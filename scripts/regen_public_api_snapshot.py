#!/usr/bin/env python3
"""Regenerate or check ``tests/fixtures/public_api/snapshot.json``.

The snapshot pins the v0.1 stable public API surface so that
``tests/test_public_api_contract.py`` can detect accidental drift.

Regenerate (intentionally, after extending STABLE_API)::

    python3 scripts/regen_public_api_snapshot.py

Check for drift without writing (used by CI)::

    python3 scripts/regen_public_api_snapshot.py --check

In ``--check`` mode the script exits non-zero if any stable symbol was
**removed** or **renamed** from the snapshot; additions (new symbols) are
always backward-compatible and allowed.  Signature changes on existing
symbols are also flagged.
"""
from __future__ import annotations

import argparse
import inspect
import json
import sys
from pathlib import Path

import flowwarden


SNAPSHOT_PATH = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "public_api"
    / "snapshot.json"
)


def _kind_and_signature(name: str):
    obj = getattr(flowwarden, name)
    if inspect.isclass(obj):
        kind = "class"
    elif callable(obj):
        kind = "callable"
    else:
        kind = type(obj).__name__
    sig = None
    if kind in ("class", "callable"):
        try:
            sig = str(inspect.signature(obj))
        except (TypeError, ValueError):
            sig = None
    return kind, sig


def build() -> dict:
    stable = {}
    for name in sorted(flowwarden.STABLE_API):
        kind, sig = _kind_and_signature(name)
        stable[name] = {"kind": kind, "signature": sig}
    return {
        "spec_version": "0.1",
        "stable": stable,
        "experimental": sorted(flowwarden.EXPERIMENTAL_API),
        "spec": sorted(flowwarden.SPEC_API),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate or check the public API snapshot.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "Compare the live STABLE_API against the snapshot and exit 1 if "
            "any symbol was removed or renamed, or if any recorded signature "
            "changed.  Additions are allowed (backward-compatible)."
        ),
    )
    args = parser.parse_args()

    payload = build()

    if args.check:
        return _check(payload)

    SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT_PATH.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {SNAPSHOT_PATH}")
    return 0


def _check(live: dict) -> int:
    """Return 0 if no breaking changes detected, 1 otherwise."""
    if not SNAPSHOT_PATH.exists():
        print(
            f"ERROR: snapshot missing at {SNAPSHOT_PATH}. "
            "Run scripts/regen_public_api_snapshot.py (without --check) first.",
            file=sys.stderr,
        )
        return 1

    snap = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    snap_stable: dict = snap.get("stable", {})
    live_stable: dict = live.get("stable", {})

    errors: list[str] = []

    # Removals / renames are breaking; additions are fine.
    removed = sorted(set(snap_stable) - set(live_stable))
    if removed:
        errors.append(f"REMOVED stable symbols (breaking): {removed}")

    # Signature changes on still-present symbols are breaking.
    for name in sorted(set(snap_stable) & set(live_stable)):
        expected = snap_stable[name]
        actual = live_stable[name]
        if actual["kind"] != expected["kind"]:
            errors.append(
                f"KIND CHANGE on {name!r}: "
                f"{expected['kind']!r} -> {actual['kind']!r}"
            )
        if (
            expected.get("signature") is not None
            and actual.get("signature") != expected.get("signature")
        ):
            errors.append(
                f"SIGNATURE CHANGE on {name!r}: "
                f"{expected['signature']!r} -> {actual['signature']!r}"
            )

    # SPEC_API removals are also breaking.
    snap_spec = set(snap.get("spec", []))
    live_spec = set(live.get("spec", []))
    removed_spec = sorted(snap_spec - live_spec)
    if removed_spec:
        errors.append(f"REMOVED spec-API symbols (breaking): {removed_spec}")

    if errors:
        print("Public API snapshot drift detected:", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        print(
            "\nIf this change is intentional, regenerate the snapshot:\n"
            "  python3 scripts/regen_public_api_snapshot.py\n"
            "and review the diff before merging.",
            file=sys.stderr,
        )
        return 1

    added = sorted(set(live_stable) - set(snap_stable))
    if added:
        print(f"OK — {len(added)} new stable symbol(s) added (backward-compatible): {added}")
    else:
        print("OK — no stable-API drift detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
