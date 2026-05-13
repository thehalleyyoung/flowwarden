#!/usr/bin/env python3
"""Merge a set of CycloneDX 1.5 JSON BOMs produced by ``cargo-cyclonedx``
into a single bom file with one combined component graph.

``cargo-cyclonedx`` emits one BOM file per crate in a workspace. For
release artifacts we want a single CycloneDX document per Cargo.toml
input. This helper concatenates the ``components`` and ``dependencies``
arrays, deduplicating by ``bom-ref``.

This is purposefully tiny and stdlib-only so it can run in the same
Python interpreter that pip already provides on every CI runner.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any, Iterable


def _iter_cdx_files(root: pathlib.Path, pattern: str) -> Iterable[pathlib.Path]:
    for p in root.rglob(pattern):
        if "target" in p.parts and p.parent.name == "target":
            continue
        yield p


def _load(p: pathlib.Path) -> dict[str, Any]:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        raise SystemExit(f"failed to read {p}: {exc}") from exc


def merge(
    root: pathlib.Path, pattern: str, label: str, out: pathlib.Path
) -> int:
    files = sorted(_iter_cdx_files(root, pattern))
    if not files:
        sys.stderr.write(
            f"_merge_cdx.py: no inputs matching {pattern!r} under {root}\n"
        )
        return 2

    components: dict[str, dict[str, Any]] = {}
    dependencies: dict[str, set[str]] = {}
    metadata_components: list[dict[str, Any]] = []
    spec_version = "1.5"
    serial_seed: str | None = None

    for f in files:
        bom = _load(f)
        spec_version = bom.get("specVersion", spec_version)
        serial_seed = serial_seed or bom.get("serialNumber")
        for comp in bom.get("components", []):
            ref = comp.get("bom-ref") or comp.get("purl") or comp.get("name")
            if ref and ref not in components:
                components[ref] = comp
        for dep in bom.get("dependencies", []):
            ref = dep.get("ref")
            if not ref:
                continue
            dependencies.setdefault(ref, set()).update(dep.get("dependsOn", []))
        meta_comp = bom.get("metadata", {}).get("component")
        if meta_comp:
            metadata_components.append(meta_comp)

    merged: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": label,
                "description": (
                    "Aggregated CycloneDX SBOM produced by merging "
                    f"{len(files)} cargo-cyclonedx output(s) for {label}."
                ),
            },
            "tools": [
                {
                    "vendor": "flowwarden",
                    "name": "scripts/sbom/_merge_cdx.py",
                    "version": "1",
                }
            ],
            "properties": [
                {"name": "flowwarden:source-files", "value": str(len(files))},
                {"name": "flowwarden:label", "value": label},
            ],
        },
        "components": list(components.values()) + metadata_components,
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(deps)}
            for ref, deps in sorted(dependencies.items())
        ],
    }
    if serial_seed:
        merged["serialNumber"] = serial_seed

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(merged, indent=2, sort_keys=True), encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", required=True, type=pathlib.Path)
    ap.add_argument("--pattern", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", required=True, type=pathlib.Path)
    args = ap.parse_args(argv)
    return merge(args.root, args.pattern, args.label, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
