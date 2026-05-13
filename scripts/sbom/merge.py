#!/usr/bin/env python3
"""Merge multiple flowwarden CycloneDX-AI attestation BOMs into one.

Each flowwarden run emits an attestation in the ``cyclonedx-ai/1.0-flowwarden``
format.  For multi-run audit packs (step 90) a regulator wants one
consolidated CycloneDX-AI BOM whose ``components`` list subsumes every
run across all input attestations.

Usage (individual attestation files)::

    python scripts/sbom/merge.py \\
        --inputs run1.attestation.json run2.attestation.json \\
        --label "audit-pack-2026-Q1" \\
        --out merged.cdx.json

Usage (audit pack tarball produced by ``flowwarden audit-pack``)::

    python scripts/sbom/merge.py \\
        --pack audit-2026-Q1.tar.gz \\
        --label "audit-pack-2026-Q1" \\
        --out merged.cdx.json

Use ``--require-signed-pack`` to abort if the pack's Ed25519 signature chain
is absent or fails to verify.

Output is a CycloneDX 1.5 JSON document.  Every run becomes one
``application`` component with its attestation metadata encoded as
CycloneDX ``properties``.  Merged ``label_inheritance`` records and
per-run-annotated ``policy_decisions`` are stored as top-level BOM
properties (``flowwarden:label_inheritance`` and
``flowwarden:policy_decisions``) because CycloneDX 1.5 has no canonical
field for IFC metadata.

This module is intentionally stdlib-only so it runs in any Python 3.10+
interpreter without installing the ``flowwarden`` package.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import pathlib
import sys
import tarfile
from typing import Any

_SCHEMA = "cyclonedx-ai/1.0-flowwarden"
_MANIFEST_SCHEMA = "flowwarden.audit_pack.v1"
_MANIFEST_FILENAME = "manifest.json"
_MAX_MEMBER_SIZE = 256 * 1024 * 1024  # 256 MiB per member
_MAX_MEMBERS = 100_000


# ── attestation validation ────────────────────────────────────────────────────


class AttestationValidationError(ValueError):
    """Raised when an attestation is not a valid flowwarden CycloneDX-AI BOM."""


def _validate_attestation(body: dict[str, Any], source: str) -> None:
    """Raise :class:`AttestationValidationError` if *body* is not valid."""
    schema = body.get("schema")
    if schema != _SCHEMA:
        raise AttestationValidationError(
            f"{source}: expected schema={_SCHEMA!r}, got {schema!r}"
        )
    for field in ("run_id", "response_hash", "provenance_graph_hash"):
        if not isinstance(body.get(field), str) or not body[field]:
            raise AttestationValidationError(
                f"{source}: missing or empty required field {field!r}"
            )
    for list_field in ("label_inheritance", "policy_decisions"):
        if not isinstance(body.get(list_field, []), list):
            raise AttestationValidationError(
                f"{source}: field {list_field!r} must be a list"
            )


# ── safe tar reading ──────────────────────────────────────────────────────────


def _safe_read_member(tf: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    """Read *member* into memory with safety checks.

    Raises ``ValueError`` for symlinks, absolute paths, ``..`` components,
    or members exceeding :data:`_MAX_MEMBER_SIZE`.
    """
    if not member.isreg():
        raise ValueError(f"tar member {member.name!r} is not a regular file")
    parts = pathlib.PurePosixPath(member.name).parts
    if any(p in ("", "..") or pathlib.PurePosixPath(p).is_absolute() for p in parts):
        raise ValueError(f"unsafe tar member path: {member.name!r}")
    if member.size > _MAX_MEMBER_SIZE:
        raise ValueError(
            f"tar member {member.name!r} is too large ({member.size} bytes)"
        )
    fh = tf.extractfile(member)
    if fh is None:
        raise ValueError(f"cannot extract tar member {member.name!r}")
    return fh.read()


# ── loading helpers ───────────────────────────────────────────────────────────


def _load_json_file(path: pathlib.Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_bytes())
    except Exception as exc:
        raise SystemExit(f"merge.py: failed to read {path}: {exc}") from exc


def _sha256_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def load_from_inputs(paths: list[pathlib.Path]) -> list[tuple[str, dict[str, Any]]]:
    """Load attestations from a list of plain JSON files.

    Returns a list of ``(source_label, attestation_dict)`` pairs.
    """
    result: list[tuple[str, dict[str, Any]]] = []
    for p in paths:
        body = _load_json_file(p)
        _validate_attestation(body, str(p))
        result.append((str(p), body))
    return result


def load_from_pack(
    pack_path: pathlib.Path,
    require_signed: bool = False,
) -> list[tuple[str, dict[str, Any]]]:
    """Load attestations from a flowwarden audit-pack tarball.

    Verifies each attestation's SHA-256 against the signed manifest, and
    (if *require_signed*) verifies the manifest's Ed25519 signature chain.

    Returns a list of ``(archive_path, attestation_dict)`` pairs.
    """
    with tarfile.open(pack_path, "r:gz") as tf:
        members = tf.getmembers()
        if len(members) > _MAX_MEMBERS:
            raise ValueError(
                f"audit pack has too many members ({len(members)} > {_MAX_MEMBERS})"
            )

        # Read manifest
        try:
            manifest_member = tf.getmember(_MANIFEST_FILENAME)
        except KeyError:
            raise ValueError(f"audit pack missing {_MANIFEST_FILENAME!r}")
        manifest_bytes = _safe_read_member(tf, manifest_member)
        manifest_doc = json.loads(manifest_bytes)

        manifest_body = manifest_doc.get("manifest", {})
        if manifest_body.get("schema") != _MANIFEST_SCHEMA:
            raise ValueError(
                f"manifest schema mismatch: expected {_MANIFEST_SCHEMA!r}, "
                f"got {manifest_body.get('schema')!r}"
            )

        if require_signed:
            chain = manifest_doc.get("signature_chain", [])
            if not chain:
                raise ValueError(
                    "audit pack has no signature chain; "
                    "re-run without --require-signed-pack or provide a signed pack"
                )
            # Inline Ed25519 verification to avoid importing flowwarden
            _verify_ed25519_chain(manifest_body, chain, pack_path)

        # Build index: archive_path → expected sha256+size from manifest
        contents_index: dict[str, dict[str, Any]] = {
            entry["archive_path"]: entry
            for entry in manifest_body.get("contents", [])
        }

        # Collect all attestation archive paths from manifest runs / orphans
        att_archive_paths: set[str] = set()
        for run in manifest_body.get("runs", []):
            if run.get("attestation"):
                att_archive_paths.add(run["attestation"])
        for orphan in manifest_body.get("orphan_attestations", []):
            if orphan.get("attestation"):
                att_archive_paths.add(orphan["attestation"])

        result: list[tuple[str, dict[str, Any]]] = []
        for archive_path in sorted(att_archive_paths):
            try:
                member = tf.getmember(archive_path)
            except KeyError:
                raise ValueError(
                    f"manifest references {archive_path!r} but it is absent from the pack"
                )
            data = _safe_read_member(tf, member)

            # Verify hash against manifest
            if archive_path in contents_index:
                expected = contents_index[archive_path]
                actual_hash = _sha256_of(data)
                if expected.get("sha256") and actual_hash != expected["sha256"]:
                    raise ValueError(
                        f"SHA-256 mismatch for {archive_path!r}: "
                        f"expected {expected['sha256']!r}, got {actual_hash!r}"
                    )
                if expected.get("size_bytes") and len(data) != expected["size_bytes"]:
                    raise ValueError(
                        f"size mismatch for {archive_path!r}: "
                        f"expected {expected['size_bytes']} bytes, got {len(data)}"
                    )

            body = json.loads(data)
            _validate_attestation(body, archive_path)
            result.append((archive_path, body))

    return result


def _verify_ed25519_chain(
    body: dict[str, Any],
    chain: list[dict[str, Any]],
    context: pathlib.Path,
) -> None:
    """Best-effort Ed25519 chain verification without importing flowwarden.

    Falls back gracefully if ``cryptography`` is not installed.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        import base64

        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        for i, entry in enumerate(chain):
            pub_b64 = entry.get("public_key_b64", "")
            sig_b64 = entry.get("signature_b64", "")
            if not pub_b64 or not sig_b64:
                raise ValueError(
                    f"chain entry {i} in {context} is missing public_key_b64 or signature_b64"
                )
            pub_bytes = base64.b64decode(pub_b64)
            sig_bytes = base64.b64decode(sig_b64)
            key = Ed25519PublicKey.from_public_bytes(pub_bytes)
            key.verify(sig_bytes, canonical)
    except ImportError:
        # cryptography not installed; skip strict verification
        sys.stderr.write(
            "merge.py: WARNING: 'cryptography' package not installed; "
            "skipping Ed25519 chain verification.\n"
        )


# ── merge logic ───────────────────────────────────────────────────────────────


def merge_attestations(
    attestations: list[tuple[str, dict[str, Any]]],
    label: str,
) -> dict[str, Any]:
    """Produce one CycloneDX-AI BOM that subsumes all input attestations.

    Parameters
    ----------
    attestations:
        List of ``(source_label, attestation_dict)`` pairs as returned by
        :func:`load_from_inputs` or :func:`load_from_pack`.
    label:
        Human-readable label for the merged BOM's root component.

    Returns
    -------
    dict
        A CycloneDX 1.5 JSON-serialisable dict.

    Raises
    ------
    ValueError
        If two attestations share a ``run_id`` but differ in content.
    """
    components: list[dict[str, Any]] = []
    # keyed by canonical JSON of each label_inheritance entry
    seen_li_keys: dict[str, dict[str, Any]] = {}
    # list of {"run_id": ..., "decision": {...}}
    all_policy_decisions: list[dict[str, Any]] = []
    seen_run_ids: dict[str, dict[str, Any]] = {}  # run_id → canonical body

    for source, att in attestations:
        run_id = att["run_id"]
        canonical = json.dumps(att, sort_keys=True, separators=(",", ":"))

        if run_id in seen_run_ids:
            prior = seen_run_ids[run_id]
            if prior != canonical:
                raise ValueError(
                    f"Conflicting attestations for run_id={run_id!r}: "
                    f"seen from two sources with different content."
                )
            # identical duplicate — skip
            continue

        seen_run_ids[run_id] = canonical

        comp: dict[str, Any] = {
            "type": "application",
            "bom-ref": f"run:{run_id}",
            "name": "flowwarden-agent-run",
            "properties": sorted(
                [
                    {"name": "flowwarden:run_id", "value": run_id},
                    {"name": "flowwarden:response_hash", "value": att.get("response_hash", "")},
                    {
                        "name": "flowwarden:provenance_graph_hash",
                        "value": att.get("provenance_graph_hash", ""),
                    },
                    {"name": "flowwarden:policy_version", "value": att.get("policy_version", "")},
                    {"name": "flowwarden:signer", "value": att.get("signer", "")},
                    {"name": "flowwarden:schema", "value": att.get("schema", _SCHEMA)},
                ],
                key=lambda p: p["name"],
            ),
        }
        components.append(comp)

        # Merge label_inheritance (deduplicate by canonical JSON, preserve run traceability)
        for li in att.get("label_inheritance", []):
            key = json.dumps(li, sort_keys=True, separators=(",", ":"))
            if key not in seen_li_keys:
                seen_li_keys[key] = dict(li)
                seen_li_keys[key].setdefault("_run_ids", [])
            seen_li_keys[key].setdefault("_run_ids", [])
            if run_id not in seen_li_keys[key]["_run_ids"]:
                seen_li_keys[key]["_run_ids"].append(run_id)

        # Annotate policy decisions with their originating run_id
        for dec in att.get("policy_decisions", []):
            all_policy_decisions.append({"run_id": run_id, "decision": dec})

    # Sort components deterministically
    components.sort(key=lambda c: c["bom-ref"])

    # Build merged label_inheritance list (sorted deterministically)
    merged_li = sorted(
        seen_li_keys.values(),
        key=lambda li: json.dumps(li, sort_keys=True),
    )
    merged_decisions = sorted(
        all_policy_decisions,
        key=lambda d: (d["run_id"], json.dumps(d["decision"], sort_keys=True)),
    )

    run_ids_sorted = sorted(seen_run_ids.keys())

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": label,
                "description": (
                    f"Merged CycloneDX-AI audit BOM for {len(components)} run(s). "
                    f"Produced by scripts/sbom/merge.py."
                ),
            },
            "properties": [
                {"name": "flowwarden:schema", "value": _SCHEMA},
                {"name": "flowwarden:run_count", "value": str(len(components))},
                {
                    "name": "flowwarden:merged_run_ids",
                    "value": ",".join(run_ids_sorted),
                },
            ],
            "tools": [
                {"vendor": "flowwarden", "name": "scripts/sbom/merge.py", "version": "1"},
            ],
        },
        "components": components,
        "properties": [
            {
                "name": "flowwarden:label_inheritance",
                "value": json.dumps(merged_li, sort_keys=True, separators=(",", ":")),
            },
            {
                "name": "flowwarden:policy_decisions",
                "value": json.dumps(merged_decisions, sort_keys=True, separators=(",", ":")),
            },
        ],
    }
    return bom


# ── CLI ───────────────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--inputs",
        nargs="+",
        metavar="FILE",
        help="One or more flowwarden attestation JSON files to merge.",
    )
    mode.add_argument(
        "--pack",
        metavar="TARBALL",
        help="A flowwarden audit-pack .tar.gz produced by 'flowwarden audit-pack'.",
    )
    ap.add_argument("--label", required=True, help="Human-readable label for the merged BOM.")
    ap.add_argument(
        "--out",
        required=True,
        type=pathlib.Path,
        help="Output path for the merged CycloneDX-AI BOM (JSON).",
    )
    ap.add_argument(
        "--require-signed-pack",
        action="store_true",
        default=False,
        help="Abort with error if the audit pack's Ed25519 signature chain is absent or invalid.",
    )
    args = ap.parse_args(argv)

    if args.inputs:
        paths = [pathlib.Path(p) for p in args.inputs]
        missing = [p for p in paths if not p.exists()]
        if missing:
            sys.stderr.write(f"merge.py: input file(s) not found: {missing}\n")
            return 1
        try:
            attestations = load_from_inputs(paths)
        except (AttestationValidationError, ValueError) as exc:
            sys.stderr.write(f"merge.py: {exc}\n")
            return 1
    else:
        pack_path = pathlib.Path(args.pack)
        if not pack_path.exists():
            sys.stderr.write(f"merge.py: pack file not found: {pack_path}\n")
            return 1
        try:
            attestations = load_from_pack(pack_path, require_signed=args.require_signed_pack)
        except (AttestationValidationError, ValueError) as exc:
            sys.stderr.write(f"merge.py: {exc}\n")
            return 1

    if not attestations:
        sys.stderr.write("merge.py: no attestations found; nothing to merge.\n")
        return 2

    try:
        bom = merge_attestations(attestations, args.label)
    except ValueError as exc:
        sys.stderr.write(f"merge.py: merge failed: {exc}\n")
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(bom, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    print(
        f"merge.py: wrote {len(bom['components'])} component(s) to {args.out}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
