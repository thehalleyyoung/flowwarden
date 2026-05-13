#!/usr/bin/env python3
"""scripts/release/create_release_attestation_pack.py

Create a quarterly signed release-attestation pack and write it under
``releases/YYYY-QN/``.

A release-attestation pack is a gzipped tarball containing every
supply-chain artifact for a flowwarden release:

* Python wheels and sdist
* Rust binaries
* CycloneDX-AI SBOMs
* Ed25519 signatures (one per artifact)
* Sigstore Rekor inclusion proofs (optional; embedded if ``--rekor-dir``
  is supplied)

plus a ``manifest.json`` listing every file with its SHA-256 hash and
signed with the release key, and a ``SHA256SUMS`` summary file.

Offline operation
-----------------
Rekor anchoring is optional.  When ``--rekor-dir`` is not supplied (the
common case for offline/CI environments) the ``rekor/`` directory inside
the pack is created but left empty, and the manifest notes
``"rekor_anchored": false``.

Pack layout (paths inside the tarball)::

    manifest.json                # signed manifest (body + signature_chain)
    SHA256SUMS                   # sha256 lines for every file except SHA256SUMS
    wheels/                      # Python wheels + sdist (*.whl, *.tar.gz)
    binaries/                    # Rust binaries (*.tar.gz, raw bins)
    sboms/                       # CycloneDX-AI BOMs (*.bom.json)
    signatures/                  # Ed25519 .sig.json per artifact
    rekor/                       # Rekor inclusion proofs (*.rekor.json)

Usage::

    # minimal — only a signing key is required; all artifact dirs default
    # to empty (produces a valid but empty-artifact pack, useful for tests)
    python3 scripts/release/create_release_attestation_pack.py \\
        --key maintainer.key.json \\
        --version 0.1.0 \\
        --quarter 2026-Q2

    # full release pack
    python3 scripts/release/create_release_attestation_pack.py \\
        --key maintainer.key.json \\
        --version 0.1.0 \\
        --quarter 2026-Q2 \\
        --wheels dist/ \\
        --binaries target/release-artifacts/ \\
        --sboms dist/sboms/ \\
        --rekor-dir dist/rekor/ \\
        --output releases/2026-Q2/

    # generate a fresh throwaway key (useful for CI where no persistent
    # key file exists yet):
    python3 scripts/release/create_release_attestation_pack.py \\
        --generate-key generated.key.json \\
        --version 0.1.0 \\
        --quarter 2026-Q2

Verification::

    python3 scripts/release/verify_release_pack.py \\
        releases/2026-Q2/release-attestation-pack-0.1.0.tar.gz

or the Python API::

    from flowwarden.release_pack import load_and_verify_pack
    ok, report = load_and_verify_pack("releases/2026-Q2/release-attestation-pack-0.1.0.tar.gz")
    assert ok, report
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import tarfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Allow the script to be run from the repo root without installing the package.
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from flowwarden._version import __version__ as _FW_VERSION
from flowwarden.provenance.signing import SignerKey, sign_chain_entry, verify_chain

MANIFEST_SCHEMA = "flowwarden.release_pack.v1"

# ── helpers ───────────────────────────────────────────────────────────────────


def _sha256_file(path: Path) -> str:
    """Return ``sha256:<hex>`` for *path*."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _utcnow() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign_artifact(data: bytes, key: SignerKey) -> dict[str, Any]:
    """Sign *data* and return a JSON-serialisable sig entry."""
    from flowwarden.provenance import ed25519 as _ed25519
    sig_bytes = _ed25519.sign(data, key.seed)
    return {
        "alg": "ed25519",
        "signer": key.did,
        "sig": "ed25519:" + sig_bytes.hex(),
        "sha256": _sha256_bytes(data),
    }


# ── kind classification ───────────────────────────────────────────────────────

def _classify(name: str) -> str:
    lname = name.lower()
    if lname.endswith(".whl"):
        return "wheel"
    if lname.endswith((".tar.gz", ".zip")) and "sbom" not in lname and "rekor" not in lname:
        return "sdist_or_binary"
    if lname.endswith(".bom.json"):
        return "sbom"
    if lname.endswith(".rekor.json"):
        return "rekor_proof"
    if lname.endswith(".sig.json"):
        return "signature"
    return "other"


# ── pack builder ─────────────────────────────────────────────────────────────


def build_release_pack(
    *,
    version: str,
    quarter: str,
    key: SignerKey,
    wheels_dir: Path | None = None,
    binaries_dir: Path | None = None,
    sboms_dir: Path | None = None,
    rekor_dir: Path | None = None,
    output_dir: Path,
    pack_id: str | None = None,
    fw_version: str = _FW_VERSION,
) -> Path:
    """Create a release-attestation pack and write it to *output_dir*.

    Parameters
    ----------
    version:
        The flowwarden release version (e.g. ``"0.1.0"``).
    quarter:
        The quarter string (e.g. ``"2026-Q2"``).
    key:
        :class:`~flowwarden.provenance.signing.SignerKey` to sign the
        manifest and individual artifacts.
    wheels_dir:
        Directory containing Python wheels and sdist (``*.whl``, ``*.tar.gz``).
        May be ``None`` (no wheels bundled).
    binaries_dir:
        Directory containing Rust binary tarballs.  May be ``None``.
    sboms_dir:
        Directory containing CycloneDX-AI BOM files (``*.bom.json``).
        May be ``None``.
    rekor_dir:
        Directory containing pre-fetched Rekor inclusion proofs
        (``*.rekor.json``).  May be ``None``; the pack is still valid
        without them.
    output_dir:
        Directory to write the pack to.  Will be created if it does not
        exist.
    pack_id:
        Stable UUID string for the pack (default: random v4).
    fw_version:
        flowwarden version recorded in the manifest (default: the
        installed version).

    Returns
    -------
    Path
        Path to the written ``.tar.gz`` tarball.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    pack_id = pack_id or str(uuid.uuid4())
    created_at = _utcnow()

    # ── collect artifact files ─────────────────────────────────────────────────
    contents: list[dict[str, Any]] = []
    raw_files: list[tuple[str, bytes]] = []  # (archive_path, data)

    def _collect(src_dir: Path | None, subdir: str, exts: tuple[str, ...]) -> None:
        if src_dir is None or not src_dir.is_dir():
            return
        for p in sorted(src_dir.iterdir()):
            if p.is_file() and p.suffix in exts or any(
                p.name.endswith(e) for e in exts
            ):
                data = p.read_bytes()
                archive_path = f"{subdir}/{p.name}"
                contents.append({
                    "archive_path": archive_path,
                    "kind": _classify(p.name),
                    "sha256": _sha256_bytes(data),
                    "size_bytes": len(data),
                })
                raw_files.append((archive_path, data))

    _collect(wheels_dir, "wheels", (".whl", ".tar.gz", ".zip"))
    _collect(binaries_dir, "binaries", (".tar.gz", ".zip", ".exe", ""))
    _collect(sboms_dir, "sboms", (".json",))
    _collect(rekor_dir, "rekor", (".json",))

    rekor_anchored = rekor_dir is not None and any(
        c["archive_path"].startswith("rekor/") for c in contents
    )

    # ── sign each artifact ─────────────────────────────────────────────────────
    sig_entries: list[tuple[str, bytes]] = []  # (archive_path, json_bytes)
    for archive_path, data in raw_files:
        if archive_path.startswith("signatures/") or archive_path.startswith("rekor/"):
            continue
        stem = Path(archive_path).name
        sig = _sign_artifact(data, key)
        sig["artifact"] = archive_path
        sig_bytes = json.dumps(sig, indent=2, sort_keys=True).encode("utf-8")
        sig_archive_path = f"signatures/{stem}.sig.json"
        contents.append({
            "archive_path": sig_archive_path,
            "kind": "signature",
            "sha256": _sha256_bytes(sig_bytes),
            "size_bytes": len(sig_bytes),
        })
        sig_entries.append((sig_archive_path, sig_bytes))

    # ── build manifest body + sign it ─────────────────────────────────────────
    manifest_body: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "version": version,
        "quarter": quarter,
        "pack_id": pack_id,
        "created_at": created_at,
        "flowwarden_version": fw_version,
        "rekor_anchored": rekor_anchored,
        "contents": contents,
    }
    chain_entry = sign_chain_entry(manifest_body, [], key)
    manifest = {
        "body": manifest_body,
        "signature_chain": [chain_entry],
    }
    manifest_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    # ── build SHA256SUMS ───────────────────────────────────────────────────────
    sums_lines: list[str] = []
    for archive_path, data in raw_files:
        sums_lines.append(
            _sha256_bytes(data).split(":", 1)[1] + "  " + archive_path
        )
    for archive_path, data in sig_entries:
        sums_lines.append(
            _sha256_bytes(data).split(":", 1)[1] + "  " + archive_path
        )
    # manifest itself
    sums_lines.append(
        _sha256_bytes(manifest_bytes).split(":", 1)[1] + "  manifest.json"
    )
    sums_lines.sort()
    sha256sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")

    # ── assemble tarball ───────────────────────────────────────────────────────
    pack_name = f"release-attestation-pack-{version}.tar.gz"
    pack_path = output_dir / pack_name

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        def _add(name: str, data: bytes) -> None:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

        _add("manifest.json", manifest_bytes)
        _add("SHA256SUMS", sha256sums_bytes)
        for archive_path, data in raw_files:
            _add(archive_path, data)
        for archive_path, data in sig_entries:
            _add(archive_path, data)

    pack_bytes = buf.getvalue()
    pack_path.write_bytes(pack_bytes)

    # Write a side-car SHA256SUMS listing the pack itself.
    outer_sums = (
        _sha256_bytes(pack_bytes).split(":", 1)[1]
        + "  " + pack_name + "\n"
    )
    (output_dir / "SHA256SUMS").write_text(outer_sums, encoding="utf-8")

    return pack_path


# ── verification API ──────────────────────────────────────────────────────────


def load_and_verify_pack(pack_path: Path | str) -> tuple[bool, str]:
    """Load a release-attestation pack tarball and verify its manifest.

    Checks:

    1. The tarball can be opened and contains ``manifest.json``.
    2. ``manifest.json`` has ``schema == flowwarden.release_pack.v1``.
    3. The Ed25519 ``signature_chain`` in the manifest verifies against
       the manifest body.
    4. Every ``contents`` entry is present in the tarball and its
       SHA-256 matches.

    Parameters
    ----------
    pack_path:
        Path to the ``.tar.gz`` release-attestation pack.

    Returns
    -------
    (bool, str)
        ``(True, "OK")`` on success; ``(False, reason)`` on any failure.
    """
    pack_path = Path(pack_path)
    try:
        with tarfile.open(pack_path, "r:gz") as tf:
            members = {m.name: m for m in tf.getmembers()}

            if "manifest.json" not in members:
                return False, "manifest.json missing from tarball"

            manifest_bytes = tf.extractfile(members["manifest.json"]).read()  # type: ignore[union-attr]
    except Exception as exc:
        return False, f"failed to open tarball: {exc}"

    try:
        manifest = json.loads(manifest_bytes)
    except json.JSONDecodeError as exc:
        return False, f"manifest.json is not valid JSON: {exc}"

    body = manifest.get("body", {})
    chain = manifest.get("signature_chain", [])

    if body.get("schema") != MANIFEST_SCHEMA:
        return False, (
            f"unexpected manifest schema: {body.get('schema')!r} "
            f"(expected {MANIFEST_SCHEMA!r})"
        )

    if not verify_chain(body, chain):
        return False, "manifest Ed25519 signature chain failed verification"

    # Verify content hashes.
    try:
        with tarfile.open(pack_path, "r:gz") as tf:
            members = {m.name: m for m in tf.getmembers()}
            for entry in body.get("contents", []):
                archive_path: str = entry["archive_path"]
                expected_sha: str = entry["sha256"]
                if archive_path not in members:
                    return False, f"content file missing from tarball: {archive_path}"
                data = tf.extractfile(members[archive_path]).read()  # type: ignore[union-attr]
                actual_sha = _sha256_bytes(data)
                if actual_sha != expected_sha:
                    return False, (
                        f"SHA-256 mismatch for {archive_path}: "
                        f"expected {expected_sha}, got {actual_sha}"
                    )
    except Exception as exc:
        return False, f"content hash verification failed: {exc}"

    return True, "OK"


# ── CLI ────────────────────────────────────────────────────────────────────────


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Create a quarterly signed flowwarden release-attestation pack.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    key_group = p.add_mutually_exclusive_group(required=True)
    key_group.add_argument(
        "--key", type=Path, metavar="KEY_JSON",
        help="Path to an existing Ed25519 signing key (JSON produced by SignerKey.to_keyfile).",
    )
    key_group.add_argument(
        "--generate-key", type=Path, metavar="KEY_JSON",
        help="Generate a fresh signing key and save it to KEY_JSON before creating the pack.",
    )
    p.add_argument("--version", required=True, metavar="VER",
                   help="Release version string (e.g. 0.1.0).")
    p.add_argument("--quarter", required=True, metavar="YYYY-QN",
                   help="Quarter string (e.g. 2026-Q2).")
    p.add_argument("--wheels", type=Path, metavar="DIR",
                   help="Directory containing Python wheels and sdist.")
    p.add_argument("--binaries", type=Path, metavar="DIR",
                   help="Directory containing Rust binary artifacts.")
    p.add_argument("--sboms", type=Path, metavar="DIR",
                   help="Directory containing CycloneDX-AI BOM files.")
    p.add_argument("--rekor-dir", type=Path, metavar="DIR",
                   help="Directory containing pre-fetched Rekor inclusion proofs.")
    p.add_argument(
        "--output", type=Path, metavar="DIR",
        help=(
            "Output directory for the pack (default: releases/QUARTER/).  "
            "Will be created if it does not exist."
        ),
    )
    p.add_argument(
        "--pack-id", metavar="UUID",
        help="Fixed UUID for the pack (default: random v4, useful for reproducible tests).",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    if args.generate_key:
        key = SignerKey.generate()
        args.generate_key.parent.mkdir(parents=True, exist_ok=True)
        key.to_keyfile(args.generate_key)
        print(f"create_release_attestation_pack: generated key → {args.generate_key}")
        key_source = args.generate_key
    else:
        key_source = args.key
        if not args.key.is_file():
            print(
                f"create_release_attestation_pack: key file not found: {args.key}",
                file=sys.stderr,
            )
            return 1
        key = SignerKey.from_keyfile(args.key)

    output_dir = args.output or (
        _REPO_ROOT / "releases" / args.quarter
    )

    pack_path = build_release_pack(
        version=args.version,
        quarter=args.quarter,
        key=key,
        wheels_dir=args.wheels,
        binaries_dir=args.binaries,
        sboms_dir=args.sboms,
        rekor_dir=args.rekor_dir,
        output_dir=output_dir,
        pack_id=args.pack_id or None,
    )

    ok, report = load_and_verify_pack(pack_path)
    if not ok:
        print(
            f"create_release_attestation_pack: post-write verification FAILED: {report}",
            file=sys.stderr,
        )
        return 1

    print(f"create_release_attestation_pack: wrote {pack_path} — verified OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
