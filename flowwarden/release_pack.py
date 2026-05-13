"""flowwarden.release_pack — quarterly signed release-attestation pack.

A **release-attestation pack** (``.tar.gz``) bundles every supply-chain
artifact for a flowwarden release:

* Python wheels + sdist
* Rust binaries
* CycloneDX-AI SBOMs
* Ed25519 signatures (one per artifact)
* Sigstore Rekor inclusion proofs (optional)

plus a signed ``manifest.json`` and a ``SHA256SUMS`` file.

The pack is written under ``releases/YYYY-QN/`` so every quarterly release
is independently auditable without a live registry or key server.

Typical usage::

    from flowwarden.release_pack import build_release_pack, load_and_verify_pack
    from flowwarden.provenance.signing import SignerKey
    from pathlib import Path

    key = SignerKey.generate()
    pack = build_release_pack(
        version="0.1.0",
        quarter="2026-Q2",
        key=key,
        wheels_dir=Path("dist/"),
        output_dir=Path("releases/2026-Q2/"),
    )
    ok, report = load_and_verify_pack(pack)
    assert ok, report

See ``scripts/release/create_release_attestation_pack.py`` for the full
CLI interface and ``releases/README.md`` for directory-layout docs.
"""
from __future__ import annotations

# Re-export the core API from the script module so callers can do
#   from flowwarden.release_pack import build_release_pack, load_and_verify_pack
# without importing a scripts/ path.

import hashlib
import io
import json
import tarfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._version import __version__ as _FW_VERSION
from .provenance.signing import SignerKey, sign_chain_entry, verify_chain

MANIFEST_SCHEMA: str = "flowwarden.release_pack.v1"
"""Schema tag written into every release-attestation pack manifest."""


# ── internal helpers ──────────────────────────────────────────────────────────


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _utcnow() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign_artifact(data: bytes, key: SignerKey) -> dict[str, Any]:
    from .provenance import ed25519 as _ed25519
    sig_bytes = _ed25519.sign(data, key.seed)
    return {
        "alg": "ed25519",
        "signer": key.did,
        "sig": "ed25519:" + sig_bytes.hex(),
        "sha256": _sha256_bytes(data),
    }


def _classify(name: str) -> str:
    lname = name.lower()
    if lname.endswith(".whl"):
        return "wheel"
    if lname.endswith(".bom.json"):
        return "sbom"
    if lname.endswith(".rekor.json"):
        return "rekor_proof"
    if lname.endswith(".sig.json"):
        return "signature"
    if lname.endswith((".tar.gz", ".zip")):
        return "sdist_or_binary"
    return "other"


# ── public API ────────────────────────────────────────────────────────────────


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
        The flowwarden release version string (e.g. ``"0.1.0"``).
    quarter:
        The quarter string (e.g. ``"2026-Q2"``).
    key:
        Ed25519 signing key used to sign the manifest and each artifact.
    wheels_dir:
        Directory containing Python wheels / sdist.  May be ``None``.
    binaries_dir:
        Directory containing Rust binary tarballs.  May be ``None``.
    sboms_dir:
        Directory containing CycloneDX-AI BOM files.  May be ``None``.
    rekor_dir:
        Directory containing pre-fetched Rekor inclusion proofs.
        May be ``None``; the pack is still valid without them.
    output_dir:
        Directory to write the pack to.  Created if absent.
    pack_id:
        Stable UUID for the pack (default: random v4).
    fw_version:
        flowwarden version recorded in the manifest.

    Returns
    -------
    Path
        Path to the written ``.tar.gz`` tarball.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    pack_id = pack_id or str(uuid.uuid4())
    created_at = _utcnow()

    contents: list[dict[str, Any]] = []
    raw_files: list[tuple[str, bytes]] = []

    def _collect(src_dir: Path | None, subdir: str, exts: tuple[str, ...]) -> None:
        if src_dir is None or not src_dir.is_dir():
            return
        for p in sorted(src_dir.iterdir()):
            if p.is_file() and any(p.name.endswith(e) for e in exts):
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
    _collect(binaries_dir, "binaries", (".tar.gz", ".zip", ".exe"))
    _collect(sboms_dir, "sboms", (".json",))
    _collect(rekor_dir, "rekor", (".json",))

    rekor_anchored = rekor_dir is not None and any(
        c["archive_path"].startswith("rekor/") for c in contents
    )

    sig_entries: list[tuple[str, bytes]] = []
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

    sums_lines: list[str] = []
    for archive_path, data in raw_files:
        sums_lines.append(
            _sha256_bytes(data).split(":", 1)[1] + "  " + archive_path
        )
    for archive_path, data in sig_entries:
        sums_lines.append(
            _sha256_bytes(data).split(":", 1)[1] + "  " + archive_path
        )
    sums_lines.append(
        _sha256_bytes(manifest_bytes).split(":", 1)[1] + "  manifest.json"
    )
    sums_lines.sort()
    sha256sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")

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

    (output_dir / "SHA256SUMS").write_text(
        _sha256_bytes(pack_bytes).split(":", 1)[1] + "  " + pack_name + "\n",
        encoding="utf-8",
    )

    return pack_path


def load_and_verify_pack(pack_path: Path | str) -> tuple[bool, str]:
    """Load and verify a release-attestation pack tarball.

    Performs three checks:

    1. The tarball is readable and contains ``manifest.json``.
    2. The manifest ``signature_chain`` is a valid Ed25519 chain.
    3. Every ``contents`` entry is present and its SHA-256 matches.

    Parameters
    ----------
    pack_path:
        Path to the ``.tar.gz`` release-attestation pack.

    Returns
    -------
    (True, "OK")
        All checks passed.
    (False, reason)
        First failing check, with a human-readable reason string.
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


__all__ = [
    "MANIFEST_SCHEMA",
    "build_release_pack",
    "load_and_verify_pack",
]
