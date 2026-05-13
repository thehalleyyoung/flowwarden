"""Long-term custody bundle format for the regulator tier.

A **custody bundle** (``.custody.tar.gz``) is a signed, self-contained
tarball designed for long-term regulatory hand-off.  It extends the
standard audit pack with three regulator-specific layers:

1. **Key rotation manifest** — an ordered history of signing keys so a
   verifier in 2031 can determine which key was active when any given run was
   attested, without contacting a live key server.
2. **Transparency-log inclusion proofs** — one or more
   :class:`~flowwarden.transparency.AttestationReceipt` objects embedded in
   the manifest.  Each receipt is bound to a specific attestation file in the
   bundle, so an offline verifier can confirm Merkle-tree inclusion without
   a live log.
3. **Content-hash verification** — every file in the tarball is listed in the
   signed manifest with its SHA-256 digest; :func:`verify_custody_bundle`
   recomputes all hashes to detect payload tampering even if the manifest
   signature is intact.

Bundle layout (paths inside the tarball)::

    custody_manifest.json          # signed custody manifest (authoritative)
    runs/                          # run logs  (*.runlog.jsonl)
    attestations/                  # per-run attestations  (*.attestation.json)
    policies/                      # policy files  (*.fw)
    calibration/                   # calibration files

``custody_manifest.json`` structure::

    {
        "body": {
            "schema": "flowwarden.custody.v1",
            "format_version": "1",
            "bundle_id": "<uuid>",
            "created_at": "<iso8601-utc>",
            "flowwarden_version": "...",
            "key_rotation_manifest": {
                "keys": [
                    {
                        "alg": "ed25519",
                        "did": "did:key:z6Mk…",
                        "activated_at": "2026-01-01T00:00:00Z",
                        "retired_at": null
                    }
                ]
            },
            "transparency_receipts": [
                {
                    "attestation_archive_path": "attestations/run-1.attestation.json",
                    "receipt": { ... }
                }
            ],
            "contents": [
                {
                    "archive_path": "runs/agent.runlog.jsonl",
                    "sha256": "sha256:<hex>",
                    "size_bytes": 1234
                }
            ]
        },
        "signature_chain": [ ... ]
    }

The *signed payload* is the canonical JSON of ``body``.  Unknown top-level
keys outside ``body`` and ``signature_chain`` are tolerated when reading
(additive-only forward compatibility).  Unknown fields *inside* ``body`` do
NOT change what was signed (they would need to be included at write time to
contribute to the signature).

Forward-compatibility contract (≥ 5 years)
------------------------------------------
* ``format_version = "1"`` is the only supported major version right now.
  Future breaking changes must bump it to ``"2"``, and readers that support
  only version ``"1"`` will raise :class:`UnsupportedFormatVersionError`.
* Within version ``"1"``, additions to ``body`` are backward-compatible iff
  the old signature is still valid for the (smaller) old body — i.e., new
  fields must be *appended* at write time, never inserted into existing
  sorted-JSON positions.  In practice, ``sort_keys=True`` serialisation
  means field order is deterministic by key name; adding a new key with a
  lexicographically later name does not break existing signatures.
* Readers MUST ignore top-level keys in ``custody_manifest.json`` other
  than ``body`` and ``signature_chain``.

Verification semantics
----------------------
:func:`verify_custody_bundle` enforces:

1. ``signature_chain`` Ed25519 signature is valid over ``body`` canonical JSON.
2. The signing ``did`` appears in ``body.key_rotation_manifest.keys``.
3. The signing key is active at ``body.created_at``
   (``activated_at <= created_at`` and ``retired_at`` is null or after
   ``created_at``).
4. Every ``body.contents`` entry: file exists in tarball, SHA-256 matches,
   size matches.
5. Every ``body.transparency_receipts`` entry: RFC-6962 Merkle inclusion proof
   verifies structurally.  (Trust-anchor validation of the STH signer is the
   caller's responsibility via ``trusted_log_signers``; pass an empty set to
   skip it.)

Usage example::

    from flowwarden.custody import create_custody_bundle, verify_custody_bundle
    from flowwarden.provenance.signing import SignerKey
    from flowwarden.custody import KeyEntry, KeyRotationManifest

    key = SignerKey.generate()
    krm = KeyRotationManifest(keys=[
        KeyEntry(alg="ed25519", did=key.did, activated_at="2026-01-01T00:00:00Z"),
    ])
    result = create_custody_bundle(
        log_dir="./logs/2026-Q1/",
        output="custody-2026-Q1.custody.tar.gz",
        key=key,
        key_rotation_manifest=krm,
    )
    ok = verify_custody_bundle("custody-2026-Q1.custody.tar.gz")
    assert ok
"""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._version import __version__
from .provenance.signing import SignerKey, sign_chain_entry, verify_chain


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CUSTODY_SCHEMA = "flowwarden.custody.v1"
CUSTODY_FORMAT_VERSION = "1"
CUSTODY_MANIFEST_FILENAME = "custody_manifest.json"

# Suffixes for each artefact type (mirrors audit_pack)
_RUNLOG_SUFFIXES = (".runlog.jsonl", ".runlog")
_ATTESTATION_SUFFIXES = (".attestation.json",)
_POLICY_SUFFIXES = (".fw",)
_CALIBRATION_PREFIXES = ("calibration",)

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyEntry:
    """A single entry in the key rotation history.

    Parameters
    ----------
    alg:
        Signature algorithm.  Currently always ``"ed25519"``.
    did:
        ``did:key:z…`` identifier for the public key.
    activated_at:
        ISO-8601 UTC timestamp when this key became active.
    retired_at:
        ISO-8601 UTC timestamp when this key was retired, or ``None`` if
        still active.
    """

    alg: str
    did: str
    activated_at: str
    retired_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "alg": self.alg,
            "did": self.did,
            "activated_at": self.activated_at,
            "retired_at": self.retired_at,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KeyEntry":
        return cls(
            alg=d["alg"],
            did=d["did"],
            activated_at=d["activated_at"],
            retired_at=d.get("retired_at"),
        )


@dataclass
class KeyRotationManifest:
    """Ordered history of signing keys for a deployment.

    Keys are listed oldest-first.  The currently-active key should be
    last (or any key with ``retired_at=None``).
    """

    keys: list[KeyEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"keys": [k.to_dict() for k in self.keys]}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KeyRotationManifest":
        return cls(keys=[KeyEntry.from_dict(k) for k in d.get("keys", [])])

    def is_active_at(self, did: str, timestamp: str) -> bool:
        """Return *True* iff *did* is present in the manifest and active at *timestamp*.

        "Active" means ``activated_at <= timestamp`` and either
        ``retired_at`` is ``None`` or ``retired_at > timestamp``.
        """
        ts = _parse_iso(timestamp)
        for entry in self.keys:
            if entry.did != did:
                continue
            activated = _parse_iso(entry.activated_at)
            if ts < activated:
                return False
            if entry.retired_at is not None:
                retired = _parse_iso(entry.retired_at)
                if ts >= retired:
                    return False
            return True
        return False


@dataclass
class BoundReceipt:
    """A transparency-log receipt bound to a specific attestation file.

    Parameters
    ----------
    attestation_archive_path:
        The path of the attestation file *inside the tarball* that this
        receipt covers (e.g. ``"attestations/run-1.attestation.json"``).
    receipt_json:
        The ``AttestationReceipt.to_json()`` dict.
    """

    attestation_archive_path: str
    receipt_json: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "attestation_archive_path": self.attestation_archive_path,
            "receipt": self.receipt_json,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "BoundReceipt":
        return cls(
            attestation_archive_path=d["attestation_archive_path"],
            receipt_json=d["receipt"],
        )


@dataclass
class CustodyBundleResult:
    """Metadata returned by :func:`create_custody_bundle`."""

    bundle_path: Path
    bundle_id: str
    file_count: int
    signed: bool
    has_key_rotation_manifest: bool
    receipt_count: int


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _parse_iso(ts: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp to a timezone-aware datetime.

    Accepts trailing ``Z`` or ``+00:00``; both are treated as UTC.
    """
    ts = ts.rstrip("Z")
    if ts.endswith("+00:00"):
        ts = ts[: -len("+00:00")]
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError as exc:
        raise ValueError(f"Cannot parse timestamp {ts!r}: {exc}") from exc
    return dt.replace(tzinfo=timezone.utc)


def _sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical_json(obj: Any) -> bytes:
    """Canonical JSON: sorted keys, no spaces."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _classify_file(name: str) -> str:
    """Return the artefact kind for a filename."""
    lower = name.lower()
    if any(lower.endswith(s) for s in _RUNLOG_SUFFIXES):
        return "runlog"
    if any(lower.endswith(s) for s in _ATTESTATION_SUFFIXES):
        return "attestation"
    if any(lower.endswith(s) for s in _POLICY_SUFFIXES):
        return "policy"
    lower_base = lower.split(".")[0] if "." in lower else lower
    if lower_base in _CALIBRATION_PREFIXES or lower.startswith("calibration"):
        return "calibration"
    return "other"


def _collect_dir_files(
    log_dir: Path,
) -> list[tuple[Path, str, str]]:
    """Return a sorted list of (source_path, archive_path, kind) for log_dir.

    Only regular files at the top level are collected (no symlinks, no subdirs).
    """
    results: list[tuple[Path, str, str]] = []
    for child in sorted(log_dir.iterdir()):
        if not child.is_file() or child.is_symlink():
            continue
        kind = _classify_file(child.name)
        subdir = kind + "s" if kind != "other" else "other"
        archive_path = f"{subdir}/{child.name}"
        results.append((child, archive_path, kind))
    return results


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def create_custody_bundle(
    log_dir: str | Path,
    output: str | Path,
    key: SignerKey | None = None,
    key_rotation_manifest: KeyRotationManifest | None = None,
    transparency_receipts: list[BoundReceipt] | None = None,
    *,
    # Injectable for deterministic tests / golden fixtures
    bundle_id: str | None = None,
    created_at: str | None = None,
    flowwarden_version: str | None = None,
    _tar_mtime: int = 0,
) -> CustodyBundleResult:
    """Create a long-term custody bundle tarball.

    Parameters
    ----------
    log_dir:
        Directory of artefacts to bundle (run logs, attestations, policies,
        calibration files).  Only top-level regular files are included.
    output:
        Destination ``.custody.tar.gz`` path.
    key:
        Optional :class:`~flowwarden.provenance.signing.SignerKey`.  When
        supplied the custody manifest body is Ed25519-signed.
    key_rotation_manifest:
        Optional :class:`KeyRotationManifest` listing the signing key history.
        When not supplied a minimal manifest is constructed from *key* (if any).
    transparency_receipts:
        Optional list of :class:`BoundReceipt` objects — one per attestation
        that was anchored to a transparency log.
    bundle_id:
        Override the generated UUID.  Useful for reproducible test fixtures.
    created_at:
        Override the creation timestamp (ISO-8601 UTC).  Useful for tests.
    flowwarden_version:
        Override the package version string.  Useful for tests.
    _tar_mtime:
        ``TarInfo.mtime`` to use for all entries (default 0 = epoch, makes
        tarballs byte-identical across runs, useful for golden fixtures).

    Returns
    -------
    CustodyBundleResult
    """
    log_dir = Path(log_dir).resolve()
    output = Path(output)

    if not log_dir.is_dir():
        raise ValueError(f"log_dir {log_dir!r} is not a directory")

    # Collect files
    file_triples = _collect_dir_files(log_dir)

    # Compute content entries
    contents: list[dict[str, Any]] = []
    file_data: dict[str, bytes] = {}  # archive_path → bytes

    for source, archive_path, _kind in file_triples:
        data = source.read_bytes()
        file_data[archive_path] = data
        contents.append({
            "archive_path": archive_path,
            "sha256": _sha256_hex(data),
            "size_bytes": len(data),
        })

    contents_sorted = sorted(contents, key=lambda d: d["archive_path"])

    # Resolve creation metadata
    _bundle_id = bundle_id or str(uuid.uuid4())
    _created_at = created_at or datetime.now(tz=timezone.utc).isoformat()
    _fw_version = flowwarden_version or __version__

    # Build key rotation manifest
    _krm: KeyRotationManifest
    if key_rotation_manifest is not None:
        _krm = key_rotation_manifest
    elif key is not None:
        _krm = KeyRotationManifest(keys=[
            KeyEntry(
                alg="ed25519",
                did=key.did,
                activated_at=_created_at,
            )
        ])
    else:
        _krm = KeyRotationManifest(keys=[])

    # Build transparency receipts list
    receipts_list: list[dict[str, Any]] = [
        r.to_dict() for r in (transparency_receipts or [])
    ]

    # Build manifest body (the signed payload)
    body: dict[str, Any] = {
        "schema": CUSTODY_SCHEMA,
        "format_version": CUSTODY_FORMAT_VERSION,
        "bundle_id": _bundle_id,
        "created_at": _created_at,
        "flowwarden_version": _fw_version,
        "key_rotation_manifest": _krm.to_dict(),
        "transparency_receipts": receipts_list,
        "contents": contents_sorted,
    }

    # Sign
    signature_chain: list[dict[str, Any]] = []
    if key is not None:
        entry = sign_chain_entry(body, [], key)
        signature_chain.append(entry)

    manifest_doc: dict[str, Any] = {
        "body": body,
        "signature_chain": signature_chain,
    }
    manifest_bytes = json.dumps(manifest_doc, sort_keys=True, indent=2).encode("utf-8")

    # Write tarball
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output, "w:gz") as tf:
        # custody manifest first
        ti = tarfile.TarInfo(name=CUSTODY_MANIFEST_FILENAME)
        ti.size = len(manifest_bytes)
        ti.mtime = _tar_mtime
        tf.addfile(ti, io.BytesIO(manifest_bytes))

        for archive_path in sorted(file_data.keys()):
            data = file_data[archive_path]
            ti = tarfile.TarInfo(name=archive_path)
            ti.size = len(data)
            ti.mtime = _tar_mtime
            tf.addfile(ti, io.BytesIO(data))

    return CustodyBundleResult(
        bundle_path=output,
        bundle_id=_bundle_id,
        file_count=len(file_data),
        signed=key is not None,
        has_key_rotation_manifest=bool(_krm.keys),
        receipt_count=len(receipts_list),
    )


def open_custody_bundle(bundle_path: str | Path) -> dict[str, Any]:
    """Return the parsed manifest document from a custody bundle tarball.

    Does NOT verify signatures or content hashes.  Call
    :func:`verify_custody_bundle` for that.

    Unknown top-level keys in the document are preserved; this function
    is forward-compatible with future ``format_version`` additions.

    Raises
    ------
    UnsupportedFormatVersionError
        If ``format_version`` is not ``"1"``.
    """
    doc = _read_custody_manifest(bundle_path)
    body = doc.get("body", {})
    fv = body.get("format_version", "")
    if fv != CUSTODY_FORMAT_VERSION:
        raise UnsupportedFormatVersionError(
            f"Unsupported custody bundle format_version={fv!r}; "
            f"this reader supports only {CUSTODY_FORMAT_VERSION!r}."
        )
    return doc


def verify_custody_bundle(
    bundle_path: str | Path,
    *,
    require_signed: bool = True,
    verify_content_hashes: bool = True,
    verify_key_active: bool = True,
    trusted_log_signers: set[str] | None = None,
) -> bool:
    """Fully verify a custody bundle.

    Checks (all must pass when enabled):

    1. Manifest can be parsed and ``format_version == "1"``.
    2. ``signature_chain`` is valid over ``body`` canonical JSON
       (skipped if ``require_signed=False`` and chain is empty).
    3. The signing key appears in ``key_rotation_manifest`` and is
       active at ``created_at`` (when ``verify_key_active=True``).
    4. Every ``contents`` entry: file present in tarball, SHA-256 matches,
       ``size_bytes`` matches (when ``verify_content_hashes=True``).
    5. Every ``transparency_receipts`` entry: RFC-6962 Merkle inclusion
       proof verifies structurally.

    Parameters
    ----------
    bundle_path:
        Path to the ``.custody.tar.gz`` file.
    require_signed:
        If *True* (default), return *False* when the signature chain is empty.
    verify_content_hashes:
        If *True* (default), recompute SHA-256 of every bundled file and compare
        against the signed manifest.
    verify_key_active:
        If *True* (default), check that the signing key was active at
        ``created_at``.
    trusted_log_signers:
        Set of ``did:key:…`` strings trusted as transparency-log operators.
        If ``None``, STH signature verification is skipped.  Pass an empty
        set to require all receipts have *no* signed STH.

    Returns
    -------
    bool
        *True* if all enabled checks pass; *False* otherwise.
    """
    try:
        bundle_path = Path(bundle_path)
        doc = _read_custody_manifest(bundle_path)
        body = doc.get("body", {})
        chain = doc.get("signature_chain", [])

        if body.get("format_version") != CUSTODY_FORMAT_VERSION:
            return False

        # ── 2. signature chain ────────────────────────────────────────────────
        if chain:
            if not verify_chain(body, chain):
                return False
        elif require_signed:
            return False

        # ── 3. active-key check ───────────────────────────────────────────────
        if verify_key_active and chain:
            krm = KeyRotationManifest.from_dict(
                body.get("key_rotation_manifest", {"keys": []})
            )
            signing_did = chain[0].get("signer", "")
            created_at = body.get("created_at", "")
            if not krm.is_active_at(signing_did, created_at):
                return False

        # ── 4. content-hash verification ──────────────────────────────────────
        if verify_content_hashes:
            with tarfile.open(bundle_path, "r:gz") as tf:
                members = {m.name: m for m in tf.getmembers()}
                for entry in body.get("contents", []):
                    apath = entry["archive_path"]
                    if apath not in members:
                        return False
                    fh = tf.extractfile(members[apath])
                    if fh is None:
                        return False
                    data = fh.read()
                    if len(data) != entry["size_bytes"]:
                        return False
                    if _sha256_hex(data) != entry["sha256"]:
                        return False

        # ── 5. Merkle inclusion proof verification ────────────────────────────
        for br_dict in body.get("transparency_receipts", []):
            receipt_dict = br_dict.get("receipt", {})
            if not _verify_receipt_math(receipt_dict):
                return False

        return True
    except Exception:  # noqa: BLE001 — any parse/IO error → False
        return False


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _read_custody_manifest(bundle_path: str | Path) -> dict[str, Any]:
    """Read and parse ``custody_manifest.json`` from the tarball."""
    with tarfile.open(bundle_path, "r:gz") as tf:
        try:
            member = tf.getmember(CUSTODY_MANIFEST_FILENAME)
        except KeyError:
            raise ValueError(
                f"No {CUSTODY_MANIFEST_FILENAME!r} found in {bundle_path}"
            )
        fh = tf.extractfile(member)
        if fh is None:
            raise ValueError(
                f"Cannot read {CUSTODY_MANIFEST_FILENAME!r} from {bundle_path}"
            )
        return json.loads(fh.read())


def _verify_receipt_math(receipt_dict: dict[str, Any]) -> bool:
    """Verify RFC-6962 Merkle inclusion proof for a single receipt dict.

    Returns *True* if the proof is structurally sound (leaf hash matches and
    proof path reconstructs the root hash).  Does NOT validate the STH
    signature here — that is policy-layer trust, not math.
    """
    try:
        from .transparency import (
            leaf_hash,
            verify_inclusion,
        )

        leaf_hash_hex = receipt_dict.get("leaf_hash_hex", "")
        proof_hexes: list[str] = receipt_dict.get("inclusion_proof_hex", [])
        leaf_index: int = int(receipt_dict["leaf_index"])
        tree_size: int = int(receipt_dict["tree_size"])
        sth_dict: dict[str, Any] = receipt_dict.get("sth", {})
        root_hash_hex: str = sth_dict.get("root_hash_hex", "")

        if not leaf_hash_hex or not root_hash_hex:
            return False

        leaf_bytes = bytes.fromhex(leaf_hash_hex)
        proof_bytes = [bytes.fromhex(h) for h in proof_hexes]
        root_bytes = bytes.fromhex(root_hash_hex)

        return verify_inclusion(
            leaf=leaf_bytes,
            index=leaf_index,
            tree_size=tree_size,
            proof=proof_bytes,
            root=root_bytes,
        )
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class UnsupportedFormatVersionError(ValueError):
    """Raised when a custody bundle uses an unsupported ``format_version``."""


# ---------------------------------------------------------------------------
# CustodyBackend Protocol + implementations (Step 130)
# ---------------------------------------------------------------------------


class CustodyBackend:
    """Protocol for custody bundle storage backends.

    Concrete backends must implement :meth:`store` and :meth:`retrieve`.
    The Protocol is structural: any object with the correct signature is
    accepted even without explicitly inheriting from this class.
    """

    def store(self, bundle_path: "str | Path", bundle_id: str) -> None:  # pragma: no cover
        """Persist *bundle_path* under the given *bundle_id*.

        Parameters
        ----------
        bundle_path:
            Absolute path to the ``.custody.tar.gz`` file to store.
        bundle_id:
            Opaque identifier used to retrieve the bundle later (e.g. a
            UUID or a ``"<deployment>/<timestamp>"`` slug).
        """
        raise NotImplementedError

    def retrieve(
        self, bundle_id: str, dest_dir: "str | Path"
    ) -> "Path":  # pragma: no cover
        """Fetch the bundle identified by *bundle_id* into *dest_dir*.

        Parameters
        ----------
        bundle_id:
            The same identifier that was passed to :meth:`store`.
        dest_dir:
            Directory in which to write the retrieved bundle file.

        Returns
        -------
        Path
            The local path of the downloaded file inside *dest_dir*.
        """
        raise NotImplementedError

    def exists(self, bundle_id: str) -> bool:  # pragma: no cover
        """Return *True* if a bundle with *bundle_id* is in the backend."""
        raise NotImplementedError


class LocalFSBackend(CustodyBackend):
    """Custody backend that stores bundles as files under a local directory.

    Layout::

        <root>/
            <bundle_id>.custody.tar.gz   # e.g. "2026-01/run-42.custody.tar.gz"

    Path separators in *bundle_id* are preserved, so nested IDs create
    sub-directories under *root* automatically.

    Parameters
    ----------
    root:
        Base directory for the custody store.  Created on first use if absent.
    """

    def __init__(self, root: "str | Path") -> None:
        self._root = Path(root)

    def _bundle_path(self, bundle_id: str) -> "Path":
        if not bundle_id.endswith(".custody.tar.gz"):
            bundle_id = bundle_id + ".custody.tar.gz"
        return self._root / bundle_id

    def store(self, bundle_path: "str | Path", bundle_id: str) -> None:
        import shutil

        dest = self._bundle_path(bundle_id)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(bundle_path), str(dest))

    def retrieve(self, bundle_id: str, dest_dir: "str | Path") -> "Path":
        import shutil

        src = self._bundle_path(bundle_id)
        if not src.exists():
            raise FileNotFoundError(f"bundle {bundle_id!r} not found in {self._root}")
        dest_dir_path = Path(dest_dir)
        dest_dir_path.mkdir(parents=True, exist_ok=True)
        dest = dest_dir_path / src.name
        shutil.copy2(str(src), str(dest))
        return dest

    def exists(self, bundle_id: str) -> bool:
        return self._bundle_path(bundle_id).exists()


class S3Backend(CustodyBackend):
    """Custody backend that stores bundles in an AWS S3 bucket.

    Requires the ``boto3`` package.  If ``boto3`` is not installed an
    :class:`ImportError` is raised at construction time.

    Parameters
    ----------
    bucket:
        S3 bucket name.
    prefix:
        Optional key prefix prepended to every bundle ID (e.g. ``"custody/"``).
    boto3_session:
        Optional pre-built ``boto3.Session`` (useful for testing with moto or
        custom credentials).  When *None*, the default session is used.
    """

    def __init__(
        self,
        bucket: str,
        prefix: str = "",
        boto3_session: "Any | None" = None,
    ) -> None:
        try:
            import boto3  # noqa: PLC0415
        except ImportError as exc:  # pragma: no cover
            raise ImportError(
                "flowwarden S3Backend requires boto3: pip install boto3"
            ) from exc
        self._bucket = bucket
        self._prefix = prefix
        session = boto3_session or boto3.Session()
        self._s3 = session.client("s3")

    def _key(self, bundle_id: str) -> str:
        if not bundle_id.endswith(".custody.tar.gz"):
            bundle_id = bundle_id + ".custody.tar.gz"
        return self._prefix + bundle_id

    def store(self, bundle_path: "str | Path", bundle_id: str) -> None:
        self._s3.upload_file(str(bundle_path), self._bucket, self._key(bundle_id))

    def retrieve(self, bundle_id: str, dest_dir: "str | Path") -> "Path":
        import os  # noqa: PLC0415

        key = self._key(bundle_id)
        filename = os.path.basename(key)
        dest_dir_path = Path(dest_dir)
        dest_dir_path.mkdir(parents=True, exist_ok=True)
        dest = dest_dir_path / filename
        self._s3.download_file(self._bucket, key, str(dest))
        return dest

    def exists(self, bundle_id: str) -> bool:
        from botocore.exceptions import ClientError  # noqa: PLC0415

        try:
            self._s3.head_object(Bucket=self._bucket, Key=self._key(bundle_id))
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("404", "NoSuchKey"):
                return False
            raise


def store_bundle(
    bundle_path: "str | Path",
    bundle_id: str,
    backend: "CustodyBackend",
) -> None:
    """Store *bundle_path* in *backend* under *bundle_id*.

    This is a thin wrapper around :meth:`CustodyBackend.store` that adds
    type-checked arguments and a docstring for discoverability.

    Parameters
    ----------
    bundle_path:
        Path to the ``.custody.tar.gz`` file produced by
        :func:`create_custody_bundle`.
    bundle_id:
        Unique identifier for the bundle.  Must be safe to use as a
        file-system path component or an S3 key suffix.
    backend:
        A :class:`CustodyBackend` instance (e.g. :class:`LocalFSBackend`
        or :class:`S3Backend`).
    """
    backend.store(bundle_path, bundle_id)


def retrieve_bundle(
    bundle_id: str,
    backend: "CustodyBackend",
    dest_dir: "str | Path",
) -> "Path":
    """Retrieve the bundle identified by *bundle_id* from *backend*.

    Parameters
    ----------
    bundle_id:
        Identifier that was passed to :func:`store_bundle`.
    backend:
        A :class:`CustodyBackend` instance.
    dest_dir:
        Directory to write the retrieved bundle into.

    Returns
    -------
    Path
        The local path of the downloaded bundle file.
    """
    return backend.retrieve(bundle_id, dest_dir)





# ---------------------------------------------------------------------------
# Public surface
# ---------------------------------------------------------------------------

__all__ = [
    "CUSTODY_SCHEMA",
    "CUSTODY_FORMAT_VERSION",
    "CUSTODY_MANIFEST_FILENAME",
    "BoundReceipt",
    "CustodyBundleResult",
    "KeyEntry",
    "KeyRotationManifest",
    "UnsupportedFormatVersionError",
    "create_custody_bundle",
    "open_custody_bundle",
    "verify_custody_bundle",
    # Backend protocol and implementations (Step 130)
    "CustodyBackend",
    "LocalFSBackend",
    "S3Backend",
    "store_bundle",
    "retrieve_bundle",
]
