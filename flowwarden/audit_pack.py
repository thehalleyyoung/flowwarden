"""Multi-run audit-pack tool for regulator handoff.

Creates a gzipped tarball that bundles N agent runs together with their
attestations, the governing policy file(s), and the sidechannel
calibration so a regulator receives one self-contained, signed artifact.

Typical usage::

    from flowwarden.audit_pack import create_audit_pack
    from flowwarden.provenance.signing import SignerKey

    key = SignerKey.generate()
    path = create_audit_pack(
        log_dir="./logs/2026-Q1/",
        output="audit-2026-Q1.tar.gz",
        key=key,
    )

CLI equivalent::

    flowwarden audit-pack ./logs/2026-Q1/ --output audit-2026-Q1.tar.gz \\
                          --key maintainer.key.json

Pack layout (relative paths inside the tarball)::

    manifest.json          # signed manifest listing all included files
    runs/                  # run logs  (*.runlog.jsonl)
    attestations/          # per-run attestations  (*.attestation.json)
    policies/              # policy files  (*.fw)
    calibration/           # calibration files  (calibration*.json{l})

Signature contract:

    manifest_body = {schema, pack_id, created_at, flowwarden_version,
                     runs: [...], orphan_attestations: [...],
                     policies: [...], calibration_files: [...],
                     contents: [{archive_path, kind, sha256, size_bytes}]}

    signature_chain = sign_chain_entry(manifest_body, prior=[], key=key)

    manifest.json = {"manifest": manifest_body, "signature_chain": [entry]}

Verifiers check:  verify_chain(manifest["manifest"], manifest["signature_chain"])
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._version import __version__
from .provenance.signing import SignerKey, sign_chain_entry, verify_chain


# ── constants ────────────────────────────────────────────────────────────────

MANIFEST_SCHEMA = "flowwarden.audit_pack.v1"
MANIFEST_FILENAME = "manifest.json"

# suffixes recognised as each artefact type
_RUNLOG_SUFFIXES = {".runlog.jsonl", ".runlog"}
_ATTESTATION_SUFFIXES = {".attestation.json"}
_POLICY_SUFFIXES = {".fw"}
_CALIBRATION_GLOBS = ("calibration*.json", "calibration*.jsonl")


# ── internal data classes ─────────────────────────────────────────────────────


@dataclass
class _FileEntry:
    """One file to be included in the pack."""

    source: Path            # absolute path on disk
    archive_path: str       # relative path inside the tarball
    kind: str               # "runlog" | "attestation" | "policy" | "calibration"
    sha256: str = field(default="", init=False)
    size_bytes: int = field(default=0, init=False)

    def compute_hashes(self) -> None:
        data = self.source.read_bytes()
        self.sha256 = "sha256:" + hashlib.sha256(data).hexdigest()
        self.size_bytes = len(data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_path": self.archive_path,
            "kind": self.kind,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


# ── private helpers ───────────────────────────────────────────────────────────


def _safe_archive_path(log_dir: Path, source: Path, subdir: str) -> str:
    """Return a safe relative archive path inside *subdir*.

    Raises ``ValueError`` if ``source`` is outside ``log_dir``.
    """
    try:
        rel = source.relative_to(log_dir)
    except ValueError:
        raise ValueError(
            f"File {source} is outside log_dir {log_dir}; cannot include in pack."
        )
    # Normalise and reject any .. components that survived (shouldn't happen
    # given relative_to, but be explicit).
    parts = rel.parts
    if any(p == ".." for p in parts):
        raise ValueError(f"Path {source} contains '..' components.")
    return subdir + "/" + "/".join(parts)


def _parse_run_id(path: Path) -> str | None:
    """Extract run_id from a runlog file; returns None on parse failure."""
    try:
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("event") == "run_start":
                    run_id = event.get("run_id")
                    if isinstance(run_id, str) and run_id:
                        return run_id
    except OSError:
        pass
    return None


def _parse_attestation_run_id(path: Path) -> str | None:
    """Extract run_id from an attestation JSON file."""
    try:
        body = json.loads(path.read_bytes())
        # top-level manifest wrapping or bare attestation
        att = body.get("manifest", body)
        run_id = att.get("run_id")
        if isinstance(run_id, str) and run_id:
            return run_id
    except (OSError, json.JSONDecodeError, KeyError):
        pass
    return None


def _collect_files(log_dir: Path) -> dict[str, list[Path]]:
    """Scan *log_dir* (top-level only) and bin files by kind.

    Returns a dict with keys "runlogs", "attestations", "policies",
    "calibration".
    """
    runlogs: list[Path] = []
    attestations: list[Path] = []
    policies: list[Path] = []
    calibration: list[Path] = []

    for child in sorted(log_dir.iterdir()):
        # Only regular files — no symlinks, no dirs.
        if not child.is_file() or child.is_symlink():
            continue
        name = child.name
        # classify by suffix (longest match wins for multi-dot suffixes)
        lowname = name.lower()
        if any(lowname.endswith(s) for s in _RUNLOG_SUFFIXES):
            runlogs.append(child)
        elif any(lowname.endswith(s) for s in _ATTESTATION_SUFFIXES):
            attestations.append(child)
        elif any(lowname.endswith(s) for s in _POLICY_SUFFIXES):
            policies.append(child)
        else:
            # check calibration globs manually
            from fnmatch import fnmatch
            if any(fnmatch(name, g) for g in _CALIBRATION_GLOBS):
                calibration.append(child)

    return {
        "runlogs": runlogs,
        "attestations": attestations,
        "policies": policies,
        "calibration": calibration,
    }


# ── public API ────────────────────────────────────────────────────────────────


@dataclass
class AuditPackResult:
    """Metadata returned by :func:`create_audit_pack`."""

    pack_path: Path
    pack_id: str
    run_count: int
    orphan_attestation_count: int
    policy_count: int
    calibration_count: int
    signed: bool


def create_audit_pack(
    log_dir: str | Path,
    output: str | Path,
    key: SignerKey | None = None,
    allow_missing_attestations: bool = False,
) -> AuditPackResult:
    """Bundle a directory of agent-run artefacts into a signed audit tarball.

    Parameters
    ----------
    log_dir:
        Directory containing run logs, attestations, policies, and/or
        calibration files to bundle.  Only **regular files** (no symlinks)
        at the **top level** of this directory are included.
    output:
        Destination path for the ``.tar.gz`` file.
    key:
        Optional :class:`~flowwarden.provenance.signing.SignerKey`.  When
        supplied the manifest body is Ed25519-signed.
    allow_missing_attestations:
        If *False* (default), raise :class:`MissingAttestationError` when a
        run log has no matching attestation.  Set *True* to include
        unattested runs with a warning entry in the manifest.

    Returns
    -------
    AuditPackResult
        Summary metadata about the created pack.

    Raises
    ------
    ValueError
        If ``log_dir`` is not a directory or contains no run logs.
    MissingAttestationError
        If a run log has no matching attestation and
        ``allow_missing_attestations=False``.
    """
    log_dir = Path(log_dir).resolve()
    output = Path(output)

    if not log_dir.is_dir():
        raise ValueError(f"log_dir {log_dir!r} is not a directory")

    found = _collect_files(log_dir)
    runlogs = found["runlogs"]
    attestations_raw = found["attestations"]
    policies = found["policies"]
    calibration_files = found["calibration"]

    if not runlogs and not attestations_raw:
        raise ValueError(
            f"No run logs or attestations found in {log_dir!r}.  "
            "Expected files matching *.runlog.jsonl, *.attestation.json."
        )

    # Build run_id → runlog path map
    run_id_to_runlog: dict[str, Path] = {}
    runlogs_without_id: list[Path] = []
    for rl in runlogs:
        rid = _parse_run_id(rl)
        if rid:
            run_id_to_runlog[rid] = rl
        else:
            runlogs_without_id.append(rl)

    # Build run_id → attestation path map
    att_id_to_path: dict[str, Path] = {}
    for att in attestations_raw:
        rid = _parse_attestation_run_id(att)
        if rid:
            att_id_to_path[rid] = att

    # Match runs to attestations
    run_entries: list[dict[str, Any]] = []
    entries: list[_FileEntry] = []

    for run_id, rl_path in sorted(run_id_to_runlog.items()):
        att_path = att_id_to_path.get(run_id)
        if att_path is None and not allow_missing_attestations:
            raise MissingAttestationError(
                f"Run {run_id!r} (file: {rl_path.name}) has no matching "
                "attestation file.  Pass allow_missing_attestations=True to "
                "include it anyway, or add the attestation before packing."
            )
        rl_entry = _FileEntry(
            source=rl_path,
            archive_path=_safe_archive_path(log_dir, rl_path, "runs"),
            kind="runlog",
        )
        rl_entry.compute_hashes()
        entries.append(rl_entry)

        att_entry: _FileEntry | None = None
        if att_path is not None:
            att_entry = _FileEntry(
                source=att_path,
                archive_path=_safe_archive_path(log_dir, att_path, "attestations"),
                kind="attestation",
            )
            att_entry.compute_hashes()
            entries.append(att_entry)

        run_entries.append({
            "run_id": run_id,
            "runlog": rl_entry.archive_path,
            "attestation": att_entry.archive_path if att_entry else None,
        })

    # Runs without parseable run_id — included but not matched
    for rl_path in sorted(runlogs_without_id):
        rl_entry = _FileEntry(
            source=rl_path,
            archive_path=_safe_archive_path(log_dir, rl_path, "runs"),
            kind="runlog",
        )
        rl_entry.compute_hashes()
        entries.append(rl_entry)
        run_entries.append({"run_id": None, "runlog": rl_entry.archive_path, "attestation": None})

    # Orphan attestations (no matching run log in this pack)
    orphan_att_ids = sorted(set(att_id_to_path) - set(run_id_to_runlog))
    orphan_entries: list[dict[str, Any]] = []
    for rid in orphan_att_ids:
        att_path = att_id_to_path[rid]
        att_entry = _FileEntry(
            source=att_path,
            archive_path=_safe_archive_path(log_dir, att_path, "attestations"),
            kind="attestation",
        )
        att_entry.compute_hashes()
        entries.append(att_entry)
        orphan_entries.append({"run_id": rid, "attestation": att_entry.archive_path})

    # Policies
    policy_list: list[dict[str, Any]] = []
    for p in sorted(policies):
        pe = _FileEntry(
            source=p,
            archive_path=_safe_archive_path(log_dir, p, "policies"),
            kind="policy",
        )
        pe.compute_hashes()
        entries.append(pe)
        policy_list.append({"archive_path": pe.archive_path, "sha256": pe.sha256})

    # Calibration files
    cal_list: list[dict[str, Any]] = []
    for c in sorted(calibration_files):
        ce = _FileEntry(
            source=c,
            archive_path=_safe_archive_path(log_dir, c, "calibration"),
            kind="calibration",
        )
        ce.compute_hashes()
        entries.append(ce)
        cal_list.append({"archive_path": ce.archive_path, "sha256": ce.sha256})

    # Build manifest body (deterministic — sorted contents)
    pack_id = str(uuid.uuid4())
    created_at = datetime.now(tz=timezone.utc).isoformat()

    manifest_body: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "pack_id": pack_id,
        "created_at": created_at,
        "flowwarden_version": __version__,
        "runs": run_entries,
        "orphan_attestations": orphan_entries,
        "policies": policy_list,
        "calibration_files": cal_list,
        "contents": sorted(
            [e.to_dict() for e in entries],
            key=lambda d: d["archive_path"],
        ),
    }

    signature_chain: list[dict[str, Any]] = []
    if key is not None:
        entry = sign_chain_entry(manifest_body, [], key)
        signature_chain.append(entry)

    manifest_doc: dict[str, Any] = {
        "manifest": manifest_body,
        "signature_chain": signature_chain,
    }
    manifest_bytes = json.dumps(manifest_doc, sort_keys=True, indent=2).encode("utf-8")

    # Write tarball
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output, "w:gz") as tf:
        # manifest first
        ti = tarfile.TarInfo(name=MANIFEST_FILENAME)
        ti.size = len(manifest_bytes)
        tf.addfile(ti, io.BytesIO(manifest_bytes))

        for entry in sorted(entries, key=lambda e: e.archive_path):
            data = entry.source.read_bytes()
            ti = tarfile.TarInfo(name=entry.archive_path)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    return AuditPackResult(
        pack_path=output,
        pack_id=pack_id,
        run_count=len([r for r in run_entries if r["run_id"] is not None]),
        orphan_attestation_count=len(orphan_entries),
        policy_count=len(policy_list),
        calibration_count=len(cal_list),
        signed=key is not None,
    )


def sign_audit_pack(
    pack_path: str | Path,
    key: SignerKey,
    output: str | Path | None = None,
) -> Path:
    """Add a signature entry to an existing audit pack's manifest chain.

    Re-signs the manifest body by appending a new
    :func:`~flowwarden.provenance.signing.sign_chain_entry` to the existing
    ``signature_chain``.  If the chain is already present the new entry
    commits to the prior chain (tamper-evident linking).

    Parameters
    ----------
    pack_path:
        Path to an existing ``.tar.gz`` audit pack.
    key:
        :class:`~flowwarden.provenance.signing.SignerKey` (Ed25519) to sign
        with.
    output:
        Destination path for the re-signed tarball.  If *None* the pack is
        rewritten **in place** (atomically via a temporary file).

    Returns
    -------
    Path
        Path to the (possibly new) signed tarball.

    Raises
    ------
    ValueError
        If *pack_path* is not a valid audit pack tarball.
    """
    import tempfile

    pack_path = Path(pack_path).resolve()
    if output is None:
        out_path = pack_path
    else:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)

    # 1. Read existing manifest + all member data.
    member_data: dict[str, bytes] = {}
    with tarfile.open(pack_path, "r:gz") as tf:
        for member in tf.getmembers():
            fh = tf.extractfile(member)
            if fh is not None:
                member_data[member.name] = fh.read()

    if MANIFEST_FILENAME not in member_data:
        raise ValueError(
            f"No '{MANIFEST_FILENAME}' found in {pack_path}; "
            "is this a valid flowwarden audit pack?"
        )

    manifest_doc: dict[str, Any] = json.loads(member_data[MANIFEST_FILENAME])
    manifest_body: dict[str, Any] = manifest_doc.get("manifest", {})
    prior_chain: list[dict[str, Any]] = manifest_doc.get("signature_chain", [])

    # 2. Append new signature entry.
    new_entry = sign_chain_entry(manifest_body, prior_chain, key)
    new_chain = prior_chain + [new_entry]

    new_manifest_doc: dict[str, Any] = {
        "manifest": manifest_body,
        "signature_chain": new_chain,
    }
    new_manifest_bytes = json.dumps(new_manifest_doc, sort_keys=True, indent=2).encode("utf-8")

    # 3. Rewrite the tarball (manifest first, then all other members in order).
    if out_path == pack_path:
        # Write to a temp file then rename for atomicity.
        tmp_fd, tmp_name = tempfile.mkstemp(
            dir=pack_path.parent, prefix=".tmp_audit_sign_", suffix=".tar.gz"
        )
        try:
            os.close(tmp_fd)
            _rewrite_tarball(Path(tmp_name), new_manifest_bytes, member_data)
            os.replace(tmp_name, pack_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    else:
        _rewrite_tarball(out_path, new_manifest_bytes, member_data)

    return out_path


def _rewrite_tarball(
    dest: Path,
    manifest_bytes: bytes,
    member_data: dict[str, bytes],
) -> None:
    """Write a new tarball to *dest* with *manifest_bytes* first, then others."""
    with tarfile.open(dest, "w:gz") as tf:
        ti = tarfile.TarInfo(name=MANIFEST_FILENAME)
        ti.size = len(manifest_bytes)
        tf.addfile(ti, io.BytesIO(manifest_bytes))

        for name in sorted(k for k in member_data if k != MANIFEST_FILENAME):
            data = member_data[name]
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))


def verify_audit_pack(pack_path: str | Path) -> bool:
    """Verify the Ed25519 signature chain in an audit pack's manifest.

    Returns *True* if the chain is present and valid, *False* if missing
    or invalid.  Use :func:`open_audit_pack` to read the manifest body
    without verifying.
    """
    manifest_doc = _read_manifest(pack_path)
    chain = manifest_doc.get("signature_chain", [])
    if not chain:
        return False
    body = manifest_doc.get("manifest", {})
    return verify_chain(body, chain)


def open_audit_pack(pack_path: str | Path) -> dict[str, Any]:
    """Return the parsed manifest document from an audit pack tarball.

    Does NOT verify signatures — call :func:`verify_audit_pack` separately.
    """
    return _read_manifest(pack_path)


def _read_manifest(pack_path: str | Path) -> dict[str, Any]:
    with tarfile.open(pack_path, "r:gz") as tf:
        member = tf.getmember(MANIFEST_FILENAME)
        fh = tf.extractfile(member)
        if fh is None:
            raise ValueError(f"Cannot read {MANIFEST_FILENAME} from {pack_path}")
        return json.loads(fh.read())


# ── exceptions ────────────────────────────────────────────────────────────────


class MissingAttestationError(ValueError):
    """Raised when a run log has no matching attestation."""


# ── diff ──────────────────────────────────────────────────────────────────────


@dataclass
class AuditPackDiff:
    """Structural diff between two audit packs.

    Attributes
    ----------
    added_runs:
        Run IDs present in *pack_b* but not in *pack_a*.
    removed_runs:
        Run IDs present in *pack_a* but not in *pack_b*.
    re_attested_runs:
        Run IDs present in both packs whose attestation SHA-256 changed.
    unchanged_runs:
        Run IDs present in both packs whose attestation SHA-256 is identical.
    """

    added_runs: list[str]
    removed_runs: list[str]
    re_attested_runs: list[dict[str, str]]  # [{run_id, old_sha256, new_sha256}]
    unchanged_runs: list[str]

    def is_empty(self) -> bool:
        """Return True if there are no differences."""
        return (
            not self.added_runs
            and not self.removed_runs
            and not self.re_attested_runs
        )

    def as_text(self) -> str:
        """Render a human-readable diff summary."""
        lines: list[str] = []
        if self.added_runs:
            lines.append(f"Added runs ({len(self.added_runs)}):")
            for rid in sorted(self.added_runs):
                lines.append(f"  + {rid}")
        if self.removed_runs:
            lines.append(f"Removed runs ({len(self.removed_runs)}):")
            for rid in sorted(self.removed_runs):
                lines.append(f"  - {rid}")
        if self.re_attested_runs:
            lines.append(f"Re-attested runs ({len(self.re_attested_runs)}):")
            for entry in sorted(self.re_attested_runs, key=lambda e: e["run_id"]):
                lines.append(
                    f"  ~ {entry['run_id']}  "
                    f"{entry['old_sha256'][:19]} -> {entry['new_sha256'][:19]}"
                )
        if lines and self.unchanged_runs:
            lines.append(f"Unchanged runs: {len(self.unchanged_runs)}")
        if not lines:
            if self.unchanged_runs:
                lines.append(f"No differences.  ({len(self.unchanged_runs)} unchanged run(s))")
            else:
                lines.append("No differences.")
        return "\n".join(lines)


def diff_audit_packs(pack_a: str | Path, pack_b: str | Path) -> AuditPackDiff:
    """Compute a structural diff between two audit pack files.

    Compares the set of run IDs and their attestation SHA-256 digests to
    detect added, removed, and re-attested runs.

    Parameters
    ----------
    pack_a, pack_b:
        Paths to two ``.tar.gz`` audit pack files produced by
        :func:`create_audit_pack`.

    Returns
    -------
    AuditPackDiff
        Structured diff result.
    """
    manifest_a = _read_manifest(pack_a).get("manifest", {})
    manifest_b = _read_manifest(pack_b).get("manifest", {})

    def _run_map(manifest: dict[str, Any]) -> dict[str, str | None]:
        """Map run_id -> attestation sha256 (or None if unattested)."""
        result: dict[str, str | None] = {}
        contents_by_path: dict[str, str] = {
            entry["archive_path"]: entry.get("sha256", "")
            for entry in manifest.get("contents", [])
        }
        for run in manifest.get("runs", []):
            rid = run.get("run_id")
            if rid is None:
                continue
            att_path = run.get("attestation")
            sha = contents_by_path.get(att_path) if att_path else None
            result[rid] = sha
        return result

    runs_a = _run_map(manifest_a)
    runs_b = _run_map(manifest_b)

    ids_a = set(runs_a)
    ids_b = set(runs_b)

    added = sorted(ids_b - ids_a)
    removed = sorted(ids_a - ids_b)

    re_attested: list[dict[str, str]] = []
    unchanged: list[str] = []
    for rid in sorted(ids_a & ids_b):
        sha_a = runs_a[rid] or ""
        sha_b = runs_b[rid] or ""
        if sha_a != sha_b:
            re_attested.append({
                "run_id": rid,
                "old_sha256": sha_a,
                "new_sha256": sha_b,
            })
        else:
            unchanged.append(rid)

    return AuditPackDiff(
        added_runs=added,
        removed_runs=removed,
        re_attested_runs=re_attested,
        unchanged_runs=unchanged,
    )


__all__ = [
    "AuditPackDiff",
    "AuditPackResult",
    "MissingAttestationError",
    "MANIFEST_SCHEMA",
    "create_audit_pack",
    "diff_audit_packs",
    "open_audit_pack",
    "sign_audit_pack",
    "verify_audit_pack",
]
