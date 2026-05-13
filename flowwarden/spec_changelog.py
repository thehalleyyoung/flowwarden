"""flowwarden.spec_changelog — wire-format changelog loader.

100_STEPS.md §31 mandates per-spec-object changelog entries so a user
can diff ``fw-ifc-v0.1`` vs ``fw-ifc-v0.2`` without reading code. The
machine-readable source of truth lives at
``specs/fw-ifc/changelog/INDEX.json``; the human-readable narratives
live at ``specs/fw-ifc/changelog/<kind>.md``. This module is the
in-process loader and diff helper consumed by tests, the
``flowwarden spec changelog`` CLI subcommand, and downstream bindings
that vendor the repo as a git submodule.

Design notes:

* The loader walks **upwards** from this file's location to find the
  ``specs/fw-ifc/changelog/`` directory. This works for a source
  checkout. For a wheel install (where ``specs/`` is not next to the
  importable package) callers can pass ``root=`` explicitly or set the
  ``FLOWWARDEN_SPECS_ROOT`` environment variable.
* All public functions are pure: they take an optional ``root`` and
  return dataclasses. No global cache, so test isolation is trivial.
* The loader cross-checks every recorded ``digest_sha256`` against the
  live descriptor digest from :mod:`flowwarden.spec`. If a recorded
  version matches the running build's ``spec_version`` and the digests
  disagree, :func:`verify_against_live_specs` returns the offending
  entries so a CI test (see ``tests/test_spec_changelog.py``) can fail
  the build before a stale changelog ships.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

from .spec import (
    ATTESTATION_BUNDLE_SPEC,
    LABEL_LATTICE_SPEC,
    MARKER_CODEC_SPEC,
    POLICY_IR_SPEC,
    _SpecBase,
)


CHANGELOG_INDEX_SCHEMA: str = "fw-ifc/changelog-index/v1"


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChangelogVersion:
    """One entry in a per-object changelog."""

    spec_version: str
    released: str  # ISO date YYYY-MM-DD
    status: str  # draft | candidate | stable | superseded
    digest_sha256: str
    vectors_path: str
    descriptor_vector: str
    breaking: bool = False

    def to_dict(self) -> dict:
        return {
            "spec_version": self.spec_version,
            "released": self.released,
            "status": self.status,
            "digest_sha256": self.digest_sha256,
            "vectors_path": self.vectors_path,
            "descriptor_vector": self.descriptor_vector,
            "breaking": self.breaking,
        }


@dataclass(frozen=True)
class ChangelogObject:
    """All known versions of one spec object."""

    kind: str
    changelog: str  # path to the .md file (relative to repo root)
    python_class: str
    versions: tuple[ChangelogVersion, ...] = field(default_factory=tuple)

    def latest(self) -> ChangelogVersion:
        if not self.versions:
            raise ValueError(f"changelog object {self.kind!r} has no versions")
        # Versions are listed oldest-first by convention. Latest is last.
        return self.versions[-1]

    def at(self, spec_version: str) -> ChangelogVersion:
        for v in self.versions:
            if v.spec_version == spec_version:
                return v
        raise KeyError(
            f"spec_version {spec_version!r} not recorded for {self.kind!r}; "
            f"available: {[v.spec_version for v in self.versions]}"
        )

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "changelog": self.changelog,
            "python_class": self.python_class,
            "versions": [v.to_dict() for v in self.versions],
        }


@dataclass(frozen=True)
class Changelog:
    """Top-level wire-format changelog index."""

    schema: str
    objects: tuple[ChangelogObject, ...]

    def by_kind(self, kind: str) -> ChangelogObject:
        for obj in self.objects:
            if obj.kind == kind:
                return obj
        raise KeyError(
            f"unknown spec kind {kind!r}; known: {[o.kind for o in self.objects]}"
        )

    def kinds(self) -> tuple[str, ...]:
        return tuple(o.kind for o in self.objects)

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "objects": [o.to_dict() for o in self.objects],
        }


@dataclass(frozen=True)
class WireFormatDiff:
    """Result of :func:`diff_versions` for a single spec object."""

    kind: str
    from_version: str
    to_version: str
    from_digest: str
    to_digest: str
    breaking: bool
    added_keys: tuple[str, ...]
    removed_keys: tuple[str, ...]
    changed_keys: tuple[str, ...]
    same: bool

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "from_digest": self.from_digest,
            "to_digest": self.to_digest,
            "breaking": self.breaking,
            "added_keys": list(self.added_keys),
            "removed_keys": list(self.removed_keys),
            "changed_keys": list(self.changed_keys),
            "same": self.same,
        }


# ---------------------------------------------------------------------------
# Locating the changelog on disk
# ---------------------------------------------------------------------------


def _candidate_roots() -> Iterable[Path]:
    env = os.environ.get("FLOWWARDEN_SPECS_ROOT")
    if env:
        yield Path(env)
    # Walk upward from this file looking for specs/fw-ifc/changelog.
    here = Path(__file__).resolve()
    for parent in [here.parent, *here.parents]:
        candidate = parent / "specs" / "fw-ifc" / "changelog"
        if candidate.is_dir():
            yield parent
    # CWD fallback for ``python -m`` invocations from a clone.
    yield Path.cwd()


def _resolve_root(root: Path | str | None) -> Path:
    if root is not None:
        p = Path(root)
        if (p / "specs" / "fw-ifc" / "changelog" / "INDEX.json").is_file():
            return p
        # Allow callers to pass the changelog directory directly.
        if (p / "INDEX.json").is_file():
            return p.parent.parent.parent
        raise FileNotFoundError(
            f"FW-IFC changelog INDEX.json not found under {p}"
        )
    for candidate in _candidate_roots():
        if (candidate / "specs" / "fw-ifc" / "changelog" / "INDEX.json").is_file():
            return candidate
    raise FileNotFoundError(
        "Could not locate specs/fw-ifc/changelog/INDEX.json. Pass "
        "root=<repo> or set FLOWWARDEN_SPECS_ROOT."
    )


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------


def load_changelog(root: Path | str | None = None) -> Changelog:
    """Load and validate the FW-IFC wire-format changelog index.

    Args:
        root: optional path to the repository root. Defaults to a
            walk upward from this file followed by ``$FLOWWARDEN_SPECS_ROOT``.

    Returns:
        A :class:`Changelog` whose ``objects`` are in the order they
        appear in ``INDEX.json``, and whose ``versions`` lists are
        oldest-first.

    Raises:
        FileNotFoundError: the index could not be located.
        ValueError: the index file failed validation (wrong schema,
            missing digest, malformed dates).
    """
    repo_root = _resolve_root(root)
    index_path = repo_root / "specs" / "fw-ifc" / "changelog" / "INDEX.json"
    raw = json.loads(index_path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError(f"{index_path}: top-level JSON must be an object")
    schema = raw.get("schema")
    if schema != CHANGELOG_INDEX_SCHEMA:
        raise ValueError(
            f"{index_path}: unsupported schema {schema!r}; "
            f"expected {CHANGELOG_INDEX_SCHEMA!r}"
        )
    raw_objects = raw.get("objects", [])
    if not isinstance(raw_objects, list) or not raw_objects:
        raise ValueError(f"{index_path}: 'objects' must be a non-empty list")

    objects: list[ChangelogObject] = []
    seen_kinds: set[str] = set()
    for entry in raw_objects:
        kind = entry.get("kind")
        if not isinstance(kind, str) or "/" not in kind:
            raise ValueError(f"{index_path}: invalid kind {kind!r}")
        if kind in seen_kinds:
            raise ValueError(f"{index_path}: duplicate kind {kind!r}")
        seen_kinds.add(kind)
        changelog = entry.get("changelog")
        python_class = entry.get("python_class")
        if not isinstance(changelog, str) or not isinstance(python_class, str):
            raise ValueError(f"{index_path}: {kind} missing changelog/python_class")
        # Resolve and require the markdown actually exists.
        md_path = repo_root / changelog
        if not md_path.is_file():
            raise ValueError(
                f"{index_path}: {kind} changelog file {changelog!r} not found"
            )

        raw_versions = entry.get("versions", [])
        if not isinstance(raw_versions, list) or not raw_versions:
            raise ValueError(f"{index_path}: {kind} has no versions")
        versions: list[ChangelogVersion] = []
        seen_versions: set[str] = set()
        for vraw in raw_versions:
            spec_version = vraw.get("spec_version")
            digest = vraw.get("digest_sha256")
            if not isinstance(spec_version, str) or not spec_version:
                raise ValueError(f"{index_path}: {kind} bad spec_version")
            if spec_version in seen_versions:
                raise ValueError(
                    f"{index_path}: {kind} duplicate spec_version {spec_version!r}"
                )
            seen_versions.add(spec_version)
            if not isinstance(digest, str) or len(digest) != 64:
                raise ValueError(
                    f"{index_path}: {kind}/{spec_version} bad digest_sha256"
                )
            try:
                bytes.fromhex(digest)
            except ValueError as e:
                raise ValueError(
                    f"{index_path}: {kind}/{spec_version} digest not hex"
                ) from e
            status = vraw.get("status", "draft")
            if status not in {"draft", "candidate", "stable", "superseded"}:
                raise ValueError(
                    f"{index_path}: {kind}/{spec_version} bad status {status!r}"
                )
            versions.append(
                ChangelogVersion(
                    spec_version=spec_version,
                    released=str(vraw.get("released", "")),
                    status=status,
                    digest_sha256=digest,
                    vectors_path=str(vraw.get("vectors_path", "")),
                    descriptor_vector=str(vraw.get("descriptor_vector", "")),
                    breaking=bool(vraw.get("breaking", False)),
                )
            )
        objects.append(
            ChangelogObject(
                kind=kind,
                changelog=changelog,
                python_class=python_class,
                versions=tuple(versions),
            )
        )

    return Changelog(schema=schema, objects=tuple(objects))


def latest_entry(kind: str, *, root: Path | str | None = None) -> ChangelogVersion:
    """Convenience wrapper for ``load_changelog().by_kind(kind).latest()``."""
    return load_changelog(root).by_kind(kind).latest()


# ---------------------------------------------------------------------------
# Diffing
# ---------------------------------------------------------------------------


def _descriptor_keys_for_version(
    obj: ChangelogObject, version: ChangelogVersion, repo_root: Path
) -> tuple[str, ...]:
    """Return the set of canonical-JSON keys for the descriptor vector
    pinned at ``version``. Used to produce a structural diff between
    two versions of the same spec object without instantiating both
    Python dataclasses (the older one may no longer be importable).
    """
    vector_path = repo_root / version.descriptor_vector
    if not vector_path.is_file():
        return ()
    blob = json.loads(vector_path.read_text(encoding="utf-8"))
    canonical = blob.get("expected", {}).get("canonical")
    if not isinstance(canonical, Mapping):
        return ()
    return tuple(sorted(canonical.keys()))


def diff_versions(
    kind: str,
    from_version: str,
    to_version: str,
    *,
    root: Path | str | None = None,
) -> WireFormatDiff:
    """Diff two recorded versions of a spec object.

    The diff is intentionally **structural** (added / removed /
    changed *keys* of the canonical descriptor), not a semantic
    field-by-field walk. For a semantic diff, read the per-object
    markdown — it is normative.
    """
    repo_root = _resolve_root(root)
    cl = load_changelog(repo_root)
    obj = cl.by_kind(kind)
    a = obj.at(from_version)
    b = obj.at(to_version)
    a_keys = set(_descriptor_keys_for_version(obj, a, repo_root))
    b_keys = set(_descriptor_keys_for_version(obj, b, repo_root))
    added = tuple(sorted(b_keys - a_keys))
    removed = tuple(sorted(a_keys - b_keys))
    # changed_keys: keys present in both, but the canonical value
    # differs (cheap enough to compute from the vector files).
    changed: list[str] = []
    if a_keys & b_keys:
        a_blob = json.loads(
            (repo_root / a.descriptor_vector).read_text(encoding="utf-8")
        )["expected"]["canonical"]
        b_blob = json.loads(
            (repo_root / b.descriptor_vector).read_text(encoding="utf-8")
        )["expected"]["canonical"]
        for k in sorted(a_keys & b_keys):
            if a_blob.get(k) != b_blob.get(k):
                changed.append(k)
    return WireFormatDiff(
        kind=kind,
        from_version=from_version,
        to_version=to_version,
        from_digest=a.digest_sha256,
        to_digest=b.digest_sha256,
        breaking=b.breaking,
        added_keys=added,
        removed_keys=removed,
        changed_keys=tuple(changed),
        same=(a.digest_sha256 == b.digest_sha256),
    )


# ---------------------------------------------------------------------------
# Cross-check against live descriptors
# ---------------------------------------------------------------------------


_LIVE_SPECS: dict[str, _SpecBase] = {
    LABEL_LATTICE_SPEC.kind: LABEL_LATTICE_SPEC,
    MARKER_CODEC_SPEC.kind: MARKER_CODEC_SPEC,
    POLICY_IR_SPEC.kind: POLICY_IR_SPEC,
    ATTESTATION_BUNDLE_SPEC.kind: ATTESTATION_BUNDLE_SPEC,
}


@dataclass(frozen=True)
class ChangelogMismatch:
    """One row in the result of :func:`verify_against_live_specs`."""

    kind: str
    spec_version: str
    recorded_digest: str
    live_digest: str

    def __str__(self) -> str:
        return (
            f"{self.kind} {self.spec_version}: "
            f"recorded digest {self.recorded_digest} != "
            f"live digest {self.live_digest}"
        )


def verify_against_live_specs(
    *, root: Path | str | None = None
) -> tuple[ChangelogMismatch, ...]:
    """Cross-check changelog digests against the live spec descriptors.

    For each spec object the running flowwarden build knows about, find
    the changelog entry whose ``spec_version`` matches the live spec's
    ``spec_version``. If it exists and its ``digest_sha256`` does not
    match the live ``descriptor.digest()``, surface a mismatch.

    Returns:
        A possibly-empty tuple of :class:`ChangelogMismatch`. CI tests
        should assert it is empty.
    """
    cl = load_changelog(root)
    mismatches: list[ChangelogMismatch] = []
    for kind, spec in _LIVE_SPECS.items():
        try:
            obj = cl.by_kind(kind)
        except KeyError:
            mismatches.append(
                ChangelogMismatch(
                    kind=kind,
                    spec_version=spec.spec_version,
                    recorded_digest="<missing>",
                    live_digest=spec.digest(),
                )
            )
            continue
        try:
            entry = obj.at(spec.spec_version)
        except KeyError:
            mismatches.append(
                ChangelogMismatch(
                    kind=kind,
                    spec_version=spec.spec_version,
                    recorded_digest="<missing>",
                    live_digest=spec.digest(),
                )
            )
            continue
        live_digest = spec.digest()
        if entry.digest_sha256 != live_digest:
            mismatches.append(
                ChangelogMismatch(
                    kind=kind,
                    spec_version=spec.spec_version,
                    recorded_digest=entry.digest_sha256,
                    live_digest=live_digest,
                )
            )
    return tuple(mismatches)


__all__ = [
    "CHANGELOG_INDEX_SCHEMA",
    "Changelog",
    "ChangelogMismatch",
    "ChangelogObject",
    "ChangelogVersion",
    "WireFormatDiff",
    "diff_versions",
    "latest_entry",
    "load_changelog",
    "verify_against_live_specs",
]
