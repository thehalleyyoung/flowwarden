"""L1 ``temporal_basis`` emission *persistence* for runtime middleware.

Implements step #3 of ``COMET_SIGMA_1000.md``:

    Persist L1 emissions from flowwarden/runtime/__init__.py runtime
    middleware into an AuditableArtifact with provenance chain.

Steps #1/#2 wired :class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`
into the runtime hot path and added the structured 1 s / 10 s / 1 m /
10 m projection. They build *one-shot* :class:`AuditableArtifact`
objects from a live emitter snapshot. Step #3 adds **durable
provenance**: a run-scoped store that aggregates successive snapshots
into a single, append-only :class:`comet_sigma.audit.ProvenanceChain`
and serialises the chain to JSONL on disk alongside the run-log.

Why a separate store?

* The emitter itself is in-memory; if a process exits between
  ``run_start`` and ``run_end`` we still want the partial L1 history.
* L5 oversight needs to *replay* every prior snapshot from its
  provenance chain — a single artifact only carries the latest
  snapshot, so we keep one artifact per snapshot and chain them.
* Down-stream layers (L4 drift_versioning, L6 audit UI) consume the
  JSONL directly; centralising the on-disk format here keeps the
  contract obvious.

Activation is gated by the per-sublayer flag ``COMET_SIGMA_L1_PERSIST``
(default OFF). When the flag is OFF the store is never instantiated
and the runtime hot path is byte-identical to the legacy code path.
The store will only ever fire when the parent ``COMET_SIGMA_L1_TEMPORAL``
flag is also ON (because the emitter must exist).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, List

from .l1_runtime import (
    RuntimeTemporalBasisEmitter,
    _LocalArtifact,
    _comet_sigma_modules,
)


# ---------------------------------------------------------------------------
# Feature flag
# ---------------------------------------------------------------------------

#: Per-sublayer flag controlling step #3.
#:
#: Honors :data:`comet_sigma.flags.is_enabled` when the upstream package
#: is importable; otherwise falls back to the same-named env var so
#: flowwarden CI can exercise the integration without the dep. Defaults
#: to OFF.
L1_PERSIST_FLAG = "COMET_SIGMA_L1_PERSIST"


def is_l1_persist_enabled() -> bool:
    """Whether the L1 persistence store should be active.

    Tries the upstream :mod:`comet_sigma.flags` first (so any future
    sublayer addition flips both implementations together), falling
    back to the ``COMET_SIGMA_L1_PERSIST`` env var.
    """
    _, flags = _comet_sigma_modules()
    if flags is not None:
        try:
            # Use upstream flag if it's known there, else env-var fallback.
            return bool(flags.is_enabled(L1_PERSIST_FLAG))
        except Exception:
            pass
    raw = (os.environ.get(L1_PERSIST_FLAG) or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------


@dataclass
class L1EmissionStore:
    """Run-scoped persistent store for L1 ``temporal_basis`` emissions.

    Holds a list of :class:`comet_sigma.audit.AuditableArtifact`
    objects (or local :class:`_LocalArtifact` fallbacks when
    ``comet_sigma`` isn't importable). Each
    :meth:`record_snapshot` call:

    1.  Builds an L1 ``AuditableArtifact`` from the current emitter
        state via :meth:`RuntimeTemporalBasisEmitter.to_auditable_artifact`.
    2.  *Extends* the running provenance chain with a fresh
        ``L1`` :class:`comet_sigma.audit.ProvenanceEntry` whose
        ``payload_sha256`` covers the snapshot payload, so the chain
        records every persisted snapshot, not just one.
    3.  Appends the resulting artifact to :attr:`snapshots`.

    The store is append-only; snapshots are never mutated post-record.
    Persistence to disk happens via :meth:`write_jsonl` (idempotent: a
    second call rewrites the same content).

    Parameters
    ----------
    run_id:
        The owning ``AgentRun.run_id``. Threaded through artifact
        names and provenance entries so JSONL files from different
        runs can be safely concatenated.
    """

    run_id: str
    snapshots: List[Any] = field(default_factory=list)
    _last_chain: Any = field(default=None, repr=False)

    # ------------------------------------------------------------------ ingest

    def record_snapshot(
        self,
        emitter: RuntimeTemporalBasisEmitter,
        *,
        now: float | None = None,
        note: str = "",
    ) -> Any:
        """Build and chain a fresh L1 snapshot from ``emitter``.

        Returns the resulting artifact. Pure with respect to ``emitter``
        (does not mutate it). Mutates this store by appending to
        :attr:`snapshots`.
        """
        artifact = emitter.to_auditable_artifact(run_id=self.run_id, now=now)
        artifact = self._chain(artifact, note=note)
        self.snapshots.append(artifact)
        return artifact

    def _chain(self, artifact: Any, *, note: str) -> Any:
        """Extend the running provenance chain onto ``artifact``."""
        audit, _flags = _comet_sigma_modules()
        if audit is None:
            # Local fallback path: the structural artifact already
            # carries a one-entry provenance list; we just splice the
            # prior chain in front of it for parity.
            if not isinstance(artifact, _LocalArtifact):
                return artifact
            prior = self._last_chain or []
            new_entry = {
                "layer": artifact.layer,
                "module": "flowwarden.runtime.l1_emission_store",
                "src_sha256": artifact.src_sha256,
                "payload_sha256": _sha256_local(artifact.payload),
                "note": note or f"snapshot#{len(self.snapshots) + 1}",
            }
            self._last_chain = list(prior) + [new_entry]
            return _PersistedLocalArtifact.from_local(
                artifact, provenance=self._last_chain,
            )
        # Upstream path: use AuditableArtifact / ProvenanceChain APIs.
        # First seed the provenance with whatever new_artifact gave us;
        # then if we have a prior chain, prepend it via direct field
        # mutation through dataclasses.replace so the chain grows
        # monotonically across snapshots.
        if self._last_chain is not None:
            try:
                from dataclasses import replace as _replace
                merged_entries = (
                    tuple(self._last_chain.entries) + tuple(artifact.provenance.entries)
                )
                ProvenanceChain = audit.ProvenanceChain
                artifact = _replace(
                    artifact,
                    provenance=ProvenanceChain(entries=merged_entries),
                )
            except Exception:
                pass
        artifact = audit.extend_provenance(
            artifact,
            layer="L1",
            module="flowwarden.runtime.l1_emission_store",
            payload={
                "snapshot_index": len(self.snapshots) + 1,
                "events_observed": int(artifact.payload.get("events_observed", 0)),
                "run_id": self.run_id,
            },
            note=note or f"snapshot#{len(self.snapshots) + 1}",
        )
        self._last_chain = artifact.provenance
        return artifact

    # ------------------------------------------------------------------ access

    def __len__(self) -> int:  # pragma: no cover - trivial
        return len(self.snapshots)

    def __iter__(self) -> Iterator[Any]:  # pragma: no cover - trivial
        return iter(self.snapshots)

    def latest(self) -> Any | None:
        return self.snapshots[-1] if self.snapshots else None

    def provenance_entries(self) -> list[dict[str, Any]]:
        """Flat list of all ProvenanceEntry dicts across all snapshots."""
        out: list[dict[str, Any]] = []
        for art in self.snapshots:
            out.extend(_provenance_to_list(art))
        return out

    # ------------------------------------------------------------------ jsonl

    def to_jsonl_lines(self) -> list[str]:
        """Render every snapshot as a JSONL line.

        Each line is ``{"run_id": ..., "snapshot_index": int,
        "artifact": <AuditableArtifact.to_dict()>}``. Order matches
        :attr:`snapshots`.
        """
        lines: list[str] = []
        for i, art in enumerate(self.snapshots, start=1):
            d = _artifact_to_dict(art)
            wrapper = {
                "schema": "flowwarden.comet_sigma.l1_runtime_store/v1",
                "run_id": self.run_id,
                "snapshot_index": i,
                "artifact": d,
            }
            lines.append(json.dumps(wrapper, sort_keys=True, default=str))
        return lines

    def write_jsonl(self, path: str | Path) -> Path:
        """Persist the snapshot stream to ``path`` as JSONL.

        Returns the resolved path. Creates parent directories as
        needed. Always rewrites the full file (idempotent).
        """
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        body = "\n".join(self.to_jsonl_lines())
        if body:
            body += "\n"
        p.write_text(body, encoding="utf-8")
        return p

    @classmethod
    def load_jsonl(cls, path: str | Path) -> "L1EmissionStore":
        """Reconstruct a *read-only* store from a JSONL file.

        Useful for offline replay / L6 audit UI. The returned store
        holds the previously serialised artifact dicts (not live
        :class:`AuditableArtifact` objects); :meth:`record_snapshot`
        on the result is still allowed but new snapshots will use the
        local fallback layout regardless of whether ``comet_sigma`` is
        installed (the prior chain is JSON-serialised).
        """
        p = Path(path)
        run_id = ""
        snaps: list[Any] = []
        for raw in p.read_text(encoding="utf-8").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            row = json.loads(raw)
            run_id = row.get("run_id", run_id)
            snaps.append(_FrozenJSONArtifact(row["artifact"]))
        store = cls(run_id=run_id)
        store.snapshots = snaps
        # Re-seed the chain head from the last snapshot so a follow-up
        # record_snapshot() (rare; the loaded store is mostly read-only)
        # still extends rather than starting over.
        if snaps:
            store._last_chain = snaps[-1].to_dict().get("provenance", [])
        return store


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _provenance_to_list(artifact: Any) -> list[dict[str, Any]]:
    d = _artifact_to_dict(artifact)
    return list(d.get("provenance", []))


def _artifact_to_dict(artifact: Any) -> dict[str, Any]:
    """Best-effort conversion to a JSON-stable dict."""
    if hasattr(artifact, "to_dict"):
        return artifact.to_dict()
    audit, _ = _comet_sigma_modules()
    if audit is not None and hasattr(audit, "to_json"):
        try:
            return json.loads(audit.to_json(artifact))
        except Exception:
            pass
    raise TypeError(f"Cannot serialise artifact: {type(artifact)!r}")


def _sha256_local(payload: dict[str, Any]) -> str:
    import hashlib
    body = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class _PersistedLocalArtifact:
    """Local-fallback artifact carrying a multi-entry provenance chain.

    Mirrors :class:`flowwarden.comet_sigma.l1_runtime._LocalArtifact`
    but exposes the externally-supplied provenance list rather than
    deriving a one-entry chain from the artifact's own src hash.
    """

    kind: str
    name: str
    src: str
    doc: str
    receipt_schema: dict[str, Any]
    payload: dict[str, Any]
    provenance: list[dict[str, Any]]
    layer: str = "L1"
    module: str = "flowwarden.runtime.temporal_basis"

    @classmethod
    def from_local(
        cls, base: _LocalArtifact, *, provenance: list[dict[str, Any]],
    ) -> "_PersistedLocalArtifact":
        return cls(
            kind=base.kind,
            name=base.name,
            src=base.src,
            doc=base.doc,
            receipt_schema=base.receipt_schema,
            payload=base.payload,
            provenance=list(provenance),
            layer=base.layer,
            module=base.module,
        )

    @property
    def src_sha256(self) -> str:
        import hashlib
        return hashlib.sha256(self.src.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "src": self.src,
            "doc": self.doc,
            "receipt_schema": self.receipt_schema,
            "payload": self.payload,
            "src_sha256": self.src_sha256,
            "provenance": list(self.provenance),
        }


@dataclass(frozen=True)
class _FrozenJSONArtifact:
    """Read-only wrapper around an artifact dict loaded from JSONL."""

    _data: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return dict(self._data)

    @property
    def src_sha256(self) -> str:
        return str(self._data.get("src_sha256", ""))

    @property
    def payload(self) -> dict[str, Any]:
        return dict(self._data.get("payload", {}))


__all__ = [
    "L1EmissionStore",
    "L1_PERSIST_FLAG",
    "is_l1_persist_enabled",
]
