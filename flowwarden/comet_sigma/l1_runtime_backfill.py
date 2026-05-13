"""L1 ``temporal_basis`` *backfill* of historical runtime middleware traces.

Implements step #4 of ``COMET_SIGMA_1000.md``:

    Backfill historical flowwarden/runtime/__init__.py runtime middleware
    traces into the L1 temporal basis store.

Steps #1/#2/#3 wire the live runtime hot path:

* :class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`
  observes every event flowing through an :class:`flowwarden.runtime.AgentRun`,
* the structured 1 s / 10 s / 1 m / 10 m projection materialises a
  :class:`flowwarden.comet_sigma.l1_runtime_projection.TemporalProjection`,
* :class:`flowwarden.comet_sigma.l1_runtime_store.L1EmissionStore` aggregates
  per-snapshot :class:`comet_sigma.audit.AuditableArtifact` objects into a
  provenance-chained, JSONL-serialisable stream.

Step #4 closes the historical loop. Most flowwarden deployments already
have on-disk run-log JSONL files written by :meth:`flowwarden.runlog.RunLog.write`
(produced by ``AgentRun`` instances that pre-date the L1 emitter). Those
traces carry the same ``event="tool_call" / "llm_call" / "decision" / ...``
schema the live emitter consumes — they only differ in *when* the events
were recorded. We deterministically replay each historical event into a
fresh emitter using the recorded ``ts`` field as the wall-clock, then
fold the result into an :class:`L1EmissionStore` so the resulting
artifact stream is indistinguishable from a live capture (and signs
through the same provenance chain).

The backfill helpers are *pure* (don't touch the runtime hot path) and
gated by a per-sublayer flag (:data:`L1_BACKFILL_FLAG`, default OFF) so
they only fire when explicitly requested. All persistence is opt-in via
the ``persist_path`` argument; by default the store is returned in
memory and the caller decides whether to flush it.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from .l1_runtime import (
    DEFAULT_WINDOWS_SECONDS,
    BASE_FEATURE_NAMES,
    RuntimeTemporalBasisEmitter,
    _comet_sigma_modules,
)
from .l1_runtime_store import L1EmissionStore


# ---------------------------------------------------------------------------
# Feature flag
# ---------------------------------------------------------------------------

#: Per-sublayer flag controlling step #4. Like
#: :data:`flowwarden.comet_sigma.l1_runtime_store.L1_PERSIST_FLAG` this is
#: a flowwarden-local extension on top of the upstream
#: :mod:`comet_sigma.flags` namespace; when the upstream package adds a
#: matching flag we'll honour that, otherwise fall back to the same-named
#: env var so flowwarden CI can exercise the integration without the dep.
L1_BACKFILL_FLAG = "COMET_SIGMA_L1_BACKFILL"


def is_l1_backfill_enabled() -> bool:
    """Whether the L1 backfill helpers should run.

    Default OFF. Honors :func:`comet_sigma.flags.is_enabled` when
    available, falling back to a ``COMET_SIGMA_L1_BACKFILL`` env-var
    look-up. Note: the helpers in this module *also* run when the flag
    is OFF if explicitly invoked via the public API — the flag only
    governs implicit, callable-as-a-pipeline-step behaviour (e.g. when
    a future CLI subcommand decides whether to backfill on startup).
    """
    _, flags = _comet_sigma_modules()
    if flags is not None:
        try:
            return bool(flags.is_enabled(L1_BACKFILL_FLAG))
        except Exception:
            pass
    raw = (os.environ.get(L1_BACKFILL_FLAG) or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Run-log iteration helpers
# ---------------------------------------------------------------------------

#: Marker key written into every backfilled L1 snapshot's audit ``note``
#: so downstream consumers (L4 drift_versioning, L6 audit UI) can tell a
#: replayed snapshot apart from one captured live.
BACKFILL_NOTE_PREFIX = "backfill:"


def iter_runlog_events(path: str | Path) -> Iterator[dict[str, Any]]:
    """Yield every JSON event from a flowwarden run-log JSONL file in order.

    Mirrors :meth:`flowwarden.runlog.RunLog.read` but streams instead of
    materialising the whole file in memory — historical traces from
    soak runs can be hundreds of MB. Blank lines are skipped; malformed
    lines raise :class:`ValueError` with the line number for easy
    triage. The yielded dicts are byte-identical to what
    :meth:`flowwarden.runlog.RunLog.append` originally wrote, which
    means the recorded ``ts`` field (always present — see
    :meth:`RunLog.append`) is preserved for the temporal-basis replay.
    """
    p = Path(path)
    with p.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                yield json.loads(raw)
            except json.JSONDecodeError as exc:  # pragma: no cover - defensive
                raise ValueError(
                    f"{p}:{lineno}: malformed run-log line: {exc}"
                ) from exc


def _run_id_from_events(events: Sequence[dict[str, Any]], fallback: str) -> str:
    for ev in events:
        rid = ev.get("run_id")
        if rid:
            return str(rid)
    return fallback


# ---------------------------------------------------------------------------
# Backfill report
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BackfillReport:
    """Summary of a single :func:`backfill_runlog` invocation.

    Carries enough provenance to round-trip into an audit pack: the
    source path, the resolved ``run_id``, the count of events replayed
    and snapshots emitted, the first/last event timestamps, and the
    on-disk JSONL path if persistence was requested.
    """

    source_path: Path
    run_id: str
    events_replayed: int
    snapshots_recorded: int
    first_event_ts: float | None
    last_event_ts: float | None
    snapshot_every: int | None
    persist_path: Path | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "flowwarden.comet_sigma.l1_runtime_backfill/v1",
            "source_path": str(self.source_path),
            "run_id": self.run_id,
            "events_replayed": int(self.events_replayed),
            "snapshots_recorded": int(self.snapshots_recorded),
            "first_event_ts": (
                None if self.first_event_ts is None else float(self.first_event_ts)
            ),
            "last_event_ts": (
                None if self.last_event_ts is None else float(self.last_event_ts)
            ),
            "snapshot_every": (
                None if self.snapshot_every is None else int(self.snapshot_every)
            ),
            "persist_path": (
                None if self.persist_path is None else str(self.persist_path)
            ),
        }


# ---------------------------------------------------------------------------
# Core backfill
# ---------------------------------------------------------------------------


def backfill_events(
    events: Iterable[dict[str, Any]],
    *,
    run_id: str,
    store: L1EmissionStore | None = None,
    emitter: RuntimeTemporalBasisEmitter | None = None,
    snapshot_every: int | None = None,
    windows_seconds: tuple[float, ...] = DEFAULT_WINDOWS_SECONDS,
    base_feature_names: tuple[str, ...] = BASE_FEATURE_NAMES,
    final_snapshot: bool = True,
    note_prefix: str = BACKFILL_NOTE_PREFIX,
) -> tuple[L1EmissionStore, RuntimeTemporalBasisEmitter, BackfillReport]:
    """Replay ``events`` deterministically into a fresh L1 emitter + store.

    The replay uses each event's recorded ``ts`` field as the
    wall-clock so projection windows reflect *historical* widths, not
    the (much later) wall-clock at backfill time. Events without a
    ``ts`` field inherit the most-recent observed timestamp (or 0.0 if
    none yet) — this matches the behaviour of
    :meth:`RuntimeTemporalBasisEmitter.observe_event` when called with
    a missing ``ts``, but with a deterministic clock instead of
    :func:`time.time` so tests don't flake.

    Parameters
    ----------
    events:
        Iterable of run-log event dicts (the exact shape written by
        :meth:`flowwarden.runlog.RunLog.append`).
    run_id:
        Owning run id. Threaded through every snapshot's artifact name
        and provenance entry so JSONL files can be safely concatenated
        across runs.
    store, emitter:
        Optional pre-existing instances to re-use. When omitted, fresh
        ones are constructed with the supplied window/base-feature
        config so a backfill is fully self-contained.
    snapshot_every:
        If set, record an :class:`L1EmissionStore` snapshot every N
        replayed events. Useful for large traces where a single
        end-of-run snapshot loses intermediate detail. ``None``
        (default) means *no* intermediate snapshots — only the final
        one (if ``final_snapshot`` is True).
    final_snapshot:
        Whether to record a snapshot at end-of-replay regardless of
        ``snapshot_every``. Default True.
    note_prefix:
        Prefix used for the ``note`` of every recorded snapshot so
        downstream consumers can distinguish backfilled from live
        snapshots. Default ``"backfill:"``.

    Returns
    -------
    (store, emitter, report)
        ``store`` and ``emitter`` carry the materialised state;
        ``report`` is a :class:`BackfillReport` summary.
    """
    last_ts: float | None = None

    def _clock() -> float:
        return last_ts if last_ts is not None else 0.0

    if emitter is None:
        emitter = RuntimeTemporalBasisEmitter(
            windows_seconds=tuple(windows_seconds),
            base_feature_names=tuple(base_feature_names),
            clock=_clock,
        )
    if store is None:
        store = L1EmissionStore(run_id=run_id)

    events_replayed = 0
    snapshots_recorded = 0
    first_ts: float | None = None
    last_seen_ts: float | None = None

    for ev in events:
        ts_raw = ev.get("ts")
        if ts_raw is not None:
            try:
                last_ts = float(ts_raw)
            except (TypeError, ValueError):
                pass
        if last_ts is not None:
            if first_ts is None:
                first_ts = last_ts
            last_seen_ts = last_ts
        emitter.observe_event(ev)
        events_replayed += 1
        if (
            snapshot_every
            and snapshot_every > 0
            and events_replayed % snapshot_every == 0
        ):
            store.record_snapshot(
                emitter,
                now=last_ts,
                note=f"{note_prefix}every{snapshot_every}@{events_replayed}",
            )
            snapshots_recorded += 1

    if final_snapshot and (events_replayed or not store.snapshots):
        store.record_snapshot(
            emitter,
            now=last_ts,
            note=f"{note_prefix}final@{events_replayed}",
        )
        snapshots_recorded += 1

    report = BackfillReport(
        source_path=Path("<events>"),
        run_id=run_id,
        events_replayed=events_replayed,
        snapshots_recorded=snapshots_recorded,
        first_event_ts=first_ts,
        last_event_ts=last_seen_ts,
        snapshot_every=snapshot_every,
        persist_path=None,
    )
    return store, emitter, report


def backfill_runlog(
    path: str | Path,
    *,
    run_id: str | None = None,
    snapshot_every: int | None = None,
    persist_path: str | Path | None = None,
    windows_seconds: tuple[float, ...] = DEFAULT_WINDOWS_SECONDS,
    base_feature_names: tuple[str, ...] = BASE_FEATURE_NAMES,
    final_snapshot: bool = True,
) -> tuple[L1EmissionStore, BackfillReport]:
    """Backfill one historical run-log JSONL file into a fresh L1 store.

    Convenience wrapper around :func:`backfill_events` that handles
    file IO, ``run_id`` discovery (from the trace's ``run_start`` event
    if not supplied), and optional persistence to a sibling JSONL via
    :meth:`L1EmissionStore.write_jsonl`.

    Returns ``(store, report)``. The :attr:`BackfillReport.source_path`
    and :attr:`BackfillReport.persist_path` fields are populated.
    """
    src = Path(path)
    events = list(iter_runlog_events(src))
    rid = run_id or _run_id_from_events(events, fallback=src.stem)

    store, _emitter, report = backfill_events(
        events,
        run_id=rid,
        snapshot_every=snapshot_every,
        windows_seconds=windows_seconds,
        base_feature_names=base_feature_names,
        final_snapshot=final_snapshot,
    )

    persisted: Path | None = None
    if persist_path is not None:
        persisted = store.write_jsonl(persist_path)

    report = BackfillReport(
        source_path=src,
        run_id=rid,
        events_replayed=report.events_replayed,
        snapshots_recorded=report.snapshots_recorded,
        first_event_ts=report.first_event_ts,
        last_event_ts=report.last_event_ts,
        snapshot_every=snapshot_every,
        persist_path=persisted,
    )
    return store, report


def backfill_directory(
    directory: str | Path,
    *,
    pattern: str = "*.jsonl",
    snapshot_every: int | None = None,
    persist_dir: str | Path | None = None,
    windows_seconds: tuple[float, ...] = DEFAULT_WINDOWS_SECONDS,
    base_feature_names: tuple[str, ...] = BASE_FEATURE_NAMES,
) -> dict[str, tuple[L1EmissionStore, BackfillReport]]:
    """Backfill every run-log under ``directory`` matching ``pattern``.

    Returns a deterministic mapping ``{run_id: (store, report)}`` keyed
    by the resolved ``run_id`` (with a ``"<filename>#<n>"`` suffix when
    multiple traces collide on the same run id, so the result is total
    even on dirty input).
    """
    root = Path(directory)
    out: dict[str, tuple[L1EmissionStore, BackfillReport]] = {}
    pdir = Path(persist_dir) if persist_dir is not None else None
    if pdir is not None:
        pdir.mkdir(parents=True, exist_ok=True)
    for src in sorted(root.glob(pattern)):
        persist_path = (pdir / f"{src.stem}.l1.jsonl") if pdir is not None else None
        store, report = backfill_runlog(
            src,
            snapshot_every=snapshot_every,
            persist_path=persist_path,
            windows_seconds=windows_seconds,
            base_feature_names=base_feature_names,
        )
        key = report.run_id
        if key in out:
            i = 2
            while f"{key}#{i}" in out:
                i += 1
            key = f"{key}#{i}"
        out[key] = (store, report)
    return out


__all__ = [
    "BACKFILL_NOTE_PREFIX",
    "BackfillReport",
    "L1_BACKFILL_FLAG",
    "backfill_directory",
    "backfill_events",
    "backfill_runlog",
    "is_l1_backfill_enabled",
    "iter_runlog_events",
]
