"""L1 ``temporal_basis`` *projection* over runtime middleware events.

Implements step #2 of ``COMET_SIGMA_1000.md``:

    Add a temporal-basis projection over events from
    flowwarden/runtime/__init__.py runtime middleware
    (1s/10s/1m/10m windows).

Step #1 wired :class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`
into the runtime hot path. That emitter exposes a flat
``feat_<base>_<ag>_w<seconds>s`` vector via
:meth:`RuntimeTemporalBasisEmitter.feature_vector`. Step #2 adds a
*structured* projection on top of that flat view: an explicit
**1 s / 10 s / 1 m / 10 m** window grid, each window materialised as a
first-class :class:`WindowProjection` carrying labelled, per-base
aggregates.

Why a separate object and not just the flat vector? Three reasons:

1.  Downstream Comet-Σ stages (L2 governance, L4 topology, L6 audit
    UI) want a *grouped* view: "what does the 10 s window say about
    forbid_decisions right now?" — a flat dict requires re-grouping by
    suffix every time. The projection groups once, deterministically.
2.  The standard window grid is part of the audited contract. Pinning
    it as :data:`STANDARD_WINDOWS` (with stable string labels
    ``"1s", "10s", "1m", "10m"``) lets the AuditableArtifact src-hash
    cover the *grid identity*, not just numeric widths.
3.  Receipts emitted at L1 carry the per-window snapshot verbatim so
    L5 oversight can replay any prior projection from its provenance
    chain without rerunning the emitter.

Activation is gated by the same ``COMET_SIGMA_L1_TEMPORAL`` flag as
step #1 — see :func:`flowwarden.comet_sigma.l1_runtime.is_l1_temporal_enabled`.
The projection is *pure* over the emitter state at ``now``: it does
not mutate the emitter, so it is safe to call from observability
endpoints (Prometheus, CLI dump, audit pack) without disturbing the
runtime hot path.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from .l1_runtime import (
    BASE_FEATURE_NAMES,
    RuntimeTemporalBasisEmitter,
    _AGGREGATES,
    _LocalArtifact,
    _comet_sigma_modules,
)


# ---------------------------------------------------------------------------
# Standard 1 s / 10 s / 1 m / 10 m window grid.
# ---------------------------------------------------------------------------
#
# These are the four windows mandated by step #2 of COMET_SIGMA_1000.md.
# The (label, seconds) pairs are part of the audited contract and the
# tuple ordering is significant — projections render entries in this
# order so that AuditableArtifact src-hashes are byte-stable across
# Python versions and dict-iteration orderings.


@dataclass(frozen=True)
class WindowSpec:
    """A single sliding-window specification.

    ``label`` is the stable human-friendly identifier (``"1s"``,
    ``"10s"``, ``"1m"``, ``"10m"``) used in receipts, audit-pack JSON
    and the L6 UI. ``seconds`` is the numeric width fed to the
    emitter's window cutoff. ``label`` is what gets hashed; the
    seconds is derived.
    """

    label: str
    seconds: float

    def __post_init__(self) -> None:
        if not self.label:
            raise ValueError("WindowSpec.label must be non-empty")
        if self.seconds <= 0:
            raise ValueError("WindowSpec.seconds must be > 0")


WINDOW_1S = WindowSpec("1s", 1.0)
WINDOW_10S = WindowSpec("10s", 10.0)
WINDOW_1M = WindowSpec("1m", 60.0)
WINDOW_10M = WindowSpec("10m", 600.0)

#: The standard 1 s / 10 s / 1 m / 10 m grid required by step #2.
STANDARD_WINDOWS: tuple[WindowSpec, ...] = (
    WINDOW_1S,
    WINDOW_10S,
    WINDOW_1M,
    WINDOW_10M,
)

#: Stable, ordered tuple of aggregate names. Mirrors
#: :data:`flowwarden.comet_sigma.l1_runtime._AGGREGATES` order.
AGGREGATE_NAMES: tuple[str, ...] = tuple(name for name, _ in _AGGREGATES)


# ---------------------------------------------------------------------------
# Per-window snapshot
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WindowProjection:
    """All aggregates for all base features over a single window.

    The data layout is ``{base_feature: {aggregate: float}}``. Use
    :meth:`get` for a typed scalar lookup.
    """

    window: WindowSpec
    aggregates: Mapping[str, Mapping[str, float]]

    def get(self, base: str, aggregate: str) -> float:
        try:
            return float(self.aggregates[base][aggregate])
        except KeyError as exc:
            raise KeyError(
                f"No aggregate {aggregate!r} for base {base!r} in "
                f"window {self.window.label!r}"
            ) from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "window": {"label": self.window.label,
                       "seconds": self.window.seconds},
            "aggregates": {
                base: {ag: float(v) for ag, v in ags.items()}
                for base, ags in self.aggregates.items()
            },
        }


# ---------------------------------------------------------------------------
# Whole-grid projection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TemporalProjection:
    """Structured projection of an emitter over the standard window grid.

    Build with :meth:`from_emitter`. The instance is immutable and
    self-describing: ``windows``, ``base_features`` and
    ``aggregate_names`` together pin the schema covered by the
    AuditableArtifact src-hash.
    """

    run_id: str
    now: float
    windows: tuple[WindowSpec, ...]
    base_features: tuple[str, ...]
    aggregate_names: tuple[str, ...]
    projections: tuple[WindowProjection, ...]
    events_observed: int

    # ------------------------------------------------------------------ build

    @classmethod
    def from_emitter(
        cls,
        emitter: RuntimeTemporalBasisEmitter,
        *,
        run_id: str,
        now: float | None = None,
        windows: Sequence[WindowSpec] = STANDARD_WINDOWS,
        base_features: Sequence[str] | None = None,
    ) -> "TemporalProjection":
        """Build a structured projection from a live emitter at ``now``.

        Pure: does not mutate the emitter. ``base_features`` defaults
        to the emitter's full base-feature list intersected with
        :data:`BASE_FEATURE_NAMES` (deterministically ordered).
        """
        windows = tuple(windows)
        if not windows:
            raise ValueError("TemporalProjection requires at least one window")
        bases = tuple(base_features) if base_features is not None else tuple(
            b for b in BASE_FEATURE_NAMES if b in emitter.base_feature_names
        )
        if not bases:
            raise ValueError("TemporalProjection requires at least one base feature")
        when = float(now) if now is not None else float(emitter.clock())

        per_window: list[WindowProjection] = []
        for w in windows:
            per_base: dict[str, dict[str, float]] = {}
            for base in bases:
                xs = emitter._window(base, w.seconds, now=when)
                per_base[base] = {
                    ag_name: float(ag_fn(xs)) for ag_name, ag_fn in _AGGREGATES
                }
            per_window.append(WindowProjection(window=w, aggregates=per_base))
        return cls(
            run_id=run_id,
            now=when,
            windows=windows,
            base_features=bases,
            aggregate_names=AGGREGATE_NAMES,
            projections=tuple(per_window),
            events_observed=int(emitter._events_observed),
        )

    # ------------------------------------------------------------------ access

    def for_window(self, label: str) -> WindowProjection:
        for p in self.projections:
            if p.window.label == label:
                return p
        raise KeyError(f"No window with label {label!r}; have "
                       f"{[w.label for w in self.windows]}")

    def feature(self, base: str, aggregate: str, window: str) -> float:
        return self.for_window(window).get(base, aggregate)

    def flat_vector(self) -> dict[str, float]:
        """Render the projection in the flat ``feat_<base>_<ag>_w<sec>s`` form.

        Equivalent shape to
        :meth:`RuntimeTemporalBasisEmitter.feature_vector` so callers
        downstream of the structured projection can still consume the
        flat form without re-running the emitter. Deterministically
        ordered: sorted base then sorted window seconds then aggregate
        order from :data:`AGGREGATE_NAMES`.
        """
        out: dict[str, float] = {}
        for base in sorted(self.base_features):
            for w in sorted(self.windows, key=lambda x: x.seconds):
                ags = self.for_window(w.label).aggregates[base]
                w_int = int(w.seconds) if float(w.seconds).is_integer() else w.seconds
                for ag in self.aggregate_names:
                    out[f"feat_{base}_{ag}_w{w_int}s"] = float(ags[ag])
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "now": float(self.now),
            "events_observed": int(self.events_observed),
            "windows": [{"label": w.label, "seconds": w.seconds}
                        for w in self.windows],
            "base_features": list(self.base_features),
            "aggregate_names": list(self.aggregate_names),
            "projections": [p.to_dict() for p in self.projections],
        }

    # ------------------------------------------------------------------ audit

    def to_auditable_artifact(self):
        """Produce an L1 ``AuditableArtifact`` for this projection.

        Returns the upstream :class:`comet_sigma.audit.AuditableArtifact`
        when available, falling back to the structurally-equivalent
        local fallback otherwise.
        """
        src = _render_projection_src(
            windows=self.windows,
            base_features=self.base_features,
            aggregate_names=self.aggregate_names,
        )
        doc = (
            "Comet-Σ L1 temporal_basis *projection* of flowwarden runtime "
            "middleware events over the standard "
            f"{tuple(w.label for w in self.windows)} window grid."
        )
        payload = self.to_dict()
        receipt_schema = {
            "id": "flowwarden_runtime_l1_temporal_projection_v1",
            "windows": [w.label for w in self.windows],
            "base_features": list(self.base_features),
            "aggregate_names": list(self.aggregate_names),
        }
        audit, _flags = _comet_sigma_modules()
        if audit is not None:
            return audit.new_artifact(
                kind="feature",
                name=f"flowwarden_runtime_l1_temporal_projection_{self.run_id}",
                src=src,
                doc=doc,
                receipt_schema=receipt_schema,
                layer="L1",
                module="flowwarden.runtime.temporal_basis.projection",
                payload=payload,
                note=f"events={self.events_observed}",
            )
        return _LocalArtifact(
            kind="feature",
            name=f"flowwarden_runtime_l1_temporal_projection_{self.run_id}",
            src=src,
            doc=doc,
            receipt_schema=receipt_schema,
            payload=payload,
            layer="L1",
            module="flowwarden.runtime.temporal_basis.projection",
        )


# ---------------------------------------------------------------------------
# Source rendering — covered by AuditableArtifact src_sha256.
# ---------------------------------------------------------------------------


def _render_projection_src(
    *,
    windows: Iterable[WindowSpec],
    base_features: Iterable[str],
    aggregate_names: Iterable[str],
) -> str:
    win_pairs = tuple((w.label, float(w.seconds)) for w in windows)
    bases = tuple(base_features)
    ags = tuple(aggregate_names)
    return (
        "# Auto-generated by flowwarden.comet_sigma.l1_runtime_projection\n"
        "# (Comet-Σ §4.5 temporal_basis structured projection,\n"
        "# 1s/10s/1m/10m window grid).\n"
        f"WINDOWS = {win_pairs!r}\n"
        f"BASE_FEATURES = {bases!r}\n"
        f"AGGREGATES = {ags!r}\n"
        "def projection(emitter, *, now):\n"
        "    '''See flowwarden.comet_sigma.l1_runtime_projection.TemporalProjection.'''\n"
        "    raise NotImplementedError('see live projection')\n"
    )


# ---------------------------------------------------------------------------
# Convenience: project an emitter using the standard grid in one call.
# ---------------------------------------------------------------------------


def project_runtime_emitter(
    emitter: RuntimeTemporalBasisEmitter,
    *,
    run_id: str,
    now: float | None = None,
) -> TemporalProjection:
    """One-shot helper: project ``emitter`` over the standard window grid."""
    return TemporalProjection.from_emitter(
        emitter, run_id=run_id, now=now, windows=STANDARD_WINDOWS,
    )


# ---------------------------------------------------------------------------
# Anomaly threshold — maps (base, aggregate, window) to SARIF severity.
# ---------------------------------------------------------------------------

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

#: Ordered severity levels from lowest to highest.
_SEVERITY_RANK: dict[str, int] = {"note": 0, "warning": 1, "error": 2}


@dataclass(frozen=True)
class AnomalyThreshold:
    """A single threshold binding for L1 temporal-anomaly SARIF emission.

    The effective severity for an observed ``value`` is determined by
    comparing against ``note_above``, ``warn_above``, and
    ``error_above`` (highest wins):

    * ``value > error_above`` → ``"error"``
    * ``value > warn_above``  → ``"warning"``
    * ``value > note_above``  → ``"note"``
    * otherwise               → no SARIF result emitted

    Set a field to ``None`` to disable that severity level.

    ``rule_id`` appears in the SARIF ``ruleId``; it defaults to
    ``"CS-L1-001"`` which is defined as a named rule in the SARIF
    driver block so downstream tooling can group by rule.
    """

    base: str
    aggregate: str
    window: str
    note_above: float | None = None
    warn_above: float | None = None
    error_above: float | None = None
    rule_id: str = "CS-L1-001"
    description: str = ""

    def __post_init__(self) -> None:
        if not self.base:
            raise ValueError("AnomalyThreshold.base must be non-empty")
        if not self.aggregate:
            raise ValueError("AnomalyThreshold.aggregate must be non-empty")
        if not self.window:
            raise ValueError("AnomalyThreshold.window must be non-empty")
        if not self.rule_id:
            raise ValueError("AnomalyThreshold.rule_id must be non-empty")

    def effective_level(self, value: float) -> str | None:
        """Return the SARIF level for *value*, or ``None`` if no threshold is exceeded."""
        if self.error_above is not None and value > self.error_above:
            return "error"
        if self.warn_above is not None and value > self.warn_above:
            return "warning"
        if self.note_above is not None and value > self.note_above:
            return "note"
        return None


def _build_sarif_document(
    results: list[dict],
    rules: list[dict],
    *,
    run_uri: str,
    tool_version: str,
) -> dict:
    """Build a SARIF 2.1.0 document dict."""
    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "flowwarden-comet-sigma",
                        "informationUri": (
                            "https://github.com/halleyyoung/flowwarden"
                        ),
                        "version": tool_version,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "run_uri": run_uri,
                },
            }
        ],
    }


# Add to_sarif to TemporalProjection via a method patch at module level
# (defined after the class so the class body stays clean).


def _temporal_projection_to_sarif(
    self: "TemporalProjection",
    thresholds: Sequence[AnomalyThreshold],
    *,
    run_uri: str = "",
    tool_version: str = "0.0.1",
) -> dict:
    """Emit a SARIF 2.1.0 document from temporal-anomaly threshold checks.

    For each :class:`AnomalyThreshold` in *thresholds* the method
    evaluates the observed projection value and, if any severity level
    is breached, appends a SARIF ``result`` entry.

    ``run_uri`` is stored in the SARIF run ``properties`` so downstream
    tooling can link back to the specific agent run.

    The returned document is schema-valid SARIF 2.1.0.
    """
    # Collect distinct rule IDs and build the driver rules block.
    seen_rule_ids: dict[str, dict] = {}
    for t in thresholds:
        if t.rule_id not in seen_rule_ids:
            seen_rule_ids[t.rule_id] = {
                "id": t.rule_id,
                "name": "TemporalAnomalyThreshold",
                "shortDescription": {
                    "text": (
                        "L1 runtime temporal-basis value exceeded an "
                        "anomaly threshold."
                    )
                },
                "fullDescription": {
                    "text": (
                        "A sliding-window aggregate of flowwarden runtime "
                        "events exceeded a configured anomaly threshold. "
                        "Severity reflects how far above the threshold the "
                        "observed value lies."
                    )
                },
                "defaultConfiguration": {"level": "note"},
            }
    rules = list(seen_rule_ids.values())

    results: list[dict] = []
    for t in thresholds:
        # Resolve the observed value.  If the window or feature is not
        # present in this projection we skip (projection may have been
        # built with a custom feature/window subset).
        try:
            win_proj = self.for_window(t.window)
        except KeyError:
            continue
        try:
            value = win_proj.get(t.base, t.aggregate)
        except KeyError:
            continue

        level = t.effective_level(value)
        if level is None:
            continue

        desc = t.description or (
            f"feat_{t.base}_{t.aggregate}_w{t.window} = {value:.6g}"
        )
        message_text = (
            f"{desc} (observed {value:.6g} in window {t.window!r}, "
            f"run_id={self.run_id!r}, events_observed={self.events_observed})"
        )
        results.append(
            {
                "ruleId": t.rule_id,
                "level": level,
                "message": {"text": message_text},
                "properties": {
                    "base_feature": t.base,
                    "aggregate": t.aggregate,
                    "window": t.window,
                    "observed_value": value,
                    "note_above": t.note_above,
                    "warn_above": t.warn_above,
                    "error_above": t.error_above,
                    "run_id": self.run_id,
                    "events_observed": self.events_observed,
                    "projection_now": self.now,
                },
            }
        )

    return _build_sarif_document(
        results,
        rules,
        run_uri=run_uri,
        tool_version=tool_version,
    )


# Attach as a method on TemporalProjection.
TemporalProjection.to_sarif = _temporal_projection_to_sarif  # type: ignore[attr-defined]


__all__ = [
    "AGGREGATE_NAMES",
    "AnomalyThreshold",
    "STANDARD_WINDOWS",
    "TemporalProjection",
    "WINDOW_1M",
    "WINDOW_10M",
    "WINDOW_10S",
    "WINDOW_1S",
    "WindowProjection",
    "WindowSpec",
    "project_runtime_emitter",
]
