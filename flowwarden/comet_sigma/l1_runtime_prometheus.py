"""Prometheus exposition for the L1 ``temporal_basis`` runtime emitter.

Implements step #9 of ``COMET_SIGMA_1000.md``:

    Expose a Prometheus gauge per L1 feature derived from
    flowwarden/runtime/__init__.py runtime middleware.

The exporter projects a
:class:`flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter`
onto a stable Prometheus gauge family — one gauge per
``(base_feature, aggregate)`` pair, with the ``window`` (1s/10s/1m/10m)
carried as a label so the four projection windows share a metric name
and stay queryable from PromQL with a single selector::

    flowwarden_l1_temporal_basis_forbid_decisions_mean{window="10s"}

In addition to the ``len(BASE_FEATURE_NAMES) × len(AGGREGATE_NAMES)``
feature gauges (each timeseries-per-window via the ``window`` label),
the exporter also publishes:

* ``flowwarden_l1_temporal_basis_events_observed`` — total events the
  emitter has observed (gauge for current snapshot).
* ``flowwarden_l1_temporal_basis_last_update_timestamp_seconds`` —
  Unix timestamp of the last gauge update.
* ``flowwarden_l1_temporal_basis_info`` — info-gauge (always 1) whose
  labels carry the artifact ``schema_id`` and ``schema_sha256`` so an
  Alertmanager / PromQL recording rule can pin alerts to a particular
  emitter source-hash.

The exporter is **dependency-optional**. When ``prometheus_client`` is
installed it uses the upstream :class:`prometheus_client.Gauge` and
:class:`prometheus_client.CollectorRegistry`. When it is not, an
in-tree fallback registry mirrors enough of the API to render valid
Prometheus 0.0.4 text-exposition output. Either way the rendered text
is byte-stable for a given snapshot and is what flowwarden's CLI
``flowwarden comet-sigma l1 runtime-metrics`` and (eventually) the L6
audit-UI consume.

Activation is gated by a new sublayer flag,
``COMET_SIGMA_L1_PROMETHEUS`` (default OFF). Like every other L1
emitter the flag is checked via :func:`is_l1_prometheus_enabled` which
delegates to ``comet_sigma.flags.is_enabled`` when the upstream
package is on ``sys.path`` and falls back to the env-var of the same
name otherwise. The exporter is *additive*: even when the flag is ON
it does not register itself with any global registry — the caller
provides one (or accepts a private one) so flowwarden never pollutes
``prometheus_client.REGISTRY`` by import alone.

Every materialised exporter snapshot is also wrapped as a Comet-Σ
:class:`comet_sigma.audit.AuditableArtifact` (kind ``"metric"``) via
:meth:`RuntimePrometheusExporter.to_auditable_artifact`. The artifact
``src`` covers the full schema (gauge names, labels, base features,
windows, aggregates) so any change to the exposed surface produces a
new ``src_sha256`` — exactly the contract L5 oversight needs to
correlate Prometheus alerts with the L1 emitter that fired them.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from .l1_runtime import (
    BASE_FEATURE_NAMES,
    RuntimeTemporalBasisEmitter,
    _LocalArtifact,
    _comet_sigma_modules,
)
from .l1_runtime_projection import (
    AGGREGATE_NAMES,
    STANDARD_WINDOWS,
    TemporalProjection,
    WindowSpec,
)


# ---------------------------------------------------------------------------
# Feature flag
# ---------------------------------------------------------------------------

#: Sublayer flag (default OFF). Honored both via the upstream
#: ``comet_sigma.flags`` registry and via the env-var of the same name
#: so flowwarden's CI can exercise the integration without the dep.
COMET_SIGMA_L1_PROMETHEUS_FLAG = "COMET_SIGMA_L1_PROMETHEUS"


def is_l1_prometheus_enabled() -> bool:
    """Whether the L1 Prometheus exporter is active.

    Mirrors :func:`flowwarden.comet_sigma.l1_runtime.is_l1_temporal_enabled`:
    the upstream :data:`comet_sigma.flags` registry wins when available,
    otherwise the env-var ``COMET_SIGMA_L1_PROMETHEUS`` is consulted.
    Default is OFF so importing this module has zero runtime effect.
    """
    _, flags = _comet_sigma_modules()
    if flags is not None:
        try:
            return bool(flags.is_enabled(COMET_SIGMA_L1_PROMETHEUS_FLAG))
        except Exception:
            pass
    raw = (os.environ.get(COMET_SIGMA_L1_PROMETHEUS_FLAG) or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Optional prometheus_client detection
# ---------------------------------------------------------------------------


def _prometheus_client_modules():
    """Return ``(prometheus_client_module, exposition_module)`` or ``(None, None)``.

    Detection is best-effort and re-attempted on each call so a process
    that pip-installs ``prometheus_client`` mid-run picks it up without
    a re-import dance.
    """
    try:
        import prometheus_client  # type: ignore
        from prometheus_client import exposition  # type: ignore
        return prometheus_client, exposition
    except Exception:
        return None, None


# ---------------------------------------------------------------------------
# In-tree fallback registry
# ---------------------------------------------------------------------------


@dataclass
class _FallbackGauge:
    """Tiny in-tree gauge that supports ``labels(...).set(...)`` and rendering.

    The semantics intentionally mirror ``prometheus_client.Gauge`` for
    the subset flowwarden uses. Renders Prometheus 0.0.4 text format
    when iterated by :class:`_FallbackRegistry.render`.
    """

    name: str
    documentation: str
    labelnames: tuple[str, ...]
    _values: dict[tuple[str, ...], float] = field(default_factory=dict)

    def labels(self, *args: str, **kwargs: str) -> "_FallbackGaugeChild":
        if args and kwargs:
            raise ValueError("Pass labels positionally or as kwargs, not both")
        if kwargs:
            try:
                vals = tuple(kwargs[name] for name in self.labelnames)
            except KeyError as exc:
                raise ValueError(
                    f"Missing label {exc!s} for gauge {self.name!r}"
                ) from exc
        else:
            if len(args) != len(self.labelnames):
                raise ValueError(
                    f"Gauge {self.name!r} expects {len(self.labelnames)} labels, "
                    f"got {len(args)}"
                )
            vals = tuple(str(a) for a in args)
        return _FallbackGaugeChild(self, vals)

    def set(self, value: float) -> None:
        if self.labelnames:
            raise ValueError(
                f"Gauge {self.name!r} has labels; use .labels(...).set(...)"
            )
        self._values[()] = float(value)


@dataclass
class _FallbackGaugeChild:
    parent: _FallbackGauge
    label_values: tuple[str, ...]

    def set(self, value: float) -> None:
        self.parent._values[self.label_values] = float(value)


def _escape_label_value(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


@dataclass
class _FallbackRegistry:
    """Minimal stand-in for ``prometheus_client.CollectorRegistry``."""

    _gauges: dict[str, _FallbackGauge] = field(default_factory=dict)

    def register_gauge(
        self, name: str, documentation: str, labelnames: Sequence[str] = ()
    ) -> _FallbackGauge:
        if name in self._gauges:
            existing = self._gauges[name]
            if tuple(existing.labelnames) != tuple(labelnames):
                raise ValueError(
                    f"Gauge {name!r} re-registered with different labels"
                )
            return existing
        g = _FallbackGauge(
            name=name, documentation=documentation, labelnames=tuple(labelnames)
        )
        self._gauges[name] = g
        return g

    def render(self) -> str:
        """Render Prometheus 0.0.4 text exposition format."""
        out: list[str] = []
        for name in sorted(self._gauges):
            g = self._gauges[name]
            out.append(f"# HELP {name} {g.documentation}")
            out.append(f"# TYPE {name} gauge")
            if not g.labelnames:
                v = g._values.get((), 0.0)
                out.append(f"{name} {_format_value(v)}")
                continue
            for label_values in sorted(g._values):
                pairs = ",".join(
                    f'{ln}="{_escape_label_value(lv)}"'
                    for ln, lv in zip(g.labelnames, label_values)
                )
                v = g._values[label_values]
                out.append(f"{name}{{{pairs}}} {_format_value(v)}")
        return "\n".join(out) + "\n"


def _format_value(v: float) -> str:
    # Match prometheus_client's number formatting closely enough:
    # integer-valued floats render without ".0" only when they are very
    # large; we use repr() for round-trip stability and let scrapers
    # parse the float.
    if v != v:  # NaN
        return "NaN"
    if v == float("inf"):
        return "+Inf"
    if v == float("-inf"):
        return "-Inf"
    return repr(float(v))


# ---------------------------------------------------------------------------
# Naming
# ---------------------------------------------------------------------------

DEFAULT_NAMESPACE = "flowwarden_l1_temporal_basis"


def gauge_name(base: str, aggregate: str, *, namespace: str = DEFAULT_NAMESPACE) -> str:
    """Stable Prometheus gauge name for a ``(base, aggregate)`` pair.

    The window dimension lives in the ``window`` *label*, not the
    metric name, to keep PromQL natural::

        sum by (window) (flowwarden_l1_temporal_basis_violations_mean)
    """
    return f"{namespace}_{base}_{aggregate}"


# ---------------------------------------------------------------------------
# Exporter
# ---------------------------------------------------------------------------


@dataclass
class RuntimePrometheusExporter:
    """Project a runtime L1 emitter onto a stable Prometheus gauge family.

    Parameters
    ----------
    run_id:
        The originating ``AgentRun.run_id`` — recorded in the info-gauge
        labels and the AuditableArtifact name.
    windows, base_features, aggregate_names:
        Schema knobs. Defaults match
        :data:`STANDARD_WINDOWS`,
        :data:`flowwarden.comet_sigma.l1_runtime.BASE_FEATURE_NAMES` and
        :data:`flowwarden.comet_sigma.l1_runtime_projection.AGGREGATE_NAMES`.
    namespace:
        Metric-name prefix. Defaults to :data:`DEFAULT_NAMESPACE`.
    registry:
        Optional pre-existing ``prometheus_client.CollectorRegistry``
        (or :class:`_FallbackRegistry`). If omitted a fresh private
        registry is built — flowwarden never registers gauges on
        ``prometheus_client.REGISTRY`` by import alone.
    """

    run_id: str
    windows: tuple[WindowSpec, ...] = STANDARD_WINDOWS
    base_features: tuple[str, ...] = BASE_FEATURE_NAMES
    aggregate_names: tuple[str, ...] = AGGREGATE_NAMES
    namespace: str = DEFAULT_NAMESPACE
    registry: Any = None

    _feature_gauges: dict[tuple[str, str], Any] = field(init=False, repr=False)
    _events_gauge: Any = field(init=False, repr=False)
    _ts_gauge: Any = field(init=False, repr=False)
    _info_gauge: Any = field(init=False, repr=False)
    _backend: str = field(init=False, default="fallback")
    _last_update: float = field(init=False, default=0.0)
    _events_observed: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        if not self.windows:
            raise ValueError("RuntimePrometheusExporter requires at least one window")
        if not self.base_features:
            raise ValueError("RuntimePrometheusExporter requires at least one base feature")
        if not self.aggregate_names:
            raise ValueError("RuntimePrometheusExporter requires at least one aggregate")
        # de-dupe windows by label, preserving order
        seen: set[str] = set()
        wins: list[WindowSpec] = []
        for w in self.windows:
            if w.label in seen:
                continue
            seen.add(w.label)
            wins.append(w)
        self.windows = tuple(wins)
        self._build_registry()

    # ---- backend selection -----------------------------------------------

    def _build_registry(self) -> None:
        prom, _exp = _prometheus_client_modules()
        if self.registry is None:
            if prom is not None:
                self.registry = prom.CollectorRegistry()
                self._backend = "prometheus_client"
            else:
                self.registry = _FallbackRegistry()
                self._backend = "fallback"
        else:
            self._backend = (
                "prometheus_client"
                if prom is not None and not isinstance(self.registry, _FallbackRegistry)
                else "fallback"
            )
        self._feature_gauges = {}
        for base in self.base_features:
            for ag in self.aggregate_names:
                name = gauge_name(base, ag, namespace=self.namespace)
                doc = (
                    f"L1 temporal_basis aggregate '{ag}' over base feature "
                    f"'{base}' (Comet-Σ §4.5, runtime middleware emitter)"
                )
                self._feature_gauges[(base, ag)] = self._make_gauge(
                    name, doc, ("window",)
                )
        self._events_gauge = self._make_gauge(
            f"{self.namespace}_events_observed",
            "Total runtime events observed by the L1 temporal_basis emitter",
            (),
        )
        self._ts_gauge = self._make_gauge(
            f"{self.namespace}_last_update_timestamp_seconds",
            "Unix timestamp of the last L1 Prometheus exporter update",
            (),
        )
        self._info_gauge = self._make_gauge(
            f"{self.namespace}_info",
            "Static info: artifact identity for the L1 emitter snapshot",
            ("run_id", "schema_id", "schema_sha256", "backend"),
        )

    def _make_gauge(self, name: str, doc: str, labels: Sequence[str]) -> Any:
        if self._backend == "prometheus_client":
            prom, _ = _prometheus_client_modules()
            return prom.Gauge(name, doc, list(labels), registry=self.registry)
        return self.registry.register_gauge(name, doc, labels)

    # ---- ingestion -------------------------------------------------------

    def update_from_emitter(
        self,
        emitter: RuntimeTemporalBasisEmitter,
        *,
        now: float | None = None,
    ) -> TemporalProjection:
        """Project ``emitter`` and refresh every gauge. Returns the projection."""
        projection = TemporalProjection.from_emitter(
            emitter,
            run_id=self.run_id,
            now=now,
            windows=self.windows,
            base_features=self.base_features,
        )
        self.update_from_projection(projection)
        return projection

    def update_from_projection(self, projection: TemporalProjection) -> None:
        """Refresh gauges from a pre-built :class:`TemporalProjection`."""
        wins_by_label = {w.label: w for w in self.windows}
        for w in projection.windows:
            if w.label not in wins_by_label:
                continue
            window_proj = projection.for_window(w.label)
            for base in self.base_features:
                aggs = window_proj.aggregates.get(base, {})
                for ag in self.aggregate_names:
                    g = self._feature_gauges[(base, ag)]
                    g.labels(window=w.label).set(float(aggs.get(ag, 0.0)))
        self._events_observed = int(projection.events_observed)
        self._events_gauge.set(float(projection.events_observed))
        self._last_update = float(time.time())
        self._ts_gauge.set(self._last_update)
        sha = self._schema_sha256()
        self._info_gauge.labels(
            run_id=self.run_id,
            schema_id="flowwarden_runtime_l1_temporal_basis_prometheus_v1",
            schema_sha256=sha,
            backend=self._backend,
        ).set(1.0)

    # ---- rendering -------------------------------------------------------

    def render(self) -> str:
        """Return Prometheus 0.0.4 text-exposition output for the current state."""
        if self._backend == "prometheus_client":
            prom, exp = _prometheus_client_modules()
            text = exp.generate_latest(self.registry).decode("utf-8")
            # Normalise trailing newline for byte-stable diffs.
            if not text.endswith("\n"):
                text += "\n"
            return text
        return self.registry.render()

    # ---- introspection ---------------------------------------------------

    def gauge_names(self) -> tuple[str, ...]:
        """Return every gauge metric name registered by this exporter, sorted."""
        names = {getattr(g, "_name", None) or getattr(g, "name", None)
                 for g in self._feature_gauges.values()}
        names.discard(None)
        # The pseudo-gauges live on the registry under their bare name.
        for extra in (
            f"{self.namespace}_events_observed",
            f"{self.namespace}_last_update_timestamp_seconds",
            f"{self.namespace}_info",
        ):
            names.add(extra)
        return tuple(sorted(names))

    def expected_gauge_count(self) -> int:
        """Number of gauge metric *names* (not timeseries) this exporter exposes."""
        return len(self.base_features) * len(self.aggregate_names) + 3

    def expected_timeseries_count(self) -> int:
        """Number of gauge *timeseries* (= scrape rows excluding HELP/TYPE) at full update."""
        # feature gauges × windows + 2 scalar gauges + 1 info gauge
        return (
            len(self.base_features) * len(self.aggregate_names) * len(self.windows)
            + 3
        )

    # ---- audit -----------------------------------------------------------

    def _schema_src(self) -> str:
        return _render_exporter_src(
            namespace=self.namespace,
            base_features=self.base_features,
            aggregate_names=self.aggregate_names,
            windows=self.windows,
        )

    def _schema_sha256(self) -> str:
        import hashlib

        return hashlib.sha256(self._schema_src().encode("utf-8")).hexdigest()

    def to_auditable_artifact(self) -> Any:
        """Wrap the current exposition snapshot as an AuditableArtifact.

        Returns the upstream :class:`comet_sigma.audit.AuditableArtifact`
        when ``comet_sigma`` is on ``sys.path``, falling back to the
        structurally-equivalent :class:`_LocalArtifact` otherwise.
        """
        src = self._schema_src()
        doc = (
            "Comet-Σ L1 temporal_basis Prometheus gauge family for the "
            "flowwarden runtime middleware emitter. One gauge per "
            "(base_feature, aggregate) with a 'window' label spanning "
            f"{tuple(w.label for w in self.windows)}."
        )
        receipt_schema = {
            "id": "flowwarden_runtime_l1_temporal_basis_prometheus_v1",
            "namespace": self.namespace,
            "windows": [w.label for w in self.windows],
            "base_features": list(self.base_features),
            "aggregate_names": list(self.aggregate_names),
            "metric_names": list(self.gauge_names()),
        }
        payload = {
            "run_id": self.run_id,
            "namespace": self.namespace,
            "backend": self._backend,
            "windows": [{"label": w.label, "seconds": w.seconds} for w in self.windows],
            "base_features": list(self.base_features),
            "aggregate_names": list(self.aggregate_names),
            "metric_names": list(self.gauge_names()),
            "events_observed": int(self._events_observed),
            "last_update_timestamp_seconds": float(self._last_update),
            "exposition": self.render(),
        }
        audit, _flags = _comet_sigma_modules()
        if audit is not None:
            return audit.new_artifact(
                kind="metric",
                name=f"flowwarden_runtime_l1_temporal_basis_prometheus_{self.run_id}",
                src=src,
                doc=doc,
                receipt_schema=receipt_schema,
                layer="L1",
                module="flowwarden.runtime.temporal_basis.prometheus",
                payload=payload,
                note=f"events={self._events_observed} backend={self._backend}",
            )
        return _LocalArtifact(
            kind="metric",
            name=f"flowwarden_runtime_l1_temporal_basis_prometheus_{self.run_id}",
            src=src,
            doc=doc,
            receipt_schema=receipt_schema,
            payload=payload,
            layer="L1",
            module="flowwarden.runtime.temporal_basis.prometheus",
        )


# ---------------------------------------------------------------------------
# Source rendering — covered by AuditableArtifact src_sha256.
# ---------------------------------------------------------------------------


def _render_exporter_src(
    *,
    namespace: str,
    base_features: Iterable[str],
    aggregate_names: Iterable[str],
    windows: Iterable[WindowSpec],
) -> str:
    bases = tuple(base_features)
    ags = tuple(aggregate_names)
    win_pairs = tuple((w.label, float(w.seconds)) for w in windows)
    return (
        "# Auto-generated by flowwarden.comet_sigma.l1_runtime_prometheus\n"
        "# (Comet-Σ §4.5 temporal_basis Prometheus exposition for the\n"
        "# runtime middleware L1 emitter).\n"
        f"NAMESPACE = {namespace!r}\n"
        f"BASE_FEATURES = {bases!r}\n"
        f"AGGREGATES = {ags!r}\n"
        f"WINDOWS = {win_pairs!r}\n"
        "def gauge_name(base, aggregate):\n"
        "    return f'{NAMESPACE}_{base}_{aggregate}'\n"
        "EXTRA_METRICS = (\n"
        "    f'{NAMESPACE}_events_observed',\n"
        "    f'{NAMESPACE}_last_update_timestamp_seconds',\n"
        "    f'{NAMESPACE}_info',\n"
        ")\n"
    )


# ---------------------------------------------------------------------------
# Convenience constructor
# ---------------------------------------------------------------------------


def exporter_from_emitter(
    emitter: RuntimeTemporalBasisEmitter,
    *,
    run_id: str,
    now: float | None = None,
    windows: Sequence[WindowSpec] = STANDARD_WINDOWS,
    namespace: str = DEFAULT_NAMESPACE,
    registry: Any = None,
) -> RuntimePrometheusExporter:
    """Build a :class:`RuntimePrometheusExporter`, prime it from ``emitter``."""
    exp = RuntimePrometheusExporter(
        run_id=run_id,
        windows=tuple(windows),
        base_features=tuple(emitter.base_feature_names),
        namespace=namespace,
        registry=registry,
    )
    exp.update_from_emitter(emitter, now=now)
    return exp


__all__ = [
    "COMET_SIGMA_L1_PROMETHEUS_FLAG",
    "DEFAULT_NAMESPACE",
    "RuntimePrometheusExporter",
    "exporter_from_emitter",
    "gauge_name",
    "is_l1_prometheus_enabled",
]
