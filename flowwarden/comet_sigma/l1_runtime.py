"""L1 ``temporal_basis`` feature emitter for ``flowwarden.runtime`` middleware.

Implements step #1 of ``COMET_SIGMA_1000.md``:

    Wire flowwarden/runtime/__init__.py runtime middleware as a Comet-Σ
    L1 feature emitter producing temporal-basis features.

The emitter observes every event flowing through an ``AgentRun`` (via
its ``RunLog``) and maintains, per *base feature*, a timestamped sample
ring. On demand it projects symbolic temporal aggregates
(``mean``, ``slope``, ``ewma``, ``range``, ``std``,
``last_minus_first``, ``last_minus_mean_prev``) over a fixed grid of
sliding windows (1s / 10s / 1m / 10m by default — see
``COMET_SIGMA_1000.md`` step #2). Each aggregate is exposed as a
deterministic ``feat_<base>_<aggregate>_w<seconds>s`` feature.

Why temporal-basis? See ``comet_meta_idea/COMET-SIGMA.md`` §4.5 and the
shipped reference implementation
``comet_sigma.l1.temporal_basis.TemporalBasisModule``. We re-use the
exact aggregate library and src-rendering convention from that module
so artifacts produced here interoperate with downstream L2..L6 stages.

Activation is gated by the ``COMET_SIGMA_L1_TEMPORAL`` flag (default
OFF). ``AgentRun`` instantiates :class:`RuntimeTemporalBasisEmitter`
when the flag is enabled and forwards every ``RunLog.append`` event
into :meth:`RuntimeTemporalBasisEmitter.observe_event`. The emitter is
import-safe even when ``comet_sigma`` isn't on ``sys.path``: a tiny
in-tree fallback for ``AuditableArtifact`` / ``Receipt`` is used so the
audit-pack format remains stable for unit-tests that don't depend on
the upstream package.
"""
from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence


# ---------------------------------------------------------------------------
# Comet-Σ import (best effort — gated by feature flag at the call site)
# ---------------------------------------------------------------------------

from . import ensure_comet_sigma  # noqa: F401  — side-effect: extends sys.path


def _comet_sigma_modules():
    """Return ``(audit_module, flags_module)`` if available else ``(None, None)``."""
    try:
        ensure_comet_sigma()
        from comet_sigma import audit, flags  # type: ignore
        return audit, flags
    except Exception:
        return None, None


def is_l1_temporal_enabled() -> bool:
    """Whether the L1 temporal-basis emitter should be active.

    Honors :data:`comet_sigma.flags.COMET_SIGMA_L1_TEMPORAL` (default
    OFF). Falls back to the ``COMET_SIGMA_L1_TEMPORAL`` env var if the
    upstream package isn't available, so flowwarden's CI can exercise
    the integration without the dep.
    """
    _, flags = _comet_sigma_modules()
    if flags is not None:
        try:
            return bool(flags.is_enabled("COMET_SIGMA_L1_TEMPORAL"))
        except Exception:
            pass
    raw = (__import__("os").environ.get("COMET_SIGMA_L1_TEMPORAL") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Aggregate library — mirrors comet_sigma.l1.temporal_basis._AGGREGATES.
# ---------------------------------------------------------------------------

def _mean(x: Sequence[float]) -> float:
    return float(sum(x) / len(x)) if x else 0.0


def _slope(x: Sequence[float]) -> float:
    n = len(x)
    if n < 2:
        return 0.0
    mean_i = (n - 1) / 2.0
    mx = _mean(x)
    num = sum((i - mean_i) * (xi - mx) for i, xi in enumerate(x))
    den = sum((i - mean_i) ** 2 for i in range(n))
    return float(num / den) if den else 0.0


def _ewma(x: Sequence[float], alpha: float = 0.5) -> float:
    if not x:
        return 0.0
    e = float(x[0])
    for v in x[1:]:
        e = alpha * float(v) + (1.0 - alpha) * e
    return e


def _range(x: Sequence[float]) -> float:
    return float(max(x) - min(x)) if x else 0.0


def _std(x: Sequence[float]) -> float:
    n = len(x)
    if n < 2:
        return 0.0
    mx = _mean(x)
    return float((sum((xi - mx) ** 2 for xi in x) / n) ** 0.5)


def _last_minus_first(x: Sequence[float]) -> float:
    return float(x[-1] - x[0]) if len(x) >= 2 else 0.0


def _last_minus_mean_prev(x: Sequence[float]) -> float:
    if len(x) < 2:
        return 0.0
    prev = x[:-1]
    return float(abs(x[-1] - _mean(prev)))


_AGGREGATES: tuple[tuple[str, Callable[[Sequence[float]], float]], ...] = (
    ("mean", _mean),
    ("slope", _slope),
    ("ewma", _ewma),
    ("range", _range),
    ("std", _std),
    ("last_minus_first", _last_minus_first),
    ("last_minus_mean_prev", _last_minus_mean_prev),
)


# ---------------------------------------------------------------------------
# Base-feature schema for runtime middleware events.
# ---------------------------------------------------------------------------
#
# These are the per-event scalar increments we extract from each
# RunLog.append() call. Keep this list stable and *append-only* — the
# AuditableArtifact src-hash hashes over the schema so every change is
# a new artifact identity.

BASE_FEATURE_NAMES: tuple[str, ...] = (
    "events",            # any event
    "tool_calls",        # event == "tool_call"
    "llm_calls",         # event == "llm_call"
    "decisions",         # event == "decision"
    "violations",        # event == "violation"
    "redactions",        # event == "redaction"
    "agent_events",      # event == "agent_event"
    "forbid_decisions",  # decision events with decision == "FORBID"
    "redact_decisions",  # decision events with decision == "REDACT"
    "allow_decisions",   # decision events with decision == "ALLOW"
    "require_fail",      # decision events with decision == "REQUIRE_FAIL"
)


def base_feature_increments(event: dict[str, Any]) -> dict[str, float]:
    """Map a single ``RunLog`` event to a sparse base-feature delta vector.

    Pure & deterministic — does not look at wall-clock time. Returns a
    dict containing only non-zero entries so callers can update only
    what changed.
    """
    out: dict[str, float] = {"events": 1.0}
    name = str(event.get("event", ""))
    if name == "tool_call":
        out["tool_calls"] = 1.0
    elif name == "llm_call":
        out["llm_calls"] = 1.0
    elif name == "decision":
        out["decisions"] = 1.0
        d = str(event.get("decision", "")).upper()
        if d == "FORBID":
            out["forbid_decisions"] = 1.0
        elif d == "REDACT":
            out["redact_decisions"] = 1.0
        elif d == "ALLOW":
            out["allow_decisions"] = 1.0
        elif d == "REQUIRE_FAIL":
            out["require_fail"] = 1.0
    elif name == "violation":
        out["violations"] = 1.0
    elif name == "agent_event":
        out["agent_events"] = 1.0
    elif name == "redaction":
        out["redactions"] = 1.0
    return out


# ---------------------------------------------------------------------------
# Emitter
# ---------------------------------------------------------------------------

# Step #2: temporal-basis projection at 1s / 10s / 1m / 10m.
DEFAULT_WINDOWS_SECONDS: tuple[float, ...] = (1.0, 10.0, 60.0, 600.0)


@dataclass
class _Sample:
    ts: float
    value: float


@dataclass
class RuntimeTemporalBasisEmitter:
    """Comet-Σ L1 ``temporal_basis`` emitter for an ``AgentRun``.

    The emitter is *additive* and pure-Python; it never blocks the
    runtime hot-path beyond an O(#base_features) dict lookup per event.

    Parameters
    ----------
    windows_seconds:
        Sliding-window widths (in seconds). Defaults to the
        1s/10s/1m/10m grid mandated by step #2.
    base_feature_names:
        Stable, append-only list of base-feature scalars. See
        :data:`BASE_FEATURE_NAMES`.
    clock:
        Injectable monotonic clock (defaults to :func:`time.time`) so
        unit tests can drive the emitter deterministically.
    max_samples_per_feature:
        Hard cap on the per-feature ring buffer to bound memory under
        long-running soak tests. Defaults to 4096.
    """

    windows_seconds: tuple[float, ...] = DEFAULT_WINDOWS_SECONDS
    base_feature_names: tuple[str, ...] = BASE_FEATURE_NAMES
    clock: Callable[[], float] = field(default=time.time)
    max_samples_per_feature: int = 4096

    _samples: dict[str, deque] = field(init=False, repr=False)
    _last_value: dict[str, float] = field(init=False, repr=False)
    _events_observed: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        self._samples = {n: deque(maxlen=self.max_samples_per_feature)
                         for n in self.base_feature_names}
        self._last_value = {n: 0.0 for n in self.base_feature_names}

    # ---- ingestion -------------------------------------------------------

    def observe_event(self, event: Any) -> None:
        """Update internal state from one ``RunLog`` event.

        Best-effort: malformed events (non-dict input, missing ``event``
        key, non-coercible ``ts``, NaN/Inf timestamps, garbage decision
        types, …) are coerced where possible and silently dropped where
        not. The emitter never raises out of this method — the runtime
        treats it as a side-effecting observer and a thrown exception
        would crash the agent hot-path. See ``COMET_SIGMA_1000.md``
        step #10 (fuzz hardening).
        """
        if not isinstance(event, dict):
            return
        try:
            deltas = base_feature_increments(event)
        except Exception:
            return
        if not deltas:
            return
        ts = self._coerce_ts(event.get("ts"))
        for name, delta in deltas.items():
            if name not in self._samples:
                continue
            try:
                d = float(delta)
            except (TypeError, ValueError):
                continue
            if not math.isfinite(d) or d < 0.0:
                continue
            self._last_value[name] = self._last_value[name] + d
            self._samples[name].append(_Sample(ts=ts, value=self._last_value[name]))
        self._events_observed += 1

    def _coerce_ts(self, ts_raw: Any) -> float:
        """Coerce a possibly-malformed ``ts`` field to a finite float.

        Falls back to the injected clock for ``None``, non-numeric
        strings, NaN/Inf, lists/dicts, or anything else that doesn't
        survive a ``float(...)`` cast. This keeps the emitter
        crash-free under adversarial input while preserving the real
        timestamp on the well-formed happy path.
        """
        if ts_raw is None:
            return float(self.clock())
        if isinstance(ts_raw, bool):  # bool is-a int; reject explicitly
            return float(self.clock())
        if isinstance(ts_raw, (int, float)):
            ts = float(ts_raw)
            return ts if math.isfinite(ts) else float(self.clock())
        if isinstance(ts_raw, str):
            try:
                ts = float(ts_raw)
            except ValueError:
                return float(self.clock())
            return ts if math.isfinite(ts) else float(self.clock())
        return float(self.clock())

    # ---- projection ------------------------------------------------------

    def _window(self, name: str, width_s: float, *, now: float | None = None) -> list[float]:
        if now is None:
            now = self.clock()
        cutoff = now - float(width_s)
        return [s.value for s in self._samples.get(name, ()) if s.ts >= cutoff]

    def feature_vector(self, *, now: float | None = None) -> dict[str, float]:
        """Return a dense ``{feat_name: float}`` vector at ``now``.

        Feature names are formatted as
        ``feat_<base>_<aggregate>_w<width>s`` and produced in a
        deterministic order (sorted by base-feature, then window, then
        aggregate name).
        """
        if now is None:
            now = self.clock()
        out: dict[str, float] = {}
        for base in sorted(self.base_feature_names):
            for w in sorted(self.windows_seconds):
                xs = self._window(base, w, now=now)
                for ag_name, ag_fn in _AGGREGATES:
                    key = self._feature_name(base, ag_name, w)
                    out[key] = float(ag_fn(xs))
        return out

    @staticmethod
    def _feature_name(base: str, ag: str, window_s: float) -> str:
        # Render seconds as int when integral so e.g. 1s not 1.0s.
        w = int(window_s) if float(window_s).is_integer() else window_s
        return f"feat_{base}_{ag}_w{w}s"

    # ---- structured projection (step #2) ---------------------------------

    def projection(self, *, run_id: str, now: float | None = None):
        """Return a structured :class:`TemporalProjection` over the standard
        1s/10s/1m/10m window grid.

        Convenience wrapper around
        :meth:`flowwarden.comet_sigma.l1_runtime_projection.TemporalProjection.from_emitter`
        — pure, does not mutate the emitter. See
        ``COMET_SIGMA_1000.md`` step #2.
        """
        # Local import to avoid an import cycle with l1_runtime_projection.
        from .l1_runtime_projection import (
            STANDARD_WINDOWS,
            TemporalProjection,
        )
        return TemporalProjection.from_emitter(
            self, run_id=run_id, now=now, windows=STANDARD_WINDOWS,
        )

    # ---- AuditableArtifact emission --------------------------------------

    def to_auditable_artifact(self, *, run_id: str, now: float | None = None):
        """Produce an L1 ``AuditableArtifact`` for the current snapshot.

        Returns the upstream :class:`comet_sigma.audit.AuditableArtifact`
        when available, falling back to a structurally-equivalent local
        dict otherwise. Step #3 (persist L1 emissions into an
        AuditableArtifact with provenance chain) consumes this.
        """
        vector = self.feature_vector(now=now)
        payload = {
            "run_id": run_id,
            "windows_seconds": list(self.windows_seconds),
            "base_features": list(self.base_feature_names),
            "events_observed": int(self._events_observed),
            "feature_vector": vector,
        }
        src = _render_emitter_src(
            base_features=self.base_feature_names,
            windows_seconds=self.windows_seconds,
        )
        doc = (
            "Comet-Σ L1 temporal_basis projection of flowwarden runtime "
            "middleware events over windows "
            f"{tuple(self.windows_seconds)} (seconds), base features "
            f"{tuple(self.base_feature_names)}."
        )
        audit, _flags = _comet_sigma_modules()
        if audit is not None:
            return audit.new_artifact(
                kind="feature",
                name=f"flowwarden_runtime_l1_temporal_basis_{run_id}",
                src=src,
                doc=doc,
                receipt_schema={
                    "id": "flowwarden_runtime_l1_temporal_basis_v1",
                    "fields": {n: "float" for n in vector},
                },
                layer="L1",
                module="flowwarden.runtime.temporal_basis",
                payload=payload,
                note=f"events={self._events_observed}",
            )
        # Local fallback dict (same shape as AuditableArtifact.to_dict()).
        return _LocalArtifact(
            kind="feature",
            name=f"flowwarden_runtime_l1_temporal_basis_{run_id}",
            src=src,
            doc=doc,
            receipt_schema={"id": "flowwarden_runtime_l1_temporal_basis_v1"},
            payload=payload,
            layer="L1",
            module="flowwarden.runtime.temporal_basis",
        )


# ---------------------------------------------------------------------------
# Source rendering (signed in the AuditableArtifact src_sha256)
# ---------------------------------------------------------------------------

def _render_emitter_src(*, base_features: Iterable[str],
                         windows_seconds: Iterable[float]) -> str:
    bases = tuple(base_features)
    wins = tuple(windows_seconds)
    return (
        "# Auto-generated by flowwarden.comet_sigma.l1_runtime\n"
        "# (Comet-Σ §4.5 temporal_basis applied to runtime middleware).\n"
        f"BASE_FEATURES = {bases!r}\n"
        f"WINDOWS_SECONDS = {wins!r}\n"
        "AGGREGATES = ('mean','slope','ewma','range','std',"
        "'last_minus_first','last_minus_mean_prev')\n"
        "def feat(base, aggregate, window_s):\n"
        "    '''See flowwarden.comet_sigma.l1_runtime.RuntimeTemporalBasisEmitter.'''\n"
        "    raise NotImplementedError('see live emitter')\n"
    )


# ---------------------------------------------------------------------------
# Local fallback artifact
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _LocalArtifact:
    """Structural fallback for AuditableArtifact when comet_sigma absent.

    Only used when the upstream package isn't importable. Provides
    enough surface that audit-pack consumers can still serialize the
    payload.
    """
    kind: str
    name: str
    src: str
    doc: str
    receipt_schema: dict[str, Any]
    payload: dict[str, Any]
    layer: str = "L1"
    module: str = "flowwarden.runtime.temporal_basis"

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
            "provenance": [{
                "layer": self.layer,
                "module": self.module,
                "src_sha256": self.src_sha256,
            }],
        }


__all__ = [
    "BASE_FEATURE_NAMES",
    "DEFAULT_WINDOWS_SECONDS",
    "RuntimeTemporalBasisEmitter",
    "base_feature_increments",
    "is_l1_temporal_enabled",
]
