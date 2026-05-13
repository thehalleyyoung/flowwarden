"""L1 ``temporal_basis`` feature emitter for ``flowwarden.sidechannel``.

Implements step #11 of ``COMET_SIGMA_1000.md``::

    Wire flowwarden/sidechannel.py marker sidechannel as a Comet-Σ L1
    feature emitter producing temporal-basis features.

The emitter observes every marker event flowing through a
:class:`flowwarden.sidechannel.Sidechannel` (span registration, marker
embed, marker parse, HMAC verify success/failure, span rejection) and
maintains, per *base feature*, a timestamped sample ring. On demand it
projects symbolic temporal aggregates (``mean``, ``slope``, ``ewma``,
``range``, ``std``, ``last_minus_first``, ``last_minus_mean_prev``)
over a fixed grid of sliding windows (1 s / 10 s / 1 m / 10 m by
default — matching the runtime emitter and the standard grid mandated
by step #2 of the same plan).

This module mirrors the API and src-rendering of
:mod:`flowwarden.comet_sigma.l1_runtime` so artifacts produced by the
two emitters interoperate downstream (L2..L6) and can be replayed
through the same backfill / projection / persistence / Prometheus /
CLI plumbing.

Activation is gated by the ``COMET_SIGMA_L1_TEMPORAL`` flag (default
OFF). When the flag is OFF, this module is import-safe but no
emitter is attached to a :class:`Sidechannel` and the marker hot-path
incurs zero overhead.
"""
from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence

from . import ensure_comet_sigma  # noqa: F401  — side-effect: extends sys.path


# ---------------------------------------------------------------------------
# Comet-Σ import (best effort — gated by feature flag at the call site)
# ---------------------------------------------------------------------------


def _comet_sigma_modules():
    """Return ``(audit_module, flags_module)`` if available else ``(None, None)``."""
    try:
        ensure_comet_sigma()
        from comet_sigma import audit, flags  # type: ignore
        return audit, flags
    except Exception:
        return None, None


def is_l1_sidechannel_enabled() -> bool:
    """Whether the L1 temporal-basis emitter for the sidechannel is active.

    Honors :data:`comet_sigma.flags.COMET_SIGMA_L1_TEMPORAL` (default
    OFF) — the same per-sublayer flag used by the runtime emitter, so a
    single env-var toggles every L1 ``temporal_basis`` surface.
    Falls back to the ``COMET_SIGMA_L1_TEMPORAL`` env var if the
    upstream package isn't available.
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
# Aggregate library — mirrors comet_sigma.l1.temporal_basis._AGGREGATES
# (and flowwarden.comet_sigma.l1_runtime so the two emitters share an
# arithmetic so downstream consumers don't have to special-case).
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
# Base-feature schema for sidechannel events.
# ---------------------------------------------------------------------------
#
# These are the per-event scalar increments we extract from every
# observable on the sidechannel surface. Keep this list stable and
# *append-only* — the AuditableArtifact src-hash hashes over the schema
# so every change is a new artifact identity.

BASE_FEATURE_NAMES: tuple[str, ...] = (
    "events",                # any sidechannel event
    "embed_calls",           # one per call to embed_markers(...)
    "parse_calls",           # one per call to a parse_markers* function
    "embedded_spans",        # one per MarkerSpan emitted by embed_markers
    "parsed_spans",          # one per top-level MarkerSpan returned by parse
    "registered_spans",      # one per Sidechannel.register(span) call
    "signed_embeds",         # embed_markers(..., signed=True) emissions
    "unsigned_embeds",       # embed_markers default-mode emissions
    "stealth_embeds",        # embed_markers(..., stealth=True) emissions
    "visible_embeds",        # embed_markers(..., stealth=False) emissions
    "hmac_signs",            # Sidechannel.sign() invocations
    "hmac_verify_ok",        # Sidechannel.verify() returned True
    "hmac_verify_fail",      # Sidechannel.verify() returned False
    "rejected_spans",        # spans dropped by parse_markers_with_rejections
    "nested_spans",          # spans observed with non-empty .inner
)


# Event-name → base-feature increment map.
#
# The emitter is tolerant: any event name not in this dict still
# increments ``events`` (so global throughput is observable even from
# unknown future event types) but contributes no specific base feature.

_EVENT_TO_FEATURES: dict[str, tuple[str, ...]] = {
    "embed_marker": ("embed_calls",),
    "embedded_span": ("embedded_spans",),
    "parse_marker": ("parse_calls",),
    "parsed_span": ("parsed_spans",),
    "register_span": ("registered_spans",),
    "hmac_sign": ("hmac_signs",),
    "hmac_verify_ok": ("hmac_verify_ok",),
    "hmac_verify_fail": ("hmac_verify_fail",),
    "rejected_span": ("rejected_spans",),
    "nested_span": ("nested_spans",),
}


def base_feature_increments(event: dict[str, Any]) -> dict[str, float]:
    """Map a single sidechannel event to a sparse base-feature delta vector.

    Pure & deterministic — does not look at wall-clock time. Returns a
    dict containing only non-zero entries so callers can update only
    what changed. ``"events"`` is always set to 1.0 for any event that
    is at least a dict; that gives downstream consumers a global rate
    even before any specific feature handler is registered.
    """
    out: dict[str, float] = {"events": 1.0}
    name = str(event.get("event", ""))
    for feat in _EVENT_TO_FEATURES.get(name, ()):
        out[feat] = 1.0
    # Modal qualifiers carried as event-payload booleans:
    if name == "embed_marker":
        if bool(event.get("signed")):
            out["signed_embeds"] = 1.0
        else:
            out["unsigned_embeds"] = 1.0
        if bool(event.get("stealth")):
            out["stealth_embeds"] = 1.0
        else:
            out["visible_embeds"] = 1.0
    return out


# ---------------------------------------------------------------------------
# Emitter
# ---------------------------------------------------------------------------

# Same window grid as the runtime emitter (step #2 mandated default).
DEFAULT_WINDOWS_SECONDS: tuple[float, ...] = (1.0, 10.0, 60.0, 600.0)


@dataclass
class _Sample:
    ts: float
    value: float


@dataclass
class SidechannelTemporalBasisEmitter:
    """Comet-Σ L1 ``temporal_basis`` emitter for a :class:`Sidechannel`.

    The emitter is *additive* and pure-Python; it never blocks the
    marker hot-path beyond an O(#base_features) dict lookup per event.

    Parameters
    ----------
    windows_seconds:
        Sliding-window widths (in seconds). Defaults to the
        1 s / 10 s / 1 m / 10 m grid shared with the runtime emitter.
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
        """Update internal state from one sidechannel event.

        Best-effort: malformed events (non-dict input, missing
        ``event`` key, non-coercible ``ts``, NaN/Inf timestamps,
        garbage payloads, …) are coerced where possible and silently
        dropped where not. The emitter never raises out of this method
        — the marker hot-path treats it as a side-effecting observer
        and a thrown exception would crash callers of
        :func:`embed_markers` / :func:`parse_markers`.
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
        """Coerce a possibly-malformed ``ts`` to a finite float (clock fallback)."""
        if ts_raw is None:
            return float(self.clock())
        if isinstance(ts_raw, bool):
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
        w = int(window_s) if float(window_s).is_integer() else window_s
        return f"feat_{base}_{ag}_w{w}s"

    # ---- AuditableArtifact emission --------------------------------------

    def to_auditable_artifact(self, *, sidechannel_id: str, now: float | None = None):
        """Produce an L1 ``AuditableArtifact`` for the current snapshot.

        Returns the upstream :class:`comet_sigma.audit.AuditableArtifact`
        when available, falling back to a structurally-equivalent local
        dataclass otherwise (kept compatible with the runtime emitter's
        ``_LocalArtifact`` so downstream tooling can treat them
        uniformly).
        """
        vector = self.feature_vector(now=now)
        payload = {
            "sidechannel_id": sidechannel_id,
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
            "Comet-Σ L1 temporal_basis projection of flowwarden marker "
            "sidechannel events over windows "
            f"{tuple(self.windows_seconds)} (seconds), base features "
            f"{tuple(self.base_feature_names)}."
        )
        audit, _flags = _comet_sigma_modules()
        if audit is not None:
            return audit.new_artifact(
                kind="feature",
                name=f"flowwarden_sidechannel_l1_temporal_basis_{sidechannel_id}",
                src=src,
                doc=doc,
                receipt_schema={
                    "id": "flowwarden_sidechannel_l1_temporal_basis_v1",
                    "fields": {n: "float" for n in vector},
                },
                layer="L1",
                module="flowwarden.sidechannel.temporal_basis",
                payload=payload,
                note=f"events={self._events_observed}",
            )
        return _LocalArtifact(
            kind="feature",
            name=f"flowwarden_sidechannel_l1_temporal_basis_{sidechannel_id}",
            src=src,
            doc=doc,
            receipt_schema={"id": "flowwarden_sidechannel_l1_temporal_basis_v1"},
            payload=payload,
        )


# ---------------------------------------------------------------------------
# Source rendering (signed in the AuditableArtifact src_sha256)
# ---------------------------------------------------------------------------


def _render_emitter_src(*, base_features: Iterable[str],
                         windows_seconds: Iterable[float]) -> str:
    bases = tuple(base_features)
    wins = tuple(windows_seconds)
    return (
        "# Auto-generated by flowwarden.comet_sigma.l1_sidechannel\n"
        "# (Comet-Σ §4.5 temporal_basis applied to marker sidechannel).\n"
        f"BASE_FEATURES = {bases!r}\n"
        f"WINDOWS_SECONDS = {wins!r}\n"
        "AGGREGATES = ('mean','slope','ewma','range','std',"
        "'last_minus_first','last_minus_mean_prev')\n"
        "def feat(base, aggregate, window_s):\n"
        "    '''See flowwarden.comet_sigma.l1_sidechannel.SidechannelTemporalBasisEmitter.'''\n"
        "    raise NotImplementedError('see live emitter')\n"
    )


# ---------------------------------------------------------------------------
# Local fallback artifact (only used when comet_sigma absent)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _LocalArtifact:
    """Structural fallback for AuditableArtifact when comet_sigma absent."""

    kind: str
    name: str
    src: str
    doc: str
    receipt_schema: dict[str, Any]
    payload: dict[str, Any]
    layer: str = "L1"
    module: str = "flowwarden.sidechannel.temporal_basis"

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


# ---------------------------------------------------------------------------
# Wiring helper — install an emitter onto a Sidechannel
# ---------------------------------------------------------------------------


def attach_to_sidechannel(
    sidechannel: Any,
    *,
    emitter: SidechannelTemporalBasisEmitter | None = None,
    force: bool = False,
) -> SidechannelTemporalBasisEmitter | None:
    """Attach an L1 emitter to a :class:`flowwarden.sidechannel.Sidechannel`.

    No-op (returns ``None``) when the ``COMET_SIGMA_L1_TEMPORAL`` flag
    is OFF, unless ``force=True`` (used by tests). Idempotent: an
    already-attached emitter is preserved on subsequent calls.

    The :class:`Sidechannel` API exposes the optional ``_l1_emitter``
    attribute; the marker hot-path (``embed_markers``,
    ``parse_markers``, ``Sidechannel.register/sign/verify``) checks for
    that attribute and forwards events when present. Storing the
    emitter on the instance keeps the wiring local and avoids any
    process-global state.
    """
    if not force and not is_l1_sidechannel_enabled():
        return None
    existing = getattr(sidechannel, "_l1_emitter", None)
    if existing is not None:
        return existing
    if emitter is None:
        emitter = SidechannelTemporalBasisEmitter()
    try:
        object.__setattr__(sidechannel, "_l1_emitter", emitter)
    except Exception:
        return None
    return emitter


def _emit(sidechannel: Any, event: dict[str, Any]) -> None:
    """Best-effort forward of ``event`` to a sidechannel's L1 emitter, if any.

    Used by :mod:`flowwarden.sidechannel` from inside ``embed_markers``
    / ``parse_markers*`` / :class:`Sidechannel` methods. Cheap when no
    emitter is attached (one ``getattr`` + a ``None`` check) and
    crash-free under any input shape.
    """
    if sidechannel is None:
        return
    em = getattr(sidechannel, "_l1_emitter", None)
    if em is None:
        return
    if "ts" not in event:
        try:
            event = {**event, "ts": time.time()}
        except Exception:
            return
    try:
        em.observe_event(event)
    except Exception:
        return


__all__ = [
    "BASE_FEATURE_NAMES",
    "DEFAULT_WINDOWS_SECONDS",
    "SidechannelTemporalBasisEmitter",
    "attach_to_sidechannel",
    "base_feature_increments",
    "is_l1_sidechannel_enabled",
]
