"""L2 decision-basis feature emitter for ``flowwarden.runtime`` middleware.

Implements step #179 of ``100_STEPS.md``:

    Add Comet-Σ L2 decision-basis emitter recording per-rule fired/not-fired
    counts and drift features; CLI subcommand ``flowwarden comet-sigma l2 decisions``.

The emitter observes every policy evaluation flowing through an ``AgentRun``
and tracks, per *rule name*, time-stamped fired/not-fired samples.  On demand
it projects temporal drift features over the same window grid used by L1
(1 s / 10 s / 1 m / 10 m by default).

Feature naming convention mirrors L1::

    feat_rule_<rule_slug>_fire_rate_w<seconds>s
    feat_rule_<rule_slug>_not_fire_rate_w<seconds>s
    feat_rule_<rule_slug>_drift_w<seconds>s     # slope of fire_rate

where ``<rule_slug>`` is the rule name with non-alphanumeric chars replaced
by underscores and truncated to 48 characters.

Activation is gated by the ``COMET_SIGMA_L2_DECISIONS`` flag (default OFF).
"""
from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from . import ensure_comet_sigma  # noqa: F401 — side-effect: extends sys.path


# ---------------------------------------------------------------------------
# Flag helper
# ---------------------------------------------------------------------------

def is_l2_decisions_enabled() -> bool:
    """Whether the L2 decision-basis emitter should be active."""
    try:
        ensure_comet_sigma()
        from comet_sigma import flags  # type: ignore
        return bool(flags.is_enabled("COMET_SIGMA_L2_DECISIONS"))
    except Exception:
        pass
    raw = (__import__("os").environ.get("COMET_SIGMA_L2_DECISIONS") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Window grid
# ---------------------------------------------------------------------------

DEFAULT_WINDOWS_SECONDS: tuple[int, ...] = (1, 10, 60, 600)


# ---------------------------------------------------------------------------
# Aggregate helpers (mirrors L1 pattern)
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


def _rate_in_window(
    samples: "deque[tuple[float, float]]",
    now: float,
    window_s: float,
) -> float:
    """Mean value of samples that fall within the last *window_s* seconds."""
    cutoff = now - window_s
    vals = [v for ts, v in samples if ts >= cutoff]
    return _mean(vals)


def _slugify(rule_name: str, max_len: int = 48) -> str:
    """Convert a rule name to a safe feature-name slug."""
    slug = "".join(c if c.isalnum() else "_" for c in rule_name)
    return slug[:max_len]


# ---------------------------------------------------------------------------
# Per-rule ring buffer
# ---------------------------------------------------------------------------

_MAX_RING = 4096


@dataclass
class _RuleRing:
    """Timestamp-stamped ring buffer for a single rule."""

    rule_name: str
    _ring: "deque[tuple[float, float]]" = field(default_factory=lambda: deque(maxlen=_MAX_RING))

    def record(self, fired: bool, ts: float | None = None) -> None:
        """Record a single evaluation outcome."""
        t = ts if ts is not None else time.monotonic()
        self._ring.append((t, 1.0 if fired else 0.0))

    def fire_rate(self, now: float, window_s: float) -> float:
        return _rate_in_window(self._ring, now, window_s)

    def not_fire_rate(self, now: float, window_s: float) -> float:
        cutoff = now - window_s
        vals = [v for ts, v in self._ring if ts >= cutoff]
        if not vals:
            return 0.0
        return max(0.0, 1.0 - _mean(vals))

    def drift(self, now: float, window_s: float) -> float:
        """Slope of fire_rate values within the window."""
        cutoff = now - window_s
        vals = [v for ts, v in self._ring if ts >= cutoff]
        return _slope(vals)

    def features(
        self,
        now: float,
        windows: Iterable[int] = DEFAULT_WINDOWS_SECONDS,
    ) -> dict[str, float]:
        slug = _slugify(self.rule_name)
        out: dict[str, float] = {}
        for w in windows:
            out[f"feat_rule_{slug}_fire_rate_w{w}s"] = self.fire_rate(now, w)
            out[f"feat_rule_{slug}_not_fire_rate_w{w}s"] = self.not_fire_rate(now, w)
            out[f"feat_rule_{slug}_drift_w{w}s"] = self.drift(now, w)
        return out


# ---------------------------------------------------------------------------
# Main emitter
# ---------------------------------------------------------------------------

@dataclass
class DecisionBasisEmitter:
    """Comet-Σ L2 decision-basis emitter.

    Records per-rule fired/not-fired events and exposes temporal drift
    features over sliding windows.

    Typical usage inside ``AgentRun``::

        emitter = DecisionBasisEmitter()
        emitter.observe_decision("allow_pii_redaction", fired=True)
        features = emitter.feature_vector()
    """

    windows: tuple[int, ...] = DEFAULT_WINDOWS_SECONDS
    _rules: "dict[str, _RuleRing]" = field(default_factory=dict, repr=False)

    # ------------------------------------------------------------------
    # Core API
    # ------------------------------------------------------------------

    def observe_decision(
        self,
        rule_name: str,
        *,
        fired: bool,
        ts: float | None = None,
    ) -> None:
        """Record a single policy-rule evaluation outcome."""
        if rule_name not in self._rules:
            self._rules[rule_name] = _RuleRing(rule_name=rule_name)
        self._rules[rule_name].record(fired=fired, ts=ts)

    def observe_policy_result(self, result: Any) -> None:
        """Ingest a flowwarden ``PolicyResult`` object.

        Extracts per-rule fired/not-fired data from result.rule_outcomes or
        result.violations (whichever is available) so callers don't need to
        iterate manually.
        """
        now = time.monotonic()
        # Prefer explicit rule_outcomes (dict[str, bool]) when available.
        rule_outcomes = getattr(result, "rule_outcomes", None)
        if isinstance(rule_outcomes, dict):
            for name, fired in rule_outcomes.items():
                self.observe_decision(str(name), fired=bool(fired), ts=now)
            return
        # Fallback: infer from violations list.
        fired_names: set[str] = set()
        violations = getattr(result, "violations", None) or []
        for v in violations:
            rule_name = getattr(v, "rule_name", None) or getattr(v, "rule", None) or "unknown"
            fired_names.add(str(rule_name))
            self.observe_decision(str(rule_name), fired=True, ts=now)
        # Mark any rule listed in all_rules but absent from violations as not-fired.
        all_rules = getattr(result, "all_rules", None) or []
        for rule in all_rules:
            name = str(getattr(rule, "name", rule))
            if name not in fired_names:
                self.observe_decision(name, fired=False, ts=now)

    # ------------------------------------------------------------------
    # Feature projection
    # ------------------------------------------------------------------

    def feature_vector(self, now: float | None = None) -> dict[str, float]:
        """Return a flat dict of all L2 decision features."""
        t = now if now is not None else time.monotonic()
        out: dict[str, float] = {}
        for ring in self._rules.values():
            out.update(ring.features(t, self.windows))
        return out

    def rule_names(self) -> list[str]:
        return sorted(self._rules)

    def total_observations(self) -> int:
        return sum(len(ring._ring) for ring in self._rules.values())

    # ------------------------------------------------------------------
    # Snapshot / summary
    # ------------------------------------------------------------------

    def summary(self, now: float | None = None) -> list[dict[str, Any]]:
        """Return a list of per-rule summary dicts (for CLI output)."""
        t = now if now is not None else time.monotonic()
        rows: list[dict[str, Any]] = []
        for name in sorted(self._rules):
            ring = self._rules[name]
            rows.append(
                {
                    "rule": name,
                    "observations": len(ring._ring),
                    **{
                        f"fire_rate_w{w}s": ring.fire_rate(t, w)
                        for w in self.windows
                    },
                    **{
                        f"drift_w{w}s": ring.drift(t, w)
                        for w in self.windows
                    },
                }
            )
        return rows

    # ------------------------------------------------------------------
    # AuditableArtifact integration (best-effort)
    # ------------------------------------------------------------------

    def to_auditable_artifact(self) -> Any:
        """Wrap the feature vector in a Comet-Σ AuditableArtifact if available."""
        try:
            from comet_sigma import audit  # type: ignore
            return audit.AuditableArtifact(
                source="flowwarden.comet_sigma.l2_decisions",
                payload=self.feature_vector(),
            )
        except Exception:
            return None


__all__ = [
    "DecisionBasisEmitter",
    "DEFAULT_WINDOWS_SECONDS",
    "is_l2_decisions_enabled",
]
