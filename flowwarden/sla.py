"""SLA reporting for the flowwarden hosted team tier.

An SLA (Service Level Agreement) report evaluates aggregate :class:`RunMetrics`
against named performance targets and produces a human-readable summary suitable
for weekly/monthly team review or regulator handoff.

Default targets are pinned to the README "Performance / accuracy targets" table:

* ``marker_preservation``  ≥ 99.5 %   (README: GPT-4 / Claude-3 class models)
* ``label_coverage``       ≥ 95 %     (README: ``provenance_coverage(0.95)``)
* ``violation_rate``       ≤ 0 %      (zero violations vs prior period)

SLA objects are JSON-serialisable and designed to nest inside the regression
dashboard and audit-pack outputs.

Public entry points::

    >>> from flowwarden.sla import (
    ...     DEFAULT_TARGETS,
    ...     SLATarget,
    ...     SLAResult,
    ...     SLAReport,
    ...     evaluate_sla,
    ...     to_json,
    ...     to_markdown,
    ... )
    >>> from flowwarden.regression import RunMetrics
    >>> m = RunMetrics(marker_preservation_rate=0.999, label_coverage=0.97,
    ...                n_violations=0, n_tool_calls=100)
    >>> report = evaluate_sla(m, DEFAULT_TARGETS)
    >>> print(report.status)
    ok

"""
from __future__ import annotations

import datetime
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Sequence

from .regression import RunMetrics


# ---------------------------------------------------------------------------
# SLA primitives
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SLATarget:
    """A single named performance target.

    Parameters
    ----------
    name:
        Short identifier, e.g. ``"marker_preservation"``.
    metric:
        Key on :class:`~flowwarden.regression.RunMetrics` (or any
        ``RunMetrics``-compatible dict-like) to read the actual value, **or**
        a callable ``(RunMetrics) -> float`` for computed metrics.
    threshold:
        The numeric threshold.
    direction:
        ``"ge"`` (≥) or ``"le"`` (≤).  Determines whether *exceeding* or
        *not-exceeding* the threshold counts as a pass.
    description:
        Human-readable one-liner for reports.
    unit:
        Optional unit string for display (``"%"``, ``"ms"``, …).
    severity:
        ``"critical"`` | ``"warning"`` | ``"info"``.  Controls the dashboard
        badge colour and whether a miss blocks a release gate.
    """

    name: str
    metric: str | Callable[[RunMetrics], float]
    threshold: float
    direction: str = "ge"   # "ge" → actual >= threshold; "le" → actual <= threshold
    description: str = ""
    unit: str = "%"
    severity: str = "critical"   # "critical" | "warning" | "info"

    def evaluate(self, metrics: RunMetrics) -> "SLAResult":
        """Evaluate *this* target against *metrics* and return a result."""
        if callable(self.metric):
            actual = float(self.metric(metrics))
        else:
            actual = float(getattr(metrics, self.metric, 0.0))

        if self.direction == "ge":
            met = actual >= self.threshold
        elif self.direction == "le":
            met = actual <= self.threshold
        else:
            raise ValueError(f"SLATarget.direction must be 'ge' or 'le', got {self.direction!r}")

        return SLAResult(target=self, actual=actual, met=met)


@dataclass
class SLAResult:
    """Outcome of evaluating one :class:`SLATarget`."""

    target: SLATarget
    actual: float
    met: bool

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.target.name,
            "description": self.target.description,
            "metric": (
                self.target.metric
                if isinstance(self.target.metric, str)
                else self.target.metric.__name__
            ),
            "threshold": self.target.threshold,
            "direction": self.target.direction,
            "unit": self.target.unit,
            "severity": self.target.severity,
            "actual": round(self.actual, 6),
            "met": self.met,
        }


@dataclass
class SLAReport:
    """Collection of :class:`SLAResult` items for a review period.

    Parameters
    ----------
    period:
        Human-readable label for the evaluation window, e.g.
        ``"2026-W19"`` or ``"2026-05"``.
    n_runs:
        Number of run-logs that were aggregated to produce the metrics.
    results:
        Per-target results.
    generated_at:
        ISO-8601 UTC timestamp (auto-set on construction if *None*).
    metrics_summary:
        Key metric values from the aggregated :class:`RunMetrics`; stored
        for convenience so consumers do not need the original object.
    """

    period: str
    n_runs: int
    results: list[SLAResult] = field(default_factory=list)
    generated_at: str = field(default_factory=lambda: _utcnow_iso())
    metrics_summary: dict[str, Any] = field(default_factory=dict)

    @property
    def status(self) -> str:
        """``"ok"`` | ``"warning"`` | ``"critical"``."""
        has_critical = any(
            not r.met and r.target.severity == "critical" for r in self.results
        )
        has_warning = any(
            not r.met and r.target.severity == "warning" for r in self.results
        )
        if has_critical:
            return "critical"
        if has_warning:
            return "warning"
        return "ok"

    @property
    def targets_met(self) -> int:
        return sum(1 for r in self.results if r.met)

    @property
    def targets_total(self) -> int:
        return len(self.results)

    @property
    def compliance_pct(self) -> float:
        if not self.results:
            return 100.0
        return round(100.0 * self.targets_met / self.targets_total, 2)

    def to_json(self) -> dict[str, Any]:
        return {
            "period": self.period,
            "n_runs": self.n_runs,
            "generated_at": self.generated_at,
            "status": self.status,
            "targets_met": self.targets_met,
            "targets_total": self.targets_total,
            "compliance_pct": self.compliance_pct,
            "metrics_summary": self.metrics_summary,
            "results": [r.to_json() for r in self.results],
        }


# ---------------------------------------------------------------------------
# Default targets (README "Performance / accuracy targets")
# ---------------------------------------------------------------------------


def _violation_rate(m: RunMetrics) -> float:
    """Violation rate = violations / tool_calls; 0.0 if no calls."""
    denom = max(m.n_tool_calls + m.n_llm_calls, 1)
    return m.n_violations / denom


DEFAULT_TARGETS: tuple[SLATarget, ...] = (
    SLATarget(
        name="marker_preservation",
        metric="marker_preservation_rate",
        threshold=0.995,
        direction="ge",
        description="Marker preservation rate ≥ 99.5 % (README target for GPT-4/Claude-3 class)",
        unit="%",
        severity="critical",
    ),
    SLATarget(
        name="label_coverage",
        metric="label_coverage",
        threshold=0.95,
        direction="ge",
        description="Label coverage ≥ 95 % (provenance_coverage(0.95) guarantee)",
        unit="%",
        severity="critical",
    ),
    SLATarget(
        name="violation_rate",
        metric=_violation_rate,
        threshold=0.0,
        direction="le",
        description="Violation rate ≤ 0 (no policy violations)",
        unit="violations/call",
        severity="warning",
    ),
)


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def evaluate_sla(
    metrics: RunMetrics,
    targets: Sequence[SLATarget] = DEFAULT_TARGETS,
    *,
    period: str = "",
) -> SLAReport:
    """Evaluate *metrics* against *targets* and return an :class:`SLAReport`.

    Parameters
    ----------
    metrics:
        An aggregated :class:`~flowwarden.regression.RunMetrics` (typically
        the output of :func:`~flowwarden.regression.summarize_runs`).
    targets:
        Sequence of :class:`SLATarget` to evaluate.  Defaults to
        :data:`DEFAULT_TARGETS`.
    period:
        Human-readable label for the evaluation window.  Auto-derived from
        the current month if empty.
    """
    if not period:
        period = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")

    results = [t.evaluate(metrics) for t in targets]

    summary = {
        "n_runs": metrics.n_runs,
        "n_tool_calls": metrics.n_tool_calls,
        "n_llm_calls": metrics.n_llm_calls,
        "n_violations": metrics.n_violations,
        "n_redactions": metrics.n_redactions,
        "marker_preservation_rate": metrics.marker_preservation_rate,
        "label_coverage": metrics.label_coverage,
        "policy_version": metrics.policy_version,
    }

    return SLAReport(
        period=period,
        n_runs=metrics.n_runs,
        results=results,
        metrics_summary=summary,
    )


# ---------------------------------------------------------------------------
# Formatters
# ---------------------------------------------------------------------------


def to_json(report: SLAReport) -> str:
    """Serialise *report* to a pretty-printed JSON string."""
    import json
    return json.dumps(report.to_json(), indent=2)


def to_markdown(report: SLAReport) -> str:
    """Render *report* as a Markdown document."""
    lines: list[str] = []
    badge = {"ok": "🟢", "warning": "🟡", "critical": "🔴"}.get(report.status, "⚪")
    lines.append(f"# flowwarden SLA Report — {report.period}")
    lines.append("")
    lines.append(
        f"**Status:** {badge} {report.status.upper()}  "
        f"({report.targets_met}/{report.targets_total} targets met, "
        f"{report.compliance_pct:.0f}% compliance)"
    )
    lines.append(f"**Runs analysed:** {report.n_runs}  ")
    lines.append(f"**Generated:** {report.generated_at}")
    lines.append("")
    lines.append("## Performance Targets")
    lines.append("")
    lines.append("| Target | Threshold | Actual | Status |")
    lines.append("|--------|-----------|--------|--------|")
    for r in report.results:
        t = r.target
        direction_sym = "≥" if t.direction == "ge" else "≤"
        actual_display = _format_value(r.actual, t.unit)
        threshold_display = _format_value(t.threshold, t.unit)
        status = "✅ met" if r.met else f"❌ missed ({t.severity})"
        lines.append(
            f"| {t.name} | {direction_sym} {threshold_display} "
            f"| {actual_display} | {status} |"
        )
    lines.append("")
    lines.append("## Metrics Summary")
    lines.append("")
    ms = report.metrics_summary
    for key, val in ms.items():
        if isinstance(val, float):
            lines.append(f"* **{key}:** {val:.4f}")
        else:
            lines.append(f"* **{key}:** {val}")
    lines.append("")
    return "\n".join(lines)


def _format_value(val: float, unit: str) -> str:
    if unit == "%":
        return f"{val * 100:.2f} %"
    if unit in ("ms", "s"):
        return f"{val:.1f} {unit}"
    return f"{val:.6g} {unit}"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _utcnow_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "SLATarget",
    "SLAResult",
    "SLAReport",
    "DEFAULT_TARGETS",
    "evaluate_sla",
    "to_json",
    "to_markdown",
]
