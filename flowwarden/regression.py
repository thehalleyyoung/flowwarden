"""Cross-run regression analysis for flowwarden run-logs.

This is the m8 ("hosted team tier") teaser deliverable from the README:
a *cross-run policy regression dashboard* that takes one or more
"baseline" run-logs and one or more "current" run-logs, summarises each
into a :class:`RunMetrics` snapshot, then diffs the two summaries and
flags regressions on the metrics the README §"Performance / accuracy
targets" table treats as load-bearing:

    * marker-preservation rate (≥ 99.5 %)
    * provenance label coverage (the ``provenance_coverage(0.95)``
      sink-side guarantee in the policy DSL)
    * policy-decision drift (a rule that *used to* fire and now does
      not — or that *never used to* fire and now does — almost always
      indicates a regression in either the agent or the policy)
    * raw violation count

The runbook (doc fc7a0f) calls out the cross-run regression dashboard
as the integration point with the sibling [ragdoctor] repo:
    "trace coverage of labelled spans dropped by 12% this week,
     investigate which retriever change caused the LLM to stop
     preserving <fw:span> markers."
This module is exactly that signal, in flowwarden-native form.

Public entry points:

    >>> from flowwarden.regression import (
    ...     summarize_runlog, summarize_runs,
    ...     RegressionReport, analyze, to_markdown,
    ... )
    >>> baseline = summarize_runs(["logs/baseline/*.jsonl"])      # glob ok
    >>> current  = summarize_runs(["logs/current/*.jsonl"])
    >>> report   = analyze(baseline, current)
    >>> print(to_markdown(report))

The CLI surface is ``flowwarden regression`` (see flowwarden.cli).
"""
from __future__ import annotations

import glob as _glob
import json
from collections import Counter
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Iterable, Sequence

from .runlog import RunLog


# ---------------------------------------------------------------------------
# Per-run summary
# ---------------------------------------------------------------------------


@dataclass
class RunMetrics:
    """Aggregate metrics for a single run-log.

    All numeric fields are JSON-serialisable; floats are bounded to
    [0.0, 1.0] where they represent a rate.
    """

    run_id: str = ""
    policy_version: str = ""
    n_runs: int = 1                          # always 1 for a single run; > 1 for an aggregate
    n_tool_calls: int = 0
    n_llm_calls: int = 0
    n_decisions: int = 0
    n_violations: int = 0
    n_redactions: int = 0
    response_bytes: int = 0
    distinct_tools: list[str] = field(default_factory=list)
    distinct_labels: list[str] = field(default_factory=list)
    rule_fire_counts: dict[str, int] = field(default_factory=dict)
    violations_by_rule: dict[str, int] = field(default_factory=dict)
    marker_preservation_rate: float = 1.0
    label_coverage: float = 1.0

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def summarize_run(log: RunLog) -> RunMetrics:
    """Compute :class:`RunMetrics` for a single :class:`RunLog`."""
    n_tool = 0
    n_llm = 0
    n_dec = 0
    n_viol = 0
    n_red = 0
    tools: set[str] = set()
    labels: set[str] = set()
    rule_fires: Counter[str] = Counter()
    viol_by_rule: Counter[str] = Counter()
    markers_seen = 0
    markers_preserved = 0

    for ev in log.events:
        kind = ev.get("event")
        if kind == "tool_call":
            n_tool += 1
            _tname = ev.get("name") or ""
            if _tname:
                tools.add(_tname)
            for ln in ev.get("labels_in") or []:
                labels.add(ln)
            for ln in ev.get("labels_out") or []:
                labels.add(ln)
            if ev.get("policy_decision") == "REDACT" or ev.get("redacted"):
                n_red += 1
        elif kind == "llm_call":
            n_llm += 1
            for ln in ev.get("labels_in") or []:
                labels.add(ln)
            for ln in ev.get("labels_out") or []:
                labels.add(ln)
            m_in = list(ev.get("markers_in") or [])
            m_out = set(ev.get("markers_out") or [])
            if m_in:
                markers_seen += len(m_in)
                markers_preserved += sum(1 for m in m_in if m in m_out)
        elif kind == "decision":
            n_dec += 1
            rule = ev.get("rule", "")
            if ev.get("fired", True):
                rule_fires[rule] += 1
        elif kind == "violation":
            n_viol += 1
            rule_key = ev.get("rule") or f"line:{ev.get('rule_line', '?')}"
            viol_by_rule[rule_key] += 1
        elif kind == "redaction":
            n_red += 1

    response_text = log.response_text() or ""
    graph = log.to_graph()
    coverage = graph.coverage()
    preservation = (markers_preserved / markers_seen) if markers_seen else 1.0

    return RunMetrics(
        run_id=log.run_id(),
        policy_version=log.policy_version(),
        n_runs=1,
        n_tool_calls=n_tool,
        n_llm_calls=n_llm,
        n_decisions=n_dec,
        n_violations=n_viol,
        n_redactions=n_red,
        response_bytes=len(response_text.encode("utf-8")),
        distinct_tools=sorted(tools),
        distinct_labels=sorted(labels),
        rule_fire_counts=dict(rule_fires),
        violations_by_rule=dict(viol_by_rule),
        marker_preservation_rate=round(preservation, 6),
        label_coverage=round(coverage, 6),
    )


def summarize_runlog(path: str | Path) -> RunMetrics:
    """Read a JSONL run-log from disk and summarise it."""
    if path is None:
        raise ValueError("summarize_runlog: path must not be None")
    return summarize_run(RunLog.read(path))


def _expand_paths(paths: Sequence[str | Path]) -> list[Path]:
    """Expand glob patterns and directory entries into a flat list of run-log paths."""
    out: list[Path] = []
    for raw in paths:
        s = str(raw)
        # explicit existing path wins (avoid surprising glob behaviour for
        # filenames that happen to contain `[` or `?`)
        p = Path(s)
        if p.exists():
            if p.is_dir():
                out.extend(sorted(p.glob("*.jsonl")))
            else:
                out.append(p)
            continue
        matches = sorted(Path(m) for m in _glob.glob(s))
        if not matches:
            raise FileNotFoundError(f"no run-logs matched {s!r}")
        out.extend(matches)
    if not out:
        raise FileNotFoundError("no run-logs given")
    return out


def summarize_runs(paths: Sequence[str | Path]) -> RunMetrics:
    """Aggregate metrics across many run-logs into a single :class:`RunMetrics`.

    For sums (counts), values add. For rates (marker preservation,
    label coverage), the aggregate is a *byte-* / *marker-weighted*
    average so a single 1000-marker run does not get drowned out by
    fifty 2-marker runs.
    """
    files = _expand_paths(paths)
    summaries = [summarize_runlog(p) for p in files]
    return aggregate(summaries)


def aggregate(summaries: Sequence[RunMetrics]) -> RunMetrics:
    if not summaries:
        return RunMetrics(n_runs=0)

    tools: set[str] = set()
    labels: set[str] = set()
    rule_fires: Counter[str] = Counter()
    viol_by_rule: Counter[str] = Counter()

    n_tool = 0
    n_llm = 0
    n_dec = 0
    n_viol = 0
    n_red = 0
    response_bytes = 0

    # Weighted averages: weight by n_llm_calls for marker preservation
    # (each llm_call is the unit of marker observation) and by
    # response_bytes for label_coverage (coverage is a byte-fraction).
    pres_num = 0.0
    pres_den = 0.0
    cov_num = 0.0
    cov_den = 0.0

    for s in summaries:
        n_tool += s.n_tool_calls
        n_llm += s.n_llm_calls
        n_dec += s.n_decisions
        n_viol += s.n_violations
        n_red += s.n_redactions
        response_bytes += s.response_bytes
        tools.update(s.distinct_tools)
        labels.update(s.distinct_labels)
        for r, c in s.rule_fire_counts.items():
            rule_fires[r] += c
        for r, c in s.violations_by_rule.items():
            viol_by_rule[r] += c

        w_pres = max(s.n_llm_calls, 1)
        pres_num += s.marker_preservation_rate * w_pres
        pres_den += w_pres
        w_cov = max(s.response_bytes, 1)
        cov_num += s.label_coverage * w_cov
        cov_den += w_cov

    return RunMetrics(
        run_id=("aggregate:" + str(len(summaries))),
        policy_version=_consensus([s.policy_version for s in summaries]),
        n_runs=len(summaries),
        n_tool_calls=n_tool,
        n_llm_calls=n_llm,
        n_decisions=n_dec,
        n_violations=n_viol,
        n_redactions=n_red,
        response_bytes=response_bytes,
        distinct_tools=sorted(tools),
        distinct_labels=sorted(labels),
        rule_fire_counts=dict(rule_fires),
        violations_by_rule=dict(viol_by_rule),
        marker_preservation_rate=round(pres_num / pres_den, 6) if pres_den else 1.0,
        label_coverage=round(cov_num / cov_den, 6) if cov_den else 1.0,
    )


def _consensus(values: Iterable[str]) -> str:
    vs = [v for v in values if v]
    if not vs:
        return ""
    counts = Counter(vs)
    top, n = counts.most_common(1)[0]
    if len(counts) == 1:
        return top
    return f"{top} (+{len(counts) - 1} others)"


# ---------------------------------------------------------------------------
# Regression diff + alerts
# ---------------------------------------------------------------------------


# Severity ordering, low → high.
_SEVERITY_ORDER = {"info": 0, "warning": 1, "regression": 2, "critical": 3}


@dataclass
class RegressionAlert:
    """One named regression signal between baseline and current."""

    code: str
    severity: str  # "info" | "warning" | "regression" | "critical"
    metric: str
    baseline: Any
    current: Any
    delta: Any
    message: str

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RegressionThresholds:
    """Tunable thresholds for what counts as a regression.

    Defaults are pinned to the README "Performance / accuracy targets"
    table (e.g. preservation ≥ 99.5 %, coverage ≥ 95 %).
    """

    min_marker_preservation: float = 0.995
    min_label_coverage: float = 0.95
    # Allow up to this *absolute* drop in either rate before alerting,
    # even if the absolute floor is still met. Catches gradual drift.
    max_marker_preservation_drop: float = 0.01
    max_label_coverage_drop: float = 0.02
    # An increase in violation count > this many percent is a regression
    # (also fires unconditionally if going from 0 to >0).
    max_violation_increase_pct: float = 0.0
    # Policy version mismatch alone is informational, not a regression.
    flag_policy_version_change: bool = True


@dataclass
class RegressionReport:
    """Diff between a baseline and a current :class:`RunMetrics`."""

    baseline: RunMetrics
    current: RunMetrics
    alerts: list[RegressionAlert] = field(default_factory=list)
    rules_newly_firing: list[str] = field(default_factory=list)
    rules_no_longer_firing: list[str] = field(default_factory=list)
    tools_added: list[str] = field(default_factory=list)
    tools_removed: list[str] = field(default_factory=list)
    labels_added: list[str] = field(default_factory=list)
    labels_removed: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        """One-word verdict: ``ok`` | ``info`` | ``warning`` | ``regression`` | ``critical``."""
        if not self.alerts:
            return "ok"
        worst = max(self.alerts, key=lambda a: _SEVERITY_ORDER.get(a.severity, 0))
        return worst.severity

    @property
    def regressed(self) -> bool:
        """True iff at least one alert with severity ≥ ``regression``."""
        return _SEVERITY_ORDER.get(self.status, 0) >= _SEVERITY_ORDER["regression"]

    def to_json(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "regressed": self.regressed,
            "baseline": self.baseline.to_json(),
            "current": self.current.to_json(),
            "alerts": [a.to_json() for a in self.alerts],
            "rules_newly_firing": list(self.rules_newly_firing),
            "rules_no_longer_firing": list(self.rules_no_longer_firing),
            "tools_added": list(self.tools_added),
            "tools_removed": list(self.tools_removed),
            "labels_added": list(self.labels_added),
            "labels_removed": list(self.labels_removed),
        }


def analyze(
    baseline: RunMetrics,
    current: RunMetrics,
    thresholds: RegressionThresholds | None = None,
) -> RegressionReport:
    """Diff two :class:`RunMetrics` summaries and return a :class:`RegressionReport`."""
    th = thresholds or RegressionThresholds()
    alerts: list[RegressionAlert] = []

    # --- marker preservation ------------------------------------------------
    drop = baseline.marker_preservation_rate - current.marker_preservation_rate
    if current.marker_preservation_rate < th.min_marker_preservation:
        alerts.append(RegressionAlert(
            code="marker_preservation_floor",
            severity="critical",
            metric="marker_preservation_rate",
            baseline=baseline.marker_preservation_rate,
            current=current.marker_preservation_rate,
            delta=-drop,
            message=(
                f"marker preservation {current.marker_preservation_rate:.4f} "
                f"below README floor {th.min_marker_preservation:.4f}"
            ),
        ))
    elif drop > th.max_marker_preservation_drop:
        alerts.append(RegressionAlert(
            code="marker_preservation_drop",
            severity="regression",
            metric="marker_preservation_rate",
            baseline=baseline.marker_preservation_rate,
            current=current.marker_preservation_rate,
            delta=-drop,
            message=(
                f"marker preservation dropped by {drop:.4f} "
                f"(>{th.max_marker_preservation_drop:.4f} drift budget)"
            ),
        ))

    # --- label coverage -----------------------------------------------------
    cov_drop = baseline.label_coverage - current.label_coverage
    if current.label_coverage < th.min_label_coverage:
        alerts.append(RegressionAlert(
            code="label_coverage_floor",
            severity="critical",
            metric="label_coverage",
            baseline=baseline.label_coverage,
            current=current.label_coverage,
            delta=-cov_drop,
            message=(
                f"label coverage {current.label_coverage:.4f} "
                f"below README floor {th.min_label_coverage:.4f}"
            ),
        ))
    elif cov_drop > th.max_label_coverage_drop:
        alerts.append(RegressionAlert(
            code="label_coverage_drop",
            severity="regression",
            metric="label_coverage",
            baseline=baseline.label_coverage,
            current=current.label_coverage,
            delta=-cov_drop,
            message=(
                f"label coverage dropped by {cov_drop:.4f} "
                f"(>{th.max_label_coverage_drop:.4f} drift budget)"
            ),
        ))

    # --- violation count ----------------------------------------------------
    if current.n_violations > baseline.n_violations:
        increase = current.n_violations - baseline.n_violations
        pct = (increase / baseline.n_violations) if baseline.n_violations else float("inf")
        if baseline.n_violations == 0:
            sev = "regression"
            msg = f"new violations appeared (was 0, now {current.n_violations})"
        elif pct * 100 > th.max_violation_increase_pct:
            sev = "regression"
            msg = (
                f"violations rose from {baseline.n_violations} to {current.n_violations} "
                f"(+{increase}, +{pct * 100:.1f}%)"
            )
        else:
            sev = "warning"
            msg = (
                f"violations rose from {baseline.n_violations} to {current.n_violations} "
                f"(+{increase})"
            )
        alerts.append(RegressionAlert(
            code="violation_count_increase",
            severity=sev,
            metric="n_violations",
            baseline=baseline.n_violations,
            current=current.n_violations,
            delta=increase,
            message=msg,
        ))
    elif current.n_violations < baseline.n_violations:
        alerts.append(RegressionAlert(
            code="violation_count_decrease",
            severity="info",
            metric="n_violations",
            baseline=baseline.n_violations,
            current=current.n_violations,
            delta=current.n_violations - baseline.n_violations,
            message=(
                f"violations fell from {baseline.n_violations} to "
                f"{current.n_violations} (improvement)"
            ),
        ))

    # --- rule-firing drift --------------------------------------------------
    bf = set(baseline.rule_fire_counts.keys())
    cf = set(current.rule_fire_counts.keys())
    rules_newly_firing = sorted(cf - bf)
    rules_no_longer_firing = sorted(bf - cf)
    if rules_newly_firing:
        alerts.append(RegressionAlert(
            code="rules_newly_firing",
            severity="warning",
            metric="rule_fire_counts",
            baseline=sorted(bf),
            current=sorted(cf),
            delta=rules_newly_firing,
            message=f"{len(rules_newly_firing)} rule(s) now fire that did not before",
        ))
    if rules_no_longer_firing:
        alerts.append(RegressionAlert(
            code="rules_no_longer_firing",
            severity="warning",
            metric="rule_fire_counts",
            baseline=sorted(bf),
            current=sorted(cf),
            delta=rules_no_longer_firing,
            message=(
                f"{len(rules_no_longer_firing)} rule(s) stopped firing — "
                "policy may be silently bypassed"
            ),
        ))

    # --- tool-set / label-set drift ----------------------------------------
    bt = set(baseline.distinct_tools)
    ct = set(current.distinct_tools)
    tools_added = sorted(ct - bt)
    tools_removed = sorted(bt - ct)
    if tools_added:
        alerts.append(RegressionAlert(
            code="tools_added",
            severity="info",
            metric="distinct_tools",
            baseline=sorted(bt),
            current=sorted(ct),
            delta=tools_added,
            message=f"new tool(s) observed: {', '.join(tools_added)}",
        ))
    if tools_removed:
        alerts.append(RegressionAlert(
            code="tools_removed",
            severity="info",
            metric="distinct_tools",
            baseline=sorted(bt),
            current=sorted(ct),
            delta=tools_removed,
            message=f"tool(s) no longer observed: {', '.join(tools_removed)}",
        ))

    bl = set(baseline.distinct_labels)
    cl = set(current.distinct_labels)
    labels_added = sorted(cl - bl)
    labels_removed = sorted(bl - cl)
    if labels_removed:
        # Losing a label class is a stronger signal than gaining one:
        # something the agent used to tag is now untagged.
        alerts.append(RegressionAlert(
            code="labels_removed",
            severity="warning",
            metric="distinct_labels",
            baseline=sorted(bl),
            current=sorted(cl),
            delta=labels_removed,
            message=(
                f"label class(es) disappeared: {', '.join(labels_removed)} — "
                "tagger may have regressed"
            ),
        ))

    # --- policy-version change ---------------------------------------------
    if (
        th.flag_policy_version_change
        and baseline.policy_version
        and current.policy_version
        and baseline.policy_version != current.policy_version
    ):
        alerts.append(RegressionAlert(
            code="policy_version_changed",
            severity="info",
            metric="policy_version",
            baseline=baseline.policy_version,
            current=current.policy_version,
            delta=None,
            message=(
                f"policy version changed: {baseline.policy_version!r} → "
                f"{current.policy_version!r}"
            ),
        ))

    return RegressionReport(
        baseline=baseline,
        current=current,
        alerts=alerts,
        rules_newly_firing=rules_newly_firing,
        rules_no_longer_firing=rules_no_longer_firing,
        tools_added=tools_added,
        tools_removed=tools_removed,
        labels_added=labels_added,
        labels_removed=labels_removed,
    )


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------


_SEVERITY_GLYPH = {
    "info":       "ℹ",
    "warning":    "⚠",
    "regression": "✗",
    "critical":   "✗",
}


def to_markdown(report: RegressionReport) -> str:
    """Render a :class:`RegressionReport` as a human-readable Markdown dashboard."""
    b, c = report.baseline, report.current
    lines: list[str] = []
    lines.append(f"# flowwarden cross-run regression report")
    lines.append("")
    lines.append(f"**Status:** `{report.status}`")
    lines.append("")
    lines.append("| Metric | Baseline | Current | Δ |")
    lines.append("| --- | ---: | ---: | ---: |")
    lines.append(f"| runs aggregated | {b.n_runs} | {c.n_runs} | {c.n_runs - b.n_runs:+d} |")
    lines.append(f"| tool calls | {b.n_tool_calls} | {c.n_tool_calls} | {c.n_tool_calls - b.n_tool_calls:+d} |")
    lines.append(f"| llm calls | {b.n_llm_calls} | {c.n_llm_calls} | {c.n_llm_calls - b.n_llm_calls:+d} |")
    lines.append(f"| decisions | {b.n_decisions} | {c.n_decisions} | {c.n_decisions - b.n_decisions:+d} |")
    lines.append(f"| violations | {b.n_violations} | {c.n_violations} | {c.n_violations - b.n_violations:+d} |")
    lines.append(f"| redactions | {b.n_redactions} | {c.n_redactions} | {c.n_redactions - b.n_redactions:+d} |")
    lines.append(
        f"| marker preservation | {b.marker_preservation_rate:.4f} | "
        f"{c.marker_preservation_rate:.4f} | "
        f"{c.marker_preservation_rate - b.marker_preservation_rate:+.4f} |"
    )
    lines.append(
        f"| label coverage | {b.label_coverage:.4f} | "
        f"{c.label_coverage:.4f} | "
        f"{c.label_coverage - b.label_coverage:+.4f} |"
    )
    lines.append("")
    if report.alerts:
        lines.append("## Alerts")
        lines.append("")
        for a in report.alerts:
            glyph = _SEVERITY_GLYPH.get(a.severity, "•")
            lines.append(f"- {glyph} **[{a.severity}] {a.code}** — {a.message}")
        lines.append("")
    else:
        lines.append("_No regressions detected._")
        lines.append("")
    if report.rules_newly_firing or report.rules_no_longer_firing:
        lines.append("## Policy decision drift")
        lines.append("")
        for r in report.rules_newly_firing:
            lines.append(f"- + `{r}` (newly firing)")
        for r in report.rules_no_longer_firing:
            lines.append(f"- − `{r}` (no longer firing)")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def to_json(report: RegressionReport, indent: int | None = 2) -> str:
    return json.dumps(report.to_json(), indent=indent, sort_keys=True)


# ---------------------------------------------------------------------------
# Decision-level diff (Step 125 / step 265)
# ---------------------------------------------------------------------------


@dataclass
class DecisionRecord:
    """A single policy-decision event extracted from a run-log."""

    rule: str
    rule_line: int
    fired: bool
    decision: str  # "FORBID" | "ALLOW" | "AUDIT"
    step: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "rule_line": self.rule_line,
            "fired": self.fired,
            "decision": self.decision,
            "step": self.step,
        }

    @classmethod
    def from_event(cls, event: dict[str, Any]) -> "DecisionRecord":
        return cls(
            rule=event.get("rule", ""),
            rule_line=event.get("rule_line", 0),
            fired=bool(event.get("fired", True)),
            decision=event.get("decision", "FORBID"),
            step=event.get("step", 0),
        )


@dataclass
class DecisionDiff:
    """Structural diff between the decisions in two run-logs.

    Attributes
    ----------
    added:   Decisions present in *current* but absent in *baseline*.
    removed: Decisions present in *baseline* but absent in *current*.
    changed: Decisions with the same rule key but a different outcome.
    """

    added: list[DecisionRecord] = field(default_factory=list)
    removed: list[DecisionRecord] = field(default_factory=list)
    changed: list["ChangedDecision"] = field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": [r.to_dict() for r in self.added],
            "removed": [r.to_dict() for r in self.removed],
            "changed": [c.to_dict() for c in self.changed],
            "is_clean": self.is_clean,
        }


@dataclass
class ChangedDecision:
    """A rule whose decision outcome changed between two runs."""

    rule: str
    rule_line: int
    old_decision: str
    new_decision: str
    step: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "rule_line": self.rule_line,
            "old_decision": self.old_decision,
            "new_decision": self.new_decision,
            "step": self.step,
        }


def _extract_decisions(log: RunLog) -> list[DecisionRecord]:
    return [
        DecisionRecord.from_event(ev)
        for ev in log.events
        if ev.get("event") == "decision"
    ]


def _extract_decisions_from_path(path: "str | Path") -> list[DecisionRecord]:
    log = RunLog.load(Path(path))
    return _extract_decisions(log)


def compare_runs(a: RunLog, b: RunLog) -> DecisionDiff:
    """Diff two :class:`~flowwarden.runlog.RunLog` objects decision-by-decision."""
    base_recs = _extract_decisions(a)
    curr_recs = _extract_decisions(b)
    return _diff_decision_lists(base_recs, curr_recs)


def compare_run_files(a: "str | Path", b: "str | Path") -> DecisionDiff:
    """Diff two run-log files by path."""
    base_recs = _extract_decisions_from_path(a)
    curr_recs = _extract_decisions_from_path(b)
    return _diff_decision_lists(base_recs, curr_recs)


def _diff_decision_lists(
    base_recs: list[DecisionRecord],
    curr_recs: list[DecisionRecord],
) -> DecisionDiff:
    # Key by rule string for comparison.
    base_by_rule: dict[str, DecisionRecord] = {r.rule: r for r in base_recs}
    curr_by_rule: dict[str, DecisionRecord] = {r.rule: r for r in curr_recs}

    added = [r for rule, r in curr_by_rule.items() if rule not in base_by_rule]
    removed = [r for rule, r in base_by_rule.items() if rule not in curr_by_rule]
    changed: list[ChangedDecision] = []
    for rule, base_r in base_by_rule.items():
        curr_r = curr_by_rule.get(rule)
        if curr_r is not None and curr_r.decision != base_r.decision:
            changed.append(
                ChangedDecision(
                    rule=rule,
                    rule_line=base_r.rule_line,
                    old_decision=base_r.decision,
                    new_decision=curr_r.decision,
                    step=base_r.step,
                )
            )
    return DecisionDiff(added=added, removed=removed, changed=changed)


def diff_to_json(diff: DecisionDiff) -> str:
    """Serialise a :class:`DecisionDiff` to JSON."""
    return json.dumps(diff.to_dict(), indent=2, sort_keys=True)


def diff_to_markdown(diff: DecisionDiff) -> str:
    """Render a :class:`DecisionDiff` as a Markdown summary."""
    if diff.is_clean:
        return "## Decision diff\n\nNo changes.\n"
    lines = ["## Decision diff", ""]
    if diff.added:
        lines.append("### Added decisions")
        lines.append("")
        for r in diff.added:
            lines.append(f"- **+** `{r.rule}` → `{r.decision}`")
        lines.append("")
    if diff.removed:
        lines.append("### Removed decisions")
        lines.append("")
        for r in diff.removed:
            lines.append(f"- **−** `{r.rule}` → `{r.decision}`")
        lines.append("")
    if diff.changed:
        lines.append("### Changed decisions")
        lines.append("")
        for c in diff.changed:
            lines.append(f"- `{c.rule}`: `{c.old_decision}` → `{c.new_decision}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
