"""flowwarden ↔ ragdoctor integration.

Consumes flowwarden provenance graphs as a regression signal for
*marker-preservation drift* — the phenomenon where a model gradually
stops preserving ``<fw:span>`` tags across summarise / paraphrase /
translate operations, causing the sidechannel to fall back to the
embedding path and potentially weakening policy coverage guarantees.

The integration provides two complementary interfaces:

1. **Post-hoc conversion** (no ragdoctor required at import time).
   :func:`provenance_graph_to_trace` and :func:`metrics_to_trace` convert
   flowwarden run artefacts to a plain ``dict`` matching the ragdoctor
   ``Trace`` wire format, which ragdoctor can ingest later.

2. **Live emission** (ragdoctor lazily imported on entry).
   :class:`RagdoctorAgentRun` wraps :class:`~flowwarden.runtime.AgentRun`
   and emits a ragdoctor ``Trace`` at run end via an optional
   :class:`ragdoctor.tracing.Tracer`.  The resulting trace is also
   stored as ``run.ragdoctor_trace`` so callers can inspect it without
   a live tracer.

Requires the ``ragdoctor`` package (``pip install flowwarden[ragdoctor]``)
**only** when using :class:`RagdoctorAgentRun` with ``inject_to_tracer=True``
(the default when a tracer is provided).  The conversion functions work
without ragdoctor installed.

Usage (live emission)::

    from flowwarden.integrations.ragdoctor import run_with_ragdoctor

    policy = \"""
        forbid label(pii) flow_to tool(send_email).
    \"""

    with run_with_ragdoctor(policy) as run:
        customer = run.invoke_tool(get_customer, ("cust-1",), {})
        run.llm_call("Summarise the record", model="stub")

    trace = run.ragdoctor_trace
    # trace["attrs"]["fw_marker_preservation_rate"] is the per-run aggregate

Usage (post-hoc)::

    from flowwarden.integrations.ragdoctor import provenance_graph_to_trace
    from flowwarden.provenance.graph import ProvenanceGraph

    graph = ...  # loaded from disk or produced by an AgentRun
    trace = provenance_graph_to_trace(graph)
    # pass trace dict to ragdoctor

Usage (batch, from run-log files)::

    from flowwarden.integrations.ragdoctor import marker_preservation_signals

    signals = marker_preservation_signals(["logs/run_*.jsonl"])
    # list of trace dicts, one per log file; use with ragdoctor rollup
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, List, Optional, Sequence

from ..labels import LabelSet
from ..policy import Policy, parse_policy
from ..regression import RunMetrics, summarize_runlog
from ..runtime import AgentRun, FlowViolation
from ..provenance.graph import ProvenanceGraph, ProvenanceNode


__all__ = [
    "RagdoctorAgentRun",
    "run_with_ragdoctor",
    "provenance_graph_to_trace",
    "metrics_to_trace",
    "marker_preservation_signals",
    "compute_node_marker_preservation",
    "FLOWWARDEN_TRACE_SOURCE",
]

#: Value written to ``trace["attrs"]["fw_source"]`` so ragdoctor consumers
#: can identify flowwarden-generated traces.
FLOWWARDEN_TRACE_SOURCE = "flowwarden"


# ---------------------------------------------------------------------------
# Marker preservation helpers
# ---------------------------------------------------------------------------


def compute_node_marker_preservation(
    node: ProvenanceNode,
) -> tuple[int, int, float]:
    """Compute marker-preservation stats for a single provenance node.

    Uses set-intersection matching (a marker is "preserved" iff its text
    appears in the output set) rather than a raw count comparison, so
    duplicate output markers or dropped-then-re-injected markers do not
    inflate the rate.

    Returns:
        ``(n_input, n_preserved, rate)`` where *rate* is ``n_preserved /
        n_input`` clamped to ``[0.0, 1.0]``.  When there are no input
        markers, returns ``(0, 0, 1.0)`` (vacuously preserved).
    """
    markers_in_set = set(node.markers_in)
    markers_out_set = set(node.markers_out)
    n_input = len(markers_in_set)
    if n_input == 0:
        return 0, 0, 1.0
    n_preserved = len(markers_in_set & markers_out_set)
    rate = n_preserved / n_input
    return n_input, n_preserved, rate


def _aggregate_marker_preservation(
    nodes: list[ProvenanceNode],
) -> tuple[int, int, float]:
    """Aggregate marker-preservation across all LLM-call nodes.

    Uses *marker-count weighting* (not simple average across nodes) so
    a node that receives 10 markers counts more than one that receives 1.

    Returns:
        ``(total_input, total_preserved, aggregate_rate)``
    """
    total_input = 0
    total_preserved = 0
    for node in nodes:
        if node.kind != "llm_call":
            continue
        n_in, n_pres, _ = compute_node_marker_preservation(node)
        total_input += n_in
        total_preserved += n_pres
    if total_input == 0:
        return 0, 0, 1.0
    rate = total_preserved / total_input
    return total_input, total_preserved, rate


# ---------------------------------------------------------------------------
# Post-hoc conversion: provenance graph → trace dict
# ---------------------------------------------------------------------------


def provenance_graph_to_trace(
    graph: ProvenanceGraph,
    *,
    trace_id: Optional[str] = None,
    base_ts: Optional[float] = None,
) -> dict[str, Any]:
    """Convert a flowwarden :class:`~flowwarden.provenance.graph.ProvenanceGraph`
    to a ragdoctor-compatible trace dict.

    The returned dict matches the ragdoctor ``Trace`` wire format::

        {
            "trace_id": "...",
            "attrs": {
                "fw_source": "flowwarden",
                "fw_run_id": "...",
                "fw_graph_hash": "sha256:...",
                "fw_marker_preservation_rate": 0.987,
                "fw_marker_input_count": 42,
                "fw_marker_preserved_count": 41,
            },
            "spans": [
                {
                    "span_id": "...",
                    "name": "llm_call:summarise",
                    "parent_id": "...",
                    "start_ts": 1_700_000_000.0,
                    "end_ts":   1_700_000_000.0,
                    "attrs": {
                        "fw_node_id": "...",
                        "fw_node_kind": "llm_call",
                        "fw_labels_in": ["pii"],
                        "fw_labels_out": ["pii"],
                        "fw_policy_decision": "allow",
                        "fw_markers_in": [...],
                        "fw_markers_out": [...],
                        "fw_markers_missing": [...],
                        "fw_markers_extra": [...],
                        "fw_marker_input_count": 3,
                        "fw_marker_preserved_count": 3,
                        "fw_marker_preservation_rate": 1.0,
                        "fw_parent_node_ids": ["node-1"],
                    },
                    "status": "ok",
                },
                ...
            ],
        }

    This function is **dependency-free** — it does not import ragdoctor.

    Note: ``start_ts`` and ``end_ts`` are identical synthetic timestamps
    derived from *base_ts* (defaults to ``time.time()``), spaced 0.001 s
    apart, because :class:`~flowwarden.provenance.graph.ProvenanceNode`
    does not carry wall-clock times.  Consumers that need real timing
    should use :func:`metrics_to_trace` or :class:`RagdoctorAgentRun`.
    """
    trace_id = trace_id or str(uuid.uuid4())
    t0 = base_ts if base_ts is not None else time.time()

    # Build a node_id → synthetic span_id mapping so we can set parent_id.
    node_index = {n.id: n for n in graph.nodes}
    node_to_span: dict[str, str] = {
        n.id: str(uuid.uuid4()) for n in graph.nodes
    }
    # First-parent mapping for each node (DAG → tree projection).
    node_to_parent: dict[str, Optional[str]] = {n.id: None for n in graph.nodes}
    all_parent_ids: dict[str, list[str]] = {n.id: [] for n in graph.nodes}
    for edge in graph.edges:
        if edge.dst in node_to_parent and node_to_parent[edge.dst] is None:
            node_to_parent[edge.dst] = edge.src
        if edge.dst in all_parent_ids:
            all_parent_ids[edge.dst].append(edge.src)

    spans: list[dict[str, Any]] = []
    for i, node in enumerate(graph.nodes):
        n_in, n_pres, rate = compute_node_marker_preservation(node)
        markers_in_set = set(node.markers_in)
        markers_out_set = set(node.markers_out)
        missing = sorted(markers_in_set - markers_out_set)
        extra = sorted(markers_out_set - markers_in_set)

        parent_node_id = node_to_parent.get(node.id)
        parent_span_id = (
            node_to_span[parent_node_id] if parent_node_id else None
        )

        span: dict[str, Any] = {
            "span_id": node_to_span[node.id],
            "name": f"{node.kind}:{node.name}",
            "parent_id": parent_span_id,
            "start_ts": t0 + i * 0.001,
            "end_ts": t0 + i * 0.001,
            "status": "ok",
            "attrs": {
                "fw_node_id": node.id,
                "fw_node_kind": node.kind,
                "fw_labels_in": sorted(str(l) for l in node.labels_in),
                "fw_labels_out": sorted(str(l) for l in node.labels_out),
                "fw_policy_decision": node.policy_decision,
                "fw_markers_in": list(node.markers_in),
                "fw_markers_out": list(node.markers_out),
                "fw_markers_missing": missing,
                "fw_markers_extra": extra,
                "fw_marker_input_count": n_in,
                "fw_marker_preserved_count": n_pres,
                "fw_marker_preservation_rate": rate,
                "fw_parent_node_ids": all_parent_ids.get(node.id, []),
            },
        }
        spans.append(span)

    total_in, total_pres, agg_rate = _aggregate_marker_preservation(graph.nodes)

    return {
        "trace_id": trace_id,
        "attrs": {
            "fw_source": FLOWWARDEN_TRACE_SOURCE,
            "fw_run_id": graph.run_id,
            "fw_graph_hash": graph.hash(),
            "fw_marker_preservation_rate": agg_rate,
            "fw_marker_input_count": total_in,
            "fw_marker_preserved_count": total_pres,
        },
        "spans": spans,
    }


# ---------------------------------------------------------------------------
# Post-hoc conversion: RunMetrics → trace dict
# ---------------------------------------------------------------------------


def metrics_to_trace(
    metrics: RunMetrics,
    *,
    trace_id: Optional[str] = None,
    ts: Optional[float] = None,
) -> dict[str, Any]:
    """Convert a :class:`~flowwarden.regression.RunMetrics` snapshot to a
    single-span ragdoctor trace dict.

    The resulting trace has one span named ``"fw_run"`` carrying the
    run-level aggregates.  Use this when you have already called
    :func:`~flowwarden.regression.summarize_runlog` and want to feed
    the summary directly into ragdoctor without re-loading the graph.

    This function is **dependency-free**.
    """
    trace_id = trace_id or str(uuid.uuid4())
    span_id = str(uuid.uuid4())
    t = ts if ts is not None else time.time()

    span: dict[str, Any] = {
        "span_id": span_id,
        "name": "fw_run",
        "parent_id": None,
        "start_ts": t,
        "end_ts": t,
        "status": "ok",
        "attrs": {
            "fw_run_id": metrics.run_id,
            "fw_n_tool_calls": metrics.n_tool_calls,
            "fw_n_llm_calls": metrics.n_llm_calls,
            "fw_n_decisions": metrics.n_decisions,
            "fw_n_violations": metrics.n_violations,
            "fw_n_redactions": metrics.n_redactions,
            "fw_marker_preservation_rate": metrics.marker_preservation_rate,
            "fw_label_coverage": metrics.label_coverage,
            "fw_policy_version": metrics.policy_version,
            "fw_distinct_tools": list(metrics.distinct_tools),
            "fw_distinct_labels": list(metrics.distinct_labels),
            "fw_rule_fire_counts": dict(metrics.rule_fire_counts),
            "fw_violations_by_rule": dict(metrics.violations_by_rule),
        },
    }

    return {
        "trace_id": trace_id,
        "attrs": {
            "fw_source": FLOWWARDEN_TRACE_SOURCE,
            "fw_run_id": metrics.run_id,
            "fw_marker_preservation_rate": metrics.marker_preservation_rate,
            "fw_label_coverage": metrics.label_coverage,
            "fw_n_violations": metrics.n_violations,
        },
        "spans": [span],
    }


# ---------------------------------------------------------------------------
# Batch helper: load run-log files → list of trace dicts
# ---------------------------------------------------------------------------


def marker_preservation_signals(
    paths: Sequence[str | Path],
) -> list[dict[str, Any]]:
    """Load flowwarden run-log files and return per-run trace dicts.

    Each element of *paths* is a path (or glob) to a JSONL run-log file
    that :func:`~flowwarden.regression.summarize_runlog` can read.  The
    results are suitable for passing to ragdoctor's rollup / monitoring
    pipeline as marker-preservation regression signals.

    Non-existent or unparseable paths are skipped with a warning printed
    to ``sys.stderr`` rather than raising.

    This function is **dependency-free**.
    """
    import glob as _glob
    import sys

    expanded: list[Path] = []
    for p in paths:
        matches = _glob.glob(str(p))
        if matches:
            expanded.extend(Path(m) for m in sorted(matches))
        else:
            expanded.append(Path(p))

    traces: list[dict[str, Any]] = []
    for path in expanded:
        try:
            metrics = summarize_runlog(path)
            traces.append(metrics_to_trace(metrics))
        except Exception as exc:  # noqa: BLE001
            print(
                f"flowwarden.integrations.ragdoctor: skipping {path}: {exc}",
                file=sys.stderr,
            )
    return traces


# ---------------------------------------------------------------------------
# Live integration: RagdoctorAgentRun
# ---------------------------------------------------------------------------


@dataclass
class RagdoctorAgentRun(AgentRun):
    """An :class:`~flowwarden.runtime.AgentRun` that emits a ragdoctor
    ``Trace`` when the context exits.

    The trace is always available as ``run.ragdoctor_trace`` (a plain dict)
    after the context exits.  When a ragdoctor ``Tracer`` is provided via
    *tracer*, the trace is also injected into it so ragdoctor can monitor,
    roll up, and diagnose regressions in real time.

    Requires ``ragdoctor`` to be installed when *tracer* is ``None``
    **and** you do not provide one externally — in that case a live
    ``ragdoctor.tracing.Tracer`` is created automatically.  If you provide
    *tracer* you can use any object that has a ``record_trace(dict)`` or
    ``emit(dict)`` method (or simply consume ``run.ragdoctor_trace``
    directly).
    """

    tracer: Any = field(default=None, repr=False)
    """Optional ragdoctor Tracer.  If None and ragdoctor is installed,
    a fresh ``Tracer`` is created automatically on ``__enter__``."""

    ragdoctor_trace: Optional[dict[str, Any]] = field(
        default=None, init=False, repr=False
    )
    """The emitted trace dict (set after ``__exit__``)."""

    ragdoctor_emit_error: Optional[Exception] = field(
        default=None, init=False, repr=False
    )
    """If trace emission failed (and the run itself succeeded), the
    exception is stored here rather than being re-raised, so the guarded
    run's own exceptions are never masked."""

    # ---- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "RagdoctorAgentRun":
        if self.tracer is None:
            try:
                from ragdoctor.tracing import Tracer as RagdoctorTracer  # type: ignore[import]
                self.tracer = RagdoctorTracer(trace_id=self.run_id)
            except ImportError:
                pass  # No live tracer; results available via ragdoctor_trace.
        super().__enter__()
        return self

    def __exit__(
        self, exc_type: Any, exc: Any, tb: Any
    ) -> None:
        try:
            self._emit_ragdoctor_trace(failed=exc_type is not None)
        except Exception as emit_exc:
            if exc_type is None:
                # Run succeeded but emission failed: surface the emission error.
                raise
            # Run already failing; stash the emission error to avoid masking.
            self.ragdoctor_emit_error = emit_exc
        finally:
            super().__exit__(exc_type, exc, tb)

    # ---- internal helpers --------------------------------------------------

    def _emit_ragdoctor_trace(self, *, failed: bool) -> None:
        """Build and emit the trace after the run completes."""
        trace_dict = provenance_graph_to_trace(
            self.graph, trace_id=self.run_id
        )
        # Annotate with run-level metadata.
        trace_dict["attrs"]["fw_policy_version"] = self.policy_version
        trace_dict["attrs"]["fw_run_failed"] = failed

        self.ragdoctor_trace = trace_dict

        # Forward to the tracer if one is available.
        if self.tracer is not None:
            _inject_trace_to_tracer(self.tracer, trace_dict)


def _inject_trace_to_tracer(tracer: Any, trace_dict: dict[str, Any]) -> None:
    """Best-effort: push *trace_dict* into *tracer*.

    Tries the documented ragdoctor injection protocols in order:
    1. ``tracer.record_trace(trace_dict)``
    2. ``tracer.emit(trace_dict)``
    3. ``tracer.trace`` attribute assignment (ragdoctor.tracing.Tracer)

    Falls back to a no-op so a forward-incompatible tracer never breaks
    the agent run.
    """
    if hasattr(tracer, "record_trace"):
        tracer.record_trace(trace_dict)
    elif hasattr(tracer, "emit"):
        tracer.emit(trace_dict)
    elif hasattr(tracer, "trace"):
        # ragdoctor.tracing.Tracer exposes .trace as the live Trace object.
        # Try to reconstruct Trace + Span objects from the dict.
        try:
            from ragdoctor.tracing import Span as RdSpan, Trace as RdTrace  # type: ignore[import]
            spans = [
                RdSpan(
                    name=s["name"],
                    span_id=s["span_id"],
                    parent_id=s.get("parent_id"),
                    start_ts=s.get("start_ts", 0.0),
                    end_ts=s.get("end_ts", 0.0),
                    status=s.get("status", "ok"),
                    attrs=s.get("attrs", {}),
                )
                for s in trace_dict.get("spans", [])
            ]
            tracer.trace = RdTrace(
                trace_id=trace_dict["trace_id"],
                spans=spans,
                attrs=trace_dict.get("attrs", {}),
            )
        except Exception:
            pass  # Never break the caller.


# ---------------------------------------------------------------------------
# Convenience constructor
# ---------------------------------------------------------------------------


def run_with_ragdoctor(
    policy: Policy | str,
    *,
    tracer: Any = None,
    **kw: Any,
) -> RagdoctorAgentRun:
    """Return a :class:`RagdoctorAgentRun` context manager.

    *policy* may be a :class:`~flowwarden.policy.Policy` object or a
    policy DSL string (which is parsed on the spot).

    Example::

        with run_with_ragdoctor("forbid label(pii) flow_to tool(send_email).") as run:
            ...
        print(run.ragdoctor_trace["attrs"]["fw_marker_preservation_rate"])
    """
    if isinstance(policy, str):
        policy = parse_policy(policy)
    return RagdoctorAgentRun(policy=policy, tracer=tracer, **kw)
