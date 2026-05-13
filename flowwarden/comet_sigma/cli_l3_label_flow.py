"""CLI subcommand: ``flowwarden comet-sigma l3 flows``.

Implements step #180 of ``100_STEPS.md``:

    Print L3 label-flow path summary extracted from a provenance graph
    (supplied as a JSON file or via a runlog JSONL containing provenance
    snapshots).

Usage::

    flowwarden comet-sigma l3 flows [--graph PATH] [--stdin]
        [--format {table,json}] [--ignore-flag]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .l3_label_flow import LabelFlowEmitter, is_l3_flows_enabled


# ---------------------------------------------------------------------------
# Graph loader helpers
# ---------------------------------------------------------------------------

def _load_graph_from_json(data: dict[str, Any]) -> Any:
    """Reconstruct a ProvenanceGraph from a JSON dict (best-effort)."""
    from flowwarden.provenance.graph import ProvenanceGraph
    return ProvenanceGraph.from_json(data)


def _iter_graphs_from_jsonl(source: Any) -> "list[Any]":
    """Yield ProvenanceGraph objects from JSONL lines that contain a 'graph' key."""
    graphs = []
    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        graph_data = obj.get("graph") or obj.get("provenance_graph")
        if isinstance(graph_data, dict):
            try:
                graphs.append(_load_graph_from_json(graph_data))
            except Exception:
                pass
        # Also accept a bare provenance graph object (has "nodes" + "edges").
        elif "nodes" in obj and "edges" in obj:
            try:
                graphs.append(_load_graph_from_json(obj))
            except Exception:
                pass
    return graphs


# ---------------------------------------------------------------------------
# Command implementation
# ---------------------------------------------------------------------------

def cmd_l3_flows(args: argparse.Namespace) -> int:
    """Implementation of ``flowwarden comet-sigma l3 flows``."""
    flag_on = is_l3_flows_enabled()
    if not flag_on and not args.ignore_flag:
        print(
            "INFO: COMET_SIGMA_L3_FLOWS is OFF (set it to 1 to enable "
            "live L3 label-flow features). Pass --ignore-flag to inspect "
            "anyway.",
            file=sys.stderr,
        )
        return 0

    emitter = LabelFlowEmitter()

    # Determine source.
    if getattr(args, "stdin", False):
        source_file = sys.stdin
        close_after = False
    elif getattr(args, "graph", None):
        try:
            source_file = open(args.graph, encoding="utf-8")
            close_after = True
        except OSError as exc:
            print(f"ERROR: cannot open {args.graph!r}: {exc}", file=sys.stderr)
            return 1
    else:
        source_file = sys.stdin
        close_after = False

    try:
        content = source_file.read()
    finally:
        if close_after:
            source_file.close()

    # Try JSON first (single graph), then JSONL (multiple graphs in runlog).
    graphs = []
    try:
        obj = json.loads(content)
        if isinstance(obj, dict):
            if "nodes" in obj and "edges" in obj:
                graphs.append(_load_graph_from_json(obj))
            else:
                # Wrap as JSONL fallback.
                graph_data = obj.get("graph") or obj.get("provenance_graph")
                if isinstance(graph_data, dict):
                    graphs.append(_load_graph_from_json(graph_data))
    except json.JSONDecodeError:
        # Not valid JSON — treat as JSONL.
        import io
        graphs = _iter_graphs_from_jsonl(io.StringIO(content))

    if not graphs:
        print("(no provenance graphs found in input)", file=sys.stderr)
        return 0

    for graph in graphs:
        emitter.observe_graph(graph)

    summary = emitter.summary()
    vec = emitter.feature_vector()

    if args.format == "json":
        output: dict[str, Any] = {
            "source": "flowwarden.comet_sigma.l3_label_flow",
            "graph_count": len(graphs),
            "labels": summary,
            "feature_vector": vec,
        }
        print(json.dumps(output, indent=2))
    else:
        if not summary:
            print("(no label flows observed)")
            return 0
        label_w = max((len(row["label"]) for row in summary), default=5)
        label_w = max(label_w, 5)
        print(
            f"{'label':<{label_w}}  {'paths':>6}  {'sources':>7}  "
            f"{'sinks':>5}  {'avg_hops':>8}"
        )
        print("-" * (label_w + 35))
        for row in summary:
            print(
                f"{row['label']:<{label_w}}  "
                f"{row['path_count']:>6}  "
                f"{row['unique_sources']:>7}  "
                f"{row['unique_sinks']:>5}  "
                f"{row['avg_hops']:>8.2f}"
            )
    return 0


# ---------------------------------------------------------------------------
# Subcommand registration
# ---------------------------------------------------------------------------

def register_l3_flows_subcommand(l3_sub: "argparse._SubParsersAction") -> None:
    """Attach ``flowwarden comet-sigma l3 flows`` to the l3 subparser."""
    p = l3_sub.add_parser(
        "flows",
        help="print L3 label-flow path summary extracted from a provenance graph",
    )
    p.add_argument(
        "--graph",
        default=None,
        help="path to a provenance-graph JSON file (as written by ProvenanceGraph.to_json()) "
             "or a runlog JSONL containing embedded graph snapshots",
    )
    p.add_argument(
        "--stdin",
        action="store_true",
        help="read JSON / JSONL from stdin instead of a file",
    )
    p.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="output format (default: table)",
    )
    p.add_argument(
        "--ignore-flag",
        action="store_true",
        help="run even when COMET_SIGMA_L3_FLOWS is OFF",
    )
    p.set_defaults(fn=cmd_l3_flows)


__all__ = ["cmd_l3_flows", "register_l3_flows_subcommand"]
