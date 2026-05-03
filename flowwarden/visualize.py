"""Provenance-graph visualization — DOT (Graphviz) and Mermaid exporters.

The README architecture diagram and the ``flowwarden trace ... --explain``
ASCII tree are useful for a single output byte-range, but auditors and
incident responders frequently want to *see* the full DAG of an agent
run in one picture: which tool produced which labels, which LLM call
threaded which markers, where the policy fired. This module renders
:class:`flowwarden.provenance.graph.ProvenanceGraph` instances to two
machine-renderable formats:

* **DOT** (Graphviz / dot, neato, sfdp) — the canonical interchange
  format consumed by every IDE, code-review surface, and security
  dashboard. Suitable for ``dot -Tsvg`` post-processing.
* **Mermaid** — the GitHub-/MkDocs-/Notion-native flowchart syntax.
  Pasted into a Markdown fence ` ```mermaid ... ``` ` it renders
  inline in PR descriptions, audit reports, and runbooks.

Both renderers colour nodes by ``policy_decision`` (FORBID = red,
REDACT = orange, ALLOW = green, REQUIRE_FAIL = red, REQUIRE_OK =
green, unset = grey) and label edges with the labels and channel
(``marker:fw:42`` or ``data``) so a reader can trace exactly how a
piece of tainted data crossed the run.

Public surface (exported from ``flowwarden`` top-level):

    to_dot(graph, *, title=None, rankdir="LR") -> str
    to_mermaid(graph, *, title=None, direction="LR") -> str

CLI: ``flowwarden graph RUNLOG --format dot|mermaid [--output PATH]``.
"""
from __future__ import annotations

import html as _html
import json as _json
from collections import deque
from typing import Iterable

from .provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge


_VIOLATION_DECISIONS = {"FORBID", "forbid", "REQUIRE_FAIL", "require_fail"}


def _build_adjacency(
    graph: ProvenanceGraph,
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    out_adj: dict[str, list[str]] = {n.id: [] for n in graph.nodes}
    in_adj: dict[str, list[str]] = {n.id: [] for n in graph.nodes}
    for e in graph.edges:
        out_adj.setdefault(e.src, []).append(e.dst)
        in_adj.setdefault(e.dst, []).append(e.src)
        out_adj.setdefault(e.dst, [])
        in_adj.setdefault(e.src, [])
    return out_adj, in_adj


def compute_violation_paths(graph: ProvenanceGraph) -> dict[str, set]:
    """Reverse-BFS from FORBID/REQUIRE_FAIL nodes.

    Returns ``{"nodes": set[str], "edges": set[tuple[str, str]]}``.
    A node is on a violation path iff there is a directed path from it
    to some node whose ``policy_decision`` is FORBID/REQUIRE_FAIL
    (case-insensitive on those exact tokens).
    """
    _, in_adj = _build_adjacency(graph)
    seeds = [
        n.id for n in graph.nodes
        if (n.policy_decision or "") in _VIOLATION_DECISIONS
    ]
    nodes: set[str] = set(seeds)
    edges: set[tuple[str, str]] = set()
    q: deque[str] = deque(seeds)
    while q:
        cur = q.popleft()
        for prev in in_adj.get(cur, ()):
            edges.add((prev, cur))
            if prev not in nodes:
                nodes.add(prev)
                q.append(prev)
    return {"nodes": nodes, "edges": edges}


def slice_graph(
    graph: ProvenanceGraph,
    *,
    node_ids: Iterable[str],
    hops: int = 1,
) -> ProvenanceGraph:
    """Return the induced subgraph around ``node_ids``, expanded by
    ``hops`` rounds of BFS in both directions. ``run_id`` is preserved.
    """
    out_adj, in_adj = _build_adjacency(graph)
    keep: set[str] = set(node_ids)
    frontier = set(keep)
    for _ in range(max(0, hops)):
        nxt: set[str] = set()
        for nid in frontier:
            nxt.update(out_adj.get(nid, ()))
            nxt.update(in_adj.get(nid, ()))
        nxt -= keep
        if not nxt:
            break
        keep |= nxt
        frontier = nxt
    sub_nodes = [n for n in graph.nodes if n.id in keep]
    sub_edges = [e for e in graph.edges if e.src in keep and e.dst in keep]
    return ProvenanceGraph(run_id=graph.run_id, nodes=sub_nodes, edges=sub_edges)


# ---------------------------------------------------------------------------
# Colour / shape mapping (shared by both backends so visual output stays
# consistent across DOT and Mermaid).
# ---------------------------------------------------------------------------


_DECISION_FILL = {
    "FORBID":       "#f8b4b4",  # red-200
    "forbid":       "#f8b4b4",
    "REDACT":       "#fde68a",  # amber-200
    "redact":       "#fde68a",
    "ALLOW":        "#bbf7d0",  # green-200
    "allow":        "#bbf7d0",
    "REQUIRE_OK":   "#bbf7d0",
    "require_ok":   "#bbf7d0",
    "REQUIRE_FAIL": "#f8b4b4",
    "require_fail": "#f8b4b4",
}
_DECISION_FILL_DEFAULT = "#e5e7eb"  # gray-200

_KIND_SHAPE = {
    "tool_call": "box",
    "llm_call":  "ellipse",
    "input":     "parallelogram",
    "sink":      "trapezium",
}
_KIND_SHAPE_DEFAULT = "box"

_MERMAID_OPEN = {
    "tool_call": ("[", "]"),
    "llm_call":  ("((", "))"),
    "input":     ("[/", "/]"),
    "sink":      ("[\\", "\\]"),
}
_MERMAID_OPEN_DEFAULT = ("[", "]")


# ---------------------------------------------------------------------------
# DOT
# ---------------------------------------------------------------------------


def _dot_escape(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
         .replace("\"", "\\\"")
         .replace("\n", "\\n")
    )


def _node_label_lines(node: ProvenanceNode) -> list[str]:
    lines = [f"{node.kind}: {node.name}"]
    lines.append(f"id={node.id}")
    if node.labels_out:
        lines.append("out=[" + ",".join(sorted(l.name for l in node.labels_out)) + "]")
    elif node.labels_in:
        lines.append("in=[" + ",".join(sorted(l.name for l in node.labels_in)) + "]")
    if node.markers_out:
        lines.append("markers=" + ",".join(node.markers_out))
    if node.policy_decision:
        lines.append(f"decision={node.policy_decision}")
    if node.byte_range:
        lo, hi = node.byte_range
        lines.append(f"bytes={lo}-{hi}")
    return lines


def _edge_label(edge: ProvenanceEdge) -> str:
    parts: list[str] = []
    if edge.labels:
        parts.append("[" + ",".join(sorted(l.name for l in edge.labels)) + "]")
    if edge.channel:
        parts.append(edge.channel)
    return " ".join(parts)


def to_dot(
    graph: ProvenanceGraph,
    *,
    title: str | None = None,
    rankdir: str = "LR",
    highlight: str | None = None,
) -> str:
    """Render ``graph`` as a Graphviz DOT digraph string.

    The result is deterministic (no timestamps, no random IDs) so it
    diffs cleanly across runs and is safe to commit as a fixture.

    Parameters
    ----------
    graph:
        The provenance DAG to render.
    title:
        Optional graph label printed at the top.
    rankdir:
        Layout direction (``"LR"``, ``"TB"``, ``"RL"``, ``"BT"``).
    highlight:
        ``"violations"`` to emphasise nodes/edges on the path to any
        FORBID/REQUIRE_FAIL node and dim the rest. ``None`` (default)
        produces byte-identical output to previous releases.
    """
    if rankdir not in ("LR", "TB", "RL", "BT"):
        raise ValueError(f"rankdir must be LR/TB/RL/BT, got {rankdir!r}")
    if highlight not in (None, "violations"):
        raise ValueError(
            f"highlight must be None or 'violations', got {highlight!r}"
        )

    hl_nodes: set[str] = set()
    hl_edges: set[tuple[str, str]] = set()
    if highlight == "violations":
        paths = compute_violation_paths(graph)
        hl_nodes = paths["nodes"]
        hl_edges = paths["edges"]

    lines: list[str] = ["digraph flowwarden_provenance {"]
    lines.append(f'  rankdir={rankdir};')
    lines.append('  node [fontname="Helvetica", fontsize=10];')
    lines.append('  edge [fontname="Helvetica", fontsize=9];')
    if title:
        lines.append(f'  label="{_dot_escape(title)}";')
        lines.append('  labelloc="t";')
    if graph.run_id:
        lines.append(f'  // run_id={_dot_escape(graph.run_id)}')

    for node in graph.nodes:
        shape = _KIND_SHAPE.get(node.kind, _KIND_SHAPE_DEFAULT)
        fill = _DECISION_FILL.get(node.policy_decision or "", _DECISION_FILL_DEFAULT)
        label = _dot_escape("\n".join(_node_label_lines(node)))
        if highlight == "violations" and hl_nodes:
            if node.id in hl_nodes:
                lines.append(
                    f'  "{_dot_escape(node.id)}" '
                    f'[shape={shape}, style="filled,rounded", fillcolor="{fill}", '
                    f'label="{label}", penwidth=2.5, color="#7f1d1d"];'
                )
            else:
                lines.append(
                    f'  "{_dot_escape(node.id)}" '
                    f'[shape={shape}, style="filled,rounded,dashed", '
                    f'fillcolor="#f3f4f6", color="#9ca3af", '
                    f'fontcolor="#6b7280", label="{label}"];'
                )
        else:
            lines.append(
                f'  "{_dot_escape(node.id)}" '
                f'[shape={shape}, style="filled,rounded", fillcolor="{fill}", '
                f'label="{label}"];'
            )

    for edge in graph.edges:
        label = _edge_label(edge)
        attrs_parts: list[str] = []
        if label:
            attrs_parts.append(f'label="{_dot_escape(label)}"')
        if highlight == "violations" and hl_nodes:
            if (edge.src, edge.dst) in hl_edges:
                attrs_parts.append('penwidth=2.5')
                attrs_parts.append('color="#7f1d1d"')
            else:
                attrs_parts.append('color="#9ca3af"')
                attrs_parts.append('style=dashed')
        attrs = f' [{", ".join(attrs_parts)}]' if attrs_parts else ""
        lines.append(
            f'  "{_dot_escape(edge.src)}" -> "{_dot_escape(edge.dst)}"{attrs};'
        )

    lines.append("}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Mermaid
# ---------------------------------------------------------------------------


_MERMAID_ID_REWRITE = str.maketrans({
    " ": "_", "-": "_", "/": "_", ".": "_", ":": "_",
    "(": "_", ")": "_", "[": "_", "]": "_",
})


def _mermaid_id(s: str) -> str:
    safe = s.translate(_MERMAID_ID_REWRITE)
    if not safe or not (safe[0].isalpha() or safe[0] == "_"):
        safe = "n_" + safe
    return safe


def _mermaid_text(s: str) -> str:
    # Mermaid uses the | and " characters specially inside node labels.
    return (
        s.replace("\"", "&quot;")
         .replace("|", "&#124;")
         .replace("\n", "<br/>")
    )


def to_mermaid(
    graph: ProvenanceGraph,
    *,
    title: str | None = None,
    direction: str = "LR",
    highlight: str | None = None,
) -> str:
    """Render ``graph`` as a Mermaid flowchart string.

    The output is a complete ``flowchart`` block that can be pasted
    inside a ` ```mermaid ` fence on GitHub / GitLab / MkDocs.

    Parameters
    ----------
    graph:
        The provenance DAG to render.
    title:
        Optional ``title`` placed in a Mermaid front-matter block.
    direction:
        Layout direction (``"LR"``, ``"TB"``, ``"RL"``, ``"BT"``).
    highlight:
        ``"violations"`` to mark nodes/edges on the path to any
        FORBID/REQUIRE_FAIL node with the ``fwForbidPath`` class and
        dim others with ``fwDimmed``. ``None`` (default) reproduces
        previous output byte-for-byte.
    """
    if direction not in ("LR", "TB", "RL", "BT"):
        raise ValueError(f"direction must be LR/TB/RL/BT, got {direction!r}")
    if highlight not in (None, "violations"):
        raise ValueError(
            f"highlight must be None or 'violations', got {highlight!r}"
        )

    hl_nodes: set[str] = set()
    hl_edges: set[tuple[str, str]] = set()
    if highlight == "violations":
        paths = compute_violation_paths(graph)
        hl_nodes = paths["nodes"]
        hl_edges = paths["edges"]
    highlight_active = highlight == "violations" and bool(hl_nodes)

    lines: list[str] = []
    if title:
        lines.append("---")
        lines.append(f"title: {title}")
        lines.append("---")
    lines.append(f"flowchart {direction}")

    # Nodes
    used_classes: dict[str, str] = {}
    for node in graph.nodes:
        nid = _mermaid_id(node.id)
        open_, close_ = _MERMAID_OPEN.get(node.kind, _MERMAID_OPEN_DEFAULT)
        text = _mermaid_text("<br/>".join(_node_label_lines(node)))
        lines.append(f'  {nid}{open_}"{text}"{close_}')
        if highlight_active:
            cls = "fwForbidPath" if node.id in hl_nodes else "fwDimmed"
        else:
            decision = (node.policy_decision or "").lower()
            cls = {
                "forbid": "fwForbid",
                "redact": "fwRedact",
                "allow": "fwAllow",
                "require_ok": "fwAllow",
                "require_fail": "fwForbid",
            }.get(decision, "fwDefault")
        used_classes[nid] = cls

    # Edges
    edge_styles: list[str] = []
    for i, edge in enumerate(graph.edges):
        src = _mermaid_id(edge.src)
        dst = _mermaid_id(edge.dst)
        label = _edge_label(edge)
        if label:
            lines.append(f'  {src} -- "{_mermaid_text(label)}" --> {dst}')
        else:
            lines.append(f'  {src} --> {dst}')
        if highlight_active:
            if (edge.src, edge.dst) in hl_edges:
                edge_styles.append(
                    f"  linkStyle {i} stroke:#7f1d1d,stroke-width:3px;"
                )
            else:
                edge_styles.append(
                    f"  linkStyle {i} stroke:#9ca3af,stroke-dasharray:4 2;"
                )

    # Class assignments + class definitions (deterministic order)
    if used_classes:
        by_cls: dict[str, list[str]] = {}
        for nid, cls in used_classes.items():
            by_cls.setdefault(cls, []).append(nid)
        for cls in sorted(by_cls):
            members = ",".join(by_cls[cls])
            lines.append(f"  class {members} {cls};")

    lines.extend(edge_styles)

    lines.append("  classDef fwForbid  fill:#f8b4b4,stroke:#7f1d1d,color:#1f2937;")
    lines.append("  classDef fwRedact  fill:#fde68a,stroke:#92400e,color:#1f2937;")
    lines.append("  classDef fwAllow   fill:#bbf7d0,stroke:#065f46,color:#1f2937;")
    lines.append("  classDef fwDefault fill:#e5e7eb,stroke:#374151,color:#1f2937;")
    if highlight == "violations":
        lines.append(
            "  classDef fwForbidPath fill:#fecaca,stroke:#7f1d1d,"
            "stroke-width:3px,color:#1f2937;"
        )
        lines.append(
            "  classDef fwDimmed     fill:#f3f4f6,stroke:#9ca3af,"
            "color:#6b7280,stroke-dasharray: 4 2;"
        )

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Cytoscape JSON
# ---------------------------------------------------------------------------


def to_cytoscape(graph: ProvenanceGraph) -> dict:
    """Return a Cytoscape.js-compatible elements dict.

    Shape::

        {
          "elements": {"nodes": [...], "edges": [...]},
          "meta": {"run_id", "node_count", "edge_count", "decisions"},
        }

    Nodes are sorted by id; edges are emitted in ``graph.edges`` order
    with synthetic ids ``e0``, ``e1``, … so the output is fully
    deterministic and JSON-serialisable.
    """
    nodes: list[dict] = []
    decisions: dict[str, int] = {}
    for n in sorted(graph.nodes, key=lambda x: x.id):
        if n.policy_decision:
            decisions[n.policy_decision] = decisions.get(n.policy_decision, 0) + 1
        br = n.byte_range
        nodes.append({"data": {
            "id": n.id,
            "label": n.name,
            "kind": n.kind,
            "decision": n.policy_decision,
            "labels_in": sorted(l.name for l in n.labels_in),
            "labels_out": sorted(l.name for l in n.labels_out),
            "markers_in": list(n.markers_in),
            "markers_out": list(n.markers_out),
            "byte_lo": br[0] if br else None,
            "byte_hi": br[1] if br else None,
        }})
    edges: list[dict] = []
    for i, e in enumerate(graph.edges):
        edges.append({"data": {
            "id": f"e{i}",
            "source": e.src,
            "target": e.dst,
            "labels": sorted(l.name for l in e.labels),
            "channel": e.channel,
        }})
    return {
        "elements": {"nodes": nodes, "edges": edges},
        "meta": {
            "run_id": graph.run_id,
            "node_count": len(graph.nodes),
            "edge_count": len(graph.edges),
            "decisions": decisions,
        },
    }


# ---------------------------------------------------------------------------
# Self-contained HTML report
# ---------------------------------------------------------------------------


def to_html(
    graph: ProvenanceGraph,
    *,
    title: str | None = None,
    embed: str = "mermaid",
) -> str:
    """Render a self-contained HTML page rendering the provenance DAG.

    The page embeds either the Mermaid flowchart (default) or a
    Cytoscape.js scene. External JS is loaded from a CDN; node and
    decision summary tables are inlined.

    Parameters
    ----------
    graph:
        The provenance DAG to render.
    title:
        Optional ``<title>`` and ``<h1>`` text. Defaults to
        ``"flowwarden run <run_id>"``.
    embed:
        ``"mermaid"`` or ``"cytoscape"``.
    """
    if embed not in ("mermaid", "cytoscape"):
        raise ValueError(f"embed must be 'mermaid' or 'cytoscape', got {embed!r}")
    safe_title = _html.escape(title or f"flowwarden run {graph.run_id or '?'}")

    rows: list[str] = []
    decision_counts: dict[str, int] = {}
    for n in graph.nodes:
        if n.policy_decision:
            decision_counts[n.policy_decision] = (
                decision_counts.get(n.policy_decision, 0) + 1
            )
        rows.append(
            "<tr>"
            f"<td>{_html.escape(n.id)}</td>"
            f"<td>{_html.escape(n.kind)}</td>"
            f"<td>{_html.escape(n.name)}</td>"
            f"<td>{_html.escape(n.policy_decision or '')}</td>"
            f"<td>{_html.escape(','.join(sorted(l.name for l in n.labels_out)))}</td>"
            "</tr>"
        )
    decision_rows = "".join(
        f"<tr><td>{_html.escape(k)}</td><td>{v}</td></tr>"
        for k, v in sorted(decision_counts.items())
    )

    if embed == "mermaid":
        body = (
            f'<div class="mermaid">\n{to_mermaid(graph)}</div>\n'
            '<script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>\n'
            "<script>mermaid.initialize({startOnLoad:true,securityLevel:'strict'});</script>\n"
        )
    else:
        payload = _html.escape(_json.dumps(to_cytoscape(graph), sort_keys=True))
        body = (
            f'<script type="application/json" id="fw-graph">{payload}</script>\n'
            '<div id="fw-cy" style="height:600px;border:1px solid #e5e7eb;"></div>\n'
            '<script src="https://cdn.jsdelivr.net/npm/cytoscape@3/dist/cytoscape.min.js"></script>\n'
            '<script>(function(){var d=JSON.parse(document.getElementById("fw-graph").textContent);'
            'cytoscape({container:document.getElementById("fw-cy"),elements:d.elements});})();</script>\n'
        )

    return (
        "<!doctype html>\n"
        f'<html lang="en"><head><meta charset="utf-8"><title>{safe_title}</title>\n'
        "<style>body{font-family:Helvetica,Arial,sans-serif;margin:1.5em;}"
        "table{border-collapse:collapse;margin:1em 0;}"
        "th,td{border:1px solid #d1d5db;padding:.3em .6em;font-size:13px;}"
        "th{background:#f3f4f6;text-align:left;}"
        "</style></head><body>\n"
        f"<h1>{safe_title}</h1>\n"
        f"{body}"
        "<h2>Nodes</h2>\n<table id=\"fw-nodes\">"
        "<thead><tr><th>id</th><th>kind</th><th>name</th><th>decision</th><th>labels_out</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>\n"
        "<h2>Decisions</h2>\n<table id=\"fw-decisions\">"
        "<thead><tr><th>decision</th><th>count</th></tr></thead>"
        f"<tbody>{decision_rows}</tbody></table>\n"
        "</body></html>\n"
    )


__all__ = [
    "to_dot",
    "to_mermaid",
    "to_cytoscape",
    "to_html",
    "compute_violation_paths",
    "slice_graph",
]
