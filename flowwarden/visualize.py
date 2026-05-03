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

from typing import Iterable

from .provenance.graph import ProvenanceGraph, ProvenanceNode, ProvenanceEdge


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
    """
    if rankdir not in ("LR", "TB", "RL", "BT"):
        raise ValueError(f"rankdir must be LR/TB/RL/BT, got {rankdir!r}")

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
        lines.append(
            f'  "{_dot_escape(node.id)}" '
            f'[shape={shape}, style="filled,rounded", fillcolor="{fill}", '
            f'label="{label}"];'
        )

    for edge in graph.edges:
        label = _edge_label(edge)
        attrs = ""
        if label:
            attrs = f' [label="{_dot_escape(label)}"]'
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
    """
    if direction not in ("LR", "TB", "RL", "BT"):
        raise ValueError(f"direction must be LR/TB/RL/BT, got {direction!r}")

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
    for edge in graph.edges:
        src = _mermaid_id(edge.src)
        dst = _mermaid_id(edge.dst)
        label = _edge_label(edge)
        if label:
            lines.append(f'  {src} -- "{_mermaid_text(label)}" --> {dst}')
        else:
            lines.append(f'  {src} --> {dst}')

    # Class assignments + class definitions (deterministic order)
    if used_classes:
        # group nodes by class for compact `class N1,N2 cls` lines
        by_cls: dict[str, list[str]] = {}
        for nid, cls in used_classes.items():
            by_cls.setdefault(cls, []).append(nid)
        for cls in sorted(by_cls):
            members = ",".join(by_cls[cls])
            lines.append(f"  class {members} {cls};")

    lines.append("  classDef fwForbid  fill:#f8b4b4,stroke:#7f1d1d,color:#1f2937;")
    lines.append("  classDef fwRedact  fill:#fde68a,stroke:#92400e,color:#1f2937;")
    lines.append("  classDef fwAllow   fill:#bbf7d0,stroke:#065f46,color:#1f2937;")
    lines.append("  classDef fwDefault fill:#e5e7eb,stroke:#374151,color:#1f2937;")

    return "\n".join(lines) + "\n"


__all__ = ["to_dot", "to_mermaid"]
