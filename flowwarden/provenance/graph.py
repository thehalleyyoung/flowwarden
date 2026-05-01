"""Per-run provenance DAG."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable

from ..labels import Label, LabelSet


@dataclass
class ProvenanceNode:
    id: str
    kind: str  # "tool_call" | "llm_call" | "input" | "sink"
    name: str
    labels_in: LabelSet = field(default_factory=LabelSet)
    labels_out: LabelSet = field(default_factory=LabelSet)
    markers_in: list[str] = field(default_factory=list)
    markers_out: list[str] = field(default_factory=list)
    byte_range: tuple[int, int] | None = None
    policy_decision: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "name": self.name,
            "labels_in": sorted(l.name for l in self.labels_in),
            "labels_out": sorted(l.name for l in self.labels_out),
            "markers_in": list(self.markers_in),
            "markers_out": list(self.markers_out),
            "byte_range": list(self.byte_range) if self.byte_range else None,
            "policy_decision": self.policy_decision,
            "metadata": self.metadata,
        }


@dataclass
class ProvenanceEdge:
    src: str
    dst: str
    labels: LabelSet = field(default_factory=LabelSet)
    channel: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "from": self.src,
            "to": self.dst,
            "labels": sorted(l.name for l in self.labels),
            "channel": self.channel,
        }


@dataclass
class ProvenanceGraph:
    run_id: str
    nodes: list[ProvenanceNode] = field(default_factory=list)
    edges: list[ProvenanceEdge] = field(default_factory=list)
    label_inheritance: list[dict[str, Any]] = field(default_factory=list)

    def add_node(self, node: ProvenanceNode) -> ProvenanceNode:
        if any(n.id == node.id for n in self.nodes):
            raise ValueError(f"duplicate node id {node.id!r}")
        self.nodes.append(node)
        return node

    def add_edge(self, edge: ProvenanceEdge) -> ProvenanceEdge:
        self.edges.append(edge)
        return edge

    def node(self, node_id: str) -> ProvenanceNode | None:
        for n in self.nodes:
            if n.id == node_id:
                return n
        return None

    def predecessors(self, node_id: str) -> list[ProvenanceNode]:
        return [self.node(e.src) for e in self.edges if e.dst == node_id and self.node(e.src) is not None]  # type: ignore[misc]

    def coverage(self) -> float:
        """Fraction of declared output bytes covered by ≥1 label."""
        total = 0
        covered = 0
        for entry in self.label_inheritance:
            lo, hi = entry["output_bytes"]
            span = max(0, hi - lo)
            total += span
            if entry["labels"]:
                covered += span
        return (covered / total) if total else 1.0

    def to_json(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "nodes": [n.to_json() for n in self.nodes],
            "edges": [e.to_json() for e in self.edges],
            "label_inheritance": self.label_inheritance,
        }

    def hash(self) -> str:
        body = json.dumps(self.to_json(), sort_keys=True).encode("utf-8")
        return "sha256:" + hashlib.sha256(body).hexdigest()

    def explain(self, node_id: str, indent: str = "") -> str:
        """ASCII tree of the provenance subgraph leading to ``node_id``."""
        node = self.node(node_id)
        if node is None:
            return f"{indent}<unknown node {node_id}>"
        lines = [f"{indent}{node.kind} {node.id} {node.name}"]
        if node.labels_out:
            lines.append(f"{indent}  └─ labels_out: [{', '.join(sorted(l.name for l in node.labels_out))}]")
        if node.policy_decision:
            lines.append(f"{indent}  └─ decision: {node.policy_decision}")
        for pred in self.predecessors(node_id):
            lines.append(self.explain(pred.id, indent + "    "))
        return "\n".join(lines)
