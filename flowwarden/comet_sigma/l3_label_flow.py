"""L3 label-flow emitter for ``flowwarden.comet_sigma``.

Implements step #180 of ``100_STEPS.md``:

    Add Comet-Σ L3 label-flow emitter (``flowwarden/comet_sigma/l3_label_flow.py``)
    extracting label-source-to-sink paths from the provenance graph; pin with
    unit tests and a ``flowwarden comet-sigma l3 flows`` subcommand.

The emitter walks a :class:`flowwarden.provenance.graph.ProvenanceGraph` and
extracts every label-annotated path from source nodes (``kind="input"``) to
sink nodes (``kind="sink"``), computing:

* A **LabelFlowPath** record for each unique (source_id, sink_id, label_name)
  triple, including the list of intermediate node ids and edge labels.
* Per-label aggregate counts (source→sink pairs, total paths, unique labels).
* Feature scalars mirroring the L1/L2 naming convention:
  ``feat_l3_<label_slug>_path_count``
  ``feat_l3_<label_slug>_unique_sinks``
  ``feat_l3_<label_slug>_unique_sources``
  ``feat_l3_total_paths``
  ``feat_l3_unique_labels``

Activation is gated by the ``COMET_SIGMA_L3_FLOWS`` env flag (default OFF).

Feature naming convention::

    feat_l3_<label_slug>_path_count    — number of source→sink paths carrying label
    feat_l3_<label_slug>_unique_sinks  — distinct sink nodes for the label
    feat_l3_<label_slug>_unique_sources — distinct source nodes for the label
    feat_l3_total_paths                — total number of all label-annotated paths
    feat_l3_unique_labels              — number of distinct label names observed
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterator

from . import ensure_comet_sigma  # noqa: F401 — side-effect: extends sys.path


# ---------------------------------------------------------------------------
# Flag helper
# ---------------------------------------------------------------------------

def is_l3_flows_enabled() -> bool:
    """Whether the L3 label-flow emitter should be active."""
    try:
        ensure_comet_sigma()
        from comet_sigma import flags  # type: ignore
        return bool(flags.is_enabled("COMET_SIGMA_L3_FLOWS"))
    except Exception:
        pass
    raw = (__import__("os").environ.get("COMET_SIGMA_L3_FLOWS") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LabelFlowPath:
    """A single label-annotated path from a source node to a sink node.

    Parameters
    ----------
    source_id:
        Id of the originating node (kind="input" or any upstream node).
    sink_id:
        Id of the terminal node (kind="sink" or any downstream node).
    label_name:
        The label name that flows along this path.
    path:
        Ordered list of node ids from source to sink (inclusive).
    edge_channels:
        Ordered list of edge channel names along the path (len == len(path)-1).
    """

    source_id: str
    sink_id: str
    label_name: str
    path: tuple[str, ...]
    edge_channels: tuple[str, ...]

    @property
    def hop_count(self) -> int:
        """Number of edges in this path."""
        return max(0, len(self.path) - 1)


# ---------------------------------------------------------------------------
# Slug helper (mirrors L2 convention)
# ---------------------------------------------------------------------------

def _slugify(name: str, max_len: int = 48) -> str:
    """Convert a label name to a safe feature-name slug."""
    slug = "".join(c if c.isalnum() else "_" for c in name)
    return slug[:max_len]


# ---------------------------------------------------------------------------
# Graph traversal
# ---------------------------------------------------------------------------

def _adjacency(graph: Any) -> dict[str, list[Any]]:
    """Build a forward adjacency map {node_id: [ProvenanceEdge, ...]}."""
    adj: dict[str, list[Any]] = defaultdict(list)
    for edge in graph.edges:
        adj[edge.src].append(edge)
    return adj


def _iter_paths_bfs(
    graph: Any,
    source_id: str,
    adj: dict[str, list[Any]],
    *,
    max_depth: int = 32,
) -> Iterator[tuple[list[str], list[str]]]:
    """Yield (node_id_path, channel_path) from source_id to every reachable sink.

    Uses BFS capped at *max_depth* hops to avoid infinite loops on cycles
    (provenance graphs are DAGs by construction but we stay defensive).
    """
    # State: (node_id, node_path, channel_path, visited_set)
    queue: deque[tuple[str, list[str], list[str], frozenset[str]]] = deque()
    queue.append((source_id, [source_id], [], frozenset({source_id})))

    while queue:
        node_id, node_path, chan_path, visited = queue.popleft()
        node = graph.node(node_id)

        # Yield if this is a sink (and not the source itself).
        if node is not None and node.kind == "sink" and node_id != source_id:
            yield list(node_path), list(chan_path)

        if len(node_path) >= max_depth + 1:
            continue

        for edge in adj.get(node_id, []):
            dst = edge.dst
            if dst in visited:
                continue
            queue.append((
                dst,
                node_path + [dst],
                chan_path + [edge.channel],
                visited | {dst},
            ))


# ---------------------------------------------------------------------------
# Main emitter
# ---------------------------------------------------------------------------

@dataclass
class LabelFlowEmitter:
    """Comet-Σ L3 label-flow emitter.

    Walks a :class:`~flowwarden.provenance.graph.ProvenanceGraph` and
    extracts label-annotated source-to-sink paths, exposing both raw
    :class:`LabelFlowPath` records and a flat feature-vector dict.

    Typical usage::

        emitter = LabelFlowEmitter()
        emitter.observe_graph(agent_run.provenance_graph)
        paths = emitter.paths()
        vec   = emitter.feature_vector()
    """

    max_depth: int = 32
    _paths: list[LabelFlowPath] = field(default_factory=list, repr=False)

    # ------------------------------------------------------------------
    # Core API
    # ------------------------------------------------------------------

    def observe_graph(self, graph: Any) -> None:
        """Extract all label-flow paths from *graph* and accumulate them.

        *graph* must be a :class:`~flowwarden.provenance.graph.ProvenanceGraph`
        (or any duck-typed equivalent with ``.nodes``, ``.edges``, and
        ``.node(id)`` method).
        """
        adj = _adjacency(graph)
        new_paths: list[LabelFlowPath] = []

        for node in graph.nodes:
            # Walk from every source-like node.
            if node.kind not in ("input", "tool_call", "llm_call"):
                continue
            for node_path, chan_path in _iter_paths_bfs(
                graph, node.id, adj, max_depth=self.max_depth
            ):
                # Collect labels that travel this path: union of labels_out
                # on the source node and labels on all intermediate edges.
                path_labels: set[str] = set()
                src_node = graph.node(node_path[0])
                if src_node is not None:
                    for lbl in src_node.labels_out:
                        path_labels.add(lbl.name)
                for i, edge_src in enumerate(node_path[:-1]):
                    for edge in adj.get(edge_src, []):
                        if edge.dst == node_path[i + 1]:
                            for lbl in edge.labels:
                                path_labels.add(lbl.name)
                            break

                for label_name in path_labels:
                    new_paths.append(
                        LabelFlowPath(
                            source_id=node_path[0],
                            sink_id=node_path[-1],
                            label_name=label_name,
                            path=tuple(node_path),
                            edge_channels=tuple(chan_path),
                        )
                    )

        self._paths.extend(new_paths)

    def reset(self) -> None:
        """Clear all accumulated paths."""
        self._paths.clear()

    # ------------------------------------------------------------------
    # Path access
    # ------------------------------------------------------------------

    def paths(self) -> list[LabelFlowPath]:
        """Return a snapshot of all accumulated :class:`LabelFlowPath` records."""
        return list(self._paths)

    def paths_for_label(self, label_name: str) -> list[LabelFlowPath]:
        """Return paths that carry the given label."""
        return [p for p in self._paths if p.label_name == label_name]

    def unique_labels(self) -> list[str]:
        """Sorted list of all distinct label names observed."""
        return sorted({p.label_name for p in self._paths})

    def summary(self) -> list[dict[str, Any]]:
        """Return a per-label summary list for CLI or JSON output."""
        by_label: dict[str, list[LabelFlowPath]] = defaultdict(list)
        for p in self._paths:
            by_label[p.label_name].append(p)

        rows: list[dict[str, Any]] = []
        for label_name in sorted(by_label):
            lp = by_label[label_name]
            sources = {p.source_id for p in lp}
            sinks = {p.sink_id for p in lp}
            rows.append({
                "label": label_name,
                "path_count": len(lp),
                "unique_sources": len(sources),
                "unique_sinks": len(sinks),
                "avg_hops": sum(p.hop_count for p in lp) / len(lp) if lp else 0.0,
            })
        return rows

    # ------------------------------------------------------------------
    # Feature vector
    # ------------------------------------------------------------------

    def feature_vector(self) -> dict[str, float]:
        """Return a flat dict of all L3 label-flow features."""
        by_label: dict[str, list[LabelFlowPath]] = defaultdict(list)
        for p in self._paths:
            by_label[p.label_name].append(p)

        out: dict[str, float] = {
            "feat_l3_total_paths": float(len(self._paths)),
            "feat_l3_unique_labels": float(len(by_label)),
        }
        for label_name, lp in by_label.items():
            slug = _slugify(label_name)
            sources = {p.source_id for p in lp}
            sinks = {p.sink_id for p in lp}
            out[f"feat_l3_{slug}_path_count"] = float(len(lp))
            out[f"feat_l3_{slug}_unique_sources"] = float(len(sources))
            out[f"feat_l3_{slug}_unique_sinks"] = float(len(sinks))
        return out

    # ------------------------------------------------------------------
    # AuditableArtifact integration (best-effort)
    # ------------------------------------------------------------------

    def to_auditable_artifact(self) -> Any:
        """Wrap the feature vector in a Comet-Σ AuditableArtifact if available."""
        try:
            from comet_sigma import audit  # type: ignore
            return audit.AuditableArtifact(
                source="flowwarden.comet_sigma.l3_label_flow",
                payload=self.feature_vector(),
            )
        except Exception:
            return None


__all__ = [
    "LabelFlowEmitter",
    "LabelFlowPath",
    "is_l3_flows_enabled",
]
