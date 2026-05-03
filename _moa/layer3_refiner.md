# Layer 3 refiner — final, implementation-ready spec

## Cited inputs
- **Backbone**: `_moa/layer2_refiner.md` — adopt its full plan
  verbatim: pure helpers (`compute_violation_paths`, `slice_graph`),
  in-place `highlight=` kwarg on `to_dot`/`to_mermaid`, two new
  exporters (`to_cytoscape`, `to_html`), CLI extensions
  (`--format cytoscape|html`, `--highlight`, `--focus`, `--hops`).
- **From `_moa/layer1_proposer1.md`**: take its precise highlight
  rendering details (penwidth=2.5, dashed dimming, classDefs
  `fwForbidPath` / `fwDimmed`).
- **From `_moa/layer1_proposer2.md`**: take its frozen Cytoscape
  shape and the HTML-with-CDN-Mermaid embed pattern, but tighten:
  default `embed="mermaid"`, escape via `html.escape`, no template
  engine, and pin Mermaid to `mermaid@10`.
- **From `_moa/layer1_proposer3.md`**: take only `slice_graph`
  (skipping clustering to preserve byte-pinned tests, as Layer 2
  argued).

This layer adds ~30% depth on top of Layer 2 by nailing every
ambiguity that would block implementation: edge ID format,
deterministic ordering, exact attribute strings, escape rules, CLI
help text, and the precise wording of every new test assertion so a
TDD pass can be written without further design.

## Final concrete spec

### File 1: `flowwarden/visualize.py` (extend, do not rewrite)

Add at top:

```python
import html as _html
import json as _json
from collections import deque
```

Add public helpers above `to_dot`:

```python
_VIOLATION_DECISIONS = {"FORBID", "forbid", "REQUIRE_FAIL", "require_fail"}


def _build_adjacency(graph: ProvenanceGraph) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Return (out_adj, in_adj). Pure, deterministic."""
    out_adj: dict[str, list[str]] = {n.id: [] for n in graph.nodes}
    in_adj: dict[str, list[str]] = {n.id: [] for n in graph.nodes}
    for e in graph.edges:
        out_adj.setdefault(e.src, []).append(e.dst)
        in_adj.setdefault(e.dst, []).append(e.src)
        # ensure both endpoints are tracked even if not in graph.nodes
        out_adj.setdefault(e.dst, [])
        in_adj.setdefault(e.src, [])
    return out_adj, in_adj


def compute_violation_paths(graph: ProvenanceGraph) -> dict[str, set]:
    """Reverse-BFS from every node whose policy_decision is in
    {FORBID, REQUIRE_FAIL} (case-insensitive). Returns
    {"nodes": set[str], "edges": set[tuple[str,str]]}.
    """
    _, in_adj = _build_adjacency(graph)
    seeds = [n.id for n in graph.nodes if (n.policy_decision or "") in _VIOLATION_DECISIONS]
    nodes: set[str] = set()
    edges: set[tuple[str, str]] = set()
    q = deque(seeds)
    nodes.update(seeds)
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
    """BFS-expand `node_ids` by `hops` rounds in both directions and
    return the induced subgraph (run_id preserved)."""
    out_adj, in_adj = _build_adjacency(graph)
    keep: set[str] = set(node_ids)
    frontier = set(keep)
    for _ in range(max(0, hops)):
        nxt: set[str] = set()
        for nid in frontier:
            nxt.update(out_adj.get(nid, ()))
            nxt.update(in_adj.get(nid, ()))
        nxt -= keep
        keep |= nxt
        frontier = nxt
        if not frontier:
            break
    sub_nodes = [n for n in graph.nodes if n.id in keep]
    sub_edges = [e for e in graph.edges if e.src in keep and e.dst in keep]
    return ProvenanceGraph(run_id=graph.run_id, nodes=sub_nodes, edges=sub_edges)
```

Modify `to_dot` signature to add `highlight: str | None = None`. When
`highlight is None`, body is byte-identical to today. When
`highlight == "violations"`:
* compute paths once;
* if no violation nodes, render as if `highlight is None`;
* in the per-node loop, append `, penwidth=2.5, color="#7f1d1d"` to
  highlighted nodes' attribute string and switch dimmed nodes to
  `style="filled,rounded,dashed", color="#9ca3af",
  fontcolor="#6b7280", fillcolor="#f3f4f6"` (overriding the decision
  fill);
* in the per-edge loop, when an edge is highlighted, set its attrs
  to merge a `penwidth=2.5,color="#7f1d1d"` pair into the existing
  `[label=...]` block (or as the only attrs if no label). Dimmed
  edges get `color="#9ca3af",style=dashed`.
* Validate `highlight` is one of `{None, "violations"}` else `ValueError`.

Modify `to_mermaid` analogously, with new classDefs:
```
classDef fwForbidPath fill:#fecaca,stroke:#7f1d1d,stroke-width:3px,color:#1f2937;
classDef fwDimmed     fill:#f3f4f6,stroke:#9ca3af,color:#6b7280,stroke-dasharray: 4 2;
```
Always emit them when `highlight=="violations"` (even if no nodes
take them, so the test grep is unconditional once flag is on).
For each highlighted edge index `i`, append a line
`linkStyle i stroke:#7f1d1d,stroke-width:3px;`. For each dimmed edge
index `j`, append `linkStyle j stroke:#9ca3af,stroke-dasharray:4 2;`.
Edge indices must match `graph.edges` enumeration order, which is the
exact order edges are emitted by the existing edge loop — keep that
loop the single source of truth.

Add new exporter:

```python
def to_cytoscape(graph: ProvenanceGraph) -> dict:
    nodes = []
    decisions: dict[str, int] = {}
    for n in sorted(graph.nodes, key=lambda x: x.id):
        decisions[n.policy_decision] = decisions.get(n.policy_decision, 0) + 1 if n.policy_decision else decisions.get(n.policy_decision, 0)
        if n.policy_decision is None:
            decisions.pop(None, None)
        br = n.byte_range
        nodes.append({"data": {
            "id": n.id, "label": n.name, "kind": n.kind,
            "decision": n.policy_decision,
            "labels_in": sorted(l.name for l in n.labels_in),
            "labels_out": sorted(l.name for l in n.labels_out),
            "markers_out": list(n.markers_out),
            "byte_lo": br[0] if br else None,
            "byte_hi": br[1] if br else None,
        }})
    edges = []
    for i, e in enumerate(graph.edges):
        edges.append({"data": {
            "id": f"e{i}", "source": e.src, "target": e.dst,
            "labels": sorted(l.name for l in e.labels),
            "channel": e.channel,
        }})
    decisions_clean = {k: v for k, v in decisions.items() if k is not None}
    return {
        "elements": {"nodes": nodes, "edges": edges},
        "meta": {
            "run_id": graph.run_id,
            "node_count": len(graph.nodes),
            "edge_count": len(graph.edges),
            "decisions": decisions_clean,
        },
    }
```

(Cleaner: build `decisions` with a single conditional pass — the
implementation should just do `if n.policy_decision: decisions[n.policy_decision] = decisions.get(n.policy_decision,0)+1`.
The above is sketch; final code uses the simple form.)

Add HTML exporter:

```python
def to_html(graph: ProvenanceGraph, *, title: str | None = None,
            embed: str = "mermaid") -> str:
    if embed not in ("mermaid", "cytoscape"):
        raise ValueError(f"embed must be 'mermaid' or 'cytoscape', got {embed!r}")
    safe_title = _html.escape(title or f"flowwarden run {graph.run_id or '?'}")
    rows = []
    decision_counts: dict[str, int] = {}
    for n in graph.nodes:
        if n.policy_decision:
            decision_counts[n.policy_decision] = decision_counts.get(n.policy_decision, 0) + 1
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
        payload = _html.escape(_json.dumps(to_cytoscape(graph)))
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
```

Update `__all__`:
```python
__all__ = ["to_dot", "to_mermaid", "to_cytoscape", "to_html",
           "compute_violation_paths", "slice_graph"]
```

### File 2: `flowwarden/__init__.py`
Re-export the four new symbols, append to `__all__`.

### File 3: `flowwarden/cli.py::cmd_graph`

Update `--format` choices to `["dot", "mermaid", "cytoscape", "html"]`.
Add:
```
gr.add_argument("--highlight", choices=["violations"], default=None)
gr.add_argument("--focus", default=None,
                help="comma-separated node ids; restrict graph to their neighbourhood")
gr.add_argument("--hops", type=int, default=1)
```
In `cmd_graph`:
* If `args.focus`, parse comma-separated ids and call
  `slice_graph(graph, node_ids=ids, hops=args.hops)`.
* Dispatch on `fmt`:
  * `dot` / `mermaid` → pass `highlight=args.highlight`.
  * `cytoscape` → `json.dumps(to_cytoscape(graph), indent=2,
    sort_keys=True)`.
  * `html` → `to_html(graph, title=title, embed="mermaid")`.

### File 4: `tests/test_visualize.py` — append, do not edit existing

Add (full assertion text given so impl is unambiguous):

```python
def test_compute_violation_paths_reverse_reachability():
    g = ProvenanceGraph(run_id="r")
    for nid, dec in [("a", None), ("b", None), ("c", "FORBID"), ("d", None)]:
        g.nodes.append(ProvenanceNode(id=nid, kind="tool_call", name=nid, policy_decision=dec))
    g.edges += [
        ProvenanceEdge(src="a", dst="b"),
        ProvenanceEdge(src="b", dst="c"),
        ProvenanceEdge(src="d", dst="d"),  # self-loop, unrelated
    ]
    paths = compute_violation_paths(g)
    assert paths["nodes"] == {"a", "b", "c"}
    assert ("a", "b") in paths["edges"] and ("b", "c") in paths["edges"]
    assert "d" not in paths["nodes"]


def test_slice_graph_neighbourhood():
    g = ProvenanceGraph(run_id="r")
    for nid in "abcde":
        g.nodes.append(ProvenanceNode(id=nid, kind="tool_call", name=nid))
    for s, t in [("a","b"),("b","c"),("c","d"),("d","e")]:
        g.edges.append(ProvenanceEdge(src=s, dst=t))
    s1 = slice_graph(g, node_ids=["c"], hops=1)
    assert {n.id for n in s1.nodes} == {"b", "c", "d"}
    s2 = slice_graph(g, node_ids=["c"], hops=2)
    assert {n.id for n in s2.nodes} == {"a", "b", "c", "d", "e"}
```

`test_violation_path_highlighting_in_dot` and
`test_violation_path_highlighting_in_mermaid` use the existing
`_run_with_violation()` helper (or build one inline, see helpers in
`tests/test_visualize.py`). Assertions:
* DOT contains `penwidth=2.5` AND a `dashed` token (proof of dim).
* Mermaid contains `classDef fwForbidPath`, the FORBID node id is
  assigned to that class, and contains `class ` ... ` fwDimmed;`.

`test_to_cytoscape_round_trip` builds a real run, asserts
`json.loads(json.dumps(to_cytoscape(g)))` equals the original,
`meta.node_count == len(g.nodes)`, `meta.edge_count == len(g.edges)`,
and edge IDs are `e0`, `e1`, ...

`test_to_html_self_contained` asserts:
* starts with `<!doctype html>`;
* contains `<title>` containing the run id (escaped);
* contains `mermaid.initialize`;
* contains every node id from the graph at least once;
* contains the `<table id="fw-nodes">` and `<table id="fw-decisions">`
  markers.

`test_cli_graph_html_format` calls `main(["graph", str(runlog),
"--format", "html", "--output", str(out)])`, asserts return code 0
and `out.read_text().startswith("<!doctype html>")`.

`test_cli_graph_highlight_flag` calls `main([..., "--format", "dot",
"--highlight", "violations", "--output", str(out)])` on a runlog that
contains a violation; asserts `penwidth=2.5` in the output.

### Determinism guarantees (must hold)
* `to_cytoscape`: nodes sorted by id, edges in `graph.edges` order.
* `to_html`: deterministic given a deterministic `to_mermaid`.
* All new outputs end with `\n`.

## Out of scope (explicit)
* Clustering / subgraphs (Proposer 3) — defer.
* SVG renderer.
* No new pip deps. Pure stdlib.

## Definition of done
* `pytest -x -q` is green (the previous 249 plus 7 new tests).
* `flowwarden/visualize.py` line count grows but no public function
  signature is broken.
* `flowwarden graph --format html` produces a self-contained HTML
  page that opens in a browser and renders the DAG via Mermaid CDN.
