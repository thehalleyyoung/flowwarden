# Layer 2 refiner

## Cited inputs
- **Backbone (chosen structure)**: `_moa/layer1_proposer1.md` — its
  pure helper (`compute_violation_paths`) plus `highlight=` parameter
  is the cleanest extension to the existing `to_dot`/`to_mermaid`
  signatures.
- **From `_moa/layer1_proposer2.md`**: take §`to_cytoscape` and
  §`to_html`. These are *additive* (new public functions, new CLI
  `--format` choices) and don't touch the existing DOT/Mermaid byte
  output, so they preserve all 249 existing tests.
- **From `_moa/layer1_proposer3.md`**: take only `slice_graph` (the
  pure helper). Defer `cluster=True` because changing the default DOT
  output breaks `tests/test_visualize.py` byte-pinned assertions.
  Slicing composes cleanly with highlighting — `slice_graph(g,
  node_ids=violation_path)` gives the auditor exactly the
  neighbourhood worth showing.

## Composition strategy
We pick Proposer 1's structure (extend the two existing renderers in
place via a `highlight=` kwarg) and integrate Proposer 2's two new
formats and Proposer 3's `slice_graph` helper. We do NOT take
Proposer 3's clustering this round — it changes existing output.

## Backward compatibility constraints
1. `to_dot(graph)` and `to_mermaid(graph)` with no new kwargs MUST
   produce byte-identical output to today.
2. Public `__all__` may grow but existing names stay.
3. CLI `flowwarden graph` with no new flags must behave as before.

## Spec for layer 3 (final)

### `flowwarden/visualize.py`

```python
def compute_violation_paths(
    graph: ProvenanceGraph,
) -> dict[str, set]:
    """Reverse-BFS from every FORBID/REQUIRE_FAIL node; return
    {"nodes": set[str], "edges": set[tuple[str, str]]}.

    A node N is on a violation path iff there exists a directed path
    N -> ... -> V where V.policy_decision in
    {"FORBID", "forbid", "REQUIRE_FAIL", "require_fail"}.
    Empty result when no violation nodes exist.
    """

def slice_graph(
    graph: ProvenanceGraph,
    *,
    node_ids: Iterable[str],
    hops: int = 1,
) -> ProvenanceGraph:
    """Return the induced subgraph around `node_ids` expanded by
    `hops` rounds of BFS in both directions. Preserves run_id;
    nodes/edges are *references* into the original graph (we don't
    copy, since ProvenanceNode / ProvenanceEdge are dataclasses
    treated as values by every consumer).
    """

def to_dot(
    graph,
    *,
    title=None,
    rankdir="LR",
    highlight: str | None = None,   # NEW: "violations" | None
) -> str: ...

def to_mermaid(
    graph,
    *,
    title=None,
    direction="LR",
    highlight: str | None = None,   # NEW
) -> str: ...

def to_cytoscape(graph) -> dict: ...

def to_html(
    graph,
    *,
    title: str | None = None,
    embed: str = "mermaid",         # "mermaid" | "cytoscape"
) -> str: ...
```

### CLI extensions in `flowwarden/cli.py::cmd_graph`

Add to `--format` choices: `cytoscape`, `html`. Add new flags:
* `--highlight {violations}` — passed through to dot/mermaid renderers.
* `--focus NODE_ID` and `--hops N` — when given, the graph is
  pre-passed through `slice_graph` before rendering.

### Highlight rendering rules

DOT (when `highlight="violations"`):
* Highlighted node: keep existing fill, add `penwidth=2.5,
  color="#7f1d1d"`.
* Dimmed node: `fillcolor="#f3f4f6"`, add `style="filled,rounded,dashed"`,
  `fontcolor="#6b7280"`.
* Highlighted edge: append `[penwidth=2.5,color="#7f1d1d"]`
  (replacing or merging with any label attrs).
* Dimmed edge: `[color="#9ca3af",style=dashed]` (merged with label).
* If `highlight is not None` but no violations exist, render
  identically to `highlight=None` (graceful degrade).

Mermaid (when `highlight="violations"`):
* Add classDefs `fwForbidPath` (red border 3px), `fwDimmed` (grey,
  stroke-dasharray 4 2). Reassign each node's class to `fwForbidPath`
  if highlighted, `fwDimmed` if explicitly not, else its existing
  decision class.
* Per-edge highlighting via `linkStyle <i> stroke:#7f1d1d,stroke-width:3px;`
  for highlighted edges and `stroke:#9ca3af,stroke-dasharray:4 2;`
  for dimmed ones, indexed by emit order.

### `to_cytoscape` JSON shape (frozen)

```
{
  "elements": {"nodes": [...], "edges": [...]},
  "meta": {
      "run_id": str,
      "node_count": int, "edge_count": int,
      "decisions": {decision_str: count},
  }
}
```
Each node `data` has: `id, label, kind, decision, labels_in,
labels_out, markers_out, byte_lo, byte_hi`.
Each edge `data` has: `id (e0..eN), source, target, labels, channel`.
Sorted by node id, edges in graph order.

### `to_html` shape (frozen)

* `<!doctype html>` + `<html lang="en">` + `<meta charset="utf-8">`.
* `<title>` from `title or "flowwarden run {run_id}"`.
* `<style>` block with table styling.
* Embedded Mermaid (when `embed="mermaid"`) via `<div class="mermaid">
  {to_mermaid(graph)}</div>` and a `<script>` tag pulling
  `https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js` and
  `mermaid.initialize({startOnLoad:true,securityLevel:'strict'});`.
* Embedded Cytoscape (when `embed="cytoscape"`) via inline JSON
  `<script type="application/json" id="fw-graph">…</script>` and a
  small inline JS that constructs `cytoscape({...})` from CDN.
* A `<table id="fw-nodes">` listing every node.
* A `<table id="fw-decisions">` summarising decision counts.
* All user-controlled strings escaped via `html.escape`.

### Test additions in `tests/test_visualize.py`

1. `test_violation_path_highlighting_in_dot` — instrumented run that
   triggers a `FlowViolation`. Assert violation node id appears with
   `penwidth=2.5` and at least one other node has `dashed` style.
2. `test_violation_path_highlighting_in_mermaid` — same run; assert
   `classDef fwForbidPath`, the violation node assigned to it, and at
   least one `fwDimmed` assignment.
3. `test_to_cytoscape_round_trip` — JSON round-trips; counts match;
   meta.decisions sums to len(nodes-with-decision).
4. `test_to_html_self_contained` — output begins with `<!doctype html>`,
   contains `mermaid.initialize`, contains every node id from the graph.
5. `test_slice_graph_neighbourhood` — 5-node chain, slice at middle
   with hops=1 gives 3 nodes; hops=2 gives 5.
6. `test_compute_violation_paths_reverse_reachability` — tiny
   handcrafted graph (no agent run) verifying ancestors-of-FORBID
   are returned and unrelated nodes are not.
7. `test_cli_graph_html_format` and `test_cli_graph_highlight_flag`
   — exercise the new CLI options end-to-end via `cli.main`.

### What we are NOT doing
* No clustering (Proposer 3) — defer; would break pinned tests.
* No new external deps (no `pydot`, no Jinja2). Pure stdlib.
* No SVG renderer.

## Risk register
* **Mermaid `linkStyle` index drift**: we emit edges in
  `graph.edges` order before the `linkStyle` lines, so indices are
  stable per call. Keep one source of truth for edge enumeration.
* **HTML CDN unreachable in CI**: the test only asserts the *string
  contains* `mermaid.initialize`, not that the script loads.
