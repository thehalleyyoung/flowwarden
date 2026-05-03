# Proposer 2 — Interop framing (Cytoscape + standalone HTML)

**Module under improvement**: `flowwarden/visualize.py`.

## Framing
Auditors don't run `dot -Tsvg` in their browser, and Mermaid blocks
inside Markdown require GitHub-style rendering. The module should
emit two more interchange formats so that:
* a SOC team can paste a single `.html` file into a ticket and see
  the DAG without installing anything (Mermaid embedded via CDN
  fallback or inline pan/zoom SVG-by-Mermaid);
* a custom dashboard (Cytoscape.js, d3-graphviz, Sigma, ELK) can
  consume a stable JSON shape.

## Concrete additions

### `to_cytoscape(graph) -> dict`
Returns the standard
[Cytoscape.js elements format](https://js.cytoscape.org/#notation/elements-json):

```python
{
  "elements": {
    "nodes": [
      {"data": {"id": ..., "label": ..., "kind": ...,
                "decision": ..., "labels_out": [...],
                "byte_lo": int|None, "byte_hi": int|None}},
      ...
    ],
    "edges": [
      {"data": {"id": "e0", "source": ..., "target": ...,
                "labels": [...], "channel": ...}},
      ...
    ],
  },
  "meta": {"run_id": ..., "node_count": N, "edge_count": M,
           "decisions": {"FORBID": 1, "ALLOW": 4, ...}},
}
```

Deterministic ordering (sort by node id, edges in graph order).
JSON-serialisable. No randomness.

### `to_html(graph, *, title=None, embed="mermaid") -> str`
A complete `<!doctype html>` document. By default embeds the Mermaid
output inside a `<div class="mermaid">` and pulls `mermaid.min.js`
from a CDN with `mermaid.initialize({startOnLoad:true})`. Includes:
* a `<table>` of nodes with id, kind, name, decision, labels_out;
* a `<table>` of policy decisions counted by type (`FORBID: 1`).

`embed="cytoscape"` swaps the body for a Cytoscape.js init that
parses the `to_cytoscape(graph)` JSON inlined as a `<script
type="application/json">` payload. Pure-string assembly, escaped via
`html.escape`. No template engine dep.

### CLI
* `flowwarden graph --format cytoscape` → JSON to stdout.
* `flowwarden graph --format html` → HTML to stdout / `--output`.
* HTML report inherits the existing `--title` flag.

### Tests
* `to_cytoscape` returns a dict that survives `json.dumps`/`loads`
  round-trip; counts match `len(graph.nodes)` / `len(graph.edges)`.
* `to_html` output starts with `<!doctype html>`, contains the run
  id, contains a non-empty Mermaid block, contains every node id.

## Trade-off vs Proposer 1
This proposer prioritises *new surface* (formats) over *better signal
in existing formats* (highlighting). Both are valuable; a refiner
should combine.
