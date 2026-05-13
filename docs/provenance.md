# Provenance Graph — Format & Visualisation

This document is the canonical reference for the flowwarden provenance
graph: its data model, on-disk wire format, content-addressing scheme,
store API, and visualisation helpers.  It corresponds to step **89** of
[`docs/100_STEPS.md`](100_STEPS.md).  Every code block marked `>>>`
is an executable doctest.

---

## 1. Why a provenance graph?

When an AI agent handles sensitive data — PII, secrets, cross-tenant
payloads — we need an auditable record of *how* each piece of data
moved through the system: which tool read it, which LLM call
transformed it, which policy rule was evaluated at each sink.  That
record is the **provenance graph**: a directed acyclic graph (DAG)
where nodes are agent operations and edges are labelled dataflow arcs.

The graph enables two key capabilities:

* **Forensic audit** — given a policy violation, trace the tainted data
  back to its origin in a single command (`flowwarden trace --explain`).
* **Attestation** — sign the graph and attach it to a CycloneDX-AI BOM
  so regulators can verify the agent's data handling offline.

---

## 2. Data model

### 2.1 `ProvenanceNode`

A node represents one agent operation.

| Field             | Type                   | Required | Description                                                        |
| ----------------- | ---------------------- | -------- | ------------------------------------------------------------------ |
| `id`              | `str`                  | ✔        | Stable unique identifier within the run (e.g. `"tool-1"`).         |
| `kind`            | `str`                  | ✔        | One of `"input"`, `"tool_call"`, `"llm_call"`, `"sink"`.          |
| `name`            | `str`                  | ✔        | Human-readable operation name (e.g. `"send_email"`).              |
| `labels_in`       | `LabelSet`             | —        | Labels carried by the node's *inputs*.                             |
| `labels_out`      | `LabelSet`             | —        | Labels attached to the node's *outputs*.                           |
| `markers_in`      | `list[str]`            | —        | `<fw:span>` markers found in input text.                           |
| `markers_out`     | `list[str]`            | —        | `<fw:span>` markers injected into output text.                     |
| `byte_range`      | `tuple[int,int]\|None` | —        | Half-open `[lo, hi)` of the node's output covered by this record. |
| `policy_decision` | `str\|None`            | —        | Final policy decision: `ALLOW`, `FORBID`, `REDACT`, `REQUIRE_OK`, `REQUIRE_FAIL`. |
| `metadata`        | `dict`                 | —        | Arbitrary extra fields (model name, request id, …).               |

### 2.2 `ProvenanceEdge`

An edge connects two nodes and carries the labels that flow across the
arc.

| Field        | Type                   | Required | Description                                                              |
| ------------ | ---------------------- | -------- | ------------------------------------------------------------------------ |
| `src`        | `str`                  | ✔        | Source node id.                                                          |
| `dst`        | `str`                  | ✔        | Destination node id.                                                     |
| `labels`     | `LabelSet`             | —        | Labels flowing along this arc.                                           |
| `channel`    | `str`                  | —        | Transport channel, e.g. `"data"`, `"marker:fw:42"`.                     |
| `byte_range` | `tuple[int,int]\|None` | —        | Half-open `[lo, hi)` of *destination* output contributed by this edge. |

### 2.3 `ProvenanceGraph`

The top-level container.

| Field               | Type                      | Description                                              |
| ------------------- | ------------------------- | -------------------------------------------------------- |
| `run_id`            | `str`                     | Stable per-run identifier (UUID or similar).             |
| `nodes`             | `list[ProvenanceNode]`    | DAG nodes, duplicate ids rejected at `add_node` time.   |
| `edges`             | `list[ProvenanceEdge]`    | DAG edges (no uniqueness constraint on arcs).            |
| `label_inheritance` | `list[dict]`              | Per-byte-range coverage entries for `trace --explain`.   |

---

## 3. Worked end-to-end example

This section builds a minimal four-node PII-to-email graph, stores it,
retrieves it, and renders it to DOT and Mermaid — all in plain Python.

```python
>>> from flowwarden.provenance.graph import (
...     ProvenanceGraph, ProvenanceNode, ProvenanceEdge,
... )
>>> from flowwarden.labels import Label, LabelSet
>>> from flowwarden.provenance.store import InMemoryBackend, ProvenanceStore

```

**Step 1 — define labels.**

```python
>>> PII = Label("pii", level="confidential")

```

**Step 2 — build the graph.**

```python
>>> g = ProvenanceGraph(run_id="demo-run-001")

>>> _ = g.add_node(ProvenanceNode(
...     id="inp-1", kind="input", name="user_form",
...     labels_out=LabelSet([PII]),
... ))
>>> _ = g.add_node(ProvenanceNode(
...     id="tool-1", kind="tool_call", name="fetch_user_profile",
...     labels_in=LabelSet([PII]), labels_out=LabelSet([PII]),
... ))
>>> _ = g.add_node(ProvenanceNode(
...     id="llm-1", kind="llm_call", name="summarise",
...     labels_in=LabelSet([PII]), labels_out=LabelSet([PII]),
...     policy_decision="ALLOW",
... ))
>>> _ = g.add_node(ProvenanceNode(
...     id="sink-1", kind="sink", name="send_email",
...     labels_in=LabelSet([PII]),
...     policy_decision="FORBID",
... ))

>>> _ = g.add_edge(ProvenanceEdge(src="inp-1",  dst="tool-1", labels=LabelSet([PII]), channel="data"))
>>> _ = g.add_edge(ProvenanceEdge(src="tool-1", dst="llm-1",  labels=LabelSet([PII]), channel="data"))
>>> _ = g.add_edge(ProvenanceEdge(src="llm-1",  dst="sink-1", labels=LabelSet([PII]), channel="data"))

>>> len(g.nodes), len(g.edges)
(4, 3)

```

**Step 3 — content-address the graph.**

The `hash()` method produces a stable `sha256:…` identifier.  Two
graphs with the same semantic content (regardless of insertion order)
hash identically because nodes are sorted by `id` and edges by
`(src, dst, channel)` before hashing.

```python
>>> h = g.hash()
>>> h.startswith("sha256:")
True
>>> len(h)
71

```

**Step 4 — store and retrieve.**

```python
>>> store = ProvenanceStore(InMemoryBackend())
>>> cid = store.put(g)
>>> cid.startswith("sha256:")
True

>>> g2 = store.get(cid)
>>> g2.run_id
'demo-run-001'
>>> len(g2.nodes), len(g2.edges)
(4, 3)

```

**Step 5 — inspect policy decisions.**

```python
>>> forbid_nodes = [n for n in g.nodes if n.policy_decision == "FORBID"]
>>> [n.name for n in forbid_nodes]
['send_email']

```

---

## 4. On-disk wire format v1

Graphs are persisted as canonical JSON objects defined by the JSON
Schema at
[`flowwarden/provenance/schemas/provenance-graph-v1.schema.json`](../flowwarden/provenance/schemas/provenance-graph-v1.schema.json).

### 4.1 Schema version & object type

Every stored object carries two discriminator fields:

```json
{
  "schema_version": "1.0",
  "object_type":    "flowwarden.provenance.graph",
  …
}
```

`schema_version` is incremented additively within the `1.x` series;
breaking changes bump to `2.0`.

### 4.2 Canonical encoding rules

To guarantee that `hash(g) == hash(reconstruct(serialise(g)))` the
writer **must**:

1. Sort `nodes` by `id` (lexicographic ascending).
2. Sort `edges` by `(from, to, channel)` (lexicographic ascending on
   each component).
3. Serialise with `sort_keys=True` and separators `(",", ":")` (no
   trailing spaces).
4. Encode the resulting JSON as UTF-8 and SHA-256 hash it.

The `ProvenanceGraph.hash()` method and `canonical_object()` in
`flowwarden.provenance.store` both implement this contract.

### 4.3 Filesystem layout

When using `FilesystemBackend(root)` the layout is:

```
<root>/
    index.json                   # metadata: format version, object count
    objects/<aa>/<bbbbb…>.json   # one file per graph
```

where `<aa>` is the first two hex characters of the SHA-256 and
`<bbbbb…>` the remaining 62.

---

## 5. Store API

### 5.1 Backends

Three backends ship out of the box:

| Class                 | Durability | Notes                                                  |
| --------------------- | ---------- | ------------------------------------------------------ |
| `InMemoryBackend`     | ephemeral  | Default for tests and short-lived scripts.             |
| `FilesystemBackend`   | durable    | One JSON file per object under a configurable root.    |
| `SqliteBackend`       | durable    | One row per object in a single SQLite database file.   |

All three implement the `StoreBackend` abstract interface:

```
has(cid)  → bool
read(cid) → bytes
write(cid, data)
list()    → Iterator[str]
```

### 5.2 `ProvenanceStore` operations

```python
>>> from flowwarden.provenance.store import ProvenanceStore, InMemoryBackend

>>> store = ProvenanceStore(InMemoryBackend())

```

`put(graph)` validates schema + DAG invariants, canonicalises, and
returns the content id:

```python
>>> g3 = ProvenanceGraph(run_id="test-42")
>>> _ = g3.add_node(ProvenanceNode(id="n0", kind="input", name="source"))
>>> _ = g3.add_node(ProvenanceNode(id="n1", kind="sink",  name="drain"))
>>> _ = g3.add_edge(ProvenanceEdge(src="n0", dst="n1"))
>>> cid3 = store.put(g3)
>>> cid3.startswith("sha256:")
True

```

`get(cid)` retrieves and validates:

```python
>>> r3 = store.get(cid3)
>>> r3.run_id
'test-42'

```

`list()` iterates all stored content ids:

```python
>>> cids = list(store.cids())
>>> cid3 in cids
True

```

`query_by_label(label)` searches across all stored graphs and returns every
node that carries the given label in either `labels_in` or `labels_out`.
The return value is a list of `(content_id, ProvenanceNode)` pairs.

```python
>>> from flowwarden.labels import Label, LabelSet
>>> from flowwarden.provenance.graph import ProvenanceNode, ProvenanceEdge, ProvenanceGraph
>>> from flowwarden.provenance.store import ProvenanceStore, InMemoryBackend
>>> qs = ProvenanceStore(InMemoryBackend())
>>> gq = ProvenanceGraph(run_id="query-demo")
>>> _ = gq.add_node(ProvenanceNode(id="src", kind="input", name="crm", labels_out=LabelSet({Label("pii")})))
>>> _ = gq.add_node(ProvenanceNode(id="snk", kind="sink",  name="email", labels_in=LabelSet({Label("pii")})))
>>> _ = gq.add_edge(ProvenanceEdge(src="src", dst="snk", labels=LabelSet({Label("pii")})))
>>> cq = qs.put(gq)
>>> hits = qs.query_by_label("pii")
>>> sorted(n.id for _, n in hits)
['snk', 'src']

```

`label` may be a string (matched by name) or a
:class:`~flowwarden.labels.Label` instance.

---

## 6. One-page visualisation

`flowwarden.visualize` renders a `ProvenanceGraph` to three formats:

| Function        | Output                         | Use case                                     |
| --------------- | ------------------------------ | -------------------------------------------- |
| `to_dot`        | Graphviz DOT string            | `dot -Tsvg`, IDE previews, audit dashboards. |
| `to_mermaid`    | Mermaid flowchart string       | GitHub PRs, MkDocs, Notion.                  |
| `to_cytoscape`  | Cytoscape.js JSON dict         | Interactive web UIs.                         |
| `to_html`       | Self-contained HTML page       | One-file audit report.                       |

All renderers colour nodes by `policy_decision`:

| Decision       | Colour      |
| -------------- | ----------- |
| `FORBID`       | red-200     |
| `REDACT`       | amber-200   |
| `ALLOW`        | green-200   |
| `REQUIRE_FAIL` | red-200     |
| `REQUIRE_OK`   | green-200   |
| *(unset)*      | grey-200    |

Node shapes encode `kind`:

| Kind          | DOT shape       | Mermaid syntax |
| ------------- | --------------- | -------------- |
| `input`       | parallelogram   | `[/ /]`        |
| `tool_call`   | box             | `[ ]`          |
| `llm_call`    | ellipse         | `(( ))`        |
| `sink`        | trapezium       | `[\ \]`        |

### 6.1 DOT output

```python
>>> from flowwarden.visualize import to_dot
>>> dot = to_dot(g, title="PII → email (demo)")
>>> "digraph flowwarden_provenance" in dot
True
>>> "send_email" in dot
True
>>> "FORBID" in dot
True

```

Pipe to Graphviz:

```shell
$ flowwarden graph RUNLOG --format dot | dot -Tsvg -o run.svg
```

### 6.2 Mermaid output

```python
>>> from flowwarden.visualize import to_mermaid
>>> mm = to_mermaid(g, title="PII → email (demo)")
>>> mm.startswith("---")
True
>>> "flowchart LR" in mm
True
>>> "send_email" in mm
True

```

Paste the output inside a GitHub PR description as:

```markdown
```mermaid
flowchart LR
  …
```
```

### 6.3 Violation highlighting

Pass `highlight="violations"` to emphasise nodes and edges on the
causal path to any `FORBID` / `REQUIRE_FAIL` decision and dim
everything else:

```python
>>> dot_hl = to_dot(g, highlight="violations")
>>> "fwForbidPath" not in dot_hl  # DOT uses penwidth/color, not CSS class
True
>>> "penwidth=2.5" in dot_hl
True

```

```python
>>> mm_hl = to_mermaid(g, highlight="violations")
>>> "fwForbidPath" in mm_hl
True

```

### 6.4 Subgraph slicing

`slice_graph` extracts the induced subgraph around a set of nodes,
expanded by `hops` rounds of BFS in both directions:

```python
>>> from flowwarden.visualize import slice_graph
>>> sub = slice_graph(g, node_ids=["sink-1"], hops=1)
>>> sorted(n.id for n in sub.nodes)
['llm-1', 'sink-1']

```

### 6.5 ASCII tree (`render_dag`)

`render_dag` renders a `ProvenanceGraph` as a plain-text depth-first
forest suitable for terminals, log files, and pull-request comments:

```python
>>> from flowwarden.visualize import render_dag
>>> print(render_dag(g))
run_id: demo-run-001
└── inp-1 [input] user_form
    └── tool-1 [tool_call] fetch_user_profile
        └── llm-1 [llm_call] summarise decision=ALLOW
            └── sink-1 [sink] send_email decision=FORBID
<BLANKLINE>

```

Each line has the form ``<id> [<kind>] <name>[ decision=<decision>]``.
The ``policy_decision`` annotation is omitted when ``None``.

Nodes with multiple parents appear in full on their first visit; later
appearances are rendered as ``[ref: <id>]`` to keep the output a tree.
Genuine cycles are marked ``[CYCLE: <id>]``.  The tree is truncated
beyond ``max_depth`` (default 10) with a ``… (max depth reached)``
marker.

The CLI exposes the same renderer via:

```shell
$ flowwarden trace RUNLOG --ascii
$ flowwarden trace RUNLOG --ascii --max-depth 5
```

`--ascii` and `--explain` are mutually exclusive.

---

## 7. Coverage metric

`ProvenanceGraph.coverage()` returns the fraction of declared output
bytes whose label provenance is known (i.e. covered by ≥1 label
inheritance entry):

```python
>>> g_cov = ProvenanceGraph(run_id="cov-test")
>>> g_cov.label_inheritance = [
...     {"output_bytes": [0, 80], "labels": ["pii"]},
...     {"output_bytes": [80, 100], "labels": []},
... ]
>>> g_cov.coverage()
0.8

```

An empty `label_inheritance` list means every output byte is labelled
(trivially 100% coverage):

```python
>>> ProvenanceGraph(run_id="x").coverage()
1.0

```

The coverage fraction is included in every signed attestation so
regulators can see at a glance what fraction of the agent's output is
fully provenance-tracked.

---

## 8. DAG invariants

`validate_invariants(graph)` (called automatically by
`ProvenanceStore.put`) enforces:

1. No duplicate node ids.
2. Every edge's `src` and `dst` reference an existing node.
3. No directed cycles.
4. Every `byte_range` on nodes and edges is non-negative and
   `lo ≤ hi`.
5. An edge's `byte_range`, if set, falls entirely within the
   destination node's `byte_range`.

A graph that violates any of these raises `DAGInvariantError`.

---

## 9. CLI quick-reference

```
flowwarden trace PATH --explain step:N:bytes:A-B
    Print the provenance subgraph as an ASCII tree.

flowwarden trace diff RUN_A RUN_B
    Structural DAG diff (added/removed/re-labelled edges).

flowwarden graph RUNLOG --format dot|mermaid [--output PATH]
    Render the full provenance DAG.
```

---

## 10. See also

* [`docs/labels.md`](labels.md) — label model and lattice
* [`docs/architecture.md`](architecture.md) — full system overview
* [`docs/attestation.md`](attestation.md) — signing and verifying provenance graphs
* [`flowwarden/provenance/schemas/provenance-graph-v1.schema.json`](../flowwarden/provenance/schemas/provenance-graph-v1.schema.json) — JSON Schema
