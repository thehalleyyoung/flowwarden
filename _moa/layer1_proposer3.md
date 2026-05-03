# Proposer 3 — Structural framing (clusters, layers, slicing)

**Module under improvement**: `flowwarden/visualize.py`.

## Framing
A run with 40+ tool calls becomes a hairball. The single most
high-leverage visual improvement is *grouping*: render DOT subgraphs
(`subgraph cluster_phase_2 { ... }`) so the reader sees the run as a
sequence of layers rather than spaghetti. Mermaid has equivalents
(`subgraph` blocks with their own direction).

## Concrete additions

### Cluster strategy
Every node may have `metadata["phase"]` (an int) or `metadata["step"]`.
Group nodes by phase if present, else by `kind`
(`tool_call`/`llm_call`/`input`/`sink`). Sources and sinks always go
into their own clusters labelled "Sources" and "Sinks" so they sit at
the rankdir extremes.

### `to_dot(graph, *, cluster: bool = True)`
Emits one `subgraph cluster_<key>` block per group, with
`label=<phase>` and `style=rounded,bgcolor=#f9fafb`. Edges cross
clusters freely.

### `to_mermaid(graph, *, cluster: bool = True)`
Emits one `subgraph <id> [<label>]` block per group, with `direction
LR` inside. Mermaid handles inter-subgraph edges fine.

### `slice_graph(graph, *, node_ids: set[str], hops: int = 1) -> ProvenanceGraph`
A pure helper that returns the induced subgraph around a focus set
expanded by `hops` rounds of BFS in *both* directions. Lets a CLI
user say "show me the neighbourhood of step 7" without dumping the
whole DAG.

### CLI
* `flowwarden graph --no-cluster` (default on).
* `flowwarden graph --focus NODE_ID --hops 2`.

### Tests
* DOT output contains `subgraph cluster_` for a multi-phase run.
* Slicing a 5-node graph around node `t2` with hops=1 returns ≤ 5
  nodes including `t2` and all direct neighbours.
* Determinism: two consecutive calls produce identical strings.

## Trade-off
Adds visual polish + scalability for big runs but no new export
formats and no violation highlighting.
