# Proposer 1 — Audit-first framing

**Module under improvement**: `flowwarden/visualize.py`.

## Framing
An incident responder opens a run-log to answer one question: *which
labelled bytes reached which sink?* The current `to_dot`/`to_mermaid`
output treats every node uniformly. A real auditor wants the
violation path to *pop* visually and the boring nodes to fade out.

## Concrete additions

1. **`compute_violation_paths(graph) -> dict[str, set[str]]`** —
   reverse-BFS from every node whose `policy_decision` starts with
   `FORBID` or `REQUIRE_FAIL`. Returns `{"nodes": set[str], "edges":
   set[(src,dst)]}`. Pure, deterministic, unit-testable in isolation.

2. **`to_dot(graph, *, highlight="violations" | None)`** — when set,
   non-highlighted nodes get `style="filled,rounded,dashed"`,
   `color="#9ca3af"`, fillcolor lightened; highlighted nodes keep
   their decision colour and gain `penwidth=2.5`. Highlighted edges
   get `penwidth=2.5,color="#7f1d1d"`.

3. **`to_mermaid(...)` symmetrical highlight** — emit two extra
   `classDef`s `fwForbidPath`, `fwDimmed`, and route the
   class-assignment line accordingly. Edges use Mermaid's
   `linkStyle N stroke:#7f1d1d,stroke-width:3px;` (we know each
   edge's index because we emit them in deterministic order).

4. **CLI**: `flowwarden graph RUNLOG --highlight violations` and
   shorthand `--violations-only` which post-filters the graph to the
   reachable subgraph (same BFS).

5. **Single new test** in `tests/test_visualize.py`:
   - Build a real run with `tool` + `install` raising `FlowViolation`.
   - Call `to_dot(graph, highlight="violations")` and `to_mermaid(...)`.
   - Assert the violation node id appears with `penwidth=2.5` in DOT
     and with class `fwForbidPath` in Mermaid.
   - Assert at least one node id appears with the `dashed` style /
     `fwDimmed` class (proof that dimming actually happened).

## What I'm deliberately NOT proposing
- No SVG renderer (graphviz dep, layout algebra is a rathole).
- No HTML wrapper (out of scope for one round).
- No new file — keep everything inside `visualize.py`.

## Risk
Mermaid's `linkStyle` indexing is fragile if the graph mutates after
emission; this is fine because the renderer owns the iteration order.
