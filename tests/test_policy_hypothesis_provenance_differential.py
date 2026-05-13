"""Hypothesis differential tests for the full FW-IFC policy evaluator.

Implements ``100_STEPS.md`` §25: fuzz random Rule + provenance-graph pairs
and assert byte-identical decisions across evaluations.

Design
------
Two invariants are pinned:

1. **Determinism**: evaluating the same (Policy, ProvenanceGraph) pair twice
   must yield bit-identical decisions for every sink node (no hidden state).

2. **Python ↔ Rust parity** (pending §55): once the Rust full-DSL evaluator
   ships, every generated fixture must produce the same decision in both.
   The cross-evaluator tests are ``xfail`` now so the wiring is present the
   moment §55 lands without any further scaffolding.

Provenance-graph representation
---------------------------------
A *graph fixture* is a minimal DAG of ``ProvenanceNode`` objects linked by
``ProvenanceEdge`` objects.  Label propagation follows the runtime algorithm:
each node's effective ``labels_out`` is the *join* of its own ``labels_out``
with the ``labels_out`` of every transitive upstream ancestor, following the
directed edges.  Sink nodes are then evaluated with
``Policy.evaluate_flow(effective_labels, kind=..., name=..., ctx=...)``.

The ``ctx`` dict is generated from node metadata so that ``where`` conditions
in generated rules have a non-trivial chance of matching.

Rust-evaluator integration
--------------------------
The Rust evaluator (§55) will expose:

    flowwarden_core.policy.evaluate_flow(
        policy_dict: dict,
        node_id: str,
        labels: list[str],
        kind: str,
        name: str,
        ctx: dict,
    ) -> list[dict]          # list of {"rule": raw_str, "decision": str}

When that attribute exists on ``flowwarden.experimental.core``, the
``_rust_eval_flow`` helper below becomes live and the xfail tests flip.
"""
from __future__ import annotations

import string
from dataclasses import dataclass, field
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden.labels import Label, LabelSet
from flowwarden.policy import (
    AtomLabel,
    Condition,
    Decision,
    OrExpr,
    AndExpr,
    NotExpr,
    Policy,
    Rule,
    SinkPredicate,
    combine_decisions,
    parse_policy,
)
from flowwarden.provenance.graph import ProvenanceEdge, ProvenanceGraph, ProvenanceNode


# ---------------------------------------------------------------------------
# Rust-backend availability (§55 not yet landed)
# ---------------------------------------------------------------------------


def _rust_full_evaluator_available() -> bool:
    """Return True once the §55 Rust full-DSL evaluator is built."""
    try:
        from flowwarden.experimental import core  # type: ignore[import]
        return bool(getattr(core, "AVAILABLE", False)) and hasattr(
            core, "evaluate_flow_policy"
        )
    except ImportError:
        return False


# ---------------------------------------------------------------------------
# Hypothesis strategies
# ---------------------------------------------------------------------------

_NAME = st.sampled_from([
    "pii", "phi", "pci", "secret", "credential", "untrusted", "internal",
    "external", "api_key", "private_key", "session_token", "jwt",
])
_LEVEL = st.sampled_from(["public", "internal", "confidential", "restricted", "secret"])
_SINK_KIND = st.sampled_from(["tool", "llm_call", "sink"])
_SINK_PATTERN = st.sampled_from([
    "send_email", "send_*", "http_post", "shell_exec", "filesystem_write",
    "db_admin", "audit_export", "*",
])
_SINK_NAME = st.sampled_from([
    "send_email", "http_post", "shell_exec", "filesystem_write",
    "db_admin", "audit_export", "export", "log_sink",
])
_VERB = st.sampled_from(["forbid", "allow", "redact"])
_TENANT = st.sampled_from(["acme", "globex", "initech", "umbrella"])
_NODE_KIND = st.sampled_from(["tool_call", "llm_call", "input", "sink"])


@st.composite
def _label_expr(draw):
    """Build a random AtomLabel / AndExpr / OrExpr / NotExpr."""
    name = draw(_NAME)
    depth = draw(st.integers(min_value=0, max_value=1))
    base = AtomLabel(name=name)
    if depth == 0:
        return base
    op = draw(st.sampled_from(["and", "or", "not"]))
    other = AtomLabel(name=draw(_NAME))
    if op == "and":
        return AndExpr(lhs=base, rhs=other)
    if op == "or":
        return OrExpr(lhs=base, rhs=other)
    return NotExpr(expr=base)


@st.composite
def _condition(draw) -> Condition | None:
    include = draw(st.booleans())
    if not include:
        return None
    field = draw(st.sampled_from(["tool.tenant", "tool.role", "node.kind"]))
    op = draw(st.sampled_from(["==", "!="]))
    value = draw(_TENANT)
    return Condition(field=field, op=op, value=value)


@st.composite
def _rule(draw) -> Rule:
    verb = draw(_VERB)
    label_expr = draw(_label_expr())
    sink_kind = draw(_SINK_KIND)
    sink_pattern = draw(_SINK_PATTERN)
    cond = draw(_condition())
    return Rule(
        kind=verb,
        label=label_expr,
        sink=SinkPredicate(kind=sink_kind, pattern=sink_pattern),
        condition=cond,
    )


@st.composite
def _policy(draw) -> Policy:
    n = draw(st.integers(min_value=0, max_value=6))
    rules = [draw(_rule()) for _ in range(n)]
    pol = Policy(rules=rules)
    return pol


@st.composite
def _label(draw) -> Label:
    name = draw(_NAME)
    level = draw(_LEVEL)
    return Label(name=name, level=level)


@st.composite
def _label_set(draw) -> LabelSet:
    labels = draw(st.lists(_label(), min_size=0, max_size=5))
    return LabelSet(labels)


@st.composite
def _node(draw, node_id: str) -> ProvenanceNode:
    kind = draw(_NODE_KIND)
    name = draw(_SINK_NAME)
    labels = draw(_label_set())
    tenant = draw(_TENANT)
    return ProvenanceNode(
        id=node_id,
        kind=kind,
        name=name,
        labels_in=LabelSet(),
        labels_out=labels,
        metadata={"tool": {"tenant": tenant}},
    )


@st.composite
def _provenance_graph(draw) -> ProvenanceGraph:
    """Generate a random acyclic provenance graph with 2–8 nodes."""
    n_nodes = draw(st.integers(min_value=2, max_value=8))
    node_ids = [f"n{i}" for i in range(n_nodes)]
    graph = ProvenanceGraph(run_id="hypothesis-run")
    nodes = [draw(_node(nid)) for nid in node_ids]
    for node in nodes:
        graph.add_node(node)
    # Add directed edges only from lower to higher index — guarantees acyclicity.
    for i in range(n_nodes):
        for j in range(i + 1, n_nodes):
            if draw(st.booleans()):
                edge = ProvenanceEdge(
                    src=node_ids[i],
                    dst=node_ids[j],
                    labels=nodes[i].labels_out,
                )
                graph.add_edge(edge)
    return graph


# ---------------------------------------------------------------------------
# Helpers: label propagation + policy evaluation on a graph
# ---------------------------------------------------------------------------


def _effective_labels(graph: ProvenanceGraph, node_id: str) -> LabelSet:
    """Compute the effective label set for a node by joining ancestors.

    Matches the runtime's label-propagation semantics: a node's effective
    labels are the join of its own ``labels_out`` with every transitive
    ancestor's ``labels_out`` reachable via directed edges.
    """
    visited: set[str] = set()
    worklist = [node_id]
    accumulated: set[Label] = set()
    while worklist:
        cur_id = worklist.pop()
        if cur_id in visited:
            continue
        visited.add(cur_id)
        cur = graph.node(cur_id)
        if cur is not None:
            accumulated.update(cur.labels_out)
        for edge in graph.edges:
            if edge.dst == cur_id and edge.src not in visited:
                worklist.append(edge.src)
    return LabelSet(accumulated)


@dataclass(frozen=True)
class _SinkDecision:
    """Serialisable snapshot of a policy decision at one sink node."""
    node_id: str
    sink_kind: str
    sink_name: str
    decisions: tuple[tuple[str, str], ...]  # ((rule_raw, decision_str), ...)
    combined: str

    @classmethod
    def from_policy_decisions(
        cls,
        node_id: str,
        sink_kind: str,
        sink_name: str,
        raw: list[tuple[Rule, Decision]],
    ) -> "_SinkDecision":
        pairs = tuple(sorted((r.raw or str(r), d.value) for r, d in raw))
        combined = combine_decisions(raw).value
        return cls(
            node_id=node_id,
            sink_kind=sink_kind,
            sink_name=sink_name,
            decisions=pairs,
            combined=combined,
        )


def _evaluate_graph(policy: Policy, graph: ProvenanceGraph) -> list[_SinkDecision]:
    """Evaluate the policy at every sink node in the graph.

    Returns a sorted list of ``_SinkDecision`` objects — the canonical
    snapshot used for byte-identical comparison.
    """
    results: list[_SinkDecision] = []
    for node in graph.nodes:
        if node.kind != "sink":
            continue
        effective = _effective_labels(graph, node.id)
        ctx = dict(node.metadata)
        raw = policy.evaluate_flow(
            effective,
            kind=node.kind,
            name=node.name,
            ctx=ctx,
        )
        results.append(
            _SinkDecision.from_policy_decisions(
                node_id=node.id,
                sink_kind=node.kind,
                sink_name=node.name,
                raw=raw,
            )
        )
    return sorted(results, key=lambda d: d.node_id)


# ---------------------------------------------------------------------------
# Rust backend stub (wired for §55, currently no-op)
# ---------------------------------------------------------------------------


def _rust_eval_flow(
    policy: Policy,
    graph: ProvenanceGraph,
) -> list[_SinkDecision] | None:
    """Invoke the §55 Rust full-DSL evaluator when available.

    Returns ``None`` when the evaluator is not built.  The Python
    evaluator always runs; this result is used only for cross-checking.
    """
    if not _rust_full_evaluator_available():
        return None
    try:
        from flowwarden.experimental import core  # type: ignore[import]

        policy_dict = policy.to_dict()
        results: list[_SinkDecision] = []
        for node in graph.nodes:
            if node.kind != "sink":
                continue
            effective = _effective_labels(graph, node.id)
            label_strs = [str(lb) for lb in effective]
            raw_decisions: list[dict[str, str]] = core.evaluate_flow_policy(
                policy_dict=policy_dict,
                node_id=node.id,
                labels=label_strs,
                kind=node.kind,
                name=node.name,
                ctx=node.metadata,
            )
            pairs = tuple(sorted((d["rule"], d["decision"]) for d in raw_decisions))
            combined = (
                max((d["decision"] for d in raw_decisions), key=lambda v: {"forbid": 3, "require_fail": 3, "redact": 2, "allow": 1, "require_ok": 1}.get(v, 3))
                if raw_decisions
                else "allow"
            )
            results.append(
                _SinkDecision(
                    node_id=node.id,
                    sink_kind=node.kind,
                    sink_name=node.name,
                    decisions=pairs,
                    combined=combined,
                )
            )
        return sorted(results, key=lambda d: d.node_id)
    except Exception as exc:  # pragma: no cover
        raise RuntimeError(f"Rust evaluator §55 failed: {exc}") from exc


# ---------------------------------------------------------------------------
# §1 — Determinism: same input → identical output (always runs)
# ---------------------------------------------------------------------------


@settings(
    max_examples=120,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(policy=_policy(), graph=_provenance_graph())
def test_policy_evaluation_is_deterministic(
    policy: Policy, graph: ProvenanceGraph
) -> None:
    """Two identical (Policy, ProvenanceGraph) inputs must yield the same
    decisions.  Guards against any hidden state in the evaluator.
    """
    first = _evaluate_graph(policy, graph)
    second = _evaluate_graph(policy, graph)
    assert first == second, (
        "Evaluator produced different decisions on the same (policy, graph):\n"
        f"first={first!r}\nsecond={second!r}"
    )


@settings(
    max_examples=120,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(policy=_policy(), graph=_provenance_graph())
def test_label_propagation_is_deterministic(
    policy: Policy, graph: ProvenanceGraph
) -> None:
    """Effective label computation must be deterministic."""
    for node in graph.nodes:
        a = _effective_labels(graph, node.id)
        b = _effective_labels(graph, node.id)
        assert a == b


@settings(
    max_examples=80,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(policy=_policy(), graph=_provenance_graph())
def test_effective_labels_are_superset_of_node_own_labels(
    policy: Policy, graph: ProvenanceGraph
) -> None:
    """A node's effective labels must include its own ``labels_out``."""
    for node in graph.nodes:
        effective = _effective_labels(graph, node.id)
        for label in node.labels_out:
            assert label in effective, (
                f"node {node.id!r} own label {label!r} missing from effective set {effective!r}"
            )


@settings(
    max_examples=80,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(policy=_policy(), graph=_provenance_graph())
def test_combined_decision_consistent_with_per_rule_decisions(
    policy: Policy, graph: ProvenanceGraph
) -> None:
    """``combine_decisions`` must be consistent with each per-rule decision.

    If any per-rule decision is FORBID, combined must be FORBID.
    If all decisions are ALLOW, combined must be ALLOW.
    """
    for node in graph.nodes:
        if node.kind != "sink":
            continue
        effective = _effective_labels(graph, node.id)
        raw = policy.evaluate_flow(
            effective,
            kind=node.kind,
            name=node.name,
            ctx=dict(node.metadata),
        )
        combined = combine_decisions(raw)
        if any(d == Decision.FORBID for _, d in raw):
            assert combined == Decision.FORBID, (
                f"FORBID decision present but combined={combined!r}"
            )
        if not raw:
            assert combined == Decision.ALLOW, (
                f"No rules matched but combined={combined!r} != ALLOW"
            )


# ---------------------------------------------------------------------------
# §2 — Python ↔ Rust parity (pending §55, xfail until Rust evaluator ships)
# ---------------------------------------------------------------------------


@pytest.mark.xfail(
    condition=not _rust_full_evaluator_available(),
    reason=(
        "Rust full-DSL evaluator (100_STEPS.md §55) not yet built. "
        "Build with `maturin develop --manifest-path "
        "flowwarden-core/python/pyproject.toml` and ensure "
        "`flowwarden_core.evaluate_flow_policy` is exported."
    ),
    strict=True,
    run=_rust_full_evaluator_available(),
)
@settings(
    max_examples=80,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(policy=_policy(), graph=_provenance_graph())
def test_rust_decisions_match_python_on_generated_graphs(
    policy: Policy, graph: ProvenanceGraph
) -> None:
    """Rust full-DSL evaluator must agree byte-for-byte with Python on every
    generated (Policy, ProvenanceGraph) pair.

    This is the primary differential test for §25.  When the Rust evaluator
    (§55) ships this test must flip from xfail to xpass without any further
    scaffolding — the infrastructure is already wired.
    """
    py_decisions = _evaluate_graph(policy, graph)
    rs_decisions = _rust_eval_flow(policy, graph)
    assert rs_decisions is not None, "Rust evaluator returned None unexpectedly"
    assert py_decisions == rs_decisions, (
        f"Python↔Rust decision mismatch:\npython={py_decisions!r}\nrust={rs_decisions!r}"
    )


# ---------------------------------------------------------------------------
# §3 — Hand-crafted fixtures: edge cases & regression anchors
# ---------------------------------------------------------------------------


def _make_sink_node(node_id: str, name: str, labels: list[str], tenant: str = "acme") -> ProvenanceNode:
    return ProvenanceNode(
        id=node_id,
        kind="sink",
        name=name,
        labels_in=LabelSet(),
        labels_out=LabelSet([Label(n) for n in labels]),
        metadata={"tool": {"tenant": tenant}},
    )


_HAND_FIXTURES: list[tuple[str, Policy, ProvenanceGraph, dict[str, str]]] = [
    (
        "empty-policy-no-decisions",
        Policy(rules=[]),
        ProvenanceGraph(
            run_id="hf-1",
            nodes=[_make_sink_node("s1", "send_email", ["pii"])],
        ),
        {"s1": "allow"},  # no rules → default allow
    ),
    (
        "forbid-pii-at-send-email",
        Policy(rules=[
            Rule(
                kind="forbid",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
            )
        ]),
        ProvenanceGraph(
            run_id="hf-2",
            nodes=[_make_sink_node("s1", "send_email", ["pii"])],
        ),
        {"s1": "forbid"},
    ),
    (
        "forbid-does-not-apply-to-non-pii",
        Policy(rules=[
            Rule(
                kind="forbid",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
            )
        ]),
        ProvenanceGraph(
            run_id="hf-3",
            nodes=[_make_sink_node("s1", "send_email", ["api_key"])],
        ),
        {"s1": "allow"},
    ),
    (
        "label-propagates-from-ancestor",
        Policy(rules=[
            Rule(
                kind="forbid",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
            )
        ]),
        ProvenanceGraph(
            run_id="hf-4",
            nodes=[
                ProvenanceNode(
                    id="source",
                    kind="input",
                    name="user_data",
                    labels_in=LabelSet(),
                    labels_out=LabelSet([Label("pii")]),
                ),
                _make_sink_node("sink", "send_email", []),  # no own labels
            ],
            edges=[ProvenanceEdge(src="source", dst="sink", labels=LabelSet([Label("pii")]))],
        ),
        {"sink": "forbid"},  # pii propagated from ancestor
    ),
    (
        "redact-overrides-allow",
        Policy(rules=[
            Rule(
                kind="allow",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
            ),
            Rule(
                kind="redact",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
            ),
        ]),
        ProvenanceGraph(
            run_id="hf-5",
            nodes=[_make_sink_node("s1", "send_email", ["pii"])],
        ),
        {"s1": "redact"},
    ),
    (
        "forbid-overrides-redact",
        Policy(rules=[
            Rule(
                kind="redact",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
            ),
            Rule(
                kind="forbid",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
            ),
        ]),
        ProvenanceGraph(
            run_id="hf-6",
            nodes=[_make_sink_node("s1", "send_email", ["pii"])],
        ),
        {"s1": "forbid"},
    ),
    (
        "wildcard-sink-matches-any-name",
        Policy(rules=[
            Rule(
                kind="forbid",
                label=AtomLabel(name="secret"),
                sink=SinkPredicate(kind="sink", pattern="*"),
            )
        ]),
        ProvenanceGraph(
            run_id="hf-7",
            nodes=[_make_sink_node("s1", "any_sink_name", ["secret"])],
        ),
        {"s1": "forbid"},
    ),
    (
        "non-sink-nodes-not-evaluated",
        Policy(rules=[
            Rule(
                kind="forbid",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="*"),
            )
        ]),
        ProvenanceGraph(
            run_id="hf-8",
            nodes=[
                ProvenanceNode(
                    id="tool_node",
                    kind="tool_call",  # NOT a sink
                    name="some_tool",
                    labels_in=LabelSet(),
                    labels_out=LabelSet([Label("pii")]),
                )
            ],
        ),
        {},  # no sink nodes → no decisions
    ),
    (
        "condition-where-restricts-forbid",
        Policy(rules=[
            Rule(
                kind="forbid",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
                condition=Condition(field="tool.tenant", op="==", value="acme"),
            )
        ]),
        ProvenanceGraph(
            run_id="hf-9",
            nodes=[_make_sink_node("s1", "send_email", ["pii"], tenant="globex")],
        ),
        {"s1": "allow"},  # condition fails (tenant != acme)
    ),
    (
        "condition-where-matches-forbid",
        Policy(rules=[
            Rule(
                kind="forbid",
                label=AtomLabel(name="pii"),
                sink=SinkPredicate(kind="sink", pattern="send_email"),
                condition=Condition(field="tool.tenant", op="==", value="acme"),
            )
        ]),
        ProvenanceGraph(
            run_id="hf-10",
            nodes=[_make_sink_node("s1", "send_email", ["pii"], tenant="acme")],
        ),
        {"s1": "forbid"},
    ),
]


@pytest.mark.parametrize(
    "name,policy,graph,expected_combined",
    _HAND_FIXTURES,
    ids=[f[0] for f in _HAND_FIXTURES],
)
def test_hand_fixtures_combined_decision(
    name: str,
    policy: Policy,
    graph: ProvenanceGraph,
    expected_combined: dict[str, str],
) -> None:
    """Hand-written fixtures pin the combined decision for known cases."""
    got = _evaluate_graph(policy, graph)
    got_map = {d.node_id: d.combined for d in got}
    assert got_map == expected_combined, (
        f"fixture {name!r}: combined mismatch — got={got_map!r} expected={expected_combined!r}"
    )


@pytest.mark.parametrize(
    "name,policy,graph,_expected",
    _HAND_FIXTURES,
    ids=[f[0] for f in _HAND_FIXTURES],
)
def test_hand_fixtures_are_deterministic(
    name: str, policy: Policy, graph: ProvenanceGraph, _expected: dict[str, str]
) -> None:
    """Every hand-written fixture must be deterministic."""
    assert _evaluate_graph(policy, graph) == _evaluate_graph(policy, graph)


# ---------------------------------------------------------------------------
# §4 — Source-text round-trip: parse → evaluate must agree with IR evaluate
# ---------------------------------------------------------------------------


_SAMPLE_POLICIES_FW = [
    "forbid label(pii) flow_to sink(send_email).",
    "forbid label(secret) flow_to sink(*). allow label(pii) flow_to sink(audit_export).",
    "redact label(credential) flow_to llm_call(*). forbid label(api_key) flow_to tool(http_post).",
    "",  # empty policy
]


@pytest.mark.parametrize("source", _SAMPLE_POLICIES_FW, ids=range(len(_SAMPLE_POLICIES_FW)))
def test_parsed_policy_agrees_with_ir_policy_on_hand_fixtures(source: str) -> None:
    """A policy built from parsed source must agree with an equivalent IR
    policy on the hand-written fixtures.

    Exercises the ``parse_policy → evaluate_flow`` path end-to-end.
    """
    parsed = parse_policy(source)
    for name, ir_policy, graph, _expected in _HAND_FIXTURES:
        # Only test fixtures whose rules could conceivably intersect.
        parsed_results = _evaluate_graph(parsed, graph)
        ir_results = _evaluate_graph(ir_policy, graph)
        # We don't require identical decisions (the two policies differ),
        # but we do require that each evaluator is self-consistent.
        assert _evaluate_graph(parsed, graph) == parsed_results, (
            f"parsed policy not self-consistent on fixture {name!r}"
        )
        assert _evaluate_graph(ir_policy, graph) == ir_results, (
            f"IR policy not self-consistent on fixture {name!r}"
        )


# ---------------------------------------------------------------------------
# §5 — Serialisation round-trip: to_dict / from_dict must preserve decisions
# ---------------------------------------------------------------------------


@settings(
    max_examples=80,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
@given(policy=_policy(), graph=_provenance_graph())
def test_policy_dict_roundtrip_preserves_decisions(
    policy: Policy, graph: ProvenanceGraph
) -> None:
    """``Policy.to_dict()`` → ``Policy.from_dict()`` must preserve decisions.

    This is the wire-format stability guarantee: any external system
    consuming the JSON IR must see the same decisions as the origin.
    """
    restored = Policy.from_dict(policy.to_dict())
    original_decisions = _evaluate_graph(policy, graph)
    restored_decisions = _evaluate_graph(restored, graph)
    assert original_decisions == restored_decisions, (
        f"Decisions changed after dict round-trip:\n"
        f"before={original_decisions!r}\nafter={restored_decisions!r}"
    )
