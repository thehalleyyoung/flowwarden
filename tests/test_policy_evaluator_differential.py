"""Cross-evaluator differential tests for the FW-IFC skeleton policy.

This file implements ``100_STEPS.md`` §40: differential tests across the
Python evaluator, the Rust evaluator (`flowwarden-core/crates/fw_policy`),
the WASM evaluator (`flowwarden-core/crates/fw_wasm`), and — when they
land — the Rego and Cedar lowerings (steps §93, §94).

Scope
-----
Only the *skeleton* policy grammar is differential-tested today.  The full
``.fw`` DSL is implemented only by Python (`flowwarden.policy`); the other
evaluators target the conservative subset documented in
:mod:`flowwarden.experimental.skeleton_policy`.  Differential coverage of
the full DSL belongs to the FW-IFC v0.1 conformance work and lands once
the Rust full-grammar parser and the Rego / Cedar lowerings exist.

Backend availability
--------------------
Each backend is optional and skipped cleanly when its artifact is missing,
so the test file is safe to run in a minimum default install:

* **Python** — always present.
* **Rust** — requires the compiled ``flowwarden_core`` extension
  (``maturin develop --manifest-path flowwarden-core/python/pyproject.toml``).
* **WASM**  — requires both ``flowwarden-core/examples/wasm-demo/fw_wasm.wasm``
  (build with ``flowwarden-core/examples/wasm-demo/build.sh``) and a
  ``node`` binary on ``PATH`` to drive ``WebAssembly.instantiate``.
* **Rego / Cedar** — pending; xfail-marked placeholders so step §40 has a
  durable wiring once the lowerings ship.

A run with two or more backends present must agree on every fixture.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden.experimental import core as _core
from flowwarden.experimental.skeleton_policy import (
    SkeletonEffect,
    SkeletonPolicy,
    SkeletonRule,
)

# ---------------------------------------------------------------------------
# Fixture types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WireRule:
    name: str
    if_label: str
    effect: str  # "allow" | "deny" | "audit"

    def to_json(self) -> dict[str, str]:
        return {"name": self.name, "if_label": self.if_label, "effect": self.effect}


@dataclass(frozen=True)
class WirePolicy:
    rules: tuple[WireRule, ...]

    def to_json(self) -> dict[str, Any]:
        return {"rules": [r.to_json() for r in self.rules]}


@dataclass(frozen=True)
class WireDecision:
    effect: str
    matched_rule: str | None

    @classmethod
    def from_json(cls, blob: dict[str, Any]) -> "WireDecision":
        if "error" in blob:
            raise AssertionError(f"evaluator returned error: {blob['error']}")
        return cls(effect=str(blob["effect"]), matched_rule=blob.get("matched_rule"))


# ---------------------------------------------------------------------------
# Backend implementations
# ---------------------------------------------------------------------------


def _python_eval(policy: WirePolicy, labels: Iterable[str]) -> WireDecision:
    py_policy = SkeletonPolicy(
        rules=[
            SkeletonRule(
                name=r.name,
                if_label=r.if_label,
                effect=SkeletonEffect(r.effect.lower()),
            )
            for r in policy.rules
        ]
    )
    effect, matched = py_policy.evaluate(labels)
    return WireDecision(effect=effect.value, matched_rule=matched)


def _rust_available() -> bool:
    return bool(getattr(_core, "AVAILABLE", False))


def _rust_eval(policy: WirePolicy, labels: Iterable[str]) -> WireDecision:
    rs_policy = _core.Policy()
    for r in policy.rules:
        rs_policy.append_rule(
            _core.Rule(r.name, _core.Label(r.if_label), getattr(_core.Effect, r.effect.capitalize()))
        )
    rs_decision = rs_policy.evaluate(_core.LabelSet(list(labels)))
    name = getattr(rs_decision.effect, "name", str(rs_decision.effect))
    eff = name.rsplit(".", 1)[-1].lower()
    return WireDecision(effect=eff, matched_rule=rs_decision.matched_rule)


_REPO_ROOT = Path(__file__).resolve().parent.parent
_WASM_PATH = _REPO_ROOT / "flowwarden-core" / "examples" / "wasm-demo" / "fw_wasm.wasm"


def _wasm_available() -> bool:
    return _WASM_PATH.is_file() and shutil.which("node") is not None


_NODE_DRIVER = r"""
const fs = require('fs');
const path = process.argv[1];
const reqs = JSON.parse(fs.readFileSync(0, 'utf8'));
(async () => {
  const bytes = fs.readFileSync(path);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const exports = instance.exports;
  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8', { fatal: true });
  const memU8 = () => new Uint8Array(exports.memory.buffer);
  function readString(packed) {
    const ptr = Number(packed >> 32n) >>> 0;
    const len = Number(packed & 0xFFFFFFFFn) >>> 0;
    if (ptr === 0 || len === 0) return '';
    const out = dec.decode(memU8().slice(ptr, ptr + len));
    exports.fw_free(ptr, len);
    return out;
  }
  function callJson(fnName, value) {
    const text = JSON.stringify(value);
    const bytes = enc.encode(text);
    const ptr = exports.fw_alloc(bytes.length);
    memU8().set(bytes, ptr);
    try {
      return JSON.parse(readString(exports[fnName](ptr, bytes.length)));
    } finally {
      exports.fw_free(ptr, bytes.length);
    }
  }
  const out = reqs.map(r => callJson(r.fn, r.input));
  process.stdout.write(JSON.stringify(out));
})().catch(e => { console.error(e && e.stack || String(e)); process.exit(2); });
"""


def _wasm_call_batch(requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drive ``fw_wasm.wasm`` from Node, executing all requests in one process.

    Spawning Node per fixture would dominate test time; this batch shape lets
    a Hypothesis run amortise the WASM instantiation across hundreds of
    inputs while keeping the individual call surface identical to the
    browser bridge in ``flowwarden-core/examples/wasm-demo/demo.js``.
    """
    if not _wasm_available():
        raise RuntimeError("WASM backend not available")
    proc = subprocess.run(
        ["node", "-e", _NODE_DRIVER, str(_WASM_PATH)],
        input=json.dumps(requests).encode("utf-8"),
        capture_output=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            "node WASM driver failed: "
            f"rc={proc.returncode} stderr={proc.stderr.decode('utf-8', 'replace')}"
        )
    return json.loads(proc.stdout.decode("utf-8"))


def _wasm_eval_batch(
    fixtures: list[tuple[WirePolicy, list[str]]],
) -> list[WireDecision]:
    requests = [
        {"fn": "fw_evaluate_policy", "input": {"policy": p.to_json(), "labels": list(ls)}}
        for p, ls in fixtures
    ]
    raw = _wasm_call_batch(requests)
    return [WireDecision.from_json(blob) for blob in raw]


# Backend registry: name -> (availability_predicate, single-eval callable)
_BACKENDS: list[tuple[str, Callable[[], bool], Callable[[WirePolicy, list[str]], WireDecision]]] = [
    ("python", lambda: True, _python_eval),
    ("rust", _rust_available, _rust_eval),
    (
        "wasm",
        _wasm_available,
        lambda p, ls: _wasm_eval_batch([(p, ls)])[0],
    ),
]


def _available_backends() -> list[str]:
    return [name for name, ok, _ in _BACKENDS if ok()]


# ---------------------------------------------------------------------------
# Fixed-fixture parity (cheap, runs without Hypothesis)
# ---------------------------------------------------------------------------


def _empty_policy() -> WirePolicy:
    return WirePolicy(rules=())


_HAND_FIXTURES: list[tuple[WirePolicy, list[str], WireDecision]] = [
    (_empty_policy(), [], WireDecision("allow", None)),
    (_empty_policy(), ["PII"], WireDecision("allow", None)),
    (
        WirePolicy((WireRule("d", "Secret", "deny"),)),
        ["Secret"],
        WireDecision("deny", "d"),
    ),
    (
        WirePolicy((WireRule("d", "Secret", "deny"),)),
        ["PII"],
        WireDecision("allow", None),
    ),
    (
        WirePolicy(
            (WireRule("a", "PII", "audit"), WireRule("d", "Secret", "deny"))
        ),
        ["PII", "Secret"],
        # Deny-overrides: deny wins even if audit matches first.
        WireDecision("deny", "d"),
    ),
    (
        WirePolicy(
            (WireRule("a", "PII", "audit"), WireRule("d", "Secret", "deny"))
        ),
        ["PII"],
        WireDecision("audit", "a"),
    ),
    (
        WirePolicy(
            (
                WireRule("first", "X", "audit"),
                WireRule("second", "X", "allow"),
            )
        ),
        ["X"],
        # First non-deny match wins.
        WireDecision("audit", "first"),
    ),
    (
        WirePolicy(
            (
                WireRule("first-allow", "X", "allow"),
                WireRule("second-audit", "X", "audit"),
            )
        ),
        ["X"],
        WireDecision("allow", "first-allow"),
    ),
    (
        WirePolicy((WireRule("d", "Secret", "deny"),)),
        ["Secret", "Secret", "PII"],
        # Duplicate labels must not change the decision.
        WireDecision("deny", "d"),
    ),
]


@pytest.mark.parametrize(
    "fixture",
    _HAND_FIXTURES,
    ids=[f"hand-{i}" for i in range(len(_HAND_FIXTURES))],
)
def test_hand_fixtures_python_reference(fixture):
    policy, labels, expected = fixture
    assert _python_eval(policy, labels) == expected


@pytest.mark.parametrize(
    "fixture",
    _HAND_FIXTURES,
    ids=[f"hand-{i}" for i in range(len(_HAND_FIXTURES))],
)
@pytest.mark.skipif(not _rust_available(), reason="flowwarden_core extension not built")
def test_hand_fixtures_rust_matches_python(fixture):
    policy, labels, expected = fixture
    assert _rust_eval(policy, labels) == expected


@pytest.mark.parametrize(
    "fixture",
    _HAND_FIXTURES,
    ids=[f"hand-{i}" for i in range(len(_HAND_FIXTURES))],
)
@pytest.mark.skipif(not _wasm_available(), reason="fw_wasm.wasm or node not available")
def test_hand_fixtures_wasm_matches_python(fixture):
    policy, labels, expected = fixture
    [got] = _wasm_eval_batch([(policy, labels)])
    assert got == expected


def test_at_least_python_backend_present():
    assert "python" in _available_backends()


def test_backend_inventory_is_documented():
    """Make sure the registry doesn't silently lose a backend."""
    names = [name for name, _, _ in _BACKENDS]
    assert names == ["python", "rust", "wasm"]


# ---------------------------------------------------------------------------
# Hypothesis-driven N-way differential
# ---------------------------------------------------------------------------


# Identifiers compatible with both the WASM JSON shape and the skeleton
# parsers: ASCII letters/digits/underscore, 1..8 chars.
_id = st.text(
    alphabet=st.characters(
        whitelist_categories=("Ll", "Lu", "Nd"),
        whitelist_characters="_",
        max_codepoint=0x7E,
    ),
    min_size=1,
    max_size=8,
)
_effect = st.sampled_from(["allow", "deny", "audit"])


@st.composite
def _wire_rule(draw) -> WireRule:
    return WireRule(
        name=draw(_id),
        if_label=draw(_id),
        effect=draw(_effect),
    )


@st.composite
def _wire_policy(draw) -> WirePolicy:
    n = draw(st.integers(min_value=0, max_value=8))
    return WirePolicy(rules=tuple(draw(_wire_rule()) for _ in range(n)))


_label_set = st.lists(_id, max_size=6)


def _assert_all_backends_agree(policy: WirePolicy, labels: list[str]) -> None:
    """Run every available backend and demand bit-identical decisions."""
    decisions: dict[str, WireDecision] = {}
    for name, available, fn in _BACKENDS:
        if not available():
            continue
        decisions[name] = fn(policy, labels)
    # Python is always present; pick it as reference.
    ref_name, ref_dec = "python", decisions["python"]
    for name, dec in decisions.items():
        if name == ref_name:
            continue
        assert dec == ref_dec, (
            f"backend {name!r} disagreed with {ref_name!r} on "
            f"policy={policy.to_json()!r} labels={labels!r}: "
            f"{name}={dec!r} vs {ref_name}={ref_dec!r}"
        )


@settings(
    max_examples=120,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
@given(policy=_wire_policy(), labels=_label_set)
def test_python_is_self_consistent(policy: WirePolicy, labels: list[str]) -> None:
    """Two evaluations of the same fixture must agree.  Pure Python guard
    against accidental statefulness slipping into the reference."""
    a = _python_eval(policy, labels)
    b = _python_eval(policy, labels)
    assert a == b


@pytest.mark.skipif(not _rust_available(), reason="flowwarden_core extension not built")
@settings(
    max_examples=80,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)
@given(policy=_wire_policy(), labels=_label_set)
def test_rust_matches_python_generated(policy: WirePolicy, labels: list[str]) -> None:
    assert _rust_eval(policy, labels) == _python_eval(policy, labels)


@pytest.mark.skipif(not _wasm_available(), reason="fw_wasm.wasm or node not available")
def test_wasm_matches_python_batch():
    """One Node subprocess; many fixtures.  Beats per-call WASM startup."""
    rng_seeds = list(range(60))
    fixtures: list[tuple[WirePolicy, list[str]]] = []
    # Deterministic synthesis so this test does not depend on Hypothesis
    # state (we already exercise Hypothesis above for Python<->Rust).
    for s in rng_seeds:
        rules = []
        for i in range((s % 5)):
            rules.append(
                WireRule(
                    name=f"r{i}",
                    if_label=f"L{(s + i) % 3}",
                    effect=["allow", "deny", "audit"][(s + i) % 3],
                )
            )
        policy = WirePolicy(tuple(rules))
        labels = [f"L{(s + j) % 4}" for j in range((s % 4))]
        fixtures.append((policy, labels))

    wasm_decisions = _wasm_eval_batch(fixtures)
    py_decisions = [_python_eval(p, ls) for p, ls in fixtures]
    assert wasm_decisions == py_decisions


@pytest.mark.skipif(
    not (_rust_available() and _wasm_available()),
    reason="N-way differential requires both Rust and WASM backends",
)
def test_three_way_agreement_on_corpus():
    fixtures = [(p, ls) for p, ls, _ in _HAND_FIXTURES]
    py = [_python_eval(p, ls) for p, ls in fixtures]
    rs = [_rust_eval(p, ls) for p, ls in fixtures]
    wa = _wasm_eval_batch(fixtures)
    assert py == rs == wa


# ---------------------------------------------------------------------------
# Flow-graph differential (Python reference vs WASM propagator)
# ---------------------------------------------------------------------------


def _python_propagate_flow_graph(graph: dict[str, Any]) -> dict[str, list[str]]:
    """Reference label-propagation matching the WASM `evaluate_flow_graph_json`
    semantics: each node receives the join of its initial labels with the
    labels of every transitive ancestor reachable through the directed edges.

    Cycles are tolerated.  Output is sorted-deduped for stable comparison.
    """
    nodes: dict[str, set[str]] = {}
    for n in graph["nodes"]:
        nid = n["id"]
        if nid in nodes:
            raise ValueError(f"duplicate node {nid!r}")
        nodes[nid] = set(n.get("initial_labels", []))
    for e in graph["edges"]:
        if e["from"] not in nodes or e["to"] not in nodes:
            raise ValueError(f"unknown node in edge {e!r}")
    # Worklist: keep propagating until labels stabilise.
    work = list(nodes.keys())
    while work:
        u = work.pop()
        src = nodes[u]
        for e in graph["edges"]:
            if e["from"] != u:
                continue
            v = e["to"]
            before = len(nodes[v])
            nodes[v] |= src
            if len(nodes[v]) != before and v not in work:
                work.append(v)
    return {k: sorted(v) for k, v in nodes.items()}


_FLOW_FIXTURES: list[dict[str, Any]] = [
    {
        "name": "linear-chain",
        "policy": {"rules": [{"name": "d", "if_label": "PII", "effect": "deny"}]},
        "graph": {
            "nodes": [
                {"id": "src", "initial_labels": ["PII"]},
                {"id": "mid"},
                {"id": "sink", "is_sink": True},
            ],
            "edges": [{"from": "src", "to": "mid"}, {"from": "mid", "to": "sink"}],
        },
        "expect_any_deny": True,
    },
    {
        "name": "no-flow",
        "policy": {"rules": [{"name": "d", "if_label": "Secret", "effect": "deny"}]},
        "graph": {
            "nodes": [
                {"id": "a", "initial_labels": ["PII"]},
                {"id": "b"},
            ],
            "edges": [],
        },
        "expect_any_deny": False,
    },
    {
        "name": "cycle-converges",
        "policy": {"rules": []},
        "graph": {
            "nodes": [
                {"id": "x", "initial_labels": ["A"]},
                {"id": "y", "initial_labels": ["B"]},
            ],
            "edges": [{"from": "x", "to": "y"}, {"from": "y", "to": "x"}],
        },
        "expect_any_deny": False,
    },
    {
        "name": "diamond-join",
        "policy": {
            "rules": [{"name": "deny-secret", "if_label": "Secret", "effect": "deny"}]
        },
        "graph": {
            "nodes": [
                {"id": "src1", "initial_labels": ["PII"]},
                {"id": "src2", "initial_labels": ["Secret"]},
                {"id": "mid"},
                {"id": "sink", "is_sink": True},
            ],
            "edges": [
                {"from": "src1", "to": "mid"},
                {"from": "src2", "to": "mid"},
                {"from": "mid", "to": "sink"},
            ],
        },
        "expect_any_deny": True,
    },
]


@pytest.mark.parametrize("fixture", _FLOW_FIXTURES, ids=lambda f: f["name"])
def test_python_flow_graph_reference_consistent(fixture):
    """Reference propagator output matches its own re-run."""
    a = _python_propagate_flow_graph(fixture["graph"])
    b = _python_propagate_flow_graph(fixture["graph"])
    assert a == b


@pytest.mark.skipif(not _wasm_available(), reason="fw_wasm.wasm or node not available")
def test_wasm_flow_graph_matches_python_reference():
    requests = [
        {
            "fn": "fw_evaluate_flow_graph",
            "input": {"policy": f["policy"], "graph": f["graph"]},
        }
        for f in _FLOW_FIXTURES
    ]
    results = _wasm_call_batch(requests)
    for fixture, blob in zip(_FLOW_FIXTURES, results):
        assert "error" not in blob, blob
        ref = _python_propagate_flow_graph(fixture["graph"])
        wasm_node_labels = {k: list(v) for k, v in blob["node_labels"].items()}
        assert wasm_node_labels == ref, (
            f"flow-graph divergence on {fixture['name']!r}: "
            f"wasm={wasm_node_labels!r} python={ref!r}"
        )
        assert bool(blob["any_deny"]) == fixture["expect_any_deny"], (
            f"any_deny mismatch on {fixture['name']!r}: "
            f"wasm={blob['any_deny']!r} expected={fixture['expect_any_deny']!r}"
        )


# ---------------------------------------------------------------------------
# Pending backends — wired now so step §40 stays honest as §93/§94 land.
# ---------------------------------------------------------------------------


@pytest.mark.xfail(
    reason="Rego lowering pending — see 100_STEPS.md §93",
    strict=False,
    run=False,
)
def test_rego_lowering_matches_python_reference():
    raise NotImplementedError("Rego lowering not yet shipped (see §93).")


@pytest.mark.xfail(
    reason="Cedar lowering pending — see 100_STEPS.md §94",
    strict=False,
    run=False,
)
def test_cedar_lowering_matches_python_reference():
    raise NotImplementedError("Cedar lowering not yet shipped (see §94).")
