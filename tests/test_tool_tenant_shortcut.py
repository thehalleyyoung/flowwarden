"""Regression tests for step #29 in docs/100_STEPS.md.

The ``@tool(tenant=...)`` shortcut is the ergonomic spelling of the
multi-tenant isolation pattern: declaring a tool's tenant once should

  1. tag every value the tool returns with a ``tenant=<value>`` label,
     so downstream sinks see the tenant in the data flow;
  2. set ``accepts['__attrs__']['tenant']`` so policy rules of the form
     ``where tool.tenant != "..."`` evaluate against the right tenant
     when the decorated tool is the *sink*.

These tests pin both behaviours and the validation around them.
"""
from __future__ import annotations

import pytest

from flowwarden import FlowViolation, Label, install, tool
from flowwarden.labels import LabelSet
from flowwarden.tools import clear_registry


@pytest.fixture(autouse=True)
def _clean_registry():
    clear_registry()
    yield
    clear_registry()


def test_tenant_shortcut_sets_attrs_metadata() -> None:
    @tool(tenant="acme")
    def lookup(customer_id: str) -> str:
        return f"acme:{customer_id}"

    spec = lookup.__flowwarden_tool__
    assert spec.accepts["__attrs__"]["tenant"] == "acme"


def test_tenant_shortcut_tags_returns_with_tenant_label() -> None:
    @tool(tenant="acme")
    def lookup() -> str:
        return "value"

    declared = lookup.__flowwarden_tool__.declared_labels()
    names = {(lbl.name, dict(lbl.attrs).get("tenant")) for lbl in declared.returns}
    assert ("tenant", "acme") in names


def test_tenant_shortcut_preserves_existing_returns_label() -> None:
    PII = Label("pii")

    @tool(tenant="acme", returns=PII)
    def lookup() -> str:
        return "value"

    declared = lookup.__flowwarden_tool__.declared_labels()
    by_name = {lbl.name for lbl in declared.returns}
    assert "pii" in by_name
    assert "tenant" in by_name


def test_tenant_shortcut_preserves_dynamic_returns_callable() -> None:
    PII = Label("pii")

    def dynamic_returns(tr) -> LabelSet:
        return LabelSet({PII})

    @tool(tenant="acme", returns=dynamic_returns)
    def lookup() -> str:
        return "value"

    spec = lookup.__flowwarden_tool__
    declared = spec.declared_labels()
    assert declared.returns_is_dynamic is True

    derived = spec.labels_for_result(args=(), kwargs={}, result="x")
    names = {lbl.name for lbl in derived}
    assert "pii" in names
    assert "tenant" in names
    tenant_lbl = next(lbl for lbl in derived if lbl.name == "tenant")
    assert dict(tenant_lbl.attrs).get("tenant") == "acme"


def test_tenant_shortcut_merges_with_explicit_accepts() -> None:
    PII = Label("pii")

    @tool(tenant="acme", accepts={"q": PII})
    def search(q: str) -> str:
        return q

    spec = search.__flowwarden_tool__
    assert spec.accepts["__attrs__"]["tenant"] == "acme"
    assert "q" in spec.accepts


def test_tenant_shortcut_rejects_conflicting_explicit_attrs() -> None:
    with pytest.raises(ValueError, match=r"conflicts"):
        @tool(tenant="acme", accepts={"__attrs__": {"tenant": "globex"}})
        def search(q: str) -> str:  # pragma: no cover
            return q


def test_tenant_shortcut_rejects_empty_string() -> None:
    with pytest.raises(ValueError):
        @tool(tenant="")
        def f() -> None:  # pragma: no cover
            return None


def test_tenant_shortcut_rejects_non_string() -> None:
    with pytest.raises(ValueError):
        @tool(tenant=123)  # type: ignore[arg-type]
        def f() -> None:  # pragma: no cover
            return None


def test_tenant_shortcut_end_to_end_blocks_cross_tenant_flow() -> None:
    POLICY = (
        'forbid label(tenant=acme) flow_to tool(*) '
        'where tool.tenant != "acme".'
    )

    @tool(tenant="acme", name="customer_lookup_acme")
    def customer_lookup_acme(customer_id: str) -> str:
        return f"acme:{customer_id}"

    @tool(tenant="globex", accepts={"query": "external"}, name="vector_search_globex")
    def vector_search_globex(query: str) -> list[str]:  # pragma: no cover - blocked
        return ["doc"]

    raised = False
    with install(POLICY) as agent:
        record = customer_lookup_acme("c-7")
        try:
            vector_search_globex(query=record)
        except FlowViolation:
            raised = True
    assert raised, "cross-tenant flow should have been blocked"
    forbid_nodes = [
        n for n in agent.graph.nodes
        if n.name == "vector_search_globex" and n.policy_decision == "FORBID"
    ]
    assert forbid_nodes, "expected a FORBID node for the globex sink"


def test_tenant_shortcut_same_tenant_is_allowed() -> None:
    POLICY = (
        'forbid label(tenant=acme) flow_to tool(*) '
        'where tool.tenant != "acme".'
    )

    @tool(tenant="acme", name="customer_lookup_acme2")
    def customer_lookup(customer_id: str) -> str:
        return f"acme:{customer_id}"

    @tool(tenant="acme", accepts={"query": "external"}, name="vector_search_acme")
    def vector_search(query: str) -> list[str]:
        return ["doc"]

    with install(POLICY):
        rec = customer_lookup("c-1")
        out = vector_search(query=rec)
        assert out == ["doc"]
