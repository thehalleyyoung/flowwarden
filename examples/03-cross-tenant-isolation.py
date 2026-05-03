# Example 03: Cross-tenant isolation in a multi-tenant agent
#
# README §Use cases / 2: a value labelled tenant=acme reaches a tool
# stamped tool.tenant == "globex". flowwarden blocks the call and
# emits the cross-tenant edge in the provenance graph.
#
# Run with: PYTHONPATH=. python3 examples/03-cross-tenant-isolation.py

from flowwarden import FlowViolation, Label, install, tool
from flowwarden.tools import clear_registry


ACME_LABEL = Label.from_str("tenant=acme")


POLICY = """
forbid label(tenant=acme) flow_to tool(*) where tool.tenant != "acme".
"""


SCENARIO = {
    "id": "03-cross-tenant-isolation",
    "title": "Cross-tenant isolation between agent tools",
    "policy": POLICY,
    "expected_violation": True,
    "expected_sink": "vector_search_globex",
}


def run() -> dict:
    clear_registry()

    @tool(returns=ACME_LABEL, name="customer_lookup_acme")
    def customer_lookup_acme(customer_id: str) -> str:
        return f"acme customer {customer_id}: spend tier gold"

    @tool(
        accepts={"query": "external", "__attrs__": {"tenant": "globex"}},
        name="vector_search_globex",
    )
    def vector_search_globex(query: str) -> list[str]:
        return ["globex doc 1", "globex doc 2"]

    raised = False
    violation = ""
    with install(POLICY) as agent:
        record = customer_lookup_acme("c-acme-7")
        try:
            vector_search_globex(query=record)
        except FlowViolation as exc:
            raised = True
            violation = str(exc)
    cross_tenant_nodes = [
        n for n in agent.graph.nodes
        if n.name == "vector_search_globex" and n.policy_decision == "FORBID"
    ]
    return {
        "raised": raised,
        "violation_text": violation,
        "graph": agent.graph,
        "decisions": agent.decisions,
        "cross_tenant_nodes": cross_tenant_nodes,
    }


if __name__ == "__main__":
    result = run()
    print("Cross-tenant FlowViolation raised:", result["raised"])
    print("Forbidden nodes recorded:", len(result["cross_tenant_nodes"]))
    print()
    print(result["violation_text"])
