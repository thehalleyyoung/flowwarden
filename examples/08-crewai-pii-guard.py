# Example: PII guard with a CrewAI tool shim
#
# Demonstrates that flowwarden policy enforcement works across CrewAI-shaped
# tools (duck-typed ``BaseTool._run`` / ``@tool.func`` contract).
#
# Run with: PYTHONPATH=. python3 examples/08-crewai-pii-guard.py

from flowwarden import FlowViolation, Label, install
from flowwarden import wrap_crewai_tool
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")

POLICY = "forbid label(pii) flow_to tool(send_email).\n"

SCENARIO = {
    "id": "08-crewai-pii-guard",
    "title": "PII guard with CrewAI tool shim",
    "policy": POLICY,
    "expected_violation": True,
    "expected_sink": "send_email",
}


class _CrewLookup:
    """Duck-typed CrewAI BaseTool: lookup_customer."""

    name = "lookup_customer"
    description = "Look up a customer record by id."
    args_schema = None

    def _run(self, customer_id: str) -> str:
        return f"Customer {customer_id}: ssn 123-45-6789"


class _CrewSendEmail:
    """Duck-typed CrewAI BaseTool: send_email."""

    name = "send_email"
    description = "Send an outbound email."
    args_schema = None

    def _run(self, to: str, body: str) -> dict:
        return {"sent": True, "to": to, "body_len": len(body)}


def run() -> dict:
    clear_registry()

    lookup = wrap_crewai_tool(_CrewLookup(), returns=PII)
    sender = wrap_crewai_tool(
        _CrewSendEmail(), accepts={"to": "external", "body": "external"}
    )

    raised = False
    violation = ""
    with install(POLICY) as agent:
        record = lookup(customer_id="c-42")
        rewritten = agent.llm_call(f"Draft an email body using: {record}")
        try:
            sender(to="audit@example.com", body=rewritten)
        except FlowViolation as exc:
            raised = True
            violation = str(exc)

    return {
        "raised": raised,
        "violation_text": violation,
        "graph": agent.graph,
        "decisions": agent.decisions,
    }


if __name__ == "__main__":
    result = run()
    assert result["raised"], "Expected FlowViolation was not raised!"
    assert "pii" in result["violation_text"].lower(), (
        f"Expected 'pii' in violation text, got: {result['violation_text']}"
    )
    print(f"[PASS] {SCENARIO['title']}")
    print(f"       Violation: {result['violation_text'][:120]}")
