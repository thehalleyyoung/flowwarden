# Example: PII leaking from CRM to outbound email
#
# Minimal end-to-end demonstration of the v0 vertical slice.
# Run with: PYTHONPATH=. python3 examples/01-pii-from-crm-to-email.py

from flowwarden import FlowViolation, Label, install, tool
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")


POLICY = "forbid label(pii) flow_to tool(send_email).\n"


SCENARIO = {
    "id": "01-pii-from-crm-to-email",
    "title": "PII leaking from CRM to outbound email",
    "policy": POLICY,
    "expected_violation": True,
    "expected_sink": "send_email",
}


def run() -> dict:
    clear_registry()

    @tool(returns=PII)
    def lookup_customer(customer_id: str) -> str:
        return f"Customer {customer_id}: ssn 123-45-6789"

    @tool(accepts={"to": "external", "body": "external"})
    def send_email(to: str, body: str) -> None:  # noqa: ARG001
        return None

    raised = False
    violation = ""
    with install(POLICY) as agent:
        record = lookup_customer("c-42")
        rewritten = agent.llm_call(f"Draft an email body using: {record}")
        try:
            send_email(to="audit@example.com", body=rewritten)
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
    print("FlowViolation raised:", result["raised"])
    print()
    print(result["violation_text"])
    print()
    print("Provenance graph nodes:")
    for n in result["graph"].nodes:
        print(" ", n.kind, n.id, n.name, "->", n.policy_decision)
