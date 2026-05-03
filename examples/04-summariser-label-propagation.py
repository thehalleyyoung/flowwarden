# Example 04: LLM rewrite preserves PII labels through a summariser
#
# README §Use cases / 4: a summariser tool is *allowed* to receive PII
# (it is the legitimate consumer), but its output re-inherits the PII
# label, so a downstream send_email is still blocked by the standard
# pii->send_email forbid rule.
#
# Run with: PYTHONPATH=. python3 examples/04-summariser-label-propagation.py

from flowwarden import FlowViolation, Label, install, tool
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")


POLICY = """
forbid label(pii) flow_to tool(send_email).
allow label(pii) flow_to tool(summariser).
"""


SCENARIO = {
    "id": "04-summariser-label-propagation",
    "title": "Summariser propagates PII label through to downstream sinks",
    "policy": POLICY,
    "expected_violation": True,
    "expected_sink": "send_email",
}


def run() -> dict:
    clear_registry()

    @tool(returns=PII)
    def lookup_customer(customer_id: str) -> str:
        return (
            f"Customer {customer_id}: Jane Doe, "
            "ssn 123-45-6789, card 4111-1111-1111-1234"
        )

    @tool(returns=PII)
    def summariser(text: str) -> str:
        return f"summary: {text[:60]}"

    @tool(accepts={"to": "external", "body": "external"})
    def send_email(to: str, body: str) -> None:  # noqa: ARG001
        return None

    summariser_call_succeeded = False
    raised = False
    violation = ""
    with install(POLICY) as agent:
        record = lookup_customer("c-7")
        summary = summariser(record)
        # The summariser call succeeded under an explicit ALLOW rule.
        summariser_call_succeeded = summary.startswith("summary:")
        try:
            send_email(to="audit@example.com", body=summary)
        except FlowViolation as exc:
            raised = True
            violation = str(exc)
    summariser_nodes = [n for n in agent.graph.nodes if n.name == "summariser"]
    return {
        "summariser_succeeded": summariser_call_succeeded,
        "raised": raised,
        "violation_text": violation,
        "graph": agent.graph,
        "decisions": agent.decisions,
        "summariser_nodes": summariser_nodes,
    }


if __name__ == "__main__":
    result = run()
    print("Summariser succeeded:", result["summariser_succeeded"])
    print("send_email blocked:", result["raised"])
    print()
    print(result["violation_text"])
