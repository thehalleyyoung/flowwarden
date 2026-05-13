# Example: PII guard with a LangChain BaseTool shim
#
# Demonstrates that flowwarden policy enforcement works across LangChain-
# shaped tools (duck-typed ``BaseTool`` / ``StructuredTool``).
#
# Run with: PYTHONPATH=. python3 examples/06-langchain-pii-guard.py

from flowwarden import FlowViolation, Label, install
from flowwarden import wrap_langchain_tool
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")

POLICY = "forbid label(pii) flow_to tool(send_email).\n"

SCENARIO = {
    "id": "06-langchain-pii-guard",
    "title": "PII guard with LangChain tool shim",
    "policy": POLICY,
    "expected_violation": True,
    "expected_sink": "send_email",
}


class _LCLookup:
    """Duck-typed LangChain BaseTool: lookup_customer."""

    name = "lookup_customer"
    description = "Look up a customer record by id."

    def invoke(self, payload, config=None):  # noqa: ARG002
        if isinstance(payload, str):
            payload = {"customer_id": payload}
        return f"Customer {payload['customer_id']}: ssn 123-45-6789"


class _LCSendEmail:
    """Duck-typed LangChain BaseTool: send_email."""

    name = "send_email"
    description = "Send an outbound email."

    def invoke(self, payload, config=None):  # noqa: ARG002
        if isinstance(payload, str):
            return {"sent": False}
        return {"sent": True, "to": payload.get("to"), "body_len": len(payload.get("body", ""))}


def run() -> dict:
    clear_registry()

    lookup = wrap_langchain_tool(_LCLookup(), returns=PII)
    sender = wrap_langchain_tool(
        _LCSendEmail(), accepts={"to": "external", "body": "external"}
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
