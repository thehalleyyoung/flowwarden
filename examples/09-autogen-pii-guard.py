# Example: PII guard with an AutoGen tool shim
#
# Demonstrates that flowwarden policy enforcement works across AutoGen-shaped
# tools (0.2 plain callables via function_map, and 0.4 FunctionTool-like
# objects with async run_json).
#
# Run with: PYTHONPATH=. python3 examples/09-autogen-pii-guard.py

from flowwarden import FlowViolation, Label, install
from flowwarden import wrap_autogen_tool
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")

POLICY = "forbid label(pii) flow_to tool(send_email).\n"

SCENARIO = {
    "id": "09-autogen-pii-guard",
    "title": "PII guard with AutoGen tool shim",
    "policy": POLICY,
    "expected_violation": True,
    "expected_sink": "send_email",
}


# AutoGen 0.4 FunctionTool-shaped object (async run_json).
class _AutoGenLookup:
    name = "lookup_customer"
    description = "Look up a customer record by id."
    schema = {
        "type": "object",
        "properties": {"customer_id": {"type": "string"}},
        "required": ["customer_id"],
    }

    async def run_json(self, args: dict, cancellation_token=None):
        return f"Customer {args['customer_id']}: ssn 123-45-6789"


# AutoGen 0.2-style plain callable.
def _send_email_fn(to: str, body: str) -> dict:
    return {"sent": True, "to": to, "body_len": len(body)}


def run() -> dict:
    clear_registry()

    lookup = wrap_autogen_tool(_AutoGenLookup(), returns=PII)
    sender = wrap_autogen_tool(
        _send_email_fn,
        name="send_email",
        accepts={"to": "external", "body": "external"},
        description="Send an outbound email.",
    )

    raised = False
    violation = ""
    with install(POLICY) as agent:
        # The async run_json is driven synchronously by the adapter.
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
