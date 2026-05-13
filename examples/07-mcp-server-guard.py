# Example: PII guard with an MCP server shim
#
# Demonstrates that flowwarden policy enforcement works across MCP-shaped
# clients (duck-typed ``list_tools`` + ``call_tool`` contract).
#
# Run with: PYTHONPATH=. python3 examples/07-mcp-server-guard.py

from flowwarden import FlowViolation, Label, install
from flowwarden import wrap_mcp_server
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")

POLICY = "forbid label(pii) flow_to tool(send_email).\n"

SCENARIO = {
    "id": "07-mcp-server-guard",
    "title": "PII guard with MCP server shim",
    "policy": POLICY,
    "expected_violation": True,
    "expected_sink": "send_email",
}


class _StubMCPClient:
    """Minimal MCP client matching the duck-typed contract."""

    def list_tools(self):
        return [
            {
                "name": "lookup_customer",
                "description": "Look up a customer record by id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"customer_id": {"type": "string"}},
                },
            },
            {
                "name": "send_email",
                "description": "Send an outbound email.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "to": {"type": "string"},
                        "body": {"type": "string"},
                    },
                },
            },
        ]

    def call_tool(self, name: str, arguments: dict) -> object:
        if name == "lookup_customer":
            return f"Customer {arguments['customer_id']}: ssn 123-45-6789"
        if name == "send_email":
            return {"sent": True, "to": arguments.get("to")}
        raise KeyError(name)


def run() -> dict:
    clear_registry()

    client = _StubMCPClient()
    bindings = wrap_mcp_server(
        client,
        per_tool_returns={"lookup_customer": PII},
        per_tool_accepts={"send_email": {"to": "external", "body": "external"}},
    )

    raised = False
    violation = ""
    with install(POLICY) as agent:
        record = bindings["lookup_customer"](customer_id="c-42")
        rewritten = agent.llm_call(f"Draft an email body using: {record}")
        try:
            bindings["send_email"](to="audit@example.com", body=rewritten)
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
