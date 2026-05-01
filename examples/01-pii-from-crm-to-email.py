# Example: PII leaking from CRM to outbound email
#
# Minimal end-to-end demonstration of the v0 vertical slice.
# Run with: PYTHONPATH=. python3 examples/01-pii-from-crm-to-email.py

from flowwarden import Label, install, tool, FlowViolation

PII = Label("pii", level="confidential")


@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:
    return f"Customer {customer_id}: ssn 123-45-6789"


@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:
    return None


POLICY = "forbid label(pii) flow_to tool(send_email).\n"


if __name__ == "__main__":
    with install(POLICY) as run:
        record = lookup_customer("c-42")
        rewritten = run.llm_call(f"Draft an email body using: {record}")
        try:
            send_email(to="audit@example.com", body=rewritten)
        except FlowViolation as exc:
            print(exc)
        print()
        print("Provenance graph nodes:")
        for n in run.graph.nodes:
            print(" ", n.kind, n.id, n.name, "->", n.policy_decision)
