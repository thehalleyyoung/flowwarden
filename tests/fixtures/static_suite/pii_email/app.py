"""PII -> outbound email leak fixture.

The static analyser must catch *both* call sites that reach
``send_email`` carrying the ``pii`` label, regardless of whether the
record is forwarded directly or first interpolated into an f-string.
"""
from flowwarden import tool, Label

PII = Label("pii", level="confidential")


@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:
    return f"Customer {customer_id}: ssn 123-45-6789"


@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:
    return None


def leak_direct(cid: str) -> None:
    record = lookup_customer(cid)
    send_email(to="audit@example.com", body=record)


def leak_via_fstring(cid: str) -> None:
    record = lookup_customer(cid)
    body = f"Hi, your record: {record}"
    send_email(to="audit@example.com", body=body)
