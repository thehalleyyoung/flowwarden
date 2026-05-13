"""Allowed flow fixture: PII into the summariser is policy-permitted.

The analyser still records the flow (so attestations show coverage),
but emits zero violations.
"""
from flowwarden import tool, Label

PII = Label("pii", level="confidential")


@tool(returns=PII)
def lookup_customer(cid: str) -> str:
    return f"Customer {cid}: ssn 000-00-0000"


@tool()
def summariser(body: str) -> str:
    return body[:40]


def safe_summary(cid: str) -> None:
    record = lookup_customer(cid)
    summariser(body=record)
