# A realistic mini agent with two PII leaks the static analyser must catch.

from flowwarden import tool, Label

PII = Label("pii", level="confidential")
SECRET = Label("secret", level="restricted")


@tool(returns=PII)
def lookup_customer(customer_id: str) -> str:
    return f"Customer {customer_id}: ssn 123-45-6789"


@tool(returns=SECRET)
def read_api_key(name: str) -> str:
    return "sk-deadbeef"


@tool()
def summariser(body: str) -> str:
    return body[:80]


@tool(accepts={"to": "external", "body": "external"})
def send_email(to: str, body: str) -> None:
    return None


@tool()
def write_log(line: str) -> None:
    return None


def handler_violation_direct(cid: str) -> None:
    record = lookup_customer(cid)
    send_email(to="audit@example.com", body=record)


def handler_violation_via_fstring(cid: str) -> None:
    record = lookup_customer(cid)
    body = f"Hello, here is your record: {record}"
    send_email(to="audit@example.com", body=body)


def handler_violation_via_format(cid: str) -> None:
    record = lookup_customer(cid)
    body = "preamble {}".format(record)
    send_email(to="user@example.com", body=body)


def handler_violation_via_concat(cid: str) -> None:
    record = lookup_customer(cid)
    body = "intro: " + record + " // end"
    send_email(to="user@example.com", body=body)


def handler_secret_to_email(name: str) -> None:
    key = read_api_key(name)
    send_email(to="ops@example.com", body=key)


def handler_safe_summary(cid: str) -> None:
    # Allowed by policy: PII may flow into the summariser.
    record = lookup_customer(cid)
    summariser(record)


def handler_no_flow() -> None:
    write_log("just a literal, nothing flows here")
