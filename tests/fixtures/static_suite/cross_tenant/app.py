"""Cross-tenant data leak fixture.

A record originating from tenant ``acme`` must not reach a writer that
serves tenant ``beta``. The label carries a ``tenant`` attribute and the
policy's ``label(tenant=acme)`` predicate selects only those flows.
"""
from flowwarden import tool, Label  # noqa: F401  (Label kept for symmetry)


@tool(returns="tenant=acme")
def read_acme_record(rid: str) -> str:
    return f"acme/{rid}"


@tool()
def beta_writer(payload: str) -> None:
    return None


def cross_tenant_leak(rid: str) -> None:
    rec = read_acme_record(rid)
    beta_writer(payload=rec)
