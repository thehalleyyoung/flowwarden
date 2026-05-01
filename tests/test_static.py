"""Tests for the static AST analyser."""
from __future__ import annotations

from pathlib import Path

from flowwarden.static import discover_tools


SAMPLE = '''
from flowwarden import tool, Label

PII = Label("pii", level="confidential")

@tool(returns=PII, accepts={"customer_id": "internal"})
def lookup_customer(customer_id: str):
    return {}

@tool()
def write_billing(addr: str): ...

def not_a_tool(x): pass
'''


def test_discover_tools(tmp_path: Path):
    (tmp_path / "agent.py").write_text(SAMPLE)
    found = discover_tools(tmp_path)
    names = {t.name for t in found}
    assert names == {"lookup_customer", "write_billing"}
    lc = next(t for t in found if t.name == "lookup_customer")
    assert lc.returns == "PII"
    assert lc.accepts == {"customer_id": "'internal'"}
