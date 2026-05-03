"""Tests for the static AST analyser with strict numeric thresholds."""
from __future__ import annotations

from pathlib import Path

from flowwarden.static import discover_tools, analyse_flows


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


FIXTURES = Path(__file__).parent / "fixtures"


def test_discover_tools(tmp_path: Path):
    (tmp_path / "agent.py").write_text(SAMPLE)
    found = discover_tools(tmp_path)
    # Strict numeric: exactly 2 tools, no more, no less.
    assert len(found) == 2
    names = {t.name for t in found}
    assert names == {"lookup_customer", "write_billing"}
    lc = next(t for t in found if t.name == "lookup_customer")
    assert lc.returns == "PII"
    assert lc.accepts == {"customer_id": "'internal'"}
    # Line numbers are concrete; lookup_customer is the 6th line of SAMPLE.
    assert lc.line == 7  # leading newline + def at line 7


def test_discover_tools_ignores_non_decorated(tmp_path: Path):
    (tmp_path / "agent.py").write_text(SAMPLE)
    found = discover_tools(tmp_path)
    names = {t.name for t in found}
    assert "not_a_tool" not in names


def test_discover_tools_skips_unparseable(tmp_path: Path):
    (tmp_path / "ok.py").write_text(SAMPLE)
    (tmp_path / "broken.py").write_text("def !!!syntax error\n")
    found = discover_tools(tmp_path)
    # Broken file is silently skipped; the good file's 2 tools remain.
    assert len(found) == 2


def test_discover_tools_real_fixture(tmp_path: Path):
    src = (FIXTURES / "agent_app.py").read_text()
    (tmp_path / "agent.py").write_text(src)
    found = discover_tools(tmp_path)
    names = {t.name for t in found}
    # Numeric threshold: exactly 5 @tool-decorated functions in fixture.
    assert len(found) == 5, f"expected 5 tools in agent_app.py, got {len(found)}: {names}"
    assert names == {
        "lookup_customer",
        "read_api_key",
        "summariser",
        "send_email",
        "write_log",
    }
    # Verify label hints propagate from module-level Label assignments.
    lc = next(t for t in found if t.name == "lookup_customer")
    assert lc.returns == "PII"
    assert any(h.name == "pii" for h in lc.return_labels)
    rk = next(t for t in found if t.name == "read_api_key")
    assert any(h.name == "secret" for h in rk.return_labels)


def test_analyse_flows_real_fixture_finds_pii_leaks(tmp_path: Path):
    src = (FIXTURES / "agent_app.py").read_text()
    (tmp_path / "agent.py").write_text(src)
    result = analyse_flows(tmp_path)
    # The fixture has 4 PII handlers (direct/fstring/format/concat) +
    # 1 SECRET handler = 5 leaking flows into send_email.
    leaks_to_email = [
        f for f in result.flows if f.sink_tool == "send_email"
    ]
    assert len(leaks_to_email) >= 5, (
        f"expected >= 5 send_email sink flows, got {len(leaks_to_email)}"
    )
    pii_leaks = [f for f in leaks_to_email if "pii" in f.label_names()]
    secret_leaks = [f for f in leaks_to_email if "secret" in f.label_names()]
    assert len(pii_leaks) >= 4
    assert len(secret_leaks) >= 1
