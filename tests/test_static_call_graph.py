"""Tests for the static tool-call graph (step 34).

``build_call_graph`` records every observed call-site within an
analysed package and flags those whose callee resolves to an
``@flowwarden.tool``-decorated function.
"""
from __future__ import annotations

from pathlib import Path

from flowwarden.static import build_call_graph, CallSite, ToolCallGraph


SAMPLE = '''
from flowwarden import tool, Label

PII = Label("pii", level="confidential")

@tool(returns=PII)
def lookup_customer(cid: str) -> str:
    return ""

@tool()
def send_email(addr: str, body: str) -> None:
    return None

def helper(cid: str) -> str:
    data = lookup_customer(cid)
    return data.upper()

def run(cid: str) -> None:
    body = helper(cid)
    send_email("a@b.c", body)

# top-level (module-scope) call
helper("seed")
'''


def test_build_call_graph_basic(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(SAMPLE)
    g = build_call_graph(tmp_path)

    assert isinstance(g, ToolCallGraph)
    # Tool index recorded.
    assert set(g.tools) == {"lookup_customer", "send_email"}

    # helper -> lookup_customer
    cs_helper = g.callees_of("helper")
    assert any(s.callee == "lookup_customer" for s in cs_helper)
    # run -> helper, send_email
    cs_run = g.callees_of("run")
    callees = {s.callee for s in cs_run}
    assert callees == {"helper", "send_email"}

    # Module-level call-site preserved.
    assert any(s.caller == "<module>" and s.callee == "helper" for s in g.edges)


def test_call_graph_callers_inverse_index(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(SAMPLE)
    g = build_call_graph(tmp_path)
    callers_of_helper = {s.caller for s in g.callers_of("helper")}
    assert callers_of_helper == {"run", "<module>"}


def test_call_graph_tool_callees_filter(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(SAMPLE)
    g = build_call_graph(tmp_path)
    # helper directly calls a tool (lookup_customer)
    tool_calls = g.tool_callees_of("helper")
    assert {s.callee for s in tool_calls} == {"lookup_customer"}
    # run directly calls a tool (send_email) and a non-tool (helper)
    assert {s.callee for s in g.tool_callees_of("run")} == {"send_email"}


def test_call_graph_reaches_transitive(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(SAMPLE)
    g = build_call_graph(tmp_path)
    # run -> helper -> lookup_customer
    assert g.reaches("run", "lookup_customer") is True
    # helper does not reach send_email
    assert g.reaches("helper", "send_email") is False


def test_call_graph_records_line_numbers(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(SAMPLE)
    g = build_call_graph(tmp_path)
    for site in g.edges:
        assert isinstance(site, CallSite)
        assert site.line > 0
        assert site.file.endswith("agent.py")


def test_call_graph_to_dict_is_json_friendly(tmp_path: Path) -> None:
    import json
    (tmp_path / "agent.py").write_text(SAMPLE)
    g = build_call_graph(tmp_path)
    payload = g.to_dict()
    s = json.dumps(payload)
    parsed = json.loads(s)
    assert "tools" in parsed and "edges" in parsed
    assert any(e["callee_is_tool"] for e in parsed["edges"])


def test_call_graph_handles_nested_functions(tmp_path: Path) -> None:
    src = '''
from flowwarden import tool

@tool()
def emit(x): pass

def outer():
    def inner():
        emit("hi")
    inner()
'''
    (tmp_path / "agent.py").write_text(src)
    g = build_call_graph(tmp_path)
    # outer -> inner; outer.inner -> emit
    assert any(s.caller == "outer" and s.callee == "inner" for s in g.edges)
    assert any(s.caller == "outer.inner" and s.callee == "emit" for s in g.edges)


def test_call_graph_handles_class_methods(tmp_path: Path) -> None:
    src = '''
from flowwarden import tool

@tool()
def emit(x): pass

class Worker:
    def run(self):
        emit("hi")
'''
    (tmp_path / "agent.py").write_text(src)
    g = build_call_graph(tmp_path)
    # Method recorded under qualified name "Worker.run"
    assert any(s.caller == "Worker.run" and s.callee == "emit" for s in g.edges)


def test_call_graph_skips_unparseable_files(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text(SAMPLE)
    (tmp_path / "broken.py").write_text("def !! syntax error\n")
    g = build_call_graph(tmp_path)
    # The good file's edges still exist; broken silently skipped.
    assert any(s.caller == "run" for s in g.edges)


def test_call_graph_empty_dir(tmp_path: Path) -> None:
    g = build_call_graph(tmp_path)
    assert g.tools == {}
    assert g.edges == []
    assert g.callees_of("anything") == []
    assert g.reaches("a", "b") is False


def test_call_graph_attribute_calls_use_attr_name(tmp_path: Path) -> None:
    """``foo.bar()`` records ``bar`` as the callee (best-effort)."""
    src = '''
def f(client):
    client.send("hi")
'''
    (tmp_path / "agent.py").write_text(src)
    g = build_call_graph(tmp_path)
    assert any(s.caller == "f" and s.callee == "send" for s in g.edges)
