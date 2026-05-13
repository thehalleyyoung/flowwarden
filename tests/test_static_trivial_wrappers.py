"""Tests for trivial-wrapper resolution (step 35).

A "trivial wrapper" is a single-statement passthrough such as::

    def f(*a, **kw): return g(*a, **kw)

The static analyser collapses calls to ``f`` so they're treated as
direct calls to ``g``. This is essential for any code that hides a
``@flowwarden.tool`` behind a small adapter — without resolution the
labels never reach the call graph or the flow analysis.
"""
from __future__ import annotations

from pathlib import Path

from flowwarden.static import (
    analyse_flows,
    build_call_graph,
    find_trivial_wrappers,
    resolve_trivial_wrapper,
)


# ---------------------------------------------------------------------------
# find_trivial_wrappers
# ---------------------------------------------------------------------------


def test_finds_classic_starargs_wrapper(tmp_path: Path) -> None:
    src = '''
def w(*a, **kw):
    return target(*a, **kw)

def target(x):
    return x
'''
    (tmp_path / "m.py").write_text(src)
    wm = find_trivial_wrappers(tmp_path)
    assert wm == {"w": "target"}


def test_finds_named_positional_passthrough(tmp_path: Path) -> None:
    src = '''
def w(x, y, z):
    return target(x, y, z)
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {"w": "target"}


def test_finds_named_kwarg_passthrough(tmp_path: Path) -> None:
    src = '''
def w(x, y):
    return target(x=x, y=y)
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {"w": "target"}


def test_tolerates_leading_docstring(tmp_path: Path) -> None:
    src = '''
def w(*a, **kw):
    """Docstring."""
    return target(*a, **kw)
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {"w": "target"}


def test_rejects_partial_arg_forwarding(tmp_path: Path) -> None:
    src = '''
def w(x, y):
    return target(x)        # y dropped — NOT a wrapper

def w2(x, y):
    return target(x, y, 1)  # extra literal — NOT a wrapper
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {}


def test_rejects_multi_statement_body(tmp_path: Path) -> None:
    src = '''
def w(*a, **kw):
    log("calling")
    return target(*a, **kw)
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {}


def test_rejects_self_recursive_wrapper(tmp_path: Path) -> None:
    src = '''
def w(*a, **kw):
    return w(*a, **kw)
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {}


def test_rejects_attribute_target_only_when_unnamed(tmp_path: Path) -> None:
    """``return mod.target(*a, **kw)`` resolves to the attr name 'target'."""
    src = '''
def w(*a, **kw):
    return mod.target(*a, **kw)
'''
    (tmp_path / "m.py").write_text(src)
    # We use the attribute leaf as the resolved name (matches _call_name).
    assert find_trivial_wrappers(tmp_path) == {"w": "target"}


def test_finds_mixed_positional_vararg_kwarg_passthrough(tmp_path: Path) -> None:
    """Form 4: def f(x, y, *a, **k): return g(x, y, *a, **k)."""
    src = '''
def w(x, y, *a, **k):
    return target(x, y, *a, **k)
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {"w": "target"}


def test_finds_single_positional_vararg_kwarg_passthrough(tmp_path: Path) -> None:
    """Form 4 with one positional: def f(x, *a, **k): return g(x, *a, **k)."""
    src = '''
def w(x, *a, **k):
    return target(x, *a, **k)
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {"w": "target"}


def test_rejects_mixed_with_dropped_positional(tmp_path: Path) -> None:
    """Mixed form does not match if a positional arg is dropped."""
    src = '''
def w(x, y, *a, **k):
    return target(x, *a, **k)   # y dropped
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {}


def test_finds_kwonly_only_passthrough(tmp_path: Path) -> None:
    """Form 5: def f(*, x, y): return g(x=x, y=y)."""
    src = '''
def w(*, x, y):
    return target(x=x, y=y)
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {"w": "target"}


def test_rejects_kwonly_with_dropped_arg(tmp_path: Path) -> None:
    """Kwonly form does not match if an arg is dropped."""
    src = '''
def w(*, x, y):
    return target(x=x)   # y dropped
'''
    (tmp_path / "m.py").write_text(src)
    assert find_trivial_wrappers(tmp_path) == {}


# ---------------------------------------------------------------------------
# resolve_trivial_wrapper (transitive)
# ---------------------------------------------------------------------------


def test_resolve_transitive_chain(tmp_path: Path) -> None:
    src = '''
def a(*x, **k): return b(*x, **k)
def b(*x, **k): return c(*x, **k)
def c(x): return x
'''
    (tmp_path / "m.py").write_text(src)
    wm = find_trivial_wrappers(tmp_path)
    assert resolve_trivial_wrapper("a", wm) == "c"
    assert resolve_trivial_wrapper("b", wm) == "c"
    # c is not a wrapper itself
    assert resolve_trivial_wrapper("c", wm) is None
    # unknown name
    assert resolve_trivial_wrapper("nope", wm) is None


def test_resolve_handles_cycle(tmp_path: Path) -> None:
    # Synthetic cycle (the AST detector won't actually emit one for real
    # source — we build it by hand to exercise the safeguard).
    cyclic = {"a": "b", "b": "a"}
    assert resolve_trivial_wrapper("a", cyclic) is None
    assert resolve_trivial_wrapper("b", cyclic) is None


# ---------------------------------------------------------------------------
# Flow analysis sees through wrappers
# ---------------------------------------------------------------------------


FLOW_SAMPLE = '''
from flowwarden import tool, Label

PII = Label("pii", level="confidential")

@tool(returns=PII)
def get_customer(cid):
    return ""

@tool()
def send_email(addr, body):
    return None

# Trivial wrapper around a labelled tool
def lookup(cid):
    return get_customer(cid)

def run(cid):
    body = lookup(cid)
    send_email("a@b.c", body=body)
'''


def test_flows_see_through_wrapper(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(FLOW_SAMPLE)
    res = analyse_flows(tmp_path)
    # Flow recorded as get_customer -> send_email despite the wrapper.
    pii_flows = [
        f for f in res.flows
        if f.sink_tool == "send_email" and "pii" in f.label_names()
    ]
    assert pii_flows, f"expected a PII flow, got {res.flows!r}"
    assert any(f.source_tool == "get_customer" for f in pii_flows)


def test_flows_see_through_transitive_wrappers(tmp_path: Path) -> None:
    src = '''
from flowwarden import tool, Label

PII = Label("pii")

@tool(returns=PII)
def get_customer(cid):
    return ""

@tool()
def send_email(addr, body):
    return None

def w1(c): return w2(c)
def w2(c): return get_customer(c)

def run(c):
    body = w1(c)
    send_email("a@b.c", body=body)
'''
    (tmp_path / "agent.py").write_text(src)
    res = analyse_flows(tmp_path)
    assert any(
        f.source_tool == "get_customer" and f.sink_tool == "send_email"
        for f in res.flows
    )


def test_flows_with_wrapper_at_sink(tmp_path: Path) -> None:
    """When the *sink* is reached via a wrapper, the flow is still recorded."""
    src = '''
from flowwarden import tool, Label

PII = Label("pii")

@tool(returns=PII)
def get_customer(c):
    return ""

@tool()
def send_email(addr, body):
    return None

def deliver(*a, **kw):
    return send_email(*a, **kw)

def run(c):
    body = get_customer(c)
    deliver("a@b.c", body=body)
'''
    (tmp_path / "agent.py").write_text(src)
    res = analyse_flows(tmp_path)
    # The recorded sink should be the resolved tool (send_email),
    # not the wrapper.
    assert any(
        f.source_tool == "get_customer"
        and f.sink_tool == "send_email"
        and f.sink_arg == "body"
        for f in res.flows
    ), res.flows


# ---------------------------------------------------------------------------
# Call graph integration
# ---------------------------------------------------------------------------


def test_call_graph_marks_resolves_to(tmp_path: Path) -> None:
    src = '''
from flowwarden import tool

@tool()
def emit(x):
    return None

def w(*a, **kw):
    return emit(*a, **kw)

def run():
    w("hi")
'''
    (tmp_path / "agent.py").write_text(src)
    g = build_call_graph(tmp_path)
    run_sites = g.callees_of("run")
    assert len(run_sites) == 1
    s = run_sites[0]
    assert s.callee == "w"
    assert s.resolves_to == "emit"
    # tool_callees_of follows the resolution
    tool_calls = g.tool_callees_of("run")
    assert {site.callee for site in tool_calls} == {"w"}
    assert all(site.resolves_to == "emit" for site in tool_calls)


def test_call_graph_reaches_through_wrapper(tmp_path: Path) -> None:
    src = '''
from flowwarden import tool

@tool()
def emit(x):
    return None

def w(*a, **kw):
    return emit(*a, **kw)

def caller():
    w("hi")
'''
    (tmp_path / "agent.py").write_text(src)
    g = build_call_graph(tmp_path)
    # caller -> w -> emit
    assert g.reaches("caller", "emit") is True


def test_call_graph_to_dict_carries_resolution(tmp_path: Path) -> None:
    src = '''
from flowwarden import tool

@tool()
def emit(x): pass

def w(*a, **kw): return emit(*a, **kw)

def run():
    w("hi")
'''
    (tmp_path / "agent.py").write_text(src)
    g = build_call_graph(tmp_path)
    payload = g.to_dict()
    edges = [e for e in payload["edges"] if e["caller"] == "run"]
    assert edges, payload
    assert edges[0]["callee"] == "w"
    assert edges[0]["resolves_to"] == "emit"
    assert edges[0]["resolves_to_tool"] is True


def test_flows_see_through_mixed_vararg_wrapper(tmp_path: Path) -> None:
    """Form 4 wrapper (positional + *args + **kwargs) is transparent to flow analysis."""
    src = '''
from flowwarden import tool, Label

PII = Label("pii")

@tool(returns=PII)
def get_customer(cid):
    return ""

@tool()
def send_email(addr, body):
    return None

def fetch(cid, *a, **k):
    return get_customer(cid, *a, **k)

def run(cid):
    body = fetch(cid)
    send_email("a@b.c", body=body)
'''
    (tmp_path / "agent.py").write_text(src)
    res = analyse_flows(tmp_path)
    assert any(
        f.source_tool == "get_customer" and f.sink_tool == "send_email"
        for f in res.flows
    ), f"expected PII flow through Form-4 wrapper; got {res.flows!r}"


def test_flows_see_through_kwonly_wrapper(tmp_path: Path) -> None:
    """Form 5 wrapper (kwonly-only) is transparent to flow analysis."""
    src = '''
from flowwarden import tool, Label

PII = Label("pii")

@tool(returns=PII)
def get_customer(cid):
    return ""

@tool()
def send_email(addr, body):
    return None

def deliver(*, addr, body):
    return send_email(addr=addr, body=body)

def run(cid):
    body = get_customer(cid)
    deliver(addr="a@b.c", body=body)
'''
    (tmp_path / "agent.py").write_text(src)
    res = analyse_flows(tmp_path)
    assert any(
        f.source_tool == "get_customer" and f.sink_tool == "send_email"
        for f in res.flows
    ), f"expected PII flow through Form-5 wrapper; got {res.flows!r}"


def test_call_graph_resolves_mixed_vararg_wrapper(tmp_path: Path) -> None:
    """build_call_graph marks resolves_to for Form-4 wrappers."""
    src = '''
from flowwarden import tool

@tool()
def emit(x, *a, **k): pass

def w(x, *a, **k):
    return emit(x, *a, **k)

def run():
    w("hi")
'''
    (tmp_path / "agent.py").write_text(src)
    g = build_call_graph(tmp_path)
    run_sites = g.callees_of("run")
    assert len(run_sites) == 1
    s = run_sites[0]
    assert s.callee == "w"
    assert s.resolves_to == "emit"
    assert g.reaches("run", "emit") is True


def test_call_graph_resolves_kwonly_wrapper(tmp_path: Path) -> None:
    """build_call_graph marks resolves_to for Form-5 wrappers."""
    src = '''
from flowwarden import tool

@tool()
def emit(*, x, y): pass

def w(*, x, y):
    return emit(x=x, y=y)

def run():
    w(x=1, y=2)
'''
    (tmp_path / "agent.py").write_text(src)
    g = build_call_graph(tmp_path)
    run_sites = g.callees_of("run")
    assert len(run_sites) == 1
    s = run_sites[0]
    assert s.callee == "w"
    assert s.resolves_to == "emit"
    assert g.reaches("run", "emit") is True
