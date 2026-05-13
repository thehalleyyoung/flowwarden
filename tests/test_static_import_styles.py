"""Tests for static analyser decorator discovery under varying import styles.

Step 33 of the 100-step roadmap: ``discover_tools`` must recognise
``@flowwarden.tool`` regardless of how the package was imported.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from flowwarden.static import discover_tools


CASES: dict[str, str] = {
    "from_flowwarden_import_tool": """
from flowwarden import tool, Label
@tool()
def fn_a(x): pass
""",
    "from_flowwarden_import_tool_as_alias": """
from flowwarden import tool as t, Label
@t()
def fn_b(x): pass
""",
    "from_flowwarden_tools_import_tool": """
from flowwarden.tools import tool
@tool()
def fn_c(x): pass
""",
    "from_flowwarden_tools_import_tool_as_alias": """
from flowwarden.tools import tool as wrap
@wrap()
def fn_d(x): pass
""",
    "import_flowwarden": """
import flowwarden
@flowwarden.tool()
def fn_e(x): pass
""",
    "import_flowwarden_as_fw": """
import flowwarden as fw
@fw.tool()
def fn_f(x): pass
""",
    "import_flowwarden_tools_as_ft": """
import flowwarden.tools as ft
@ft.tool()
def fn_g(x): pass
""",
    "import_flowwarden_tools_dotted": """
import flowwarden.tools
@flowwarden.tools.tool()
def fn_h(x): pass
""",
    "from_flowwarden_import_tools_then_attr": """
from flowwarden import tools
@tools.tool()
def fn_i(x): pass
""",
    "no_parens": """
from flowwarden import tool
@tool
def fn_j(x): pass
""",
}


@pytest.mark.parametrize("style", list(CASES))
def test_discover_recognises_import_style(tmp_path: Path, style: str) -> None:
    src = CASES[style]
    (tmp_path / "agent.py").write_text(src)
    found = discover_tools(tmp_path)
    assert len(found) == 1, f"{style}: expected 1 tool, got {len(found)}: {[t.name for t in found]}"


def test_discover_does_not_match_unrelated_tool_decorator(tmp_path: Path) -> None:
    """A ``tool`` symbol from an unrelated package must NOT be picked up."""
    src = """
from someother.package import tool

@tool()
def not_flowwarden(x): pass
"""
    (tmp_path / "agent.py").write_text(src)
    found = discover_tools(tmp_path)
    assert found == [], f"unrelated tool decorator was matched: {found}"


def test_discover_does_not_match_bare_attribute_named_tool(tmp_path: Path) -> None:
    """``@x.tool`` where ``x`` is not flowwarden must not match."""
    src = """
import unrelated_pkg as x

@x.tool()
def fn(y): pass
"""
    (tmp_path / "agent.py").write_text(src)
    found = discover_tools(tmp_path)
    assert found == []


def test_discover_does_not_match_bare_tool_without_import(tmp_path: Path) -> None:
    """``@tool`` with no import binding must not match flowwarden."""
    src = """
def tool(*a, **kw):
    def deco(f): return f
    return deco

@tool()
def fn(x): pass
"""
    (tmp_path / "agent.py").write_text(src)
    found = discover_tools(tmp_path)
    assert found == []


def test_discover_mixed_styles_in_one_module(tmp_path: Path) -> None:
    """A module can mix import styles; each decorator is recognised."""
    src = """
import flowwarden as fw
from flowwarden import tool, Label

@tool()
def a(x): pass

@fw.tool()
def b(x): pass
"""
    (tmp_path / "agent.py").write_text(src)
    found = discover_tools(tmp_path)
    names = {t.name for t in found}
    assert names == {"a", "b"}


def test_discover_preserves_returns_and_accepts_under_alias(tmp_path: Path) -> None:
    """Decorator-arg extraction still works under aliased imports."""
    src = """
import flowwarden as fw
PII = fw.Label("pii", level="confidential")

@fw.tool(returns=PII, accepts={"customer_id": "internal"})
def lookup_customer(customer_id: str): ...
"""
    (tmp_path / "agent.py").write_text(src)
    found = discover_tools(tmp_path)
    assert len(found) == 1
    sd = found[0]
    assert sd.name == "lookup_customer"
    assert sd.returns == "PII"
    assert sd.accepts == {"customer_id": "'internal'"}
    assert any(h.name == "pii" for h in sd.return_labels)
