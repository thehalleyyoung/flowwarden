"""Tests for the ``tool.declared_labels()`` and ``tool.expected_violations()``
introspection helpers (steps 43)."""
from __future__ import annotations

import textwrap
from pathlib import Path

import flowwarden
from flowwarden import DeclaredLabels, Label, LabelSet, tool
from flowwarden.policy import Decision, parse_policy
from flowwarden.static import discover_tools
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")
EXTERNAL = Label("external")


def test_declared_labels_exported_at_top_level() -> None:
    assert flowwarden.DeclaredLabels is DeclaredLabels
    assert "DeclaredLabels" in flowwarden.__all__


def test_declared_labels_basic_returns_and_accepts() -> None:
    clear_registry()

    @tool(returns=PII, accepts={"to": EXTERNAL})
    def send_email(to: str, body: str) -> None:
        return None

    decl = send_email.declared_labels()
    assert isinstance(decl, DeclaredLabels)
    assert decl.returns == LabelSet({PII})
    assert decl.returns_is_dynamic is False
    assert set(decl.accepts) == {"to"}
    assert decl.accepts["to"] == LabelSet({EXTERNAL})
    assert decl.names() == {"pii", "external"}


def test_declared_labels_string_specs_are_coerced() -> None:
    clear_registry()

    @tool(returns="pii", accepts={"x": "external"})
    def f(x: str) -> str:
        return x

    decl = f.declared_labels()
    assert {lbl.name for lbl in decl.returns} == {"pii"}
    assert {lbl.name for lbl in decl.accepts["x"]} == {"external"}


def test_declared_labels_iterable_returns() -> None:
    clear_registry()

    @tool(returns=[PII, EXTERNAL])
    def g() -> str:
        return ""

    decl = g.declared_labels()
    assert decl.returns == LabelSet({PII, EXTERNAL})
    assert decl.returns_is_dynamic is False


def test_declared_labels_marks_callable_returns_as_dynamic() -> None:
    clear_registry()

    def per_record(args, result):
        return [PII] if result else []

    @tool(returns=per_record)
    def fetch():
        return None

    decl = fetch.declared_labels()
    assert decl.returns_is_dynamic is True
    assert decl.returns == LabelSet()  # empty because dynamic
    # But the spec is still valid for invocation-time labelling:
    spec = fetch.__flowwarden_tool__
    assert spec.labels_for_result((), {}, {"x": 1}) == LabelSet({PII})


def test_declared_labels_no_annotations() -> None:
    clear_registry()

    @tool()
    def h() -> None:
        return None

    decl = h.declared_labels()
    assert decl.returns == LabelSet()
    assert dict(decl.accepts) == {}
    assert decl.returns_is_dynamic is False
    assert decl.names() == set()


def test_declared_labels_is_immutable_view() -> None:
    clear_registry()

    @tool(returns=PII, accepts={"x": EXTERNAL})
    def f(x: str) -> str:
        return x

    decl = f.declared_labels()
    # Frozen dataclass: cannot reassign fields.
    import dataclasses
    assert dataclasses.is_dataclass(decl)
    try:
        decl.returns = LabelSet()  # type: ignore[misc]
    except dataclasses.FrozenInstanceError:
        pass
    else:
        raise AssertionError("DeclaredLabels should be frozen")


def test_static_tool_def_declared_labels(tmp_path: Path) -> None:
    src = textwrap.dedent(
        """
        from flowwarden import tool, Label

        PII = Label("pii", level="confidential")
        EXTERNAL = Label("external")

        @tool(returns=PII, accepts={"to": EXTERNAL})
        def send_email(to, body):
            ...

        @tool()
        def noop():
            ...
        """
    )
    (tmp_path / "agent.py").write_text(src)
    tools = {t.name: t for t in discover_tools(tmp_path)}

    decl = tools["send_email"].declared_labels()
    assert isinstance(decl, DeclaredLabels)
    assert {lbl.name for lbl in decl.returns} == {"pii"}
    assert {lbl.name for lbl in decl.accepts["to"]} == {"external"}
    assert decl.returns_is_dynamic is False

    decl_noop = tools["noop"].declared_labels()
    assert decl_noop.returns == LabelSet()
    assert dict(decl_noop.accepts) == {}


def test_static_tool_def_declared_labels_dynamic(tmp_path: Path) -> None:
    src = textwrap.dedent(
        """
        from flowwarden import tool

        def per_record(args, result):
            return []

        @tool(returns=per_record)
        def fetch():
            ...
        """
    )
    (tmp_path / "agent.py").write_text(src)
    tools = {t.name: t for t in discover_tools(tmp_path)}
    decl = tools["fetch"].declared_labels()
    assert decl.returns_is_dynamic is True
    assert decl.returns == LabelSet()


def test_declared_labels_used_for_static_policy(tmp_path: Path) -> None:
    """The static analyser still produces correct violations after
    refactoring its label-set construction onto ``declared_labels``-style
    helpers."""
    src = textwrap.dedent(
        """
        from flowwarden import tool, Label

        PII = Label("pii", level="confidential")

        @tool(returns=PII)
        def fetch_user():
            return {}

        @tool()
        def send_email(body):
            ...

        def agent():
            x = fetch_user()
            send_email(body=x)
        """
    )
    (tmp_path / "agent.py").write_text(src)
    from flowwarden.static import analyse_flows
    from flowwarden import parse_policy

    policy = parse_policy("forbid label(pii) flow_to tool(send_email)")
    res = analyse_flows(tmp_path, policy=policy)
    assert any(v.rule_id == "FW0010" for v in res.violations)


# ---------------------------------------------------------------------------
# expected_violations tests (step 43)
# ---------------------------------------------------------------------------


def test_expected_violations_exposed_on_wrapper() -> None:
    """The wrapper produced by @tool must expose expected_violations."""
    clear_registry()

    @tool(returns=PII)
    def fetch_user() -> dict:
        return {}

    assert callable(fetch_user.expected_violations)


def test_expected_violations_forbid_rule_fires() -> None:
    """PII-returning tool triggers FORBID when flowing to send_email."""
    clear_registry()

    @tool(returns=PII)
    def fetch_user() -> dict:
        return {}

    policy = parse_policy("forbid label(pii) flow_to tool(send_email)")
    violations = fetch_user.expected_violations(policy, sink_name="send_email")
    assert len(violations) == 1
    rule, decision = violations[0]
    assert decision == Decision.FORBID


def test_expected_violations_no_match_when_no_pii() -> None:
    """A tool with no labels does not trigger PII-forbid rules."""
    clear_registry()

    @tool()
    def noop() -> None:
        return None

    policy = parse_policy("forbid label(pii) flow_to tool(*)")
    violations = noop.expected_violations(policy, sink_name="anywhere")
    assert violations == []


def test_expected_violations_default_sink_is_tool_name() -> None:
    """When sink_name is omitted the check uses the tool's registered name."""
    clear_registry()

    @tool(returns=PII)
    def send_email(to: str) -> None:
        return None

    # Rule targets send_email specifically; default sink_name == "send_email".
    policy = parse_policy("forbid label(pii) flow_to tool(send_email)")
    violations = send_email.expected_violations(policy)
    decisions = {d for _, d in violations}
    assert Decision.FORBID in decisions


def test_expected_violations_allow_rule() -> None:
    """An allow rule for the same label produces an ALLOW decision."""
    clear_registry()

    @tool(returns=PII)
    def fetch_user() -> dict:
        return {}

    policy = parse_policy("allow label(pii) flow_to tool(fetch_user)")
    violations = fetch_user.expected_violations(policy)
    assert any(d == Decision.ALLOW for _, d in violations)


def test_expected_violations_wildcard_sink_pattern() -> None:
    """Policy rule with sink(*) matches any sink_name."""
    clear_registry()

    @tool(returns=PII)
    def fetch_user() -> dict:
        return {}

    # sink(*) should match any name passed as sink_name.
    policy = parse_policy("forbid label(pii) flow_to tool(*)")
    violations = fetch_user.expected_violations(policy, sink_name="any_tool")
    assert any(d == Decision.FORBID for _, d in violations)


def test_expected_violations_dynamic_returns_yields_empty() -> None:
    """Dynamic returns tools have no static labels, so no violations fire."""
    clear_registry()

    def per_record(args, result):
        return [PII] if result else []

    @tool(returns=per_record)
    def fetch():
        return None

    policy = parse_policy("forbid label(pii) flow_to tool(*)")
    # declared_labels().returns is empty for dynamic tools.
    violations = fetch.expected_violations(policy, sink_name="any")
    assert violations == []


def test_expected_violations_on_toolspec_directly() -> None:
    """ToolSpec.expected_violations can also be called on the spec object."""
    clear_registry()

    @tool(returns=PII)
    def fetch_user() -> dict:
        return {}

    spec = fetch_user.__flowwarden_tool__
    policy = parse_policy("forbid label(pii) flow_to tool(send_email)")
    violations = spec.expected_violations(policy, sink_name="send_email")
    assert any(d == Decision.FORBID for _, d in violations)


def test_expected_violations_sink_kind_llm_call() -> None:
    """The helper respects the sink_kind parameter."""
    clear_registry()

    @tool(returns=PII)
    def fetch_user() -> dict:
        return {}

    policy = parse_policy("forbid label(pii) flow_to llm_call(gpt4)")
    # Does not match tool(gpt4), only llm_call(gpt4).
    tool_violations = fetch_user.expected_violations(policy, sink_name="gpt4")
    assert tool_violations == []  # kind="tool" ≠ "llm_call"

    llm_violations = fetch_user.expected_violations(
        policy, sink_kind="llm_call", sink_name="gpt4"
    )
    assert any(d == Decision.FORBID for _, d in llm_violations)

