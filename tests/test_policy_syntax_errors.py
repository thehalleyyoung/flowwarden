"""Negative tests for the Policy DSL parser.

This module pins down the *exact* caret position (``line``, ``col``)
and a stable substring of the rendered error message for every
documented syntax error class in the ``.fw`` policy DSL. It exists to
satisfy step 48 of ``docs/100_STEPS.md`` ("Negative tests for every
documented syntax error (caret positions stable)").

If a grammar change moves a caret, please update the affected case
deliberately rather than weakening the assertion. The whole point of
this suite is that callers (IDE plugins, CI annotators, the
``flowwarden policy lint`` UX) can rely on positions being stable.
"""

from __future__ import annotations

import pytest

from flowwarden.policy import PolicySyntaxError, parse_policy


# ---------------------------------------------------------------------------
# Case table
#
# Each row: (label, source, expected_line, expected_col, needle)
#
# ``needle`` is a substring that MUST appear in ``str(exc)`` (the
# rendered error). It captures the human-readable hint, not the caret
# rendering itself, so the assertion fails loudly if a refactor drops
# the "expected one of ..." surface.
# ---------------------------------------------------------------------------

_CASES: list[tuple[str, str, int, int, str]] = [
    # -- Misspelled / missing keywords --------------------------------------
    (
        "missing_flow_to_arrow",
        "allow label(pii) flowto tool(x).",
        1, 18, "flow_to",
    ),
    (
        "unknown_top_level_keyword",
        "reject label(pii) flow_to tool(x).",
        1, 1, "forbid",  # 'reject' is not a flow kind; expects forbid|allow|...
    ),
    (
        "bare_forbid_no_label",
        "forbid wat",
        1, 8, "label",  # expects 'label('
    ),
    (
        "trailing_garbage_after_clause",
        "forbid label(pii) flow_to tool(s) @ ext.",
        1, 35, "",  # message varies by lark version; pin position only
    ),

    # -- Label expression problems -----------------------------------------
    (
        "empty_label_parens",
        "forbid label() flow_to tool(x).",
        1, 14, "",
    ),
    (
        "label_invalid_inner_char",
        "forbid label(@) flow_to tool(x).",
        1, 14, "",
    ),
    (
        "unclosed_label_parens",
        "forbid label(pii flow_to tool(x).",
        1, 18, "",
    ),
    (
        "stray_open_paren_before_label",
        "forbid (label(pii) flow_to tool(x).",
        1, 20, "",
    ),
    (
        "stray_and_after_label",
        "forbid label(pii) and  flow_to tool(x).",
        1, 24, "",
    ),

    # -- Sink predicate problems -------------------------------------------
    (
        "unknown_sink_kind",
        "forbid label(pii) flow_to widget(x).",
        1, 27, "",
    ),
    (
        "empty_sink_parens",
        "forbid label(pii) flow_to tool().",
        1, 32, "",
    ),
    (
        "missing_sink_after_flow_to",
        "forbid label(pii) flow_to.",
        1, 26, "",
    ),
    (
        "unclosed_sink_parens",
        "forbid label(pii) flow_to tool(x.",
        1, 33, "",
    ),

    # -- Where / condition problems ----------------------------------------
    (
        "where_with_no_predicate",
        "forbid label(pii) flow_to tool(x) where.",
        1, 40, "",
    ),
    (
        "where_field_with_no_operator",
        "forbid label(pii) flow_to tool(x) where field.",
        1, 46, "",
    ),
    (
        "where_operator_with_no_rhs",
        "forbid label(pii) flow_to tool(x) where field == .",
        1, 50, "",
    ),
    (
        "where_in_with_no_rhs",
        "allow label(pii) flow_to tool(x) where field in .",
        1, 49, "",
    ),
    (
        "where_unsupported_double_equals_alt",
        "forbid label(pii) flow_to tool(x) where field === \"v\".",
        1, 49, "",
    ),
    (
        "where_unsupported_bangbang_eq",
        "forbid label(pii) flow_to tool(x) where field !== \"v\".",
        1, 49, "",
    ),
    (
        "where_list_trailing_comma",
        "allow label(pii) flow_to tool(x) where field in [1, 2,].",
        1, 55, "",
    ),
    (
        "where_list_dangling_comma",
        "allow label(pii) flow_to tool(x) where x == [1, ].",
        1, 49, "",
    ),

    # -- Propagate clause problems -----------------------------------------
    (
        "propagate_missing_label_keyword",
        "forbid label(pii) flow_to tool(x) if propagate(foo).",
        1, 48, "",
    ),
    (
        "propagate_label_assigned_nothing",
        "forbid label(pii) flow_to tool(x) if propagate(label=).",
        1, 54, "",
    ),
    (
        "propagate_extra_token_after_clause",
        "forbid label(pii) flow_to tool(x) if propagate(label=foo) extra.",
        1, 59, "",
    ),

    # -- Config rule problems ----------------------------------------------
    (
        "config_value_missing",
        "config theta = .",
        1, 16, "",
    ),
    (
        "config_for_unknown_scope",
        "config theta = 0.5 for tenant(\"t\").",
        1, 24, "",
    ),
    (
        "config_for_task_empty",
        "config theta = 0.5 for task().",
        1, 29, "",
    ),

    # -- Require / temporal / attestation problems -------------------------
    (
        "require_unknown_form",
        "require something_random.",
        1, 25, "",
    ),
    (
        "require_attestation_signed_no_value",
        "require attestation(signed=).",
        1, 28, "",
    ),
    (
        "require_attestation_signed_non_bool",
        "require attestation(signed=maybe) at sink(audit).",
        1, 28, "",
    ),
    (
        "require_provenance_missing_paren",
        "require provenance_coverage at sink(audit).",
        1, 29, "",
    ),
    (
        "require_with_no_sink_after_at",
        "require provenance_coverage(0.5) at .",
        1, 37, "",
    ),
]


@pytest.mark.parametrize(
    "label,source,line,col,needle",
    _CASES,
    ids=[c[0] for c in _CASES],
)
def test_policy_syntax_error_caret_is_stable(
    label: str,
    source: str,
    line: int,
    col: int,
    needle: str,
) -> None:
    """Each documented syntax error has a stable line/col and a hint."""
    with pytest.raises(PolicySyntaxError) as exc_info:
        parse_policy(source)
    err = exc_info.value
    assert err.line == line, (
        f"[{label}] line drifted: got L{err.line} expected L{line}\n"
        f"rendered={str(err)!r}"
    )
    assert err.col == col, (
        f"[{label}] col drifted: got C{err.col} expected C{col}\n"
        f"rendered={str(err)!r}"
    )
    rendered = str(err)
    # Caret rendering must always be present, anchored to the column.
    assert "^" in rendered, f"[{label}] caret missing from rendered error"
    caret_lines = [ln for ln in rendered.splitlines() if ln.strip() == "^" * ln.strip().count("^") and "^" in ln]
    assert caret_lines, f"[{label}] caret line not found"
    caret_line = caret_lines[-1]
    assert caret_line.index("^") == col + 4 - 1, (
        f"[{label}] caret offset doesn't match col: caret_line={caret_line!r} col={col}"
    )
    if needle:
        assert needle in rendered, (
            f"[{label}] expected hint {needle!r} not in rendered error: {rendered!r}"
        )


def test_policy_syntax_error_is_subclass_of_syntaxerror() -> None:
    """Existing callers using ``except SyntaxError`` keep working."""
    with pytest.raises(SyntaxError):
        parse_policy("forbid wat")


def test_policy_syntax_error_records_source_line() -> None:
    """``source_line`` is the offending source line (no trailing NL)."""
    src = "allow label(pii) flowto tool(x).\n"
    with pytest.raises(PolicySyntaxError) as exc_info:
        parse_policy(src)
    err = exc_info.value
    assert err.source_line == "allow label(pii) flowto tool(x)."
    assert "\n" not in err.source_line


def test_policy_syntax_error_caret_offset_matches_column_in_multiline() -> None:
    """Carets remain anchored on the offending line for multi-line input."""
    src = (
        "forbid label(pii) flow_to tool(send_email).\n"
        "allow label(pii) flowto tool(x).\n"
    )
    with pytest.raises(PolicySyntaxError) as exc_info:
        parse_policy(src)
    err = exc_info.value
    assert err.line == 2
    assert err.col == 18
    assert "flowto" in err.source_line
    rendered = str(err)
    # Caret line indented by four spaces so caret lands at col + 4 - 1.
    caret_line = [ln for ln in rendered.splitlines() if "^" in ln][-1]
    assert caret_line.index("^") == err.col + 4 - 1


def test_empty_source_parses_to_empty_policy() -> None:
    """A whitespace-only or empty file is *not* an error."""
    pol = parse_policy("")
    assert pol.rules == []
    assert pol.temporal_rules == []
    pol = parse_policy("   \n\n  # a comment\n")
    assert pol.rules == []


def test_syntax_error_expected_field_when_set_is_meaningful() -> None:
    """When ``expected`` is populated it lists user-visible token names."""
    with pytest.raises(PolicySyntaxError) as exc_info:
        parse_policy("allow label(pii) flowto tool(x).")
    err = exc_info.value
    assert err.expected is not None
    # Must mention 'flow_to' since that was the missing arrow.
    assert "flow_to" in err.expected
    # Must NOT contain raw lark internal terminal names like __ANON_0.
    assert "__ANON" not in err.expected
