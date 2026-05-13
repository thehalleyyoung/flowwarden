"""Tests for ``flowwarden.marker_grammar.validate_marker_nesting``.

``validate_marker_nesting`` is the non-raising, list-returning companion to
``validate_markers``.  It uses a lightweight stack-based scan to detect
improperly nested ``<fw:span>`` tags and returns a (possibly empty) list of
:class:`~flowwarden.marker_grammar.NestingError` objects.
"""
from __future__ import annotations

import pytest

from flowwarden.marker_grammar import (
    NestingError,
    validate_marker_nesting,
)


# ---------------------------------------------------------------------------
# Happy-path: no errors expected
# ---------------------------------------------------------------------------


def test_empty_string_yields_no_errors() -> None:
    assert validate_marker_nesting("") == []


def test_plain_text_yields_no_errors() -> None:
    assert validate_marker_nesting("hello world") == []


def test_single_well_formed_span_yields_no_errors() -> None:
    payload = '<fw:span id="1" labels="pii">Alice</fw:span>'
    assert validate_marker_nesting(payload) == []


def test_two_sibling_spans_yield_no_errors() -> None:
    payload = (
        '<fw:span id="1" labels="a">x</fw:span>'
        ' and '
        '<fw:span id="2" labels="b">y</fw:span>'
    )
    assert validate_marker_nesting(payload) == []


def test_properly_nested_span_yields_no_errors() -> None:
    payload = (
        '<fw:span id="1" labels="outer">'
        '<fw:span id="2" labels="inner">child</fw:span>'
        '</fw:span>'
    )
    assert validate_marker_nesting(payload) == []


def test_deeply_nested_spans_yield_no_errors() -> None:
    payload = (
        '<fw:span id="1" labels="a">'
        '<fw:span id="2" labels="b">'
        '<fw:span id="3" labels="c">deep</fw:span>'
        '</fw:span>'
        '</fw:span>'
    )
    assert validate_marker_nesting(payload) == []


def test_mixed_text_and_spans_yield_no_errors() -> None:
    payload = (
        'prefix <fw:span id="1" labels="pii">Alice</fw:span> '
        'middle <fw:span id="2" labels="secret">key</fw:span> suffix'
    )
    assert validate_marker_nesting(payload) == []


def test_span_with_no_id_attribute_still_valid_nesting() -> None:
    # No id attribute is a validate_markers concern, not a nesting concern.
    payload = '<fw:span labels="pii">x</fw:span>'
    assert validate_marker_nesting(payload) == []


def test_single_quoted_id_attribute() -> None:
    payload = "<fw:span id='1' labels='pii'>x</fw:span>"
    assert validate_marker_nesting(payload) == []


def test_unrelated_tags_are_ignored() -> None:
    # Non-fw:span tags must not confuse the nesting scanner.
    payload = '<b>bold</b> <fw:span id="1" labels="pii">x</fw:span>'
    assert validate_marker_nesting(payload) == []


# ---------------------------------------------------------------------------
# Unclosed span detection
# ---------------------------------------------------------------------------


def test_single_unclosed_span_returns_one_unclosed_error() -> None:
    payload = '<fw:span id="1" labels="pii">no close tag here'
    errors = validate_marker_nesting(payload)
    assert len(errors) == 1
    err = errors[0]
    assert err.kind == "unclosed"
    assert err.span_id == "1"
    assert err.line == 1
    assert err.column == 1


def test_unclosed_span_has_correct_span_id() -> None:
    payload = '<fw:span id="secret-99" labels="secret">data'
    errors = validate_marker_nesting(payload)
    assert errors[0].span_id == "secret-99"


def test_two_unclosed_spans_return_two_errors() -> None:
    payload = (
        '<fw:span id="1" labels="a">x'
        '<fw:span id="2" labels="b">y'
    )
    errors = validate_marker_nesting(payload)
    assert len(errors) == 2
    assert all(e.kind == "unclosed" for e in errors)
    assert {e.span_id for e in errors} == {"1", "2"}


def test_nested_with_outer_unclosed() -> None:
    # Inner span is properly closed, outer is not.
    payload = (
        '<fw:span id="outer" labels="a">'
        '<fw:span id="inner" labels="b">x</fw:span>'
        # missing outer close tag
    )
    errors = validate_marker_nesting(payload)
    assert len(errors) == 1
    assert errors[0].kind == "unclosed"
    assert errors[0].span_id == "outer"


def test_unclosed_span_without_id_attribute() -> None:
    payload = '<fw:span labels="pii">data'
    errors = validate_marker_nesting(payload)
    assert len(errors) == 1
    assert errors[0].kind == "unclosed"
    assert errors[0].span_id is None


# ---------------------------------------------------------------------------
# Stray close tag detection
# ---------------------------------------------------------------------------


def test_single_stray_close_tag_returns_one_stray_close_error() -> None:
    errors = validate_marker_nesting("hello </fw:span> world")
    assert len(errors) == 1
    err = errors[0]
    assert err.kind == "stray_close"
    assert err.span_id is None


def test_stray_close_tag_has_correct_line_and_column() -> None:
    payload = "line one\n</fw:span>"
    errors = validate_marker_nesting(payload)
    assert len(errors) == 1
    assert errors[0].line == 2
    assert errors[0].column == 1


def test_two_stray_close_tags_return_two_errors() -> None:
    payload = "</fw:span> text </fw:span>"
    errors = validate_marker_nesting(payload)
    assert len(errors) == 2
    assert all(e.kind == "stray_close" for e in errors)


def test_stray_close_after_properly_closed_span() -> None:
    # One valid span followed by a stray close tag.
    payload = '<fw:span id="1" labels="a">x</fw:span></fw:span>'
    errors = validate_marker_nesting(payload)
    assert len(errors) == 1
    assert errors[0].kind == "stray_close"


# ---------------------------------------------------------------------------
# Mixed unclosed and stray_close
# ---------------------------------------------------------------------------


def test_unclosed_and_stray_close_both_reported() -> None:
    # The open tag is never closed; there is also a stray close.
    payload = '</fw:span><fw:span id="1" labels="a">data'
    errors = validate_marker_nesting(payload)
    kinds = {e.kind for e in errors}
    assert "stray_close" in kinds
    assert "unclosed" in kinds


# ---------------------------------------------------------------------------
# Position information
# ---------------------------------------------------------------------------


def test_position_of_unclosed_span_on_first_line() -> None:
    payload = 'text <fw:span id="1" labels="a">data'
    errors = validate_marker_nesting(payload)
    assert errors[0].line == 1
    # Column should be > 1 because there is leading text.
    assert errors[0].column > 1


def test_position_of_unclosed_span_on_second_line() -> None:
    payload = 'line one\n<fw:span id="2" labels="b">data'
    errors = validate_marker_nesting(payload)
    assert errors[0].line == 2
    assert errors[0].column == 1


def test_position_of_stray_close_on_third_line() -> None:
    payload = "a\nb\n</fw:span>"
    errors = validate_marker_nesting(payload)
    assert errors[0].line == 3
    assert errors[0].column == 1


# ---------------------------------------------------------------------------
# Error attributes
# ---------------------------------------------------------------------------


def test_nesting_error_has_non_empty_message() -> None:
    payload = '<fw:span id="1" labels="a">data'
    errors = validate_marker_nesting(payload)
    assert errors[0].message


def test_nesting_error_is_dataclass_frozen() -> None:
    err = NestingError(
        kind="unclosed",
        span_id="x",
        line=1,
        column=1,
        message="test",
    )
    with pytest.raises((AttributeError, TypeError)):
        err.kind = "stray_close"  # type: ignore[misc]


def test_nesting_error_is_hashable() -> None:
    err = NestingError(kind="unclosed", span_id="1", line=1, column=1, message="m")
    assert hash(err) is not None
    assert {err} == {err}


# ---------------------------------------------------------------------------
# Return type guarantee
# ---------------------------------------------------------------------------


def test_returns_list() -> None:
    result = validate_marker_nesting("no spans here")
    assert isinstance(result, list)


def test_valid_input_returns_empty_list() -> None:
    result = validate_marker_nesting('<fw:span id="1" labels="pii">x</fw:span>')
    assert result == []


def test_invalid_input_returns_list_of_nesting_errors() -> None:
    result = validate_marker_nesting('<fw:span id="1" labels="pii">unclosed')
    assert all(isinstance(e, NestingError) for e in result)


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


def test_span_inside_span_with_text_between() -> None:
    payload = (
        '<fw:span id="1" labels="a">before'
        '<fw:span id="2" labels="b">inner</fw:span>'
        'after</fw:span>'
    )
    assert validate_marker_nesting(payload) == []


def test_multiline_span_body() -> None:
    payload = '<fw:span id="1" labels="a">\nline1\nline2\n</fw:span>'
    assert validate_marker_nesting(payload) == []


def test_unicode_text_does_not_cause_false_positives() -> None:
    payload = '<fw:span id="1" labels="pii">Ärger mit Björn 🔒</fw:span>'
    assert validate_marker_nesting(payload) == []


def test_many_siblings_all_valid() -> None:
    spans = "".join(
        f'<fw:span id="{i}" labels="a">x</fw:span>' for i in range(20)
    )
    assert validate_marker_nesting(spans) == []


def test_close_tag_not_fw_span_ignored() -> None:
    # </b> and </div> tags are not fw:span close tags.
    payload = '<div></div><b>bold</b>'
    assert validate_marker_nesting(payload) == []
