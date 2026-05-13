"""Tests for ``flowwarden.marker_grammar``.

These tests exercise the lark-based marker grammar that documents and
validates the visible-XML sidechannel dialect.
"""
from __future__ import annotations

import pytest

from flowwarden.marker_grammar import (
    MARKER_GRAMMAR_PATH,
    MarkerSyntaxError,
    iter_parsed_spans,
    load_marker_parser,
    parse_marker_grammar,
    validate_markers,
)


# ---------------------------------------------------------------------------
# Smoke
# ---------------------------------------------------------------------------


def test_grammar_file_exists_and_is_nonempty() -> None:
    assert MARKER_GRAMMAR_PATH.is_file()
    assert MARKER_GRAMMAR_PATH.read_text(encoding="utf-8").strip()


def test_parser_is_cached() -> None:
    p1 = load_marker_parser()
    p2 = load_marker_parser()
    assert p1 is p2


# ---------------------------------------------------------------------------
# Happy-path
# ---------------------------------------------------------------------------


def test_validate_plain_text() -> None:
    # No markers at all is a valid document.
    validate_markers("hello world")


def test_validate_empty_string() -> None:
    validate_markers("")


def test_validate_single_span() -> None:
    payload = 'hello <fw:span id="1" labels="pii">Alice</fw:span> world'
    validate_markers(payload)
    spans = iter_parsed_spans(payload)
    assert len(spans) == 1
    assert spans[0].attrs == {"id": "1", "labels": "pii"}
    assert spans[0].body == "Alice"
    assert spans[0].children == ()


def test_validate_multi_label() -> None:
    payload = '<fw:span id="7" labels="pii,customer_data">x</fw:span>'
    spans = iter_parsed_spans(payload)
    assert spans[0].attrs["labels"] == "pii,customer_data"


def test_validate_mac_attribute() -> None:
    payload = (
        '<fw:span id="1" labels="pii" mac="abcd1234abcd1234">x</fw:span>'
    )
    spans = iter_parsed_spans(payload)
    assert spans[0].attrs == {
        "id": "1",
        "labels": "pii",
        "mac": "abcd1234abcd1234",
    }


def test_validate_single_quoted_attribute_value() -> None:
    payload = "<fw:span id='1' labels='pii'>x</fw:span>"
    spans = iter_parsed_spans(payload)
    assert spans[0].attrs == {"id": "1", "labels": "pii"}


def test_validate_empty_labels() -> None:
    payload = '<fw:span id="1" labels="">x</fw:span>'
    validate_markers(payload)


def test_validate_nested_spans() -> None:
    payload = (
        'pre <fw:span id="1" labels="external">'
        'outer <fw:span id="2" labels="pii">Alice</fw:span> tail'
        '</fw:span> post'
    )
    spans = iter_parsed_spans(payload)
    assert len(spans) == 1
    outer = spans[0]
    assert outer.attrs == {"id": "1", "labels": "external"}
    assert len(outer.children) == 1
    inner = outer.children[0]
    assert inner.attrs == {"id": "2", "labels": "pii"}
    assert inner.body == "Alice"


def test_validate_two_sibling_spans() -> None:
    payload = (
        '<fw:span id="1" labels="a">x</fw:span> and '
        '<fw:span id="2" labels="b">y</fw:span>'
    )
    spans = iter_parsed_spans(payload)
    assert [s.attrs["id"] for s in spans] == ["1", "2"]


def test_text_with_lone_lt_is_valid() -> None:
    # ``<`` not followed by ``fw:span`` is just text.
    validate_markers("a < b and <other> tags are fine")


def test_text_with_unrelated_tag_is_valid() -> None:
    payload = (
        'see <b>bold</b> and '
        '<fw:span id="1" labels="pii">P</fw:span>'
    )
    spans = iter_parsed_spans(payload)
    assert len(spans) == 1


# ---------------------------------------------------------------------------
# Failure paths
# ---------------------------------------------------------------------------


def test_unclosed_span_is_syntax_error() -> None:
    with pytest.raises(MarkerSyntaxError) as exc_info:
        validate_markers('<fw:span id="1" labels="pii">no end')
    assert exc_info.value.reason == "syntax"


def test_stray_close_tag_is_syntax_error() -> None:
    with pytest.raises(MarkerSyntaxError) as exc_info:
        validate_markers('hello </fw:span> world')
    assert exc_info.value.reason == "syntax"


def test_unquoted_attribute_value_is_syntax_error() -> None:
    with pytest.raises(MarkerSyntaxError):
        validate_markers('<fw:span id=1 labels="pii">x</fw:span>')


def test_missing_id_is_missing_attr() -> None:
    with pytest.raises(MarkerSyntaxError) as exc_info:
        validate_markers('<fw:span labels="pii">x</fw:span>')
    assert exc_info.value.reason == "missing_attr"
    assert exc_info.value.line == 1


def test_missing_labels_is_missing_attr() -> None:
    with pytest.raises(MarkerSyntaxError) as exc_info:
        validate_markers('<fw:span id="1">x</fw:span>')
    assert exc_info.value.reason == "missing_attr"


def test_duplicate_attribute_is_duplicate_attr() -> None:
    with pytest.raises(MarkerSyntaxError) as exc_info:
        validate_markers('<fw:span id="1" id="2" labels="pii">x</fw:span>')
    assert exc_info.value.reason == "duplicate_attr"


def test_missing_required_attribute_in_inner_span() -> None:
    payload = (
        '<fw:span id="1" labels="external">'
        '<fw:span id="2">inner</fw:span>'
        '</fw:span>'
    )
    with pytest.raises(MarkerSyntaxError) as exc_info:
        validate_markers(payload)
    assert exc_info.value.reason == "missing_attr"


# ---------------------------------------------------------------------------
# Cross-check with the runtime sidechannel parser
# ---------------------------------------------------------------------------


def test_grammar_agrees_with_runtime_on_canonical_emit() -> None:
    """``embed_markers`` output must always be grammar-valid."""
    from flowwarden.labels import Label, LabelSet
    from flowwarden.sidechannel import embed_markers, parse_markers

    labels = LabelSet([Label.from_str("pii")])
    payload = "Hello Alice, please contact bob@example.com."
    out, sc = embed_markers(
        payload,
        [("Alice", labels), ("bob@example.com", labels)],
    )
    # Grammar accepts the canonical emission.
    validate_markers(out)
    # Parsed-span view agrees with the runtime parser on count & ids.
    grammar_spans = iter_parsed_spans(out)
    runtime_spans = parse_markers(out, sc)
    assert {s.attrs["id"] for s in grammar_spans} == {
        s.id for s in runtime_spans
    }


def test_grammar_agrees_with_runtime_on_signed_emit() -> None:
    from flowwarden.labels import Label, LabelSet
    from flowwarden.sidechannel import embed_markers

    labels = LabelSet([Label.from_str("pii")])
    out, _sc = embed_markers(
        "secret value",
        [("secret", labels)],
        signed=True,
    )
    validate_markers(out)
    spans = iter_parsed_spans(out)
    assert "mac" in spans[0].attrs
    assert len(spans[0].attrs["mac"]) == 16


def test_parse_marker_grammar_returns_tree() -> None:
    tree = parse_marker_grammar('<fw:span id="1" labels="pii">x</fw:span>')
    assert tree.data == "start"


# ---------------------------------------------------------------------------
# Corner cases — escaping
# ---------------------------------------------------------------------------


def test_single_quote_inside_double_quoted_value() -> None:
    # A single-quote inside a double-quoted attribute value is literal.
    payload = '<fw:span id="1" labels="pii\'s">x</fw:span>'
    spans = iter_parsed_spans(payload)
    assert spans[0].attrs["labels"] == "pii's"


def test_double_quote_inside_single_quoted_value() -> None:
    # A double-quote inside a single-quoted attribute value is literal.
    payload = "<fw:span id='1' labels='pii\"a'>x</fw:span>"
    spans = iter_parsed_spans(payload)
    assert spans[0].attrs["labels"] == 'pii"a'


def test_unquoted_attribute_is_syntax_error() -> None:
    # Unquoted attribute values must be rejected.
    with pytest.raises(MarkerSyntaxError) as exc_info:
        validate_markers('<fw:span id=1 labels="pii">x</fw:span>')
    assert exc_info.value.reason == "syntax"


def test_value_with_lt_is_syntax_error() -> None:
    # '<' inside a quoted attribute value is forbidden by the grammar.
    with pytest.raises(MarkerSyntaxError):
        validate_markers('<fw:span id="1" labels="a<b">x</fw:span>')


def test_value_with_gt_is_syntax_error() -> None:
    # '>' inside a quoted attribute value is forbidden by the grammar.
    with pytest.raises(MarkerSyntaxError):
        validate_markers('<fw:span id="1" labels="a>b">x</fw:span>')


# ---------------------------------------------------------------------------
# Corner cases — unicode
# ---------------------------------------------------------------------------


def test_unicode_body_content() -> None:
    payload = '<fw:span id="1" labels="pii">Ärger mit Björn 🔒</fw:span>'
    spans = iter_parsed_spans(payload)
    assert spans[0].body == "Ärger mit Björn 🔒"


def test_unicode_in_attribute_value() -> None:
    payload = '<fw:span id="1" labels="données-personnelles">x</fw:span>'
    spans = iter_parsed_spans(payload)
    assert spans[0].attrs["labels"] == "données-personnelles"


def test_cjk_body_content() -> None:
    payload = '<fw:span id="1" labels="pii">王明 — 機密資料</fw:span>'
    spans = iter_parsed_spans(payload)
    assert "王明" in spans[0].body


def test_rtl_text_in_body() -> None:
    # Arabic / RTL text in the body must not confuse the parser.
    payload = '<fw:span id="1" labels="pii">مرحبا بالعالم</fw:span>'
    validate_markers(payload)
    spans = iter_parsed_spans(payload)
    assert spans[0].body == "مرحبا بالعالم"


def test_zero_width_joiner_in_body() -> None:
    # Zero-width joiner (U+200D) is just text.
    payload = '<fw:span id="1" labels="pii">a\u200db</fw:span>'
    validate_markers(payload)


def test_unicode_before_and_after_span() -> None:
    payload = 'héllo <fw:span id="1" labels="pii">world</fw:span> wörld'
    validate_markers(payload)
    spans = iter_parsed_spans(payload)
    assert len(spans) == 1


# ---------------------------------------------------------------------------
# Corner cases — leading/trailing whitespace
# ---------------------------------------------------------------------------


def test_whitespace_before_first_span() -> None:
    payload = '  \t\n<fw:span id="1" labels="pii">x</fw:span>'
    validate_markers(payload)
    spans = iter_parsed_spans(payload)
    assert spans[0].attrs["id"] == "1"


def test_whitespace_after_last_span() -> None:
    payload = '<fw:span id="1" labels="pii">x</fw:span>\n  '
    validate_markers(payload)


def test_whitespace_in_span_body_preserved() -> None:
    payload = '<fw:span id="1" labels="pii">  hello  </fw:span>'
    spans = iter_parsed_spans(payload)
    assert spans[0].body == "  hello  "


def test_newline_in_span_body_preserved() -> None:
    payload = '<fw:span id="1" labels="pii">\nfoo\nbar\n</fw:span>'
    spans = iter_parsed_spans(payload)
    assert "\n" in spans[0].body


def test_multiline_document() -> None:
    payload = (
        "Line 1\n"
        'Line 2 <fw:span id="1" labels="pii">Alice\nBob</fw:span>\n'
        "Line 3\n"
    )
    validate_markers(payload)
    spans = iter_parsed_spans(payload)
    assert len(spans) == 1
    assert "Alice\nBob" in spans[0].body


def test_fw_span_keyword_not_followed_by_space_is_text() -> None:
    # "<fw:spanXXX" does not parse as an open tag; it is TEXT.
    payload = "a <fw:spanXXX attr>b</c>"
    validate_markers(payload)
    spans = iter_parsed_spans(payload)
    assert len(spans) == 0


def test_lone_lt_is_text() -> None:
    validate_markers("x < y and z > w")
    validate_markers("<b>bold</b>")


# ---------------------------------------------------------------------------
# Corner cases — deeply nested spans
# ---------------------------------------------------------------------------


def test_deeply_nested_spans() -> None:
    payload = (
        '<fw:span id="1" labels="a">'
        '<fw:span id="2" labels="b">'
        '<fw:span id="3" labels="c">deep</fw:span>'
        '</fw:span>'
        '</fw:span>'
    )
    spans = iter_parsed_spans(payload)
    assert len(spans) == 1
    assert len(spans[0].children) == 1
    assert len(spans[0].children[0].children) == 1
    assert spans[0].children[0].children[0].body == "deep"


def test_adjacent_nested_and_sibling_spans() -> None:
    payload = (
        '<fw:span id="1" labels="outer">'
        '<fw:span id="2" labels="inner">child</fw:span>'
        ' text '
        '</fw:span>'
        '<fw:span id="3" labels="sibling">sib</fw:span>'
    )
    spans = iter_parsed_spans(payload)
    assert len(spans) == 2
    assert spans[0].children[0].attrs["id"] == "2"
    assert spans[1].attrs["id"] == "3"
