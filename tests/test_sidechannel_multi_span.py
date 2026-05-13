"""Tests for ``flowwarden.sidechannel.extract_all_spans``.

Covers the stateless multi-span extraction API: no Sidechannel required,
labels derived from inline ``labels=`` attributes, and all spans (including
nested ones) returned in document order.
"""
from __future__ import annotations

import pytest

from flowwarden.sidechannel import (
    Sidechannel,
    embed_markers,
    extract_all_spans,
)
from flowwarden.labels import Label, LabelSet


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ls(*names: str) -> LabelSet:
    return LabelSet(Label(n) for n in names)


def _span_ids(spans):
    return [s[0] for s in spans]


def _span_label_names(spans):
    return [sorted(l.name for l in s[1]) for s in spans]


def _span_contents(spans):
    return [s[2] for s in spans]


# ---------------------------------------------------------------------------
# Basic single-span
# ---------------------------------------------------------------------------


def test_single_span_returns_one_triple():
    text = '<fw:span id="1" labels="pii">Alice</fw:span>'
    spans = extract_all_spans(text)
    assert len(spans) == 1
    sid, labels, content = spans[0]
    assert sid == "1"
    assert sorted(l.name for l in labels) == ["pii"]
    assert content == "Alice"


def test_no_spans_returns_empty_list():
    assert extract_all_spans("no markers here") == []
    assert extract_all_spans("") == []


# ---------------------------------------------------------------------------
# Multiple sequential spans
# ---------------------------------------------------------------------------


def test_two_sequential_spans_returned_in_order():
    text = (
        '<fw:span id="1" labels="pii">Alice</fw:span>'
        " wrote to "
        '<fw:span id="2" labels="external">Bob</fw:span>.'
    )
    spans = extract_all_spans(text)
    assert _span_ids(spans) == ["1", "2"]
    assert _span_contents(spans) == ["Alice", "Bob"]
    assert _span_label_names(spans) == [["pii"], ["external"]]


def test_multiple_spans_all_returned():
    sc = Sidechannel()
    labelled = [
        ("alpha", _ls("pii")),
        ("beta", _ls("secret")),
        ("gamma", _ls("external")),
    ]
    text, _ = embed_markers("alpha beta gamma", labelled, sc)
    spans = extract_all_spans(text)
    assert len(spans) == 3
    contents = _span_contents(spans)
    assert "alpha" in contents
    assert "beta" in contents
    assert "gamma" in contents


# ---------------------------------------------------------------------------
# Multiple labels on one span
# ---------------------------------------------------------------------------


def test_multi_label_span():
    text = '<fw:span id="5" labels="pii,confidential">secret data</fw:span>'
    spans = extract_all_spans(text)
    assert len(spans) == 1
    _, labels, content = spans[0]
    assert sorted(l.name for l in labels) == ["confidential", "pii"]
    assert content == "secret data"


# ---------------------------------------------------------------------------
# Nested spans
# ---------------------------------------------------------------------------


def test_nested_spans_both_returned():
    text = (
        '<fw:span id="outer" labels="external">'
        "before "
        '<fw:span id="inner" labels="pii">name</fw:span>'
        " after"
        "</fw:span>"
    )
    spans = extract_all_spans(text)
    # Both outer and inner are returned; flat order means inner is first
    # (document order of close tags: inner closes before outer).
    ids = _span_ids(spans)
    assert "inner" in ids
    assert "outer" in ids
    # inner content should be stripped of nested markers
    inner = next(s for s in spans if s[0] == "inner")
    assert inner[2] == "name"
    outer = next(s for s in spans if s[0] == "outer")
    assert "name" in outer[2]


# ---------------------------------------------------------------------------
# Empty labels attribute
# ---------------------------------------------------------------------------


def test_span_with_empty_labels_attribute():
    text = '<fw:span id="7" labels="">content</fw:span>'
    spans = extract_all_spans(text)
    assert len(spans) == 1
    sid, labels, content = spans[0]
    assert sid == "7"
    assert list(labels) == []
    assert content == "content"


# ---------------------------------------------------------------------------
# Spans with surrounding text
# ---------------------------------------------------------------------------


def test_surrounding_text_ignored():
    text = 'prefix <fw:span id="1" labels="pii">data</fw:span> suffix'
    spans = extract_all_spans(text)
    assert len(spans) == 1
    assert spans[0][2] == "data"


# ---------------------------------------------------------------------------
# Idempotency with embed_markers round-trip
# ---------------------------------------------------------------------------


def test_round_trip_with_embed_markers():
    """embed_markers then extract_all_spans recovers the original labels+bodies."""
    sc = Sidechannel()
    payload = "The patient is John Doe and the diagnosis is confidential."
    labelled = [
        ("John Doe", _ls("pii")),
        ("confidential", _ls("secret")),
    ]
    marked, _ = embed_markers(payload, labelled, sc)
    spans = extract_all_spans(marked)
    assert len(spans) == 2
    contents = _span_contents(spans)
    assert "John Doe" in contents
    assert "confidential" in contents
    label_map = {s[2]: sorted(l.name for l in s[1]) for s in spans}
    assert label_map["John Doe"] == ["pii"]
    assert label_map["confidential"] == ["secret"]


# ---------------------------------------------------------------------------
# Malformed / partial tags are silently skipped
# ---------------------------------------------------------------------------


def test_unclosed_tag_is_skipped():
    """A lone open tag without a close should produce no spans (stack unwinds)."""
    text = '<fw:span id="9" labels="pii">no close tag here'
    spans = extract_all_spans(text)
    # The stack-based parser discards unmatched opens — result is empty.
    assert spans == []


def test_unmatched_close_tag_is_skipped():
    """A close tag without a matching open should not crash."""
    text = "some text </fw:span> more text"
    spans = extract_all_spans(text)
    assert spans == []


# ---------------------------------------------------------------------------
# Exported from the top-level package
# ---------------------------------------------------------------------------


def test_importable_from_flowwarden_package():
    import flowwarden  # noqa: PLC0415
    assert hasattr(flowwarden, "extract_all_spans")
    assert flowwarden.extract_all_spans is extract_all_spans
