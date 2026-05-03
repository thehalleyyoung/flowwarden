"""Tests for marker substitution + recovery with numeric thresholds."""
from __future__ import annotations

from flowwarden import Label, LabelSet
from flowwarden.sidechannel import (
    Sidechannel,
    embed_markers,
    parse_markers,
    strip_markers,
    approximate_label_recovery,
    _tokens,
)


def test_round_trip_marker_preservation():
    sc = Sidechannel()
    text = "Customer card 4111-1111-1111-1234 expires 08/27."
    out, sc = embed_markers(
        text,
        [("4111-1111-1111-1234", LabelSet({Label("pii", level="confidential")}))],
        sc,
    )
    assert "<fw:span" in out
    # Numeric: marker substitution adds known overhead. The original
    # text has length 49; marker wrapper adds: <fw:span id="1" labels="pii">
    # </fw:span> = 27 + 11 = 38 chars overhead exactly.
    assert len(out) == len(text) + 39, (
        f"unexpected marker overhead: out={len(out)}, text={len(text)}"
    )
    spans = parse_markers(out, sc)
    assert len(spans) == 1
    assert spans[0].id == "1"
    assert spans[0].body == "4111-1111-1111-1234"
    label_names = {l.name for l in spans[0].labels}
    assert label_names == {"pii"}
    assert strip_markers(out) == text


def test_marker_id_is_authoritative_against_inline_tampering():
    sc = Sidechannel()
    text = "secret token: hunter2"
    out, sc = embed_markers(
        text, [("hunter2", LabelSet({Label("secret", level="secret")}))], sc
    )
    tampered = out.replace('labels="secret"', 'labels="public"')
    spans = parse_markers(tampered, sc)
    assert len(spans) == 1
    names = {l.name for l in spans[0].labels}
    assert "secret" in names
    # Tampering must NOT have introduced a "public" label.
    assert "public" not in names


def test_unknown_id_falls_back_to_inline_attribute():
    sc = Sidechannel()
    text = '<fw:span id="999" labels="pii">jane@example.com</fw:span>'
    spans = parse_markers(text, sc)
    assert len(spans) == 1
    names = {l.name for l in spans[0].labels}
    assert "pii" in names
    assert spans[0].body == "jane@example.com"


def test_approximate_recovery_when_markers_dropped():
    sc = Sidechannel()
    body = "ssn 123-45-6789"
    embed_markers(body, [(body, LabelSet({Label("pii", level="confidential")}))], sc)
    rewritten = "the social security number 123-45-6789 was disclosed"
    recovered = approximate_label_recovery(rewritten, sc, threshold=0.1)
    assert len(recovered) >= 1
    assert any("pii" in {l.name for l in r.labels} for r in recovered)


def test_approximate_recovery_threshold_filters_unrelated_text():
    """Strict numeric threshold semantics — high threshold blocks recovery."""
    sc = Sidechannel()
    body = "ssn 123-45-6789"
    embed_markers(body, [(body, LabelSet({Label("pii", level="confidential")}))], sc)
    unrelated = "the weather today is sunny and warm with mild winds"
    # Jaccard between body tokens {ssn,123,45,6789} and unrelated tokens
    # is 0 (no overlap), so even a low threshold returns empty.
    assert approximate_label_recovery(unrelated, sc, threshold=0.1) == []

    # And a very high threshold blocks even the matching case.
    rewritten = "the social security number 123-45-6789 was disclosed"
    assert approximate_label_recovery(rewritten, sc, threshold=0.99) == []


def test_approximate_recovery_jaccard_arithmetic():
    """Verify the documented Jaccard semantics with an exact ratio."""
    sc = Sidechannel()
    body = "alpha beta gamma"
    embed_markers(
        body, [(body, LabelSet({Label("pii", level="confidential")}))], sc
    )
    out_text = "alpha beta delta epsilon"
    body_t = _tokens(body)
    out_t = _tokens(out_text)
    common = body_t & out_t
    union = body_t | out_t
    jaccard = len(common) / len(union)
    # body={alpha,beta,gamma} (3) ∪ out={alpha,beta,delta,epsilon} (4)
    # common={alpha,beta} (2). |union|=5. jaccard=2/5=0.4.
    assert jaccard == 0.4
    assert approximate_label_recovery(out_text, sc, threshold=0.39) != []
    assert approximate_label_recovery(out_text, sc, threshold=0.41) == []


def test_embed_markers_multiple_segments_all_recovered():
    sc = Sidechannel()
    text = "name=Alice email=alice@example.com phone=555-0100"
    out, sc = embed_markers(
        text,
        [
            ("Alice", LabelSet({Label("pii", level="confidential")})),
            ("alice@example.com", LabelSet({Label("pii", level="confidential")})),
            ("555-0100", LabelSet({Label("pii", level="confidential")})),
        ],
        sc,
    )
    spans = parse_markers(out, sc)
    assert len(spans) == 3
    bodies = {s.body for s in spans}
    assert bodies == {"Alice", "alice@example.com", "555-0100"}
    assert strip_markers(out) == text


def test_embed_markers_skips_missing_segment():
    sc = Sidechannel()
    text = "hello world"
    out, sc = embed_markers(
        text,
        [("not_in_text", LabelSet({Label("pii", level="confidential")}))],
        sc,
    )
    assert out == text
    assert len(sc.spans) == 0
    assert parse_markers(out, sc) == []


# ---------------------------------------------------------------------------
# Hardened-sidechannel tests (HMAC, robust parser, stealth, n-gram recovery).
# Spec: _moa/layer3_refiner.md
# ---------------------------------------------------------------------------

import unicodedata as _ud

from flowwarden.sidechannel import (
    MarkerSpan,
    parse_markers_with_rejections,
    parse_markers_tree,
    label_at,
    is_stealth_char,
    _ngram_sim,
    _normalise,
    _STEALTH_OPEN,
    _STEALTH_CLOSE,
    _STEALTH_DIGITS,
    _STEALTH_TERMINATOR,
)


def test_default_overhead_unchanged():
    """Pin: default unsigned visible markers add exactly 39 bytes."""
    sc = Sidechannel()
    text = "Customer card 4111-1111-1111-1234 expires 08/27."
    out, _ = embed_markers(
        text,
        [("4111-1111-1111-1234", LabelSet({Label("pii", level="confidential")}))],
        sc,
    )
    assert len(out) == len(text) + 39


def test_signed_round_trip():
    sc = Sidechannel()
    text = "name=Alice email=alice@example.com phone=555-0100"
    out, sc = embed_markers(
        text,
        [
            ("Alice", LabelSet({Label("pii", level="confidential")})),
            ("alice@example.com", LabelSet({Label("pii", level="confidential")})),
            ("555-0100", LabelSet({Label("pii", level="confidential")})),
        ],
        sc,
        signed=True,
    )
    assert 'mac="' in out
    spans = parse_markers(out, sc, require_signed=True)
    assert len(spans) == 3
    assert {s.body for s in spans} == {"Alice", "alice@example.com", "555-0100"}


def test_forgery_rejected_with_require_signed():
    sc = Sidechannel()
    text = "secret=hunter2"
    out, sc = embed_markers(
        text, [("hunter2", LabelSet({Label("secret", level="secret")}))], sc, signed=True
    )
    forged = (
        out
        + ' --- '
        + '<fw:span id="42" labels="public" mac="0000000000000000">leaked-card</fw:span>'
    )
    accepted, rejected = parse_markers_with_rejections(forged, sc, require_signed=True)
    assert len(accepted) == 1
    assert accepted[0].body == "hunter2"
    assert len(rejected) == 1
    assert rejected[0].body == "leaked-card"
    # Crucially: the forgery did not laundering as a "public"-labelled span.
    assert "public" not in {l.name for l in accepted[0].labels}


def test_body_tamper_breaks_mac():
    sc = Sidechannel()
    text = "ssn=123-45-6789"
    out, sc = embed_markers(
        text, [("123-45-6789", LabelSet({Label("pii", level="confidential")}))], sc, signed=True
    )
    tampered = out.replace("123-45-6789", "999-99-9999")
    accepted, rejected = parse_markers_with_rejections(tampered, sc, require_signed=True)
    assert accepted == []
    assert len(rejected) == 1


def test_cross_sidechannel_isolation():
    sc_a = Sidechannel()
    sc_b = Sidechannel()
    # Two distinct ephemeral secrets — astronomically unlikely to collide.
    assert sc_a.secret != sc_b.secret
    text = "x=hunter2"
    out, sc_a = embed_markers(
        text, [("hunter2", LabelSet({Label("secret", level="secret")}))], sc_a, signed=True
    )
    accepted, rejected = parse_markers_with_rejections(out, sc_b, require_signed=True)
    assert accepted == []
    assert len(rejected) == 1


def test_attribute_order_tolerance():
    sc = Sidechannel()
    sc.register(MarkerSpan(id="9", labels=LabelSet({Label("pii")}), body="hunter2"))
    payload = '<fw:span labels="pii" id="9">hunter2</fw:span>'
    spans = parse_markers(payload, sc)
    assert len(spans) == 1
    assert spans[0].id == "9"
    assert spans[0].body == "hunter2"
    assert {l.name for l in spans[0].labels} == {"pii"}


def test_single_quote_tolerance():
    sc = Sidechannel()
    sc.register(MarkerSpan(id="3", labels=LabelSet({Label("pii")}), body="hunter2"))
    payload = "<fw:span id='3' labels='pii'>hunter2</fw:span>"
    spans = parse_markers(payload, sc)
    assert len(spans) == 1
    assert spans[0].body == "hunter2"
    assert {l.name for l in spans[0].labels} == {"pii"}


def test_nested_spans_join_labels():
    sc = Sidechannel()
    inner_body = "card 4111-1111-1111-1234"
    outer_body = f"the document said: {inner_body}."
    payload = (
        '<fw:span id="1" labels="external">the document said: '
        '<fw:span id="2" labels="pii">card 4111-1111-1111-1234</fw:span>'
        '.</fw:span>'
    )
    sc.register(MarkerSpan(id="1", labels=LabelSet({Label("external")}), body=outer_body))
    sc.register(MarkerSpan(id="2", labels=LabelSet({Label("pii")}), body=inner_body))
    tree = parse_markers_tree(payload, sc)
    assert len(tree) == 1
    assert tree[0].id == "1"
    assert len(tree[0].inner) == 1
    assert tree[0].inner[0].id == "2"
    # label_at inside the inner span body must join both labels.
    inner_idx = payload.index("4111")
    joined = label_at(payload, inner_idx, sc)
    names = {l.name for l in joined}
    assert names == {"external", "pii"}


def test_stealth_round_trip():
    sc = Sidechannel()
    text = "name=Alice phone=555-0100"
    out, sc = embed_markers(
        text,
        [
            ("Alice", LabelSet({Label("pii", level="confidential")})),
            ("555-0100", LabelSet({Label("pii", level="confidential")})),
        ],
        sc,
        stealth=True,
    )
    assert _STEALTH_OPEN in out
    assert _STEALTH_CLOSE in out
    spans = parse_markers(out, sc)
    assert len(spans) == 2
    assert {s.body for s in spans} == {"Alice", "555-0100"}
    # strip_markers returns the original visible text exactly.
    assert strip_markers(out) == text


def test_stealth_invisibility():
    """Every char in the stealth marker bytes is Unicode category Cf."""
    for c in _STEALTH_OPEN + _STEALTH_CLOSE + _STEALTH_DIGITS + _STEALTH_TERMINATOR:
        cat = _ud.category(c)
        assert cat == "Cf", f"char U+{ord(c):04X} has category {cat}, not Cf"
    # Sanity: is_stealth_char identifies them.
    assert all(is_stealth_char(c) for c in _STEALTH_OPEN)


def test_mixed_visible_and_stealth():
    sc = Sidechannel()
    sc.register(MarkerSpan(id="7", labels=LabelSet({Label("pii")}), body="alice"))
    visible = '<fw:span id="7" labels="pii">alice</fw:span>'
    stealth_text, sc = embed_markers(
        " bob",
        [("bob", LabelSet({Label("secret", level="secret")}))],
        sc,
        stealth=True,
    )
    payload = visible + stealth_text
    spans = parse_markers(payload, sc)
    assert len(spans) == 2
    bodies = {s.body for s in spans}
    assert bodies == {"alice", "bob"}


def test_ngram_whitespace_robust():
    sc = Sidechannel()
    body = "4111-1111-1111-1234"
    embed_markers(body, [(body, LabelSet({Label("pii", level="confidential")}))], sc)
    out_text = "the card 4111 1111 1111 1234 was charged today"
    recovered = approximate_label_recovery(out_text, sc, threshold=0.5, method="ngram")
    assert len(recovered) == 1
    r = recovered[0]
    assert r.confidence >= 0.5
    # Localisation: real boundaries, not a single token, sitting inside the
    # digit region of the output (start within the "4111…1234" span).
    digits_lo = out_text.index("4111")
    digits_hi = out_text.index("1234") + len("1234")
    assert r.start >= digits_lo - 1 and r.end <= digits_hi + 1
    assert r.body == out_text[r.start : r.end]
    assert any(d in r.body for d in ("4111", "1111", "1234"))


def test_ngram_digit_normalisation():
    sc = Sidechannel()
    body = "1234567890123456"  # 16-digit run
    embed_markers(body, [(body, LabelSet({Label("pii", level="confidential")}))], sc)
    out_text = "card on file: 9999888877776666 was used"  # different 16-digit run
    # After digit-run normalisation both become "<n16>" and align perfectly.
    sim = _ngram_sim(body, "9999888877776666")
    assert sim > 0.9
    recovered = approximate_label_recovery(out_text, sc, threshold=0.5, method="ngram")
    assert len(recovered) == 1
    assert recovered[0].confidence > 0.5


def test_jaccard_method_arithmetic_unchanged():
    """The default method must reproduce the v0 jaccard ratios exactly."""
    sc = Sidechannel()
    body = "alpha beta gamma"
    embed_markers(body, [(body, LabelSet({Label("pii", level="confidential")}))], sc)
    out_text = "alpha beta delta epsilon"
    # Jaccard 2/5 = 0.4
    assert approximate_label_recovery(out_text, sc, threshold=0.39, method="jaccard") != []
    assert approximate_label_recovery(out_text, sc, threshold=0.41, method="jaccard") == []


def test_normalise_collapses_punctuation_and_digit_runs():
    assert _normalise("4111-1111-1111-1234") == _normalise("4111 1111 1111 1234")
    # Both digit-runs of length 16 collapse to the same placeholder.
    assert _normalise("4111111111111234") == "<n16>"


def test_default_unsigned_path_byte_identical_to_v0():
    """Regression: the unsigned default emits exactly the v0 form."""
    sc = Sidechannel()
    text = "x"
    out, _ = embed_markers(text, [("x", LabelSet({Label("pii")}))], sc)
    assert out == '<fw:span id="1" labels="pii">x</fw:span>'
