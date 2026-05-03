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
