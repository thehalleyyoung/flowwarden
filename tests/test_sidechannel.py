"""Tests for marker substitution + recovery."""
from __future__ import annotations

from flowwarden import Label, LabelSet
from flowwarden.sidechannel import (
    Sidechannel,
    embed_markers,
    parse_markers,
    strip_markers,
    approximate_label_recovery,
)


def test_round_trip_marker_preservation():
    sc = Sidechannel()
    text = "Customer card 4111-1111-1111-1234 expires 08/27."
    out, sc = embed_markers(text, [("4111-1111-1111-1234", LabelSet({Label("pii", level="confidential")}))], sc)
    assert "<fw:span" in out
    spans = parse_markers(out, sc)
    assert len(spans) == 1
    assert "pii" in {l.name for l in spans[0].labels}
    assert strip_markers(out) == text


def test_marker_id_is_authoritative_against_inline_tampering():
    sc = Sidechannel()
    text = "secret token: hunter2"
    out, sc = embed_markers(text, [("hunter2", LabelSet({Label("secret", level="secret")}))], sc)
    tampered = out.replace('labels="secret"', 'labels="public"')
    spans = parse_markers(tampered, sc)
    # The id is registered, so the *real* labels are recovered.
    assert any(l.name == "secret" for l in spans[0].labels)


def test_unknown_id_falls_back_to_inline_attribute():
    sc = Sidechannel()
    text = '<fw:span id="999" labels="pii">jane@example.com</fw:span>'
    spans = parse_markers(text, sc)
    assert spans[0].labels and any(l.name == "pii" for l in spans[0].labels)


def test_approximate_recovery_when_markers_dropped():
    sc = Sidechannel()
    body = "ssn 123-45-6789"
    embed_markers(body, [(body, LabelSet({Label("pii", level="confidential")}))], sc)
    rewritten = "the social security number 123-45-6789 was disclosed"
    recovered = approximate_label_recovery(rewritten, sc, threshold=0.1)
    assert recovered
    assert any("pii" in {l.name for l in r.labels} for r in recovered)
