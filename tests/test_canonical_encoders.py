"""Canonical-JSON encoder contract tests (100_STEPS §23).

The encoders in :mod:`flowwarden.canonical` define the byte form that
Rust / TypeScript / Go / JVM bindings must reproduce. These tests pin
the serialisation rules — sorted keys, NFC normalisation, ppm pinning
of floats, integer-seconds timestamps — and assert round-trip stability
under permutations that should *not* change the wire form.
"""
from __future__ import annotations

import datetime as dt
import json

import pytest

import flowwarden
from flowwarden import (
    Label,
    LabelSet,
    MarkerSpan,
    ProvenanceAttestation,
    canonical_attestation,
    canonical_epoch_seconds,
    canonical_json_dumps,
    canonical_json_loads,
    canonical_label,
    canonical_label_set,
    canonical_marker_span,
    canonical_policy,
    canonical_rfc3339,
    float_to_ppm,
    parse_policy,
    ppm_to_float,
    to_canonical_dict,
    to_canonical_json,
)
from flowwarden.canonical import (
    PPM_SCALE,
    attestation_canonical_digest,
    attestation_to_canonical_json,
    label_digest,
    label_set_digest,
    label_set_to_canonical_json,
    label_to_canonical_json,
    marker_span_digest,
    marker_span_to_canonical_json,
    policy_digest,
    policy_to_canonical_json,
)
from flowwarden.spec import FW_IFC_SPEC_VERSION


# ---------------------------------------------------------------------------
# Numeric / timestamp pinning
# ---------------------------------------------------------------------------


def test_float_to_ppm_clamps_and_rounds():
    assert float_to_ppm(0.0) == 0
    assert float_to_ppm(-1.0) == 0
    assert float_to_ppm(1.0) == PPM_SCALE
    assert float_to_ppm(2.5) == PPM_SCALE
    assert float_to_ppm(0.5) == 500_000
    assert float_to_ppm(0.123456) == 123_456


def test_float_to_ppm_rejects_nan():
    with pytest.raises(ValueError):
        float_to_ppm(float("nan"))


def test_ppm_round_trip_within_tolerance():
    for v in [0.0, 0.1, 0.5, 0.875, 0.999999, 1.0]:
        assert abs(ppm_to_float(float_to_ppm(v)) - v) <= 1.0 / PPM_SCALE


def test_canonical_epoch_seconds_handles_aware_naive_int_none():
    assert canonical_epoch_seconds(None) is None
    assert canonical_epoch_seconds(0) == 0
    assert canonical_epoch_seconds(1700000000) == 1700000000
    aware = dt.datetime(2024, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)
    assert canonical_epoch_seconds(aware) == int(aware.timestamp())
    naive = dt.datetime(2024, 1, 2, 3, 4, 5)
    # naive is treated as UTC
    assert canonical_epoch_seconds(naive) == int(aware.timestamp())


def test_canonical_epoch_seconds_rejects_bool():
    with pytest.raises(TypeError):
        canonical_epoch_seconds(True)


def test_canonical_rfc3339_format():
    secs = canonical_epoch_seconds(dt.datetime(2024, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc))
    s = canonical_rfc3339(secs)
    assert s == "2024-01-02T03:04:05Z"
    assert canonical_rfc3339(None) is None


# ---------------------------------------------------------------------------
# Label / LabelSet
# ---------------------------------------------------------------------------


def test_canonical_label_shape_and_attr_sort_is_stable():
    a = Label(name="user", attrs=(("tenant", "acme"), ("region", "us")))
    b = Label(name="user", attrs=(("region", "us"), ("tenant", "acme")))
    da = canonical_label(a)
    db = canonical_label(b)
    assert da == db
    assert da == {
        "name": "user",
        "level": "internal",
        "role": None,
        "attrs": [["region", "us"], ["tenant", "acme"]],
    }
    # JSON form is byte-identical.
    assert label_to_canonical_json(a) == label_to_canonical_json(b)


def test_canonical_label_set_sort_is_independent_of_iteration_order():
    s1 = LabelSet([Label("pii"), Label("secret"), Label("external")])
    s2 = LabelSet([Label("secret"), Label("external"), Label("pii")])
    assert canonical_label_set(s1) == canonical_label_set(s2)
    assert label_set_to_canonical_json(s1) == label_set_to_canonical_json(s2)


def test_label_unicode_normalised_to_nfc():
    # Two encodings of "é" — composed (U+00E9) vs. decomposed (U+0065 U+0301).
    composed = Label(name="caf\u00e9")
    decomposed = Label(name="cafe\u0301")
    assert label_to_canonical_json(composed) == label_to_canonical_json(decomposed)
    assert label_digest(composed) == label_digest(decomposed)


def test_canonical_label_rejects_non_label():
    with pytest.raises(TypeError):
        canonical_label("pii")


def test_label_set_digest_changes_with_membership():
    a = LabelSet([Label("pii")])
    b = LabelSet([Label("pii"), Label("secret")])
    assert label_set_digest(a) != label_set_digest(b)


# ---------------------------------------------------------------------------
# MarkerSpan
# ---------------------------------------------------------------------------


def _make_span(**overrides):
    base = dict(
        id="42",
        labels=LabelSet([Label("pii"), Label("secret")]),
        body="hello",
        start=10,
        end=15,
        mac="deadbeefdeadbeef",
        confidence=0.875,
    )
    base.update(overrides)
    return MarkerSpan(**base)


def test_canonical_marker_span_pins_confidence_to_ppm():
    span = _make_span()
    enc = canonical_marker_span(span)
    assert enc["confidence_ppm"] == 875_000
    assert "confidence" not in enc  # float field is replaced
    # nested inner emitted as list (empty by default)
    assert enc["inner"] == []


def test_canonical_marker_span_negative_offsets_become_null():
    span = _make_span(start=-1, end=-1)
    enc = canonical_marker_span(span)
    assert enc["start"] is None and enc["end"] is None


def test_canonical_marker_span_round_trip_byte_stable():
    span = _make_span()
    j = marker_span_to_canonical_json(span)
    parsed = canonical_json_loads(j)
    # Re-encode the parsed dict via canonical_json_dumps and compare bytes.
    assert canonical_json_dumps(parsed) == j


def test_canonical_marker_span_recurses_into_inner():
    inner = _make_span(id="43", body="inner", confidence=0.5)
    outer = _make_span()
    outer.inner.append(inner)
    enc = canonical_marker_span(outer)
    assert enc["inner"][0]["id"] == "43"
    assert enc["inner"][0]["confidence_ppm"] == 500_000


def test_canonical_marker_span_digest_stable_under_label_reorder():
    s1 = _make_span(labels=LabelSet([Label("pii"), Label("secret")]))
    s2 = _make_span(labels=LabelSet([Label("secret"), Label("pii")]))
    assert marker_span_digest(s1) == marker_span_digest(s2)


# ---------------------------------------------------------------------------
# Policy IR
# ---------------------------------------------------------------------------


_POLICY_TEXT = """
forbid label(pii) flow_to tool(send_email).
allow  label(public) flow_to tool(send_*).
""".strip()


def test_canonical_policy_round_trips_and_pins_spec_version():
    pol = parse_policy(_POLICY_TEXT)
    enc = canonical_policy(pol)
    assert enc["spec_version"] == FW_IFC_SPEC_VERSION
    assert enc["spec_kind"] == "fw-ifc/policy-ir"
    assert enc["version"] == "v1"
    assert isinstance(enc["rules"], list) and len(enc["rules"]) == 2
    j = policy_to_canonical_json(pol)
    # Sorted keys → second dump byte-identical.
    assert canonical_json_dumps(canonical_json_loads(j)) == j


def test_policy_digest_stable_across_re_parse():
    pol1 = parse_policy(_POLICY_TEXT)
    pol2 = parse_policy(_POLICY_TEXT)
    assert policy_digest(pol1) == policy_digest(pol2)


def test_policy_digest_changes_with_rule_text():
    pol1 = parse_policy(_POLICY_TEXT)
    pol2 = parse_policy(_POLICY_TEXT.replace("send_email", "send_slack"))
    assert policy_digest(pol1) != policy_digest(pol2)


# ---------------------------------------------------------------------------
# Attestation bundle
# ---------------------------------------------------------------------------


def _make_attestation() -> ProvenanceAttestation:
    return ProvenanceAttestation(
        run_id="run-123",
        response_hash="sha256:" + "0" * 64,
        provenance_graph_hash="sha256:" + "1" * 64,
        label_inheritance=[{"node": "n1", "labels": ["pii"]}],
        policy_version="v1@deadbeef",
        policy_decisions=[{"rule": "r1", "decision": "ALLOW"}],
        signer="did:key:flowwarden-test",
        sig="hmac-sha256:cafef00d",
    )


def test_canonical_attestation_emits_empty_signature_chain_explicitly():
    att = _make_attestation()
    enc = canonical_attestation(att)
    assert enc["signature_chain"] == []
    assert enc["spec_version"] == FW_IFC_SPEC_VERSION
    assert enc["spec_kind"] == "fw-ifc/attestation-bundle"
    # Sorted keys round-trip byte-stable.
    j = attestation_to_canonical_json(att)
    assert canonical_json_dumps(canonical_json_loads(j)) == j


def test_attestation_canonical_digest_stable():
    a1 = _make_attestation()
    a2 = _make_attestation()
    assert attestation_canonical_digest(a1) == attestation_canonical_digest(a2)


def test_attestation_canonical_digest_changes_with_body_field():
    a1 = _make_attestation()
    a2 = _make_attestation()
    a2.policy_version = "v1@cafebabe"
    assert attestation_canonical_digest(a1) != attestation_canonical_digest(a2)


# ---------------------------------------------------------------------------
# Generic dispatch + spec posture
# ---------------------------------------------------------------------------


def test_to_canonical_dict_dispatches_each_runtime_type():
    pol = parse_policy(_POLICY_TEXT)
    cases = [
        Label("pii"),
        LabelSet([Label("pii"), Label("secret")]),
        _make_span(),
        pol,
        _make_attestation(),
    ]
    for obj in cases:
        encoded = to_canonical_dict(obj)
        assert encoded is not None
        # Round-trip through canonical_json_dumps must succeed.
        s = to_canonical_json(obj)
        assert isinstance(s, str)
        canonical_json_loads(s)


def test_to_canonical_dict_rejects_unknown_type():
    with pytest.raises(TypeError):
        to_canonical_dict(object())


def test_canonical_json_dumps_rejects_floats_in_runtime_payload():
    # Sanity: the spec encoder still rejects bare floats so
    # accidentally injecting a float in label_inheritance fails loudly.
    att = _make_attestation()
    att.label_inheritance.append({"score": 0.5})
    with pytest.raises(TypeError):
        attestation_to_canonical_json(att)


def test_encoders_listed_in_spec_api():
    expected = {
        "canonical_label", "canonical_label_set",
        "canonical_marker_span", "canonical_policy", "canonical_attestation",
        "canonical_json_dumps", "canonical_json_loads",
        "float_to_ppm", "ppm_to_float",
        "canonical_epoch_seconds", "canonical_rfc3339",
    }
    assert expected <= set(flowwarden.SPEC_API)
