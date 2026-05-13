"""Tests for the byte-level label-source coverage metric (100_STEPS §72).

The coverage metric reports, for a given output, the fraction of bytes
whose labels were derived from a preserved marker, from the
approximate-recovery fallback, or remained unknown. It must be:

* byte-accurate in UTF-8 (multibyte chars count by their byte length),
* a partition (marker + fallback + unknown == total),
* idempotent under overlapping spans within the same category,
* fallback-suppressed where a marker already covers the same region,
* surfaced in the attestation when set, *without* breaking the
  v0.0.1 wire compatibility guarantee for attestations that omit it.
"""
from __future__ import annotations

import hmac
import hashlib
import json

import pytest

from flowwarden import (
    LabelCoverage,
    LabelSet,
    MarkerSpan,
    ProvenanceAttestation,
    compute_label_coverage,
    sign_attestation,
    verify_attestation,
)
from flowwarden.canonical import (
    attestation_to_canonical_json,
    attestation_canonical_digest,
)
from flowwarden.provenance.attestation import attestation_from_json


# ---------------------------------------------------------------------------
# Coverage arithmetic
# ---------------------------------------------------------------------------


def test_empty_output_yields_all_zero_fractions() -> None:
    cov = compute_label_coverage("", [], [])
    assert cov.total_bytes == 0
    assert cov.marker_bytes == cov.fallback_bytes == cov.unknown_bytes == 0
    assert cov.marker_fraction == 0.0
    assert cov.fallback_fraction == 0.0
    assert cov.unknown_fraction == 0.0


def test_no_spans_means_everything_is_unknown() -> None:
    text = "hello world"
    cov = compute_label_coverage(text, [], [])
    assert cov.total_bytes == len(text.encode("utf-8")) == 11
    assert cov.marker_bytes == 0
    assert cov.fallback_bytes == 0
    assert cov.unknown_bytes == 11
    assert cov.unknown_fraction == 1.0


def test_partition_sums_to_one() -> None:
    text = "Alice paid Bob $100 today."
    markers = [MarkerSpan(id="1", labels=LabelSet(), body="Alice", start=0, end=5)]
    fallbacks = [
        MarkerSpan(
            id="ngram:2",
            labels=LabelSet(),
            body="$100",
            start=15,
            end=19,
            confidence=0.71,
        ),
    ]
    cov = compute_label_coverage(text, markers, fallbacks)
    total = cov.marker_fraction + cov.fallback_fraction + cov.unknown_fraction
    assert cov.marker_bytes + cov.fallback_bytes + cov.unknown_bytes == cov.total_bytes
    assert total == pytest.approx(1.0)


def test_marker_dominates_fallback_on_overlap() -> None:
    """Bytes covered by both a marker and a fallback must count once,
    and they must count as marker (the higher-confidence source)."""
    text = "ABCDEFGHIJ"
    m = [MarkerSpan(id="1", labels=LabelSet(), body="ABCDE", start=0, end=5)]
    # Fallback overlaps the first three chars and adds two new ones.
    f = [MarkerSpan(id="ngram:2", labels=LabelSet(), body="CDEFG", start=2, end=7)]
    cov = compute_label_coverage(text, m, f)
    assert cov.marker_bytes == 5
    assert cov.fallback_bytes == 2  # only positions 5..7
    assert cov.unknown_bytes == 3  # positions 7..10
    assert cov.total_bytes == 10


def test_overlapping_markers_are_coalesced() -> None:
    text = "x" * 20
    m = [
        MarkerSpan(id="a", labels=LabelSet(), body="", start=0, end=10),
        MarkerSpan(id="b", labels=LabelSet(), body="", start=5, end=15),
    ]
    cov = compute_label_coverage(text, m, [])
    assert cov.marker_bytes == 15
    assert cov.unknown_bytes == 5


def test_utf8_bytes_not_codepoints() -> None:
    # 'é' is 2 UTF-8 bytes; '日' is 3.
    text = "é日x"
    assert len(text) == 3
    assert len(text.encode("utf-8")) == 6
    cov = compute_label_coverage(
        text,
        [MarkerSpan(id="1", labels=LabelSet(), body="é", start=0, end=1)],
        [],
    )
    assert cov.total_bytes == 6
    assert cov.marker_bytes == 2  # the 2 bytes of é
    assert cov.unknown_bytes == 4


def test_negative_or_invalid_offsets_are_ignored() -> None:
    text = "hello"
    spans = [
        MarkerSpan(id="bad1", labels=LabelSet(), body="x", start=-1, end=2),
        MarkerSpan(id="bad2", labels=LabelSet(), body="x", start=3, end=3),
        MarkerSpan(id="ok", labels=LabelSet(), body="he", start=0, end=2),
    ]
    cov = compute_label_coverage(text, spans, [])
    assert cov.marker_bytes == 2
    assert cov.marker_span_count == 1


def test_offsets_clipped_to_output_length() -> None:
    text = "hello"
    cov = compute_label_coverage(
        text,
        [MarkerSpan(id="1", labels=LabelSet(), body="hello", start=0, end=999)],
        [],
    )
    assert cov.marker_bytes == 5
    assert cov.unknown_bytes == 0


def test_to_dict_ppm_sums_within_rounding() -> None:
    text = "x" * 1000
    m = [MarkerSpan(id="1", labels=LabelSet(), body="", start=0, end=300)]
    f = [MarkerSpan(id="2", labels=LabelSet(), body="", start=300, end=550)]
    cov = compute_label_coverage(text, m, f)
    d = cov.to_dict()
    assert d["marker_ppm"] + d["fallback_ppm"] + d["unknown_ppm"] == 1_000_000
    assert d["marker_ppm"] == 300_000
    assert d["fallback_ppm"] == 250_000
    assert d["unknown_ppm"] == 450_000


def test_to_dict_is_json_serialisable_with_only_ints() -> None:
    cov = compute_label_coverage(
        "abc",
        [MarkerSpan(id="1", labels=LabelSet(), body="a", start=0, end=1)],
        [],
    )
    blob = json.dumps(cov.to_dict())
    parsed = json.loads(blob)
    for v in parsed.values():
        assert isinstance(v, int), f"non-int field in to_dict(): {v!r}"


# ---------------------------------------------------------------------------
# Attestation surface
# ---------------------------------------------------------------------------


def _att(label_coverage: dict | None = None) -> ProvenanceAttestation:
    return ProvenanceAttestation(
        run_id="run-cov-1",
        response_hash="sha256:" + "0" * 64,
        provenance_graph_hash="sha256:" + "1" * 64,
        label_inheritance=[],
        policy_version="v1",
        policy_decisions=[],
        signer="did:key:flowwarden-test",
        label_coverage=label_coverage or {},
    )


def test_attestation_without_coverage_keeps_legacy_body_shape() -> None:
    att = _att()
    body = att.body()
    assert "label_coverage" not in body, (
        "empty label_coverage must be omitted from the signed body to preserve "
        "v0.0.1 wire compatibility"
    )


def test_attestation_with_coverage_includes_it_in_body() -> None:
    cov = compute_label_coverage(
        "hello world",
        [MarkerSpan(id="1", labels=LabelSet(), body="hello", start=0, end=5)],
        [],
    )
    att = _att(label_coverage=cov.to_dict())
    body = att.body()
    assert body["label_coverage"]["total_bytes"] == 11
    assert body["label_coverage"]["marker_bytes"] == 5


def test_signature_covers_label_coverage_field() -> None:
    """If label_coverage is mutated after signing, verify must fail."""
    cov = compute_label_coverage(
        "abc",
        [MarkerSpan(id="1", labels=LabelSet(), body="a", start=0, end=1)],
        [],
    )
    att = _att(label_coverage=cov.to_dict())
    secret = b"unit-test-secret"
    sign_attestation(att, secret)
    assert verify_attestation(att, secret) is True
    # Tamper with coverage:
    att.label_coverage = {**att.label_coverage, "marker_bytes": 999}
    assert verify_attestation(att, secret) is False


def test_attestation_json_roundtrip_preserves_coverage() -> None:
    cov = compute_label_coverage(
        "hello",
        [MarkerSpan(id="1", labels=LabelSet(), body="he", start=0, end=2)],
        [MarkerSpan(id="ngram:2", labels=LabelSet(), body="lo", start=3, end=5)],
    )
    att = _att(label_coverage=cov.to_dict())
    sign_attestation(att, b"k")
    blob = json.dumps(att.to_json())
    re_att = attestation_from_json(json.loads(blob))
    assert re_att.label_coverage == att.label_coverage
    assert verify_attestation(re_att, b"k") is True


def test_canonical_attestation_includes_coverage_when_set() -> None:
    cov = compute_label_coverage(
        "hello",
        [MarkerSpan(id="1", labels=LabelSet(), body="he", start=0, end=2)],
        [],
    )
    att = _att(label_coverage=cov.to_dict())
    sign_attestation(att, b"k")
    canon = json.loads(attestation_to_canonical_json(att))
    assert "label_coverage" in canon
    # Digest is stable across roundtrips.
    d1 = attestation_canonical_digest(att)
    re_att = attestation_from_json(json.loads(attestation_to_canonical_json(att)))
    re_att.sig = att.sig  # canonical encoder includes sig already
    d2 = attestation_canonical_digest(re_att)
    assert d1 == d2


def test_canonical_omits_coverage_when_unset_for_compat() -> None:
    att = _att()
    sign_attestation(att, b"k")
    canon = json.loads(attestation_to_canonical_json(att))
    assert "label_coverage" not in canon


def test_v0_0_1_hmac_body_unchanged_without_coverage() -> None:
    """Re-signing a no-coverage attestation must produce a stable HMAC.

    This is the load-bearing backward-compatibility check: the body
    shape used by v0.0.1 must still be reachable simply by leaving
    label_coverage empty.
    """
    att = _att()
    expected_body = {
        "schema": att.schema,
        "run_id": att.run_id,
        "response_hash": att.response_hash,
        "provenance_graph_hash": att.provenance_graph_hash,
        "label_inheritance": [],
        "policy_version": "v1",
        "policy_decisions": [],
        "signer": "did:key:flowwarden-test",
    }
    assert att.body() == expected_body
    secret = b"k"
    expected_mac = hmac.new(
        secret,
        json.dumps(expected_body, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    sign_attestation(att, secret)
    assert att.sig == f"hmac-sha256:{expected_mac}"
