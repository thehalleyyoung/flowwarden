"""Tests for the FW-IFC v0.1 spec descriptors (100_STEPS §22).

These tests pin the wire-format-bearing surface of
:mod:`flowwarden.spec`. Any change that breaks them must bump
``FW_IFC_SPEC_VERSION`` and add a `compat/` migration vector.
"""
from __future__ import annotations

import json

import pytest

from flowwarden import spec as fw_spec
from flowwarden.spec import (
    ATTESTATION_BUNDLE_SPEC,
    AttestationBundleSpec,
    FW_IFC_SPEC_VERSION,
    LABEL_LATTICE_SPEC,
    LabelLatticeSpec,
    MARKER_CODEC_SPEC,
    MarkerCodecSpec,
    POLICY_IR_SPEC,
    PolicyIRSpec,
    all_specs,
    canonical_json_dumps,
    canonical_json_loads,
)


SPEC_CLASSES = [LabelLatticeSpec, MarkerCodecSpec, PolicyIRSpec, AttestationBundleSpec]
SPEC_INSTANCES = [LABEL_LATTICE_SPEC, MARKER_CODEC_SPEC, POLICY_IR_SPEC, ATTESTATION_BUNDLE_SPEC]


# ---------------------------------------------------------------------------
# Canonical JSON encoder
# ---------------------------------------------------------------------------


def test_canonical_json_sorts_keys_and_omits_whitespace():
    blob = canonical_json_dumps({"b": 1, "a": [3, 2, 1]})
    assert blob == '{"a":[3,2,1],"b":1}'


def test_canonical_json_nfc_normalises_strings():
    # "café" composed (NFC, len 4) vs decomposed (NFD, len 5)
    nfd = "cafe\u0301"
    nfc = "café"
    assert canonical_json_dumps({"x": nfd}) == canonical_json_dumps({"x": nfc})


def test_canonical_json_rejects_floats():
    with pytest.raises(TypeError):
        canonical_json_dumps({"x": 1.5})


def test_canonical_json_round_trip():
    payload = {"a": [1, "two", {"nested": True}], "b": None}
    blob = canonical_json_dumps(payload)
    assert canonical_json_loads(blob) == payload


def test_canonical_json_dumps_handles_dataclass():
    # Bare ``canonical_json_dumps`` on a spec dataclass round-trips
    # the declared fields (no derived discriminator); the discriminator
    # is added by ``Spec.to_canonical_json`` / ``Spec.to_dict``.
    blob = canonical_json_dumps(LABEL_LATTICE_SPEC)
    parsed = json.loads(blob)
    assert parsed["spec_version"] == FW_IFC_SPEC_VERSION
    assert parsed["levels"] == LABEL_LATTICE_SPEC.levels


# ---------------------------------------------------------------------------
# Spec base behaviour
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("spec", SPEC_INSTANCES, ids=lambda s: s.kind)
def test_spec_has_version_and_schema(spec):
    assert spec.spec_version == FW_IFC_SPEC_VERSION
    assert spec.schema.startswith(spec.kind + "/")
    assert spec.schema_url.endswith(spec.SCHEMA_PATH)


@pytest.mark.parametrize("spec", SPEC_INSTANCES, ids=lambda s: s.kind)
def test_spec_to_dict_includes_discriminator(spec):
    d = spec.to_dict()
    assert d["kind"] == spec.kind
    assert d["schema"] == spec.schema
    assert d["schema_url"] == spec.schema_url
    assert d["spec_version"] == FW_IFC_SPEC_VERSION


@pytest.mark.parametrize("spec", SPEC_INSTANCES, ids=lambda s: s.kind)
def test_spec_canonical_json_round_trip(spec):
    blob = spec.to_canonical_json()
    rebuilt = type(spec).from_canonical_json(blob)
    assert rebuilt == spec
    # Re-encoding the rebuilt instance produces the same bytes.
    assert rebuilt.to_canonical_json() == blob


@pytest.mark.parametrize("spec", SPEC_INSTANCES, ids=lambda s: s.kind)
def test_spec_digest_is_stable_hex_sha256(spec):
    d = spec.digest()
    assert isinstance(d, str)
    assert len(d) == 64
    int(d, 16)  # raises if not hex


def test_all_specs_returns_four_unique_kinds():
    specs = all_specs()
    assert len(specs) == 4
    assert {s.kind for s in specs.values()} == set(specs.keys())


def test_from_dict_rejects_unknown_fields():
    body = LABEL_LATTICE_SPEC.to_dict()
    body["surprise"] = True
    with pytest.raises(ValueError):
        LabelLatticeSpec.from_dict(body)


# ---------------------------------------------------------------------------
# LabelLatticeSpec
# ---------------------------------------------------------------------------


def test_label_lattice_levels_match_runtime():
    from flowwarden.labels import _LEVELS

    runtime_levels = sorted(_LEVELS, key=lambda n: _LEVELS[n])
    assert LABEL_LATTICE_SPEC.levels == runtime_levels


def test_label_lattice_validates_default_level():
    with pytest.raises(ValueError):
        LabelLatticeSpec(default_level="nope")


def test_label_lattice_validates_unique_levels():
    with pytest.raises(ValueError):
        LabelLatticeSpec(levels=["a", "a"], default_level="a")


# ---------------------------------------------------------------------------
# MarkerCodecSpec
# ---------------------------------------------------------------------------


def test_marker_codec_matches_runtime_stealth_alphabet():
    from flowwarden.sidechannel import (
        _STEALTH_CLOSE,
        _STEALTH_DIGITS,
        _STEALTH_OPEN,
        _STEALTH_TERMINATOR,
    )

    assert MARKER_CODEC_SPEC.stealth_open == _STEALTH_OPEN
    assert MARKER_CODEC_SPEC.stealth_close == _STEALTH_CLOSE
    assert MARKER_CODEC_SPEC.stealth_terminator == _STEALTH_TERMINATOR
    assert MARKER_CODEC_SPEC.stealth_digit_alphabet == _STEALTH_DIGITS
    assert MARKER_CODEC_SPEC.stealth_radix == 8


def test_marker_codec_validates_alphabet_length():
    with pytest.raises(ValueError):
        MarkerCodecSpec(stealth_digit_alphabet="ab", stealth_radix=8)


def test_marker_codec_validates_truncation_bounds():
    with pytest.raises(ValueError):
        MarkerCodecSpec(hmac_truncation_bytes=0)
    with pytest.raises(ValueError):
        MarkerCodecSpec(hmac_truncation_bytes=33)


# ---------------------------------------------------------------------------
# PolicyIRSpec
# ---------------------------------------------------------------------------


def test_policy_ir_decision_tokens_match_runtime():
    from flowwarden.policy import Decision

    runtime_tokens = {d.name for d in Decision}
    assert set(POLICY_IR_SPEC.decision_tokens) == runtime_tokens


def test_policy_ir_top_level_keys_match_to_dict():
    from flowwarden.policy import Policy

    keys = set(Policy(version="v1").to_dict().keys())
    assert set(POLICY_IR_SPEC.top_level_keys) == keys


def test_policy_ir_validates_precedence_permutation():
    with pytest.raises(ValueError):
        PolicyIRSpec(decision_precedence=["FORBID"])


# ---------------------------------------------------------------------------
# AttestationBundleSpec
# ---------------------------------------------------------------------------


def test_attestation_bundle_body_keys_match_runtime():
    from flowwarden.provenance.attestation import ProvenanceAttestation

    body = ProvenanceAttestation(
        run_id="r", response_hash="rh", provenance_graph_hash="gh"
    ).body()
    assert set(ATTESTATION_BUNDLE_SPEC.body_keys) == set(body.keys())


def test_attestation_bundle_canonical_signature_must_be_listed():
    with pytest.raises(ValueError):
        AttestationBundleSpec(
            signature_algorithms=["HMAC-SHA-256"],
            canonical_signature_algorithm="Ed25519",
        )
