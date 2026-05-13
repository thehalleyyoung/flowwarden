"""Tests for flowwarden/spec/ wire-version constants (100_STEPS step 14).

Covers:
* SPEC_VERSION is a valid semver string.
* LABEL_TAXONOMY_SPEC is immutable and structurally correct.
* BUNDLE_WIRE_VERSIONS covers every required bundle kind and is immutable.
* BUNDLE_COMPAT_RULES covers every bundle kind, has only valid rules, and
  is immutable.
* All four step-14 exports appear in flowwarden.spec.__all__.
"""
from __future__ import annotations

import re
import types

import pytest

from flowwarden.spec import (
    BUNDLE_COMPAT_RULES,
    BUNDLE_WIRE_VERSIONS,
    LABEL_TAXONOMY_SPEC,
    SPEC_VERSION,
)

# The five wire-format bundles Step 14 mandates.
_REQUIRED_BUNDLES = frozenset({
    "provenance_graph",
    "attestation",
    "static_report",
    "runlog",
    "replay_trace",
})

# The only compat-rule value defined in v1.0.
_VALID_COMPAT_RULES = frozenset({"major-equal"})

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_LEVEL_ORDER = ("public", "internal", "confidential", "restricted", "secret")


# ---------------------------------------------------------------------------
# SPEC_VERSION
# ---------------------------------------------------------------------------


def test_spec_version_is_semver():
    assert _SEMVER_RE.match(SPEC_VERSION), (
        f"SPEC_VERSION {SPEC_VERSION!r} is not a semver string (MAJOR.MINOR.PATCH)"
    )


def test_spec_version_is_string():
    assert isinstance(SPEC_VERSION, str)


# ---------------------------------------------------------------------------
# LABEL_TAXONOMY_SPEC
# ---------------------------------------------------------------------------


def test_label_taxonomy_spec_is_mapping_proxy():
    assert isinstance(LABEL_TAXONOMY_SPEC, types.MappingProxyType), (
        "LABEL_TAXONOMY_SPEC must be a types.MappingProxyType (immutable)"
    )


def test_label_taxonomy_spec_is_immutable():
    with pytest.raises(TypeError):
        LABEL_TAXONOMY_SPEC["levels"] = ("hacked",)  # type: ignore[index]


def test_label_taxonomy_spec_levels_order():
    assert tuple(LABEL_TAXONOMY_SPEC["levels"]) == _LEVEL_ORDER, (
        "LABEL_TAXONOMY_SPEC['levels'] must follow the canonical order "
        "public < internal < confidential < restricted < secret"
    )


def test_label_taxonomy_spec_default_level_in_levels():
    assert LABEL_TAXONOMY_SPEC["default_level"] in LABEL_TAXONOMY_SPEC["levels"]


def test_label_taxonomy_spec_has_builtin_names():
    names = LABEL_TAXONOMY_SPEC["builtin_names"]
    assert isinstance(names, tuple)
    assert len(names) >= 1
    # Every name must be a non-empty string.
    for name in names:
        assert isinstance(name, str) and name.strip(), (
            f"builtin name {name!r} is empty or whitespace"
        )


def test_label_taxonomy_spec_has_wildcard():
    assert "wildcard" in LABEL_TAXONOMY_SPEC
    assert isinstance(LABEL_TAXONOMY_SPEC["wildcard"], str)


def test_label_taxonomy_spec_has_attr_separator():
    assert "attr_separator" in LABEL_TAXONOMY_SPEC
    assert isinstance(LABEL_TAXONOMY_SPEC["attr_separator"], str)


# ---------------------------------------------------------------------------
# BUNDLE_WIRE_VERSIONS
# ---------------------------------------------------------------------------


def test_bundle_wire_versions_is_mapping_proxy():
    assert isinstance(BUNDLE_WIRE_VERSIONS, types.MappingProxyType)


def test_bundle_wire_versions_is_immutable():
    with pytest.raises(TypeError):
        BUNDLE_WIRE_VERSIONS["provenance_graph"] = "hack"  # type: ignore[index]


def test_bundle_wire_versions_covers_required_bundles():
    missing = _REQUIRED_BUNDLES - set(BUNDLE_WIRE_VERSIONS)
    assert not missing, f"BUNDLE_WIRE_VERSIONS is missing bundle kinds: {sorted(missing)}"


def test_bundle_wire_versions_values_are_semver():
    for bundle, version in BUNDLE_WIRE_VERSIONS.items():
        assert _SEMVER_RE.match(version), (
            f"BUNDLE_WIRE_VERSIONS[{bundle!r}] = {version!r} is not a semver string"
        )


# ---------------------------------------------------------------------------
# BUNDLE_COMPAT_RULES
# ---------------------------------------------------------------------------


def test_bundle_compat_rules_is_mapping_proxy():
    assert isinstance(BUNDLE_COMPAT_RULES, types.MappingProxyType)


def test_bundle_compat_rules_is_immutable():
    with pytest.raises(TypeError):
        BUNDLE_COMPAT_RULES["attestation"] = "any"  # type: ignore[index]


def test_bundle_compat_rules_covers_required_bundles():
    missing = _REQUIRED_BUNDLES - set(BUNDLE_COMPAT_RULES)
    assert not missing, f"BUNDLE_COMPAT_RULES is missing bundle kinds: {sorted(missing)}"


def test_bundle_compat_rules_consistent_with_wire_versions():
    """Every key in BUNDLE_WIRE_VERSIONS must have a compat rule and vice versa."""
    assert set(BUNDLE_COMPAT_RULES) == set(BUNDLE_WIRE_VERSIONS), (
        "BUNDLE_COMPAT_RULES and BUNDLE_WIRE_VERSIONS must cover the exact same "
        "set of bundle kinds"
    )


def test_bundle_compat_rules_values_are_valid():
    for bundle, rule in BUNDLE_COMPAT_RULES.items():
        assert rule in _VALID_COMPAT_RULES, (
            f"BUNDLE_COMPAT_RULES[{bundle!r}] = {rule!r} is not a valid rule; "
            f"valid rules: {sorted(_VALID_COMPAT_RULES)}"
        )


# ---------------------------------------------------------------------------
# __all__ completeness
# ---------------------------------------------------------------------------


def test_step14_exports_in_all():
    import flowwarden.spec as fw_spec  # noqa: PLC0415

    required = {"SPEC_VERSION", "LABEL_TAXONOMY_SPEC", "BUNDLE_WIRE_VERSIONS", "BUNDLE_COMPAT_RULES"}
    missing = required - set(fw_spec.__all__)
    assert not missing, f"Missing from flowwarden.spec.__all__: {sorted(missing)}"
