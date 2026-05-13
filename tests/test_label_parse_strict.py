"""Tests for Label.parse_strict and Label.from_str deprecation (step 37).

Covers:
- parse_strict accepts valid simple specs
- parse_strict accepts name[key=value,...] bracket form
- parse_strict rejects empty / whitespace specs
- parse_strict rejects names with disallowed characters
- parse_strict rejects malformed bracket forms
- parse_strict rejects empty attribute keys
- from_str emits DeprecationWarning
- from_str still returns correct results (backwards compatibility)
"""
from __future__ import annotations

import warnings

import pytest

from flowwarden import Label
from flowwarden.errors import InvalidLabelName


class TestParseStrictValidSpecs:
    def test_simple_name(self):
        lbl = Label.parse_strict("pii")
        assert lbl.name == "pii"
        assert lbl.attrs == ()

    def test_hyphenated_name(self):
        lbl = Label.parse_strict("secret-data")
        assert lbl.name == "secret-data"

    def test_underscore_name(self):
        lbl = Label.parse_strict("my_label")
        assert lbl.name == "my_label"

    def test_name_with_digits(self):
        lbl = Label.parse_strict("label123")
        assert lbl.name == "label123"

    def test_bracket_single_attr(self):
        lbl = Label.parse_strict("pii[level=secret]")
        assert lbl.name == "pii"
        assert dict(lbl.attrs) == {"level": "secret"}

    def test_bracket_multiple_attrs(self):
        lbl = Label.parse_strict("pii[level=secret,tenant=acme]")
        assert lbl.name == "pii"
        assert dict(lbl.attrs) == {"level": "secret", "tenant": "acme"}

    def test_returns_label_instance(self):
        lbl = Label.parse_strict("pii")
        assert isinstance(lbl, Label)

    def test_attrs_canonically_sorted(self):
        # Attrs should be sorted by key regardless of input order.
        lbl = Label.parse_strict("pii[z=1,a=2]")
        assert lbl.attrs[0][0] == "a"
        assert lbl.attrs[1][0] == "z"

    def test_value_may_contain_special_chars(self):
        # Values can contain spaces, slashes, etc.
        lbl = Label.parse_strict("org[region=us-east-1]")
        assert dict(lbl.attrs) == {"region": "us-east-1"}

    def test_single_char_name(self):
        lbl = Label.parse_strict("x")
        assert lbl.name == "x"

    def test_uppercase_name(self):
        lbl = Label.parse_strict("PII")
        assert lbl.name == "PII"


class TestParseStrictInvalidSpecs:
    def test_empty_string(self):
        with pytest.raises(InvalidLabelName):
            Label.parse_strict("")

    def test_whitespace_only(self):
        with pytest.raises(InvalidLabelName):
            Label.parse_strict("   ")

    def test_name_with_spaces(self):
        with pytest.raises(InvalidLabelName):
            Label.parse_strict("hello world")

    def test_name_with_at_sign(self):
        with pytest.raises(InvalidLabelName):
            Label.parse_strict("pii@tenant")

    def test_name_with_dot(self):
        with pytest.raises(InvalidLabelName):
            Label.parse_strict("pii.level")

    def test_empty_bracket_value(self):
        # name[] — no attrs listed → malformed
        with pytest.raises((InvalidLabelName, ValueError)):
            Label.parse_strict("pii[]")

    def test_missing_closing_bracket(self):
        with pytest.raises((InvalidLabelName, ValueError)):
            Label.parse_strict("pii[level=secret")

    def test_missing_equals_in_attr(self):
        with pytest.raises((InvalidLabelName, ValueError)):
            Label.parse_strict("pii[levelsecret]")

    def test_empty_attr_key(self):
        with pytest.raises((InvalidLabelName, ValueError)):
            Label.parse_strict("pii[=secret]")

    def test_attr_key_with_space(self):
        with pytest.raises(InvalidLabelName):
            Label.parse_strict("pii[le vel=secret]")

    def test_leading_bracket(self):
        with pytest.raises(InvalidLabelName):
            Label.parse_strict("[level=secret]")


class TestFromStrDeprecation:
    def test_emits_deprecation_warning(self):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            Label.from_str("pii")
        assert any(issubclass(warning.category, DeprecationWarning) for warning in w), (
            "Label.from_str should emit DeprecationWarning"
        )

    def test_deprecation_message_mentions_parse_strict(self):
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            Label.from_str("pii")
        msgs = [str(warning.message) for warning in w if issubclass(warning.category, DeprecationWarning)]
        assert any("parse_strict" in m for m in msgs), (
            "DeprecationWarning message should point to parse_strict"
        )

    def test_from_str_still_works_simple(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            lbl = Label.from_str("pii")
        assert lbl.name == "pii"

    def test_from_str_still_works_eq_form(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            lbl = Label.from_str("tenant=acme")
        assert lbl.name == "tenant"
        assert dict(lbl.attrs) == {"tenant": "acme"}

    def test_from_str_raises_for_empty(self):
        """from_str should also reject empty / whitespace (via Label.__post_init__)."""
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            with pytest.raises(InvalidLabelName):
                Label.from_str("")

    def test_from_str_raises_for_whitespace(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            with pytest.raises(InvalidLabelName):
                Label.from_str("   ")


class TestParseStrictVsFromStrEquivalence:
    """parse_strict and from_str should produce identical results for valid specs."""

    @pytest.mark.parametrize("spec", ["pii", "secret", "my-label", "label_123"])
    def test_equivalent_for_valid_simple_spec(self, spec):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            from_str_lbl = Label.from_str(spec)
        strict_lbl = Label.parse_strict(spec)
        assert strict_lbl == from_str_lbl
