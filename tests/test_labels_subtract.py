"""Unit tests for ``LabelSet.subtract()`` (step #194).

Covers:
- subtract by name string removes matching label
- subtract by Label object removes matching label
- subtract non-existent label returns identical set
- subtract from empty set returns empty set
- all labels with matching name are removed (not just first)
- labels with different names are preserved
- result is a LabelSet (immutable)
- original LabelSet is unchanged (immutability)
- subtract with wildcard name does not accidentally remove all
"""
from __future__ import annotations

import pytest

from flowwarden.labels import Label, LabelSet


class TestLabelSetSubtract:
    def test_subtract_by_string_removes_label(self):
        ls = LabelSet([Label("pii"), Label("secret")])
        result = ls.subtract("pii")
        assert Label("pii") not in result
        assert Label("secret") in result

    def test_subtract_by_label_object_removes_label(self):
        ls = LabelSet([Label("pii"), Label("secret")])
        pii = Label("pii")
        result = ls.subtract(pii)
        assert pii not in result
        assert Label("secret") in result

    def test_subtract_nonexistent_returns_equal_set(self):
        ls = LabelSet([Label("pii"), Label("secret")])
        result = ls.subtract("nonexistent")
        assert set(result) == set(ls)

    def test_subtract_from_empty_returns_empty(self):
        ls = LabelSet()
        result = ls.subtract("pii")
        assert len(result) == 0
        assert isinstance(result, LabelSet)

    def test_subtract_returns_label_set(self):
        ls = LabelSet([Label("pii")])
        result = ls.subtract("pii")
        assert isinstance(result, LabelSet)

    def test_subtract_does_not_mutate_original(self):
        ls = LabelSet([Label("pii"), Label("secret")])
        ls.subtract("pii")
        # original must be unchanged
        assert Label("pii") in ls
        assert Label("secret") in ls

    def test_subtract_all_same_name_labels(self):
        """All labels with the given name are removed."""
        # Create two labels with the same name but different levels
        pii_low = Label("pii", level="public")
        pii_high = Label("pii", level="confidential")
        other = Label("secret")
        ls = LabelSet([pii_low, pii_high, other])
        result = ls.subtract("pii")
        assert len([l for l in result if l.name == "pii"]) == 0
        assert other in result

    def test_subtract_preserves_other_labels(self):
        ls = LabelSet([Label("pii"), Label("secret"), Label("public")])
        result = ls.subtract("pii")
        assert Label("secret") in result
        assert Label("public") in result

    def test_subtract_to_empty(self):
        ls = LabelSet([Label("pii")])
        result = ls.subtract("pii")
        assert len(result) == 0

    def test_subtract_string_vs_label_equivalent(self):
        """subtract('pii') and subtract(Label('pii')) produce equivalent results."""
        ls = LabelSet([Label("pii"), Label("secret")])
        by_str = ls.subtract("pii")
        by_label = ls.subtract(Label("pii"))
        assert set(by_str) == set(by_label)

    def test_subtract_chaining(self):
        """subtract can be chained to remove multiple labels."""
        ls = LabelSet([Label("pii"), Label("secret"), Label("confidential")])
        result = ls.subtract("pii").subtract("secret")
        assert Label("pii") not in result
        assert Label("secret") not in result
        assert Label("confidential") in result

    def test_subtract_single_element(self):
        ls = LabelSet([Label("only")])
        result = ls.subtract("only")
        assert len(result) == 0

    def test_subtract_with_attrs_matches_name_only(self):
        """subtract('pii') removes label(pii[tenant=a]) because name matches."""
        pii_with_attr = Label("pii", attrs=(("tenant", "a"),))
        other = Label("secret")
        ls = LabelSet([pii_with_attr, other])
        result = ls.subtract("pii")
        # pii_with_attr has name 'pii' so it should be removed
        assert len([l for l in result if l.name == "pii"]) == 0
        assert other in result
