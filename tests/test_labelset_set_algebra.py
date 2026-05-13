"""Tests for LabelSet.intersect() and LabelSet.difference() set-algebra methods."""
import pytest
from flowwarden.labels import Label, LabelSet


PII = Label("pii", level="confidential")
SECRET = Label("secret", level="secret")
EXTERNAL = Label("external", level="public")
INTERNAL = Label("internal_label", level="internal")


# ---------------------------------------------------------------------------
# intersect()
# ---------------------------------------------------------------------------

class TestIntersect:
    def test_common_elements_returned(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([SECRET, EXTERNAL])
        result = a.intersect(b)
        assert result == LabelSet([SECRET])

    def test_empty_when_disjoint(self):
        a = LabelSet([PII])
        b = LabelSet([EXTERNAL])
        assert a.intersect(b) == LabelSet()

    def test_full_overlap(self):
        a = LabelSet([PII, SECRET])
        result = a.intersect(a)
        assert result == a

    def test_result_is_labelset(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([SECRET])
        assert isinstance(a.intersect(b), LabelSet)

    def test_intersect_empty_set(self):
        a = LabelSet([PII, SECRET])
        assert a.intersect(LabelSet()) == LabelSet()

    def test_intersect_accepts_iterable(self):
        a = LabelSet([PII, SECRET])
        result = a.intersect([SECRET])
        assert result == LabelSet([SECRET])

    def test_and_operator(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([SECRET, EXTERNAL])
        assert (a & b) == a.intersect(b)

    def test_commutative(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([SECRET, EXTERNAL])
        assert a.intersect(b) == b.intersect(a)

    def test_associative(self):
        a = LabelSet([PII, SECRET, EXTERNAL])
        b = LabelSet([SECRET, EXTERNAL, INTERNAL])
        c = LabelSet([EXTERNAL, INTERNAL])
        assert a.intersect(b).intersect(c) == a.intersect(b.intersect(c))

    def test_idempotent(self):
        a = LabelSet([PII, SECRET])
        assert a.intersect(a) == a


# ---------------------------------------------------------------------------
# difference()
# ---------------------------------------------------------------------------

class TestDifference:
    def test_removes_common_elements(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([SECRET])
        assert a.difference(b) == LabelSet([PII])

    def test_empty_when_b_contains_all(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([PII, SECRET, EXTERNAL])
        assert a.difference(b) == LabelSet()

    def test_unchanged_when_disjoint(self):
        a = LabelSet([PII])
        b = LabelSet([EXTERNAL])
        assert a.difference(b) == a

    def test_result_is_labelset(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([SECRET])
        assert isinstance(a.difference(b), LabelSet)

    def test_difference_from_empty(self):
        a = LabelSet([PII])
        assert a.difference(LabelSet()) == a

    def test_empty_minus_anything(self):
        assert LabelSet().difference(LabelSet([PII])) == LabelSet()

    def test_sub_operator(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([SECRET])
        assert (a - b) == a.difference(b)

    def test_accepts_iterable(self):
        a = LabelSet([PII, SECRET])
        result = a.difference([SECRET])
        assert result == LabelSet([PII])

    def test_not_commutative(self):
        a = LabelSet([PII, SECRET])
        b = LabelSet([SECRET, EXTERNAL])
        assert a.difference(b) != b.difference(a)

    def test_self_difference_is_empty(self):
        a = LabelSet([PII, SECRET])
        assert a.difference(a) == LabelSet()

    def test_difference_then_intersect_is_empty(self):
        """(A - B) ∩ B = ∅"""
        a = LabelSet([PII, SECRET, EXTERNAL])
        b = LabelSet([SECRET, EXTERNAL])
        assert a.difference(b).intersect(b) == LabelSet()

    def test_union_decomposition(self):
        """A = (A ∩ B) ∪ (A - B)"""
        a = LabelSet([PII, SECRET, EXTERNAL])
        b = LabelSet([SECRET, EXTERNAL])
        assert a.intersect(b).join(a.difference(b)) == a
