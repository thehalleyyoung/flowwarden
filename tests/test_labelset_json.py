"""Tests for LabelSet.json() / LabelSet.from_json() round-trip (step 35)."""
from __future__ import annotations

import json

import pytest

from flowwarden import Label, LabelSet


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ls(*labels: Label) -> LabelSet:
    return LabelSet(labels)


# ---------------------------------------------------------------------------
# Label.to_dict / Label.from_dict
# ---------------------------------------------------------------------------

class TestLabelToDict:
    def test_key_order(self):
        """to_dict() always returns keys in canonical order: name, level, role, attrs."""
        lbl = Label("pii", level="secret", role="sink", attrs=(("tenant", "acme"),))
        d = lbl.to_dict()
        assert list(d.keys()) == ["name", "level", "role", "attrs"]

    def test_simple_label(self):
        lbl = Label("ext")
        d = lbl.to_dict()
        assert d == {"name": "ext", "level": "internal", "role": None, "attrs": []}

    def test_attrs_sorted(self):
        """attrs is sorted so construction order does not affect output."""
        lbl = Label("t", attrs=(("z", "2"), ("a", "1")))
        d = lbl.to_dict()
        assert d["attrs"] == [["a", "1"], ["z", "2"]]

    def test_round_trip(self):
        orig = Label("pii", level="confidential", role="sink",
                     attrs=(("tenant", "acme"), ("region", "eu")))
        reconstructed = Label.from_dict(orig.to_dict())
        assert reconstructed == orig

    def test_from_dict_minimal(self):
        d = {"name": "secret"}
        lbl = Label.from_dict(d)
        assert lbl.name == "secret"
        assert lbl.level == "internal"
        assert lbl.role is None
        assert lbl.attrs == ()

    def test_from_dict_invalid_level_raises(self):
        with pytest.raises(ValueError, match="level"):
            Label.from_dict({"name": "x", "level": "ultra"})

    def test_from_dict_missing_name_raises(self):
        with pytest.raises(KeyError):
            Label.from_dict({"level": "public"})


# ---------------------------------------------------------------------------
# LabelSet.json() / LabelSet.from_json()
# ---------------------------------------------------------------------------

class TestLabelSetJson:
    def test_empty_labelset(self):
        ls = LabelSet()
        assert ls.json() == "[]"
        assert LabelSet.from_json("[]") == ls

    def test_single_label_round_trip(self):
        ls = _ls(Label("pii", level="secret"))
        recovered = LabelSet.from_json(ls.json())
        assert recovered == ls

    def test_multi_label_round_trip(self):
        ls = _ls(
            Label("pii", level="confidential"),
            Label("ext", level="public"),
            Label("secret", level="secret", role="sink"),
        )
        assert LabelSet.from_json(ls.json()) == ls

    def test_output_is_valid_json(self):
        ls = _ls(Label("a"), Label("b"))
        parsed = json.loads(ls.json())
        assert isinstance(parsed, list)
        assert len(parsed) == 2

    def test_deterministic_across_construction_orders(self):
        """Same labels built in different orders produce identical JSON."""
        a = Label("pii", level="secret")
        b = Label("ext", level="public")
        ls1 = _ls(a, b)
        ls2 = _ls(b, a)
        assert ls1.json() == ls2.json()

    def test_stable_canonical_key_order_in_output(self):
        """Each label dict in the JSON array has keys in canonical order."""
        ls = _ls(Label("pii", level="internal", role=None, attrs=(("tenant", "acme"),)))
        parsed = json.loads(ls.json())
        assert list(parsed[0].keys()) == ["name", "level", "role", "attrs"]

    def test_attrs_sorted_in_output(self):
        lbl = Label("t", attrs=(("z", "2"), ("a", "1")))
        ls = _ls(lbl)
        parsed = json.loads(ls.json())
        assert parsed[0]["attrs"] == [["a", "1"], ["z", "2"]]

    def test_array_sorted_by_name_then_level(self):
        """Labels appear sorted by (name, level, role, attrs) in the output."""
        ls = _ls(
            Label("zzz", level="public"),
            Label("aaa", level="secret"),
            Label("mmm", level="internal"),
        )
        parsed = json.loads(ls.json())
        names = [d["name"] for d in parsed]
        assert names == sorted(names)

    def test_from_json_invalid_json_raises(self):
        with pytest.raises(ValueError, match="invalid JSON"):
            LabelSet.from_json("{not valid}")

    def test_from_json_non_array_raises(self):
        with pytest.raises(ValueError, match="expected a JSON array"):
            LabelSet.from_json('{"name": "pii"}')

    def test_from_json_bad_level_raises(self):
        with pytest.raises(ValueError, match="level"):
            LabelSet.from_json('[{"name": "x", "level": "ultra", "role": null, "attrs": []}]')

    def test_from_json_missing_name_raises(self):
        with pytest.raises((KeyError, ValueError)):
            LabelSet.from_json('[{"level": "public", "role": null, "attrs": []}]')

    def test_idempotent_round_trip(self):
        """Deserialise → serialise → deserialise gives identical result."""
        ls = _ls(
            Label("pii", level="secret", role="sink", attrs=(("tenant", "eu"),)),
            Label("ext", level="public"),
        )
        once = LabelSet.from_json(ls.json())
        twice = LabelSet.from_json(once.json())
        assert once == twice

    def test_json_compact_no_spaces(self):
        """Output uses compact separators (no extra spaces)."""
        ls = _ls(Label("a"))
        j = ls.json()
        assert " " not in j
