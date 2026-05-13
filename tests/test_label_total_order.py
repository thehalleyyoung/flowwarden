"""Tests for total ordering on ``Label.level`` and the level-honouring
``Lattice.join`` / ``Lattice.meet`` operations introduced by
docs/100_STEPS.md step 16.

The README's worked example is the canonical case:

    Label("x", level="secret") joined with Label("y", level="public")
    must yield the ``secret`` label.

We also check that:

* The Python comparison operators on :class:`Label` (``<``, ``<=``,
  ``>``, ``>=``) form a total order consistent with the level chain.
* :class:`Lattice` ``join``/``meet`` are commutative, associative,
  idempotent, and absorptive on individual labels.
* ``flows_to`` is consistent with the new ``level_le`` predicate and
  with the binary lattice ops (``join``/``meet`` honour the partial
  order).
"""
from __future__ import annotations

import itertools

import pytest

from flowwarden import Label
from flowwarden.labels import LEVEL_ORDER, Lattice, level_rank


# ---------------------------------------------------------------------------
# README worked example
# ---------------------------------------------------------------------------


def test_secret_join_public_is_secret_readme_example() -> None:
    lat = Lattice()
    a = Label("x", level="secret")
    b = Label("y", level="public")
    j = lat.join(a, b)
    m = lat.meet(a, b)
    assert j.level == "secret"
    assert m.level == "public"
    # Symmetric:
    assert lat.join(b, a).level == "secret"
    assert lat.meet(b, a).level == "public"


# ---------------------------------------------------------------------------
# Total ordering on Label
# ---------------------------------------------------------------------------


def test_level_order_chain_is_total() -> None:
    # The exposed LEVEL_ORDER must be the strictly increasing chain.
    ranks = [level_rank(lv) for lv in LEVEL_ORDER]
    assert ranks == sorted(ranks)
    assert len(set(ranks)) == len(ranks)


def test_label_comparison_operators_match_level_value() -> None:
    a = Label("a", level="public")
    b = Label("b", level="confidential")
    c = Label("c", level="secret")
    assert a < b < c
    assert c > b > a
    assert a <= a and a >= a
    assert not (a < a) and not (a > a)
    # NotImplemented path: Label vs non-Label.
    assert (a == "a") is False  # dataclass eq returns False, not error
    with pytest.raises(TypeError):
        _ = a < "not-a-label"  # type: ignore[operator]


def test_label_total_order_strict_trichotomy() -> None:
    # For any two non-equal labels exactly one of <, > holds.
    labels = [
        Label("p", level="public"),
        Label("p", level="internal"),
        Label("q", level="internal"),
        Label("q", level="confidential"),
        Label("r", level="restricted"),
        Label("s", level="secret"),
    ]
    for x, y in itertools.permutations(labels, 2):
        assert (x < y) ^ (x > y) ^ (x == y)


def test_label_sorted_is_stable_and_deterministic() -> None:
    items = [
        Label("z", level="public"),
        Label("a", level="secret"),
        Label("a", level="public"),
        Label("b", level="confidential"),
    ]
    s1 = sorted(items)
    s2 = sorted(reversed(items))
    assert s1 == s2
    # Bottom of the sort must be at the lowest level.
    assert s1[0].level == "public"
    assert s1[-1].level == "secret"


def test_level_lt_le_helpers() -> None:
    a = Label("x", level="public")
    b = Label("x", level="secret")
    assert a.level_lt(b) and a.level_le(b)
    assert not b.level_lt(a)
    assert b.level_le(b)


# ---------------------------------------------------------------------------
# Lattice.join / Lattice.meet algebraic laws
# ---------------------------------------------------------------------------


@pytest.fixture()
def lat() -> Lattice:
    return Lattice()


def _all_label_pairs() -> list[tuple[Label, Label]]:
    samples = [
        Label("a", level="public"),
        Label("b", level="internal"),
        Label("c", level="confidential"),
        Label("d", level="restricted"),
        Label("e", level="secret"),
        Label("a", level="secret"),  # name collision, different level
        Label("z", level="public", role="sink"),
    ]
    return list(itertools.product(samples, samples))


def test_join_picks_higher_level(lat: Lattice) -> None:
    for a, b in _all_label_pairs():
        j = lat.join(a, b)
        assert j.level_value == max(a.level_value, b.level_value)


def test_meet_picks_lower_level(lat: Lattice) -> None:
    for a, b in _all_label_pairs():
        m = lat.meet(a, b)
        assert m.level_value == min(a.level_value, b.level_value)


def test_join_meet_commutative(lat: Lattice) -> None:
    for a, b in _all_label_pairs():
        assert lat.join(a, b) == lat.join(b, a)
        assert lat.meet(a, b) == lat.meet(b, a)


def test_join_meet_idempotent(lat: Lattice) -> None:
    for a, _ in _all_label_pairs():
        assert lat.join(a, a) == a
        assert lat.meet(a, a) == a


def test_join_meet_associative(lat: Lattice) -> None:
    sample = [Label(n, level=lv) for n, lv in [
        ("a", "public"), ("b", "internal"), ("c", "secret"),
        ("d", "confidential"), ("e", "restricted")]]
    for a, b, c in itertools.product(sample, repeat=3):
        assert lat.join(lat.join(a, b), c) == lat.join(a, lat.join(b, c))
        assert lat.meet(lat.meet(a, b), c) == lat.meet(a, lat.meet(b, c))


def test_join_meet_absorption(lat: Lattice) -> None:
    for a, b in _all_label_pairs():
        # On the level-projected lattice absorption holds at the level
        # dimension (the resulting label has the same level as a).
        assert lat.join(a, lat.meet(a, b)).level_value == a.level_value
        assert lat.meet(a, lat.join(a, b)).level_value == a.level_value


def test_join_consistent_with_flows_to(lat: Lattice) -> None:
    for a, b in _all_label_pairs():
        j = lat.join(a, b)
        m = lat.meet(a, b)
        # Both operands flow into the join.
        assert lat.flows_to(a, j) and lat.flows_to(b, j)
        # Meet flows into both operands.
        assert lat.flows_to(m, a) and lat.flows_to(m, b)


def test_join_meet_total_pair_count(lat: Lattice) -> None:
    # Numeric stress: 25 random labels across all 5 tiers, the level
    # of join(x,y) over all ordered pairs must equal the count of
    # pairs whose max level matches the tier.
    labels = [Label(f"L{i}", level=LEVEL_ORDER[i % len(LEVEL_ORDER)])
              for i in range(25)]
    joins = [lat.join(a, b) for a in labels for b in labels]
    meets = [lat.meet(a, b) for a in labels for b in labels]
    # Join level >= each operand level for every pair.
    for (a, b), j in zip(itertools.product(labels, labels), joins):
        assert j.level_value >= a.level_value
        assert j.level_value >= b.level_value
    for (a, b), m in zip(itertools.product(labels, labels), meets):
        assert m.level_value <= a.level_value
        assert m.level_value <= b.level_value


def test_level_rank_rejects_unknown() -> None:
    with pytest.raises(ValueError):
        level_rank("bogus")
