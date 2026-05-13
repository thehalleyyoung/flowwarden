"""Property-based tests for the Label / LabelSet lattice.

These tests cover the algebraic laws the rest of flowwarden silently relies
on whenever it joins, meets, or compares label sets:

* idempotency of join / meet
* commutativity of join / meet
* associativity of join / meet
* absorption  (a ∨ (a ∧ b) == a)
* distributivity  (it's a powerset lattice, so it's distributive)
* monotonicity under join and meet
* bottom element  (the empty LabelSet)
* Lattice.flows_to is a partial order on levels
  (reflexive, antisymmetric on levels, transitive)
* Lattice.least_upper_bound is consistent with flows_to and matches
  the "max level" semantics encoded in :data:`flowwarden.labels._LEVELS`
* "declassification constraint": no public LabelSet operation other
  than :meth:`LabelSet.meet` may produce a strict subset of either
  operand. Only :func:`flowwarden.runtime.redact_value` (a separately
  audited code path) is allowed to strip labels from a flow.

The redaction-as-declassification invariant is asserted as a property
on the Python public surface, not via mock-mutating internals.
"""
from __future__ import annotations

import string

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from flowwarden import Label, LabelSet
from flowwarden.labels import _LEVELS, Lattice


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# Keep names small so collisions happen and idempotency etc. are exercised.
_NAME = st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=4)
_LEVEL = st.sampled_from(sorted(_LEVELS))
_ROLE = st.one_of(st.none(), st.sampled_from(["source", "sink", "tool"]))
_ATTR_KEY = st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=3)
_ATTR_VAL = st.text(alphabet=string.ascii_lowercase + string.digits, min_size=1, max_size=4)


def _attrs():
    return st.lists(
        st.tuples(_ATTR_KEY, _ATTR_VAL),
        min_size=0,
        max_size=3,
        unique_by=lambda kv: kv[0],
    ).map(lambda kvs: tuple(sorted(kvs)))


def labels(max_size: int = 6):
    return st.builds(
        Label,
        name=_NAME,
        level=_LEVEL,
        role=_ROLE,
        attrs=_attrs(),
    )


def label_sets(min_size: int = 0, max_size: int = 6):
    return st.lists(labels(), min_size=min_size, max_size=max_size).map(
        lambda xs: LabelSet(xs)
    )


_SETTINGS = settings(
    max_examples=200,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)


# ---------------------------------------------------------------------------
# Idempotency
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets())
def test_join_idempotent(a: LabelSet) -> None:
    assert a.join(a) == a
    assert (a | a) == a


@_SETTINGS
@given(label_sets())
def test_meet_idempotent(a: LabelSet) -> None:
    assert a.meet(a) == a


# ---------------------------------------------------------------------------
# Commutativity
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets(), label_sets())
def test_join_commutative(a: LabelSet, b: LabelSet) -> None:
    assert a.join(b) == b.join(a)
    assert (a | b) == (b | a)


@_SETTINGS
@given(label_sets(), label_sets())
def test_meet_commutative(a: LabelSet, b: LabelSet) -> None:
    assert a.meet(b) == b.meet(a)


# ---------------------------------------------------------------------------
# Associativity
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets(), label_sets(), label_sets())
def test_join_associative(a: LabelSet, b: LabelSet, c: LabelSet) -> None:
    assert a.join(b).join(c) == a.join(b.join(c))


@_SETTINGS
@given(label_sets(), label_sets(), label_sets())
def test_meet_associative(a: LabelSet, b: LabelSet, c: LabelSet) -> None:
    assert a.meet(b).meet(c) == a.meet(b.meet(c))


# ---------------------------------------------------------------------------
# Absorption  (this is a true lattice, not just a join/meet semilattice pair)
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets(), label_sets())
def test_absorption_join_of_meet(a: LabelSet, b: LabelSet) -> None:
    assert a.join(a.meet(b)) == a


@_SETTINGS
@given(label_sets(), label_sets())
def test_absorption_meet_of_join(a: LabelSet, b: LabelSet) -> None:
    assert a.meet(a.join(b)) == a


# ---------------------------------------------------------------------------
# Distributivity  (powerset lattice => distributive)
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets(), label_sets(), label_sets())
def test_join_distributes_over_meet(a: LabelSet, b: LabelSet, c: LabelSet) -> None:
    assert a.join(b.meet(c)) == a.join(b).meet(a.join(c))


@_SETTINGS
@given(label_sets(), label_sets(), label_sets())
def test_meet_distributes_over_join(a: LabelSet, b: LabelSet, c: LabelSet) -> None:
    assert a.meet(b.join(c)) == a.meet(b).join(a.meet(c))


# ---------------------------------------------------------------------------
# Monotonicity (a ⊆ b implies a∨c ⊆ b∨c and a∧c ⊆ b∧c)
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets(), label_sets(), label_sets())
def test_join_monotone(a: LabelSet, extra: LabelSet, c: LabelSet) -> None:
    # Construct b ⊇ a deterministically to avoid over-filtering.
    b = LabelSet(set(a) | set(extra))
    assert set(a) <= set(b)
    assert set(a.join(c)) <= set(b.join(c))


@_SETTINGS
@given(label_sets(), label_sets(), label_sets())
def test_meet_monotone(a: LabelSet, extra: LabelSet, c: LabelSet) -> None:
    b = LabelSet(set(a) | set(extra))
    assert set(a) <= set(b)
    assert set(a.meet(c)) <= set(b.meet(c))


# ---------------------------------------------------------------------------
# Bottom element: the empty LabelSet
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets())
def test_bottom_is_join_identity(a: LabelSet) -> None:
    bot = LabelSet()
    assert a.join(bot) == a
    assert bot.join(a) == a


@_SETTINGS
@given(label_sets())
def test_bottom_is_meet_annihilator(a: LabelSet) -> None:
    bot = LabelSet()
    assert a.meet(bot) == bot
    assert bot.meet(a) == bot


# ---------------------------------------------------------------------------
# Subset / superset relations (sanity checks tying join+meet together)
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets(), label_sets())
def test_join_is_superset_meet_is_subset(a: LabelSet, b: LabelSet) -> None:
    j = a.join(b)
    m = a.meet(b)
    assert set(a) <= set(j) and set(b) <= set(j)
    assert set(m) <= set(a) and set(m) <= set(b)
    # |a| + |b| = |a∪b| + |a∩b|
    assert len(a) + len(b) == len(j) + len(m)


# ---------------------------------------------------------------------------
# Lattice.flows_to forms a partial order on the level dimension
# ---------------------------------------------------------------------------

@_SETTINGS
@given(labels())
def test_flows_to_reflexive(a: Label) -> None:
    lat = Lattice()
    assert lat.flows_to(a, a)


@_SETTINGS
@given(labels(), labels(), labels())
def test_flows_to_transitive(a: Label, b: Label, c: Label) -> None:
    lat = Lattice()
    if lat.flows_to(a, b) and lat.flows_to(b, c):
        assert lat.flows_to(a, c)


@_SETTINGS
@given(labels(), labels())
def test_flows_to_antisymmetric_on_level(a: Label, b: Label) -> None:
    """On the level dimension flows_to is antisymmetric:
    if a → b and b → a then their levels are equal.
    """
    lat = Lattice()
    if lat.flows_to(a, b) and lat.flows_to(b, a):
        assert a.level_value == b.level_value


# ---------------------------------------------------------------------------
# least_upper_bound
# ---------------------------------------------------------------------------

@_SETTINGS
@given(st.lists(labels(), min_size=1, max_size=6))
def test_lub_is_an_upper_bound(items: list[Label]) -> None:
    lat = Lattice()
    lub = lat.least_upper_bound(items)
    assert lub is not None
    for x in items:
        assert lat.flows_to(x, lub)


@_SETTINGS
@given(st.lists(labels(), min_size=1, max_size=6))
def test_lub_matches_max_level(items: list[Label]) -> None:
    lat = Lattice()
    lub = lat.least_upper_bound(items)
    assert lub is not None
    assert lub.level_value == max(x.level_value for x in items)


def test_lub_of_empty_is_none() -> None:
    assert Lattice().least_upper_bound([]) is None


# ---------------------------------------------------------------------------
# Pattern matching laws used by the policy DSL evaluator
# ---------------------------------------------------------------------------

@_SETTINGS
@given(labels())
def test_label_self_match(a: Label) -> None:
    assert a.matches(a)
    assert a.matches(Label(name="*"))


@_SETTINGS
@given(labels(), labels())
def test_matches_any_iff_some_match(a: Label, b: Label) -> None:
    s = LabelSet({a, b})
    assert s.matches_any(a)
    assert s.matches_any(b)
    assert s.matches_any("*")


# ---------------------------------------------------------------------------
# Declassification constraint
# ---------------------------------------------------------------------------
#
# In flowwarden labels are *only* legitimately removed by the runtime's
# redaction path (``flowwarden.runtime.redact_value`` and the REDACT
# verdict in :class:`flowwarden.runtime.Guard`). The pure label algebra
# must never silently drop a label off a set: every public LabelSet
# operation other than ``meet`` must preserve a chosen operand as a
# subset of the result. This property is what makes "join, never lose"
# safe to rely on in propagation code.

@_SETTINGS
@given(label_sets(), label_sets())
def test_declassification_only_via_meet(a: LabelSet, b: LabelSet) -> None:
    # join never declassifies
    assert set(a) <= set(a.join(b))
    assert set(b) <= set(a.join(b))
    # | is just join
    assert set(a) <= set(a | b)
    # constructor of a superset never declassifies
    assert set(a) <= set(LabelSet(set(a) | set(b)))


@_SETTINGS
@given(label_sets(), label_sets())
def test_meet_is_the_only_subset_op(a: LabelSet, b: LabelSet) -> None:
    """``meet`` is the *only* algebraic operation allowed to shrink
    a set. We check that meet is always a subset of both operands and
    that whenever join returns something equal to an operand, the other
    operand was already contained in it (i.e. join only shrinks an
    operand by being a no-op, never by silent dropping).
    """
    m = a.meet(b)
    assert set(m) <= set(a) and set(m) <= set(b)
    j = a.join(b)
    if j == a:
        assert set(b) <= set(a)
    if j == b:
        assert set(a) <= set(b)


# ---------------------------------------------------------------------------
# Hashing / equality contract (LabelSet is a frozenset subclass and
# must preserve frozenset's hashing semantics for use as a dict key
# in the runtime's per-source taint map).
# ---------------------------------------------------------------------------

@_SETTINGS
@given(label_sets())
def test_label_set_hashable_and_equal_to_frozenset(a: LabelSet) -> None:
    assert hash(a) == hash(frozenset(a))
    assert a == LabelSet(list(a))


# ---------------------------------------------------------------------------
# Label-name validation rules (documented in Label.__post_init__)
# ---------------------------------------------------------------------------
#
# The currently documented validation rule: ``level`` must be one of the
# five canonical level strings. Any other value must raise ValueError at
# construction time, keeping the lattice total order sound.


_INVALID_LEVEL = st.text(min_size=1, max_size=12).filter(
    lambda s: s not in _LEVELS
)


@_SETTINGS
@given(name=_NAME, level=_INVALID_LEVEL)
def test_invalid_level_raises(name: str, level: str) -> None:
    """Constructing a Label with an unknown level must always raise ValueError."""
    import pytest
    with pytest.raises(ValueError, match="level"):
        Label(name=name, level=level)


@_SETTINGS
@given(label_a=labels(), label_b=labels())
def test_level_total_order_consistent_with_flows_to(
    label_a: Label, label_b: Label
) -> None:
    """The numeric level values define a total order consistent with flows_to.

    For any two labels exactly one of the following holds:
    * a.level_value < b.level_value  → flows_to(a, b) and not flows_to(b, a)
    * a.level_value == b.level_value → flows_to(a, b) and flows_to(b, a)
    * a.level_value > b.level_value  → not flows_to(a, b) and flows_to(b, a)
    """
    lat = Lattice()
    av, bv = label_a.level_value, label_b.level_value
    if av < bv:
        assert lat.flows_to(label_a, label_b)
        assert not lat.flows_to(label_b, label_a)
    elif av == bv:
        assert lat.flows_to(label_a, label_b)
        assert lat.flows_to(label_b, label_a)
    else:
        assert not lat.flows_to(label_a, label_b)
        assert lat.flows_to(label_b, label_a)


@_SETTINGS
@given(name=_NAME, level=_LEVEL)
def test_valid_level_accepted(name: str, level: str) -> None:
    """Every level string in _LEVELS must be accepted without error."""
    lbl = Label(name=name, level=level)
    assert lbl.level == level
    assert lbl.level_value == _LEVELS[level]


_LEVEL_ORDER = ["public", "internal", "confidential", "restricted", "secret"]


def test_level_order_is_strictly_ascending() -> None:
    """The five documented level names must map to strictly increasing integers."""
    values = [_LEVELS[lv] for lv in _LEVEL_ORDER]
    assert values == sorted(values)
    assert len(set(values)) == len(values), "Level values must be distinct"


# ---------------------------------------------------------------------------
# Step 31: total-order property tests
#
# In information-flow control, when two data flows "meet" at a merge point
# the combined label must be the MORE RESTRICTIVE one (the join / least
# upper bound in the security lattice).  The pair of tests below pins this
# contract for any two Labels drawn from the full five-level space.
# ---------------------------------------------------------------------------

@_SETTINGS
@given(labels(), labels())
def test_lattice_join_of_two_labels_gives_max_level(
    label_a: Label, label_b: Label
) -> None:
    """``Lattice.least_upper_bound`` of two labels must have the max level_value.

    When two data flows meet at a merge point the resulting taint must be the
    most restrictive label — i.e. the one with the GREATER level.  This is the
    ``join`` (⊔) in the security lattice and directly backs the claim that
    flowwarden never silently downgrades a label when flows merge.
    """
    lat = Lattice()
    result = lat.least_upper_bound([label_a, label_b])
    assert result is not None
    assert result.level_value == max(label_a.level_value, label_b.level_value)


@_SETTINGS
@given(labels(), labels())
def test_lattice_meet_of_two_labels_gives_min_level(
    label_a: Label, label_b: Label
) -> None:
    """``Lattice.greatest_lower_bound`` of two labels must have the min level_value.

    The meet (⊓) in the security lattice gives the LESS restrictive label,
    i.e. the weakest clearance that still permits flow to both inputs.
    """
    lat = Lattice()
    result = lat.greatest_lower_bound([label_a, label_b])
    assert result is not None
    assert result.level_value == min(label_a.level_value, label_b.level_value)


@pytest.mark.parametrize(
    "lower,upper",
    [
        ("public", "internal"),
        ("internal", "confidential"),
        ("confidential", "restricted"),
        ("restricted", "secret"),
    ],
)
def test_adjacent_levels_in_strict_total_order(lower: str, upper: str) -> None:
    """Each adjacent pair in the documented order satisfies strict flows_to.

    This pins the documented total order
    ``public < internal < confidential < restricted < secret``
    one step at a time so that a rename or re-numbering breaks a named test.
    """
    lat = Lattice()
    lo = Label(name="x", level=lower)
    hi = Label(name="x", level=upper)
    assert lat.flows_to(lo, hi), f"{lower} must flow to {upper}"
    assert not lat.flows_to(hi, lo), f"{upper} must NOT flow to {lower}"
    assert lat.least_upper_bound([lo, hi]) == hi
    assert lat.greatest_lower_bound([lo, hi]) == lo

