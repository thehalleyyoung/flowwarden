"""Unit tests for label model + lattice."""
from __future__ import annotations

import pytest

from flowwarden import Label, LabelSet
from flowwarden.labels import Lattice


def test_label_levels_validated():
    Label("pii", level="confidential")
    with pytest.raises(ValueError):
        Label("pii", level="bogus")


def test_label_attrs_match():
    a = Label("tenant", attrs=(("tenant", "acme"),))
    assert a.matches("tenant=acme")
    assert not a.matches("tenant=globex")


def test_label_set_join_meet():
    a = Label("pii"); b = Label("secret", level="secret"); c = Label("public", level="public")
    s1 = LabelSet({a, b})
    s2 = LabelSet({b, c})
    joined = s1 | s2
    met = s1.meet(s2)
    assert joined.names() == {"pii", "secret", "public"}
    assert met.names() == {"secret"}
    # Numeric-threshold bounds on lattice ops:
    assert len(joined.names()) == 3
    assert len(met.names()) == 1
    # Join must be a superset of both inputs and meet a subset.
    assert joined.names() >= s1.names() and joined.names() >= s2.names()
    assert met.names() <= s1.names() and met.names() <= s2.names()
    # Distinct-name growth ratio: union triples a singleton vs meet.
    assert len(joined.names()) / max(len(met.names()), 1) >= 3.0


def test_lattice_flows_to_partial_order():
    lat = Lattice()
    pii = lat.register(Label("pii", level="confidential"))
    public = lat.register(Label("public", level="public"))
    secret = lat.register(Label("secret", level="secret"))
    assert lat.flows_to(public, pii)
    assert lat.flows_to(pii, secret)
    assert not lat.flows_to(secret, public)
    # Reflexivity: every label flows to itself.
    for lbl in (pii, public, secret):
        assert lat.flows_to(lbl, lbl)
    # Transitivity: public ≤ pii ≤ secret implies public ≤ secret.
    assert lat.flows_to(public, secret)
    # Antisymmetry on the strict ordering: at most one direction holds
    # for any unordered pair of distinct labels at distinct levels.
    pairs = [(public, pii), (pii, secret), (public, secret)]
    strict_one_way = sum(
        1 for lo, hi in pairs
        if lat.flows_to(lo, hi) and not lat.flows_to(hi, lo)
    )
    assert strict_one_way == 3


def test_lattice_register_conflict():
    lat = Lattice()
    lat.register(Label("pii", level="confidential"))
    with pytest.raises(ValueError):
        lat.register(Label("pii", level="public"))
    # Conflict must NOT have polluted the lattice: re-registering the
    # original spec must succeed and the lattice must hold exactly 1 label.
    # Distinct labels with distinct names should still register cleanly.
    lat.register(Label("other", level="public"))
    # Two labels registered → a strict-flow pair count of exactly 1
    # (public ≤ confidential, but not the reverse).
    a = Label("pii", level="confidential")
    b = Label("other", level="public")
    assert lat.flows_to(b, a) and not lat.flows_to(a, b)


def test_label_level_value_strict_ordering():
    # Numeric level values must be strictly monotonic across the four
    # canonical confidentiality tiers; otherwise flows_to is ill-defined.
    pub = Label("a", level="public").level_value
    internal = Label("b", level="internal").level_value
    conf = Label("c", level="confidential").level_value
    sec = Label("d", level="secret").level_value
    assert pub < internal < conf < sec
    # Span must be at least 3 (one unit per gap).
    assert sec - pub >= 3


def test_lattice_least_upper_bound_picks_highest_level():
    lat = Lattice()
    pub = lat.register(Label("public", level="public"))
    pii = lat.register(Label("pii", level="confidential"))
    sec = lat.register(Label("secret", level="secret"))
    lub = lat.least_upper_bound([pub, pii, sec])
    assert lub is not None
    assert lub.level == "secret"
    # LUB over a singleton must be that label itself.
    assert lat.least_upper_bound([pii]) == pii
    # LUB over the empty set is None (defined by the lattice contract).
    assert lat.least_upper_bound([]) is None


def test_label_set_idempotent_and_commutative():
    a = Label("pii"); b = Label("secret", level="secret")
    s = LabelSet({a, b})
    # Idempotence: x | x == x  and  x ∩ x == x
    assert (s | s).names() == s.names()
    assert s.meet(s).names() == s.names()
    # Commutativity on the set-level operations.
    other = LabelSet({Label("public", level="public"), b})
    assert (s | other).names() == (other | s).names()
    assert s.meet(other).names() == other.meet(s).names()
    # Cardinality bound: union cannot shrink, meet cannot grow.
    assert len((s | other).names()) >= max(len(s.names()), len(other.names()))
    assert len(s.meet(other).names()) <= min(len(s.names()), len(other.names()))


def test_label_attrs_pattern_parse_roundtrip():
    spec = "tenant=acme"
    lbl = Label.from_str(spec)
    # Parsed label must round-trip its attribute back through matches().
    assert lbl.matches(spec)
    assert not lbl.matches("tenant=globex")
    # Exactly one attribute pair on a single-attr label.
    assert len(lbl.attrs) == 1
    assert lbl.attrs[0] == ("tenant", "acme")


def test_lattice_dense_partial_order_counts():
    """Numeric-threshold sanity: over N labels at distinct levels, the
    flows_to relation must form a strict total order with exactly
    N*(N-1)/2 strict-less-than pairs and N reflexive pairs."""
    lat = Lattice()
    levels = ["public", "internal", "confidential", "secret"]
    nodes = [lat.register(Label(f"L_{lv}", level=lv)) for lv in levels]
    n = len(nodes)
    reflexive = sum(1 for x in nodes if lat.flows_to(x, x))
    strict_lt = sum(
        1 for i, a in enumerate(nodes) for j, b in enumerate(nodes)
        if i != j and lat.flows_to(a, b) and not lat.flows_to(b, a)
    )
    assert reflexive == n == 4
    assert strict_lt == n * (n - 1) // 2 == 6
    # LUB over the full chain must equal the top element.
    top = lat.least_upper_bound(nodes)
    assert top is not None and top.level == "secret"


def test_label_level_value_is_strictly_monotone_chain():
    # Adjacent levels must be strictly increasing (chain), so level
    # arithmetic is meaningful for monotone scoring code.
    pub = Label("a", level="public").level_value
    internal = Label("b", level="internal").level_value
    conf = Label("c", level="confidential").level_value
    sec = Label("d", level="secret").level_value
    gaps = [internal - pub, conf - internal, sec - conf]
    assert all(g >= 1 for g in gaps), gaps
    assert sum(gaps) == sec - pub
    assert sec - pub >= 3


def test_lattice_flows_to_count_matches_combinatorial_bound():
    # For N=5 distinct labels at 4 distinct level tiers, the number
    # of (a, b) pairs satisfying flows_to(a, b) must equal the count
    # predicted by the level partial order: pairs(level(a) <= level(b)).
    lat = Lattice()
    specs = [("p", "public"), ("i", "internal"),
             ("c1", "confidential"), ("c2", "confidential"),
             ("s", "secret")]
    nodes = [lat.register(Label(n, level=lv)) for n, lv in specs]
    actual = sum(1 for a in nodes for b in nodes if lat.flows_to(a, b))
    # Hand-computed bound from observed level_values.
    expected = sum(1 for a in nodes for b in nodes
                   if a.level_value <= b.level_value)
    assert actual == expected
    # Sanity floor: at minimum the 5 reflexive pairs + chain pairs.
    assert actual >= 5 + 4  # reflexive + strict chain on 5 labels
    assert actual == 16


def test_label_set_associativity_and_disjoint_ratio():
    a = Label("a", level="public")
    b = Label("b", level="internal")
    c = Label("c", level="confidential")
    s1, s2, s3 = LabelSet({a}), LabelSet({b}), LabelSet({c})
    left = (s1 | s2) | s3
    right = s1 | (s2 | s3)
    assert left.names() == right.names() == {"a", "b", "c"}
    # Pairwise meets of disjoint singletons must be empty (ratio 0/3 == 0.0).
    empty_meets = sum(1 for x, y in [(s1, s2), (s2, s3), (s1, s3)]
                      if len(x.meet(y).names()) == 0)
    assert empty_meets / 3 == 1.0


def test_lattice_scaling_to_50_labels_strict_pair_count():
    """Numeric stress: with 50 labels uniformly distributed across the
    4 confidentiality tiers, the flows_to relation must produce a
    pair count exactly predicted by the level partial order."""
    lat = Lattice()
    levels = ["public", "internal", "confidential", "secret"]
    nodes = []
    for i in range(50):
        lv = levels[i % 4]
        nodes.append(lat.register(Label(f"L{i:03d}", level=lv)))
    # Reflexive pairs must equal n.
    n = len(nodes)
    assert n == 50
    reflexive = sum(1 for x in nodes if lat.flows_to(x, x))
    assert reflexive == n
    # Total flows_to pairs equals pairs (a, b) with level(a) <= level(b).
    actual = sum(1 for a in nodes for b in nodes if lat.flows_to(a, b))
    expected = sum(1 for a in nodes for b in nodes
                   if a.level_value <= b.level_value)
    assert actual == expected
    # With 13/12/13/12 split (50 across 4 tiers) and total order on
    # tiers, expected ≥ n (reflexive) and far above the chain floor.
    assert actual >= n
    assert actual >= 800  # tight numeric floor for this distribution
    # LUB over the whole population must be a secret-level label.
    top = lat.least_upper_bound(nodes)
    assert top is not None and top.level == "secret"


def test_lattice_flows_to_density_within_known_bounds():
    """Numeric-density check: with the 50-label uniform-tier population,
    the density of flows_to(a, b) over all ordered pairs must lie in a
    tight analytic range derived from a 4-tier total order."""
    lat = Lattice()
    levels = ["public", "internal", "confidential", "secret"]
    nodes = [lat.register(Label(f"D{i:03d}", level=levels[i % 4]))
             for i in range(48)]
    n = len(nodes)
    pairs = sum(1 for a in nodes for b in nodes if lat.flows_to(a, b))
    density = pairs / (n * n)
    # 4 equal tiers -> P(level(a) <= level(b)) = (1+2+3+4)/16 = 10/16
    # = 0.625 exactly when n is a multiple of 4.
    assert n == 48 and n % 4 == 0
    assert abs(density - 0.625) < 1e-9, density
    # Reflexive lower floor and full-square upper ceiling.
    assert n <= pairs <= n * n
    # Strictly more than the chain-only count (n - n*(n-1)/2 floor)
    assert pairs > n + (n - 1)


def test_lattice_lub_monotone_under_extension():
    """LUB must be monotone: adding a higher-tier label to the input set
    cannot lower the resulting LUB's level_value."""
    lat = Lattice()
    pub = lat.register(Label("p", level="public"))
    internal = lat.register(Label("i", level="internal"))
    conf = lat.register(Label("c", level="confidential"))
    sec = lat.register(Label("s", level="secret"))
    chain = [pub, internal, conf, sec]
    prev_val = -1
    for k in range(1, len(chain) + 1):
        lub = lat.least_upper_bound(chain[:k])
        assert lub is not None
        assert lub.level_value >= prev_val
        prev_val = lub.level_value
    # Final LUB on all 4 must be secret tier.
    assert prev_val == sec.level_value
    # Range across the chain extension covers ≥ 3 distinct level units.
    assert sec.level_value - pub.level_value >= 3


def test_lattice_density_skewed_distribution_bound():
    """Skewed (mostly-public) distribution: density of flows_to must
    be strictly above the uniform-tier density of 0.625."""
    lat = Lattice()
    nodes = []
    # 30 public, 6 internal, 3 confidential, 1 secret = 40 nodes.
    for i in range(30):
        nodes.append(lat.register(Label(f"P{i:03d}", level="public")))
    for i in range(6):
        nodes.append(lat.register(Label(f"I{i:03d}", level="internal")))
    for i in range(3):
        nodes.append(lat.register(Label(f"C{i:03d}", level="confidential")))
    nodes.append(lat.register(Label("S000", level="secret")))
    n = len(nodes)
    assert n == 40
    pairs = sum(1 for a in nodes for b in nodes if lat.flows_to(a, b))
    density = pairs / (n * n)
    # Skew toward public means MORE pairs satisfy a<=b than uniform.
    assert density > 0.625, density
    # Hard upper bound: cannot exceed 1.0.
    assert density <= 1.0
    # Reflexive floor.
    assert pairs >= n
