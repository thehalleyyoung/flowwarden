---
number: 0002
title: Label Lattice v1
status: Accepted
spec_version: fw-ifc-v0.1-draft
breaking_change: false
---

# RFC 0002 — Label Lattice v1

## Summary

Specifies the label lattice algebra used by flowwarden: the total order on
`Label.level`, the meet (⊓) and join (⊔) operators, the subsumption relation
(⊑), and the `LabelSet.normalise()` algorithm.

## Motivation

Information-flow control requires a sound lattice to determine when one label
is "at least as sensitive as" another and to collapse redundant label sets.
Without a formal lattice definition, policy evaluation is implementation-defined
and non-portable.

## Detailed design

### Level total order

```
public < internal < confidential < restricted < secret
```

Encoded in `flowwarden.labels.LEVEL_ORDER`.  A `Label` with a higher level is
*more sensitive*.

### Meet and join

Given two labels `a` and `b` with the same name:

- **meet** (⊓): `level = min(a.level, b.level)` — the *least* upper bound for
  intersection (what both share).
- **join** (⊔): `level = max(a.level, b.level)` — the *greatest* lower bound for
  union (the more sensitive of the two).

Labels with different names are incomparable in the level dimension; join produces
a two-element set.

### Subsumption

`a ⊑ b` iff `a.name == b.name` and `a.level ≤ b.level`.  A label is subsumed by
any label with the same name and equal-or-higher level.

### LabelSet.normalise()

Given a `LabelSet`, `normalise()` removes every label `a` for which there exists
another label `b` in the set with `a ⊑ b` and `a ≠ b`.  The result contains only
the maximally sensitive label for each name.

```python
# Example: {pii[level=internal], pii[level=secret]} → {pii[level=secret]}
ls = LabelSet({Label("pii", level="internal"), Label("pii", level="secret")})
assert ls.normalise() == LabelSet({Label("pii", level="secret")})
```

## Drawbacks

A totally-ordered level dimension prevents expressing cross-cutting
"this is sensitive in domain A but not domain B" distinctions within one
label name.  The attribute system (RFC 0001) is the intended escape hatch.

## Alternatives

A partial order on levels was considered (e.g. a lattice DAG with multiple
incomparable levels).  It was deferred to a future RFC because the total order
covers all current use cases and is simpler to implement and explain.

## Prior art

- Bell-LaPadula model (mandatory access control).
- Myers & Liskov decentralised label model (DLM).
- FIDES label lattice design (defendai.blog).

## Unresolved questions

- Should `meet` and `join` be defined across different label names via a
  "top" (⊤ = `secret`) and "bottom" (⊥ = `public`) element?
