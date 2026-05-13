# Labels and the flowwarden Lattice

This document describes flowwarden's label model and the lattice
operations that underpin every static, runtime, and policy decision in
the system. It is the canonical reference for step **21** of
[`docs/100_STEPS.md`](100_STEPS.md). The goal is to make the lattice
intelligible to a new contributor in a single read, with a worked
example that mirrors the public API.

The reference implementation lives in
[`flowwarden/labels.py`](../flowwarden/labels.py); every snippet below
is executable against the public surface re-exported from
`flowwarden`.

---

## 1. What is a Label?

A :class:`flowwarden.Label` is an immutable, hashable taint tag with
four fields:

| Field   | Type                          | Purpose                                                                  |
| ------- | ----------------------------- | ------------------------------------------------------------------------ |
| `name`  | `str`                         | Short identifier (`pii`, `secret`, `external`, …).                       |
| `level` | one of `_LEVELS`              | Confidentiality tier. Defaults to `internal`.                            |
| `role`  | `"sink" | "source" | None`    | Optional flow-direction marker.                                          |
| `attrs` | `tuple[tuple[str, str], ...]` | Arbitrary canonicalised key/value pairs (e.g. `("tenant", "acme")`).     |

The supported confidentiality tiers form a total order:

```
public  <  internal  <  confidential  <  restricted  <  secret
   0          1              2               3            4
```

The numeric rank is exposed by `Label.level_value` and is the only
property used when comparing two labels for the `flows_to` relation.

### 1.0 Level order — one-page visual

The diagram below is a Hasse diagram of the level lattice.  The bottom
element `public` can flow to any level above it; `secret` is the top
and can only flow to itself.  An arrow `A → B` means "A is allowed to
flow to B".

```
                   secret (4)         ← top: most restricted
                     ↑
               restricted (3)
                     ↑
             confidential (2)
                     ↑
               internal (1)
                     ↑
                public (0)            ← bottom: least restricted

        ↑ = "flows_to" direction (lower can flow to higher)
        A label at level N can flow to any sink accepting level ≥ N.
        Flowing "downhill" (high → low) is the policy-forbidden direction.
```

In code:

```python
>>> from flowwarden import Label, Lattice
>>> lat = Lattice()
>>> lat.flows_to(Label("x", level="public"), Label("x", level="secret"))
True
>>> lat.flows_to(Label("x", level="secret"), Label("x", level="public"))
False

```

### 1.1 Construction guarantees

`Label.__post_init__` enforces three invariants:

1. **Names are non-empty, non-whitespace strings.** Anything else
   raises `ValueError` (step 19).
2. **Levels are validated against the registry.** Unknown levels raise
   `ValueError` listing the accepted set.
3. **`attrs` is canonicalised.** Pairs are sorted lexicographically by
   key on construction (step 18) so `Label("pii", attrs=(("a","1"),
   ("b","2")))` and `Label("pii", attrs=(("b","2"), ("a","1")))` are
   `==` and have equal `hash()`.

The convenience constructor `Label.from_str` inherits those guarantees;
use the strict form `Label.parse_strict` in production code.

---

## 2. The Lattice

Conceptually, flowwarden treats the universe of labels as a join
semilattice. For confidentiality reasoning the partial order is

```
a ⊑ b   iff   a.name  == b.name
              ∧ a.role  == b.role
              ∧ a.attrs == b.attrs        (same attribute set)
              ∧ a.level_value ≤ b.level_value
```

The `Lattice` class registers the labels in use by an application and
exposes the `flows_to` predicate. The lattice's least upper bound
(`⊔`, "join") is the smallest element that dominates each input; for
two labels with the same `name`/`role`/`attrs` this is just the one
with the larger `level_value`.

### 2.1 LabelSet operations

A :class:`flowwarden.LabelSet` is an immutable `frozenset[Label]` with
two lattice operations:

| Operation              | Symbol | Definition                                             |
| ---------------------- | ------ | ------------------------------------------------------ |
| `LabelSet.join`        | `∪`    | union of the two sets                                  |
| `LabelSet.meet`        | `∩`    | intersection of the two sets                           |
| `LabelSet.difference`  | `\`    | labels in this set not present in other                |
| `LabelSet.subtract`    | —      | remove a single label by name (erasure-right helper)   |

Both `join` and `meet` are idempotent, commutative, associative, and absorb each other —
the standard lattice axioms.

#### `LabelSet.subtract(label)`

`subtract` removes all labels matching the given name from the set, returning
a new `LabelSet`.  It is a convenience wrapper around `difference` designed for
*erasure-right* workflows where a single label's consent is withdrawn:

```python
from flowwarden import Label, LabelSet

ls = LabelSet([Label("pii"), Label("secret")])
ls.subtract("pii")       # → LabelSet({secret})
ls.subtract(Label("pii"))  # same result — accepts Label or str
```

The original `LabelSet` is unchanged (it is immutable).  Subtracting a label
that is not present returns an identical copy with no error.

### 2.2 Subsumption and `LabelSet.normalise`

`LabelSet.normalise()` collapses redundant labels by dropping every
element that is strictly dominated by another. The output is an
antichain under `⊑`: no remaining label is comparable to another in
the same set. This is what makes attestations stable: two equivalent
provenance descriptions normalise to the same canonical form.

---

## 3. A worked example

This section walks through a realistic flow that flowwarden classifies
as a **forbid-PII-to-email** violation. It is deliberately small so
that every intermediate value can be inspected.

```python
>>> from flowwarden import Label, LabelSet, Lattice

# 1. Register the labels the application uses.
>>> lat = Lattice()
>>> _ = lat.register(Label("pii", level="confidential"))
>>> _ = lat.register(Label("email", role="sink"))

# 2. Two sources produce overlapping PII labels at different levels.
>>> low  = Label("pii", level="internal",     attrs=(("tenant", "acme"),))
>>> high = Label("pii", level="confidential", attrs=(("tenant", "acme"),))
>>> low.level_value < high.level_value
True

# 3. The provenance graph carries both. Joining the two sources keeps
#    the union; normalising collapses the dominated low-tier label.
>>> raw       = LabelSet({low, high})
>>> canonical = raw.normalise()
>>> canonical == LabelSet({high})
True

# 4. Pattern matching at the policy boundary uses the canonical form.
>>> canonical.matches_any("pii")
True
>>> canonical.matches_any(Label("pii", attrs=(("tenant", "acme"),)))
True
>>> canonical.matches_any(Label("pii", attrs=(("tenant", "other"),)))
False

# 5. The lattice's flows_to predicate decides whether the surviving
#    label is allowed to reach a sink whose maximum tolerated tier is
#    "internal". It is not — the join is "confidential".
>>> sink_max = Label("pii", level="internal")
>>> any(lat.flows_to(l, sink_max) for l in canonical)
False

```

The same primitives compose all the way up: the static analyser uses
`matches_any` against rule patterns, the runtime guard joins labels
across tool calls, and the attestation emitter writes the *normalised*
`LabelSet` so two replays of the same trace produce byte-identical
output.

### 3.1 Why canonicalisation matters

Without `Label.__post_init__` sorting `attrs`, the two labels below
would hash differently even though they describe the same fact:

```python
>>> a = Label("pii", attrs=(("tenant", "acme"), ("region", "eu")))
>>> b = Label("pii", attrs=(("region", "eu"), ("tenant", "acme")))
>>> a == b and hash(a) == hash(b)
True

```

Without `LabelSet.normalise()` the attestation would record both
`pii[level=internal]` and `pii[level=confidential]` for the same byte
range, doubling provenance volume and breaking replay determinism.

---

## 4. API quick reference

```python
from flowwarden import Label, LabelSet, Lattice

Label(name, level="internal", role=None, attrs=())
Label.parse_strict("pii")             # strict canonical parser (preferred)
Label.parse_strict("pii[tenant=acme]")  # name with attributes

LabelSet({l1, l2}).join(other)        # ∪  (also: ls1 | ls2)
LabelSet({l1, l2}).meet(other)        # ∩  (same as intersect)
LabelSet({l1, l2}).intersect(other)   # ∩  (also: ls1 & ls2)
LabelSet({l1, l2}).difference(other)  # −  labels in self but not in other (also: ls1 - ls2)
LabelSet({l1, l2}).normalise()        # antichain (drop dominated labels)
LabelSet({l1, l2}).matches_any(spec)  # policy predicate

Lattice().register(label)
Lattice().flows_to(src, dst)          # src.level_value <= dst.level_value
Lattice().least_upper_bound([a, b])   # label with highest level_value
```

For a full type signature consult
[`flowwarden/labels.py`](../flowwarden/labels.py); every public name in
the snippet above is also re-exported from the top-level
:mod:`flowwarden` package and covered by the test suite under
[`tests/`](../tests).

---

## 5. Further reading

* Step 22 (Hypothesis property tests for the lattice axioms) extends
  the worked example into machine-checked guarantees.
* Step 24 (`LabelSet.json` / `from_json`) defines the wire format used
  by the provenance store.
* `docs/policy-dsl.md` (planned) shows how `matches_any` powers the
  `forbid label(X) flow_to sink(Y)` rule head.
