# Proposer 3 — Allow-clauses, derive rules, numeric conditions, JSON

## Target
`flowwarden/policy.py`

## Framing
The README's grammar promises three pieces v0 silently drops:

1. `allow LABEL flow_to SINK if propagate(label=X) to_output` — an
   allow-rule conditional on the LLM rewrite preserving a marker.
2. Conditions richer than `==`/`!=` on string values
   (numeric `<`, `<=`, `>`, `>=`, `in [list]`).
3. Round-trip serialisation: parse → JSON → parse, so policies can
   ship inside the `ProvenanceAttestation` for auditor replay.

## Proposal

### 1. `propagate` clause
Extend `Rule` with `propagate: PropagateExpr | None`.
```
PropagateExpr := propagate(label=NAME) [to_output]
```
At evaluate time `evaluate_flow` accepts a kwarg
`markers_preserved: set[str]`; an `allow` rule with a propagate
clause is *only* honoured when its required label name is in that
set.

### 2. Numeric / set conditions
`Condition.op` extended to: `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`,
`not in`. Values keep current `"string"` form, plus bare numbers
and bracketed comma lists `["a","b"]`. `evaluate` coerces to float
when both sides are numeric.

### 3. Derive rules (priority)
`derive label(redacted) from tool(redactor).` — declares that a
named tool *manufactures* a label on its outputs. Used by the
runtime to seed labels without monkey-patching every tool factory.

### 4. JSON round-trip
`Policy.to_dict()` / `Policy.from_dict()`. Each rule encodes its
kind, label predicate, sink, condition, propagate, requirement.
`Policy.to_dict()` is what the attestation embedder will pickle.

## Tests to add
- `propagate(label=pii) to_output` allow-rule blocks when markers
  dropped.
- `where coverage >= 0.75` numeric comparison.
- `where tool.name in ["a","b"]` set membership.
- `derive` rule triggers seeding in `evaluate_flow_with_derives`.
- `Policy.to_dict()` round-trips through `Policy.from_dict()` and
  parses the same set of rules.

## Why this
This proposal targets *semantic* gaps the regex parser silently
skips. None of these can be added cleanly to the regex pyramid; they
require an actual AST. So this proposal is best read as a sequel to
proposer 2: assume a real parser, then add these clauses on top.
