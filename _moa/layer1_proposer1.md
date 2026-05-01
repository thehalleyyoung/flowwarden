# Proposer 1 — Compositional label predicates

## Target
`flowwarden/policy.py`

## Framing
The current `LabelPredicate` is one-shot: `label(NAME)` or `label(NAME=VALUE)`.
Real policies need boolean composition: "forbid PII *and* tenant=acme",
"forbid PII *or* secret to send_email", "allow not-redacted flows".

## Proposal
Extend `LabelPredicate` into an algebra:

```
LabelExpr := AtomLabel
           | NotExpr
           | AndExpr
           | OrExpr

AtomLabel := label(NAME) | label(NAME=VALUE) | label(*)
```

Surface syntax (additive, backwards-compatible):

```
forbid label(pii) and label(tenant=acme) flow_to tool(send_email).
forbid label(pii) or  label(secret)      flow_to llm_call(*).
forbid not label(redacted)               flow_to tool(send_email).
```

Implementation:
1. New `LabelExpr` ABC with `matches(labels)`; concrete classes
   `AtomLabel`, `AndExpr`, `OrExpr`, `NotExpr`.
2. Pratt-style mini-parser for the label-expression slice, called
   from the existing line walker before `flow_to`. Operator
   precedence: `not` > `and` > `or`.
3. `Rule.label` typed as `LabelExpr | None`.
4. Pretty-printer round-trips so `str(rule)` is stable.

## Tests to add
- `label(pii) and label(tenant=acme)` matches only when both present.
- `label(pii) or label(secret)` triggers on either.
- `not label(redacted)` matches when `redacted` absent.
- Operator precedence: `not a or b` == `(not a) or b`.

## Why this
GOFAI smell: we already have a hand-rolled regex picking the *first*
label() out of a line. Extending it to compose is the natural
direction and unlocks the policy expressiveness the README claims.
