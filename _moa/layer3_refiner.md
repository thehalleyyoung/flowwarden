# Layer 3 Refiner — final implementation plan

## Citations
- Adopts the **Layer 2** synthesis wholesale (tokenizer + recursive
  descent base from **Proposer 2**, label algebra from **Proposer 1**,
  propagate / numeric conditions / JSON round-trip from **Proposer 3**).
- Adds depth in three places L2 only sketched:
  1. Concrete tokenizer regex table & keyword set.
  2. Worked-out `combine_decisions` precedence and integration with
     existing `runtime/__init__.py` (read-only — we expose the helper
     and wire it lazily so the runtime keeps its current behaviour
     until it opts in).
  3. Concrete back-compat shims so zero existing tests change.

## Tokenizer table (final)

| pattern | kind |
|---|---|
| `r"#[^\n]*"` | (skipped) |
| `r"\s+"` | (skipped) |
| `r"\."` | `DOT` |
| `r","` | `COMMA` |
| `r"\("` | `LPAREN` |
| `r"\)"` | `RPAREN` |
| `r"\["` | `LBRACK` |
| `r"\]"` | `RBRACK` |
| `r"=="` | `OP` (`==`) |
| `r"!="` | `OP` (`!=`) |
| `r">="` | `OP` (`>=`) |
| `r"<="` | `OP` (`<=`) |
| `r">"`  | `OP` (`>`) |
| `r"<"`  | `OP` (`<`) |
| `r"="`  | `EQUALS` |
| `r"\*"` | `STAR` |
| `r'"[^"]*"'` | `STRING` |
| `r"-?\d+(?:\.\d+)?"` | `NUMBER` |
| `r"[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*"` | `IDENT` (later promoted to keyword) |

Keyword set (case-sensitive lower):
`forbid`, `allow`, `redact`, `require`, `config`, `label`, `sink`,
`tool`, `llm_call`, `flow_to`, `where`, `at`, `for`, `task`, `and`,
`or`, `not`, `in`, `if`, `propagate`, `to_output`, `true`, `false`,
`provenance_coverage`, `attestation`, `signed`.

## Decision precedence helper

```python
def combine_decisions(decisions: list[tuple[Rule, Decision]]) -> Decision:
    order = {Decision.FORBID: 3, Decision.REDACT: 2,
             Decision.ALLOW: 1}
    if not decisions:
        return Decision.ALLOW          # default permit, matching today's runtime
    return max((d for _, d in decisions), key=lambda d: order.get(d, 0))
```

The runtime does not need to call this for the existing tests
(the runtime computes its own forbid-wins logic), but exposing it
makes the policy module the single source of truth for future
callers and is covered by a new unit test.

## Back-compat shims

```python
LabelPredicate = AtomLabel        # alias; old tests instantiate via parser
```

`AtomLabel.__init__(name, attrs=None)` keeps the old positional
signature. `Rule.label` typed `LabelExpr | None`; `AtomLabel` *is*
a `LabelExpr` so existing accessors `.name`, `.attrs` keep working.

## Public API additions

- `class PolicySyntaxError(SyntaxError)` — `line`, `col`,
  `source_line`, `expected`, `got`. Plain `SyntaxError` subclass so
  `pytest.raises(SyntaxError)` in existing tests still passes.
- `LabelExpr`, `AtomLabel`, `AndExpr`, `OrExpr`, `NotExpr`.
- `PropagateExpr` dataclass (`label_name`, `to_output`).
- `Decision.REDACT` (already enumerated in the file).
- `Policy.to_dict()`, `Policy.from_dict(d)`.
- `Policy.evaluate_flow(..., markers_preserved=frozenset())`.
- `combine_decisions(decisions)`.

All re-exported from `flowwarden/__init__.py` only as needed by
new tests; we will not pollute the top-level namespace beyond what
the README already advertises.

## Test plan (final)

New file: `tests/test_policy_dsl_v1.py`. ~12 cases:

1. `label(pii) and label(tenant=acme)` — AND.
2. `label(pii) or label(secret)` — OR.
3. `not label(redacted)` — NOT.
4. Precedence: `not label(a) or label(b)` parses as
   `OrExpr(NotExpr(a), b)`.
5. `redact label(pii) flow_to tool(send_email)` →
   `Decision.REDACT` from `evaluate_flow`.
6. PolicySyntaxError carries non-zero `col` and a caret in `str()`.
7. Numeric `where coverage >= 0.75`.
8. Set `where tool.name in ["a","b"]`.
9. `propagate(label=pii) to_output` — allow-rule honoured only when
   `markers_preserved={"pii"}`.
10. `Policy.to_dict()` ↔ `Policy.from_dict()` round-trip preserves
    rule count, kinds, and rule string representations.
11. `combine_decisions` precedence forbid > redact > allow.
12. Back-compat: existing fixture `policy.fw` parses identically
    (rule count, decision evaluations) under the new parser.

All existing tests remain green untouched.

## Implementation order
1. Add new types (`Token`, `TokenKind`, `PolicySyntaxError`,
   `LabelExpr` + subtypes, `PropagateExpr`).
2. Tokenizer.
3. Parser.
4. Update `Rule`, `Policy`, `evaluate_flow` for new fields and
   `markers_preserved`.
5. JSON round-trip.
6. `combine_decisions`.
7. Add `tests/test_policy_dsl_v1.py`.
8. Run `pytest -x -q` until green.

## Why this structure (vs. average of all 3)
A pure average would have produced three loosely connected patches.
By picking P2's parser as load-bearing spine and *integrating* P1's
algebra and P3's clauses into it as ASTs, the file stays one
coherent module with a single grammar and one error type, instead
of three layered regex hacks. This satisfies the runbook 9a193f
preference for replacing GOFAI regex pyramids with structured code.
