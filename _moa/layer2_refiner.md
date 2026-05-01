# Layer 2 Refiner — synthesised plan for `flowwarden/policy.py`

## Citations
- Take **structure** from **Proposer 2** (real tokenizer + recursive
  descent). All three proposers agree this is the foundation; P3
  explicitly says "best read as a sequel to proposer 2".
- Take **compositional label algebra** from **Proposer 1** (`and`,
  `or`, `not` over `AtomLabel`). Slot it into the parser as a
  Pratt-precedence sub-expression.
- Take **propagate clause**, **numeric / set conditions**, and
  **JSON round-trip** from **Proposer 3**. Defer P3's `derive`
  rules — they require runtime-side wiring outside this round's
  module-scoped scope.

## Concrete refined design

### Module layout (still single file, `flowwarden/policy.py`)
```
Token / TokenKind        # tokenizer types
PolicySyntaxError        # exception with line/col/caret
_Lexer                   # produces tokens
_Parser                  # recursive descent over tokens
LabelExpr (ABC)
  AtomLabel
  AndExpr, OrExpr, NotExpr
SinkPredicate            # unchanged data, parsed from tokens
Condition                # extended ops: ==, !=, <, <=, >, >=, in, not in
PropagateExpr            # label=NAME [to_output]
Rule                     # +action ("forbid"|"allow"|"redact"|"require")
                         # +propagate
ConfigEntry, Policy      # +to_dict / from_dict
parse_policy(source)     # public entrypoint, unchanged signature
Decision                 # +REDACT used
```

### Parser sketch (top-level)
```
program        := { statement ('.' | EOL) } EOF
statement      := flow_rule | require_rule | config_rule
flow_rule      := ('forbid' | 'allow' | 'redact')
                  label_expr 'flow_to' sink_pred
                  [ 'where' condition ]
                  [ 'if' propagate_expr ]
label_expr     := or_expr
or_expr        := and_expr { 'or' and_expr }
and_expr       := unary    { 'and' unary }
unary          := 'not' unary | atom
atom           := 'label' '(' (NAME | NAME '=' VALUE | '*') ')'
                | '(' label_expr ')'
sink_pred      := ('sink'|'tool'|'llm_call') '(' (NAME | '*') ')'
condition      := DOTTED_IDENT op rhs
op             := '==' | '!=' | '<' | '<=' | '>' | '>=' | 'in' | 'not' 'in'
rhs            := STRING | NUMBER | '[' STRING { ',' STRING } ']'
propagate_expr := 'propagate' '(' 'label' '=' NAME ')' [ 'to_output' ]
require_rule   := 'require' ('provenance_coverage' '(' NUMBER ')'
                            | 'attestation' '(' 'signed' '=' BOOL ')')
                  'at' sink_pred
config_rule    := 'config' IDENT '=' (NUMBER | STRING) [ 'for' 'task' '(' STRING ')' ]
```

### Evaluator changes
- `evaluate_flow(labels, kind, name, ctx, markers_preserved)` —
  default `markers_preserved=set()`. Allow-rules with a propagate
  clause are skipped unless its label name is in the set.
- `Decision.REDACT` returned for `redact` rules.
- Decision precedence helper: `combine_decisions(decisions)` →
  forbid wins over allow wins over redact wins over no-rule.
  (The runtime today does the precedence externally; we expose it
  as a Policy method but keep the legacy list return.)

### JSON round-trip (P3)
`Policy.to_dict()` returns `{"version": "v0", "rules": [...],
"config": [...]}`. Each `LabelExpr.to_dict()` recursive. Symmetric
`from_dict`. Tested by parsing the existing fixture, dumping,
re-loading, comparing rule strings.

### Backwards compatibility (HARD)
- `parse_policy` signature unchanged.
- `Rule.label` widened from `LabelPredicate | None` to
  `LabelExpr | None`. Provide a back-compat `LabelPredicate` alias
  pointing at `AtomLabel` so external imports do not break.
- `Rule.condition` keeps existing `Condition` dataclass; `op`
  values extended.
- All existing tests in `tests/test_policy.py` and
  `tests/test_e2e_pii_email.py` continue to pass without edits.

## Test additions (lifted from all 3 proposers, deduplicated)

From P1:
- `label(pii) and label(tenant=acme)` AND/OR/NOT semantics.
- Operator precedence: `not a or b` parses as `(not a) or b`.

From P2:
- Caret-rendering syntax error (line and column carried).
- `redact` rule yields `Decision.REDACT`.

From P3:
- `propagate(label=pii) to_output` honoured iff marker preserved.
- `where coverage >= 0.75` numeric.
- `where tool.name in ["a","b"]` set.
- `Policy.to_dict()` ↔ `Policy.from_dict()` round-trip.

## Out-of-scope this round
- `derive` rules from P3 (need runtime wiring; document for next round).
- Datalog refinement (README milestone-4).
