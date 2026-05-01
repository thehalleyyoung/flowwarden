# Proposer 2 — Real tokenizer + recursive-descent parser

## Target
`flowwarden/policy.py`

## Framing
Today `parse_policy` is six top-level regexes ORed in a chain. That's
the canonical GOFAI smell from runbook 9a193f: regex pyramid handling
text variants. It hard-codes the order of clauses (`where` *must*
come after `flow_to`), gives bad errors (only line number, no column,
no caret), and collapses on whitespace edge-cases (e.g. `label( pii
)` with stray newlines, multi-statement single line, statements
ending without a period).

## Proposal
Replace the regex pyramid with a real two-stage parser:

1. **Tokenizer** (`_tokenize`): yields `Token(kind, value, line, col)`
   for `IDENT`, `NUMBER`, `STRING`, `LPAREN`, `RPAREN`, `EQ`, `NEQ`,
   `LT`, `LE`, `GT`, `GE`, `ASTERISK`, `DOT`, `COMMA`, `EQUALS`,
   plus keyword tokens `FORBID`, `ALLOW`, `REQUIRE`, `CONFIG`,
   `LABEL`, `SINK`, `TOOL`, `LLM_CALL`, `FLOW_TO`, `WHERE`, `AT`,
   `FOR`, `TASK`, `AND`, `OR`, `NOT`, `IF`, `PROPAGATE`, `TO_OUTPUT`,
   `TRUE`, `FALSE`, `REDACT`.
2. **Parser** (`_Parser`): recursive-descent with explicit
   `parse_statement` / `parse_rule` / `parse_label_expr` /
   `parse_sink` / `parse_condition`. Each method consumes tokens
   from the stream; mismatches raise `PolicySyntaxError(line, col,
   expected, got, source_line)` whose `__str__` shows a caret:

   ```
   policy.fw:7:14: expected `flow_to`, got `flowto`
       allow label(pii) flowto tool(summariser).
                        ^
   ```

3. Statements terminated by `.` or end-of-line.
4. A single-pass parser also enables `redact` action on rules:
   `redact label(pii) flow_to tool(send_email).`

## Tests to add
- Multi-line malformed rule produces a caret at the wrong token.
- Whitespace + comments in unusual places.
- `redact` action returns `Decision.REDACT`.
- Round-trip pretty-print → re-parse → identical AST.

## Why this
The runbook explicitly lists "regex pyramids" with >6 entries as a
refactor candidate. We have exactly that. Replacing with a tokenizer
also lets every later proposal (compositional labels, propagate
clause, numeric conditions) plug in without further regex hacks.
