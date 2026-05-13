# `policy-ir` wire-format changelog

This file records every wire-observable change to the
`fw-ifc/policy-ir` spec descriptor (see
`flowwarden.spec.PolicyIRSpec`). It pins the canonical JSON IR returned
by `flowwarden.Policy.to_dict()` — the format every alternative
evaluator (Rust, Rego lowering, Cedar lowering, WASM) must agree on.
See `../CHANGELOG.md` for the entry skeleton and versioning rules.

## fw-ifc-v0.1-draft — 2025-01-15

Status: draft

### Added
- Initial publication of the descriptor.
- `policy_dsl_version`: `"v1"` — the `.fw` source-language version
  that lowers to this IR.
- `rule_kinds`: `["forbid", "allow", "redact", "audit", "require"]` —
  the closed set of rule discriminators emitted in the IR.
- `decision_tokens`:
  `["ALLOW", "FORBID", "REDACT", "REQUIRE_OK", "REQUIRE_FAIL"]` — the
  full decision alphabet a binding may produce.
- `decision_precedence` (highest first):
  `["FORBID", "REQUIRE_FAIL", "REDACT", "REQUIRE_OK", "ALLOW"]`.
  When two rules apply to the same flow, the one earlier in this list
  wins. Reordering this list is a **breaking** change because it
  changes the observed decision for ambiguous flows.
- `label_expr_ops`: `["literal", "and", "or", "not"]` — Boolean
  operators allowed in a rule's label expression.
- `sink_predicate_keys`: `["kind", "name"]` — the JSON keys a sink
  predicate may carry.
- `condition_ops`: `["==", "!=", "in", "not_in", "matches"]` —
  comparison operators in `when` clauses.
- `propagate_keys`: `["label_name", "to_output"]` — the `propagate`
  rule body keys.
- `temporal_rule_keys`:
  `["required_event", "sink", "when_preceded"]` — the temporal-rule
  body keys.
- `config_keys`: `["key", "value"]` — `config` block keys.
- `top_level_keys`:
  `["version", "rules", "config", "temporal_rules"]` — the closed set
  of top-level IR keys.

### Conformance
- digest_sha256: `619b14466d9165d6358c21cb856ad6d14f7dabc9badb27fc06808eb54995dfcc`
- vectors: `specs/fw-ifc/v0.1/vectors/policy-ir/`
- descriptor vector: `specs/fw-ifc/v0.1/vectors/spec-descriptors/policy-ir.json`

### Notes for future versions
- A Rego / Cedar lowering is on the `100_STEPS.md` roadmap; when it
  lands, the IR may grow `lowerings` metadata. That is an additive
  change and would be `v0.2`, not a breaking bump.
- `decision_precedence` validation requires it to permute
  `decision_tokens` (see `PolicyIRSpec.__post_init__`); future
  versions adding a new decision token MUST extend both lists in the
  same release.

<!-- Future entries go ABOVE this comment, newest first. -->
