---
number: 0003
title: Policy DSL and Canonical IR v1
status: Accepted
spec_version: fw-ifc-v0.1-draft
breaking_change: false
---

# RFC 0003 — Policy DSL and Canonical IR v1

## Summary

Specifies the flowwarden policy DSL (`.fw` files), its Lark grammar
(`grammar/policy.lark`), the canonical JSON IR emitted by the Python parser,
and the content-addressing scheme for attestations.

## Motivation

A declarative policy language lets operators express cross-tool flow rules
without writing Python.  A canonical JSON IR enables portable evaluation
(Python, Rust, and future evaluators) and stable content addressing for
attestations.

## Detailed design

### Grammar surface

The DSL is defined by `grammar/policy.lark`.  Key constructs:

```
forbid label(<LABEL_SPEC>) flow_to sink(<SINK_SPEC>) [where <CONDITION>]
allow  label(<LABEL_SPEC>) flow_to sink(<SINK_SPEC>) [if propagate(<COND>)]
config embedding_theta = <FLOAT> for task(<TASK_ID>)
```

`<LABEL_SPEC>` is a label name with optional attribute predicates.
`<CONDITION>` supports `and`, `or`, `not`, and comparison operators.

### Canonical JSON IR

The parser emits a JSON object conforming to the `PolicyIRSpec` dataclass in
`flowwarden.spec`.  The top-level shape:

```json
{
  "fw_ifc_spec_version": "fw-ifc-v0.1-draft",
  "kind": "policy_ir",
  "rules": [ ... ],
  "config": { ... }
}
```

Each rule carries a `src_pos` object (`{"file": "…", "line": N, "col": N}`)
for `--explain` output.

### Content addressing

A policy file is content-addressed as `policy.fw@sha256:<hex>` where `<hex>` is
the SHA-256 of the canonical JSON IR (UTF-8, sorted keys, no trailing newline).
The canonicalisation rule is documented in `docs/policy-content-addressing.md`.

### Precedence table

`not` > `and` > `or` (matching Python operator precedence).

## Drawbacks

A custom DSL requires parser maintenance.  A Python-embedded DSL (e.g. a
function-call API) would have no parser.  The declarative text form was chosen
because it is auditable by non-engineers (compliance teams, regulators).

## Alternatives

- YAML-based rules (rejected: no source-position tracking).
- Rego / Open Policy Agent (rejected: external runtime dependency).
- Soufflé Datalog directly (still used as a CI cross-check, not the primary
  authoring surface).

## Prior art

- Open Policy Agent Rego.
- Soufflé Datalog.
- Cedar (Amazon policy language).

## Unresolved questions

- Should `.fw` files support `import` directives for shared rule libraries?
