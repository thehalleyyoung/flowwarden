# flowwarden TypeScript SDK

TypeScript SDK for [flowwarden](https://github.com/flowwarden/flowwarden) —
information-flow control for LLM agents.

## Included

| Module | Description |
|--------|-------------|
| `flowwarden/labels` | Label model: `Label`, `LabelSet`, `Lattice`, `LEVEL_ORDER` |
| `flowwarden/policy` | Policy DSL parser + evaluator: `parsePolicy`, `Policy`, `Decision` |
| `flowwarden/verify` | Attestation verifier: schema validation + Ed25519 chain verification |
| `flowwarden` | All of the above plus `getSchema`, `listSchemas` |

**Not included:** static analyser (Python-only via AST inspection).

## Requirements

- Node.js ≥ 22 (Ed25519 via `crypto.subtle`)
- No runtime dependencies

## Quick start

```typescript
import { Label, LabelSet } from "flowwarden/labels";
import { parsePolicy, Decision } from "flowwarden/policy";
import { AttestationVerifier, getSchema } from "flowwarden";

// Build a label set
const labels = new LabelSet([new Label("pii"), new Label("external", "public")]);

// Parse a policy
const policy = parsePolicy(`
  forbid label(pii) flow_to sink(send_email).
  allow  label(pii) flow_to sink(internal_log).
`);

// Evaluate a flow decision
const decisions = policy.evaluateFlow(labels, { kind: "sink", name: "send_email" });
// decisions[0][1] === Decision.FORBID

// Verify an attestation against the wire-format schema
const verifier = new AttestationVerifier(getSchema("attestation"));
const report = await verifier.verify(attestationJson);
// report.valid === true / false
```

## Label model

```
public < internal < confidential < restricted < secret
```

Labels carry a name, optional level, and arbitrary attributes (tenant,
role, …). `LabelSet` is an immutable set supporting lattice join/meet and
pattern matching against policy predicates.

## Policy DSL (subset of Python grammar)

```
forbid label(pii) flow_to sink(send_email).
allow  label(pii) flow_to sink(*) if propagate(label=pii).
forbid label(pii) or label(secret) flow_to tool(*) where role == "admin".
require provenance_coverage(0.9) at sink(*).
config embedding_theta = 0.78 for task("summarise").
```

Full grammar in `src/policy.ts` docblock. Matches `flowwarden/policy.py` v1.

## Attestation verification

The verifier validates:
1. Schema conformance against `flowwarden/spec/schemas/v1/attestation.schema.json`
2. Ed25519 signature chain integrity (tamper-evident chaining)

## JSON Schemas

The five wire-format schemas are bundled under `src/schemas/v1/` and are
byte-identical copies of `flowwarden/spec/schemas/v1/`. A schema-drift test
(`tests/schema_drift.test.ts`) enforces this on every commit.

```typescript
import { getSchema, listSchemas } from "flowwarden";

listSchemas();
// ["attestation", "provenance_graph", "static_report", "runlog", "replay_trace"]

getSchema("attestation");   // returns the JSON Schema object
```

## Development

```bash
# Type check
npm run typecheck

# Run tests (Node ≥ 22 required)
npm test
```

Tests use the Node.js built-in test runner (`node:test`) with
`--experimental-strip-types` — no additional test framework required.
