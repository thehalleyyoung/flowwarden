/**
 * flowwarden TypeScript SDK — public re-exports.
 *
 * Label model:
 *   import { Label, LabelSet, Lattice, LEVEL_ORDER } from 'flowwarden';
 *
 * Policy parser / evaluator:
 *   import { parsePolicy, Policy, Decision, combineDecisions } from 'flowwarden';
 *
 * Attestation verifier:
 *   import { AttestationVerifier, verifyChain, canonicalJson } from 'flowwarden';
 *
 * Schemas (JSON Schema objects):
 *   import { getSchema } from 'flowwarden';
 */

export {
  LEVEL_ORDER,
  Label,
  LabelSet,
  Lattice,
} from "./labels.ts";
export type { Level } from "./labels.ts";

export {
  PolicySyntaxError,
  AtomLabel,
  NotExpr,
  AndExpr,
  OrExpr,
  SinkPredicate,
  Condition,
  PropagateExpr,
  EventPredicate,
  Policy,
  ConfigEntry,
  Decision,
  combineDecisions,
  parsePolicy,
} from "./policy.ts";
export type { LabelExprBase, LabelExpr, Rule, TemporalRule } from "./policy.ts";

export {
  AttestationVerifier,
  verifyChain,
  extractBody,
  canonicalJson,
  pubkeyFromDidKey,
} from "./verify.ts";
export type { AttestationReport, ChainVerificationResult } from "./verify.ts";

export { validateSchema } from "./schema_validator.ts";
export type { ValidationResult, SchemaError } from "./schema_validator.ts";

// ---------------------------------------------------------------------------
// Schema accessor
// ---------------------------------------------------------------------------

import attestationSchema from "./schemas/v1/attestation.schema.json" with { type: "json" };
import provenanceGraphSchema from "./schemas/v1/provenance_graph.schema.json" with { type: "json" };
import staticReportSchema from "./schemas/v1/static_report.schema.json" with { type: "json" };
import runlogSchema from "./schemas/v1/runlog.schema.json" with { type: "json" };
import replayTraceSchema from "./schemas/v1/replay_trace.schema.json" with { type: "json" };

export type BundleKind =
  | "attestation"
  | "provenance_graph"
  | "static_report"
  | "runlog"
  | "replay_trace";

const _SCHEMAS: Record<BundleKind, Record<string, unknown>> = {
  attestation: attestationSchema as unknown as Record<string, unknown>,
  provenance_graph: provenanceGraphSchema as unknown as Record<string, unknown>,
  static_report: staticReportSchema as unknown as Record<string, unknown>,
  runlog: runlogSchema as unknown as Record<string, unknown>,
  replay_trace: replayTraceSchema as unknown as Record<string, unknown>,
};

/** Return the JSON Schema object for the given bundle kind. */
export function getSchema(kind: BundleKind): Record<string, unknown> {
  const s = _SCHEMAS[kind];
  if (!s) throw new Error(`Unknown bundle kind: ${JSON.stringify(kind)}`);
  return s;
}

/** List all available schema kinds. */
export function listSchemas(): BundleKind[] {
  return Object.keys(_SCHEMAS) as BundleKind[];
}
