/**
 * Tests for the policy DSL parser and evaluator (policy.ts).
 *
 * Run with: node --experimental-strip-types --test tests/policy.test.ts
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { Label, LabelSet } from "../src/labels.ts";
import {
  parsePolicy,
  Policy,
  Decision,
  combineDecisions,
  AtomLabel,
  NotExpr,
  AndExpr,
  OrExpr,
  SinkPredicate,
  Condition,
  PropagateExpr,
  PolicySyntaxError,
} from "../src/policy.ts";

// ---------------------------------------------------------------------------
// parsePolicy — basic smoke tests
// ---------------------------------------------------------------------------

describe("parsePolicy — forbid rule", () => {
  test("parses a simple forbid rule", () => {
    const pol = parsePolicy("forbid label(pii) flow_to sink(send_email).");
    assert.equal(pol.rules.length, 1);
    const r = pol.rules[0];
    assert.equal(r.kind, "forbid");
    assert.ok(r.label instanceof AtomLabel);
    assert.equal((r.label as AtomLabel).name, "pii");
    assert.equal(r.sink.kind, "sink");
    assert.equal(r.sink.pattern, "send_email");
  });

  test("parses a forbid rule with tool()", () => {
    const pol = parsePolicy("forbid label(secret) flow_to tool(*).");
    assert.equal(pol.rules[0].sink.kind, "tool");
    assert.equal(pol.rules[0].sink.pattern, "*");
  });

  test("parses a forbid rule with llm_call()", () => {
    const pol = parsePolicy("forbid label(pii) flow_to llm_call(*) where tenant.id == \"acme\".");
    const r = pol.rules[0];
    assert.equal(r.sink.kind, "llm_call");
    assert.ok(r.condition);
    assert.equal(r.condition!.field, "tenant.id");
    assert.equal(r.condition!.op, "==");
    assert.equal(r.condition!.value, "acme");
  });
});

describe("parsePolicy — allow rule", () => {
  test("allow rule is parsed", () => {
    const pol = parsePolicy("allow label(public) flow_to sink(*).");
    assert.equal(pol.rules[0].kind, "allow");
  });
});

describe("parsePolicy — redact rule", () => {
  test("redact rule is parsed", () => {
    const pol = parsePolicy("redact label(pii) flow_to sink(log).");
    assert.equal(pol.rules[0].kind, "redact");
  });
});

describe("parsePolicy — boolean label expressions", () => {
  test("AND expression", () => {
    const pol = parsePolicy("forbid label(pii) and label(secret) flow_to sink(*).");
    const label = pol.rules[0].label!;
    assert.ok(label instanceof AndExpr);
  });

  test("OR expression", () => {
    const pol = parsePolicy("forbid label(pii) or label(secret) flow_to sink(*).");
    const label = pol.rules[0].label!;
    assert.ok(label instanceof OrExpr);
  });

  test("NOT expression", () => {
    const pol = parsePolicy("forbid not label(public) flow_to sink(*).");
    const label = pol.rules[0].label!;
    assert.ok(label instanceof NotExpr);
  });

  test("wildcard atom", () => {
    const pol = parsePolicy("forbid label(*) flow_to sink(*).");
    assert.equal((pol.rules[0].label as AtomLabel).name, "*");
  });

  test("attr in atom", () => {
    const pol = parsePolicy("forbid label(tenant=acme) flow_to sink(*).");
    const atom = pol.rules[0].label as AtomLabel;
    assert.equal(atom.attrs.tenant, "acme");
  });
});

describe("parsePolicy — conditions", () => {
  test("== condition", () => {
    const pol = parsePolicy("forbid label(pii) flow_to sink(*) where role == \"admin\".");
    assert.equal(pol.rules[0].condition!.op, "==");
    assert.equal(pol.rules[0].condition!.value, "admin");
  });

  test("!= condition", () => {
    const pol = parsePolicy("forbid label(pii) flow_to sink(*) where role != \"admin\".");
    assert.equal(pol.rules[0].condition!.op, "!=");
  });

  test("< and > numeric comparisons", () => {
    const pol = parsePolicy("forbid label(pii) flow_to sink(*) where score < 0.5.");
    assert.equal(pol.rules[0].condition!.op, "<");
    assert.equal(pol.rules[0].condition!.value, 0.5);
  });

  test("in list condition", () => {
    const pol = parsePolicy(`forbid label(pii) flow_to sink(*) where role in ["admin", "root"].`);
    assert.equal(pol.rules[0].condition!.op, "in");
    assert.deepEqual(pol.rules[0].condition!.value, ["admin", "root"]);
  });

  test("not in list condition", () => {
    const pol = parsePolicy(`forbid label(pii) flow_to sink(*) where role not in ["guest"].`);
    assert.equal(pol.rules[0].condition!.op, "not in");
  });
});

describe("parsePolicy — propagate clause", () => {
  test("allow with propagate", () => {
    const pol = parsePolicy("allow label(pii) flow_to sink(*) if propagate(label=pii).");
    const r = pol.rules[0];
    assert.equal(r.kind, "allow");
    assert.ok(r.propagate instanceof PropagateExpr);
    assert.equal((r.propagate as PropagateExpr).labelName, "pii");
  });

  test("propagate with to_output", () => {
    const pol = parsePolicy("allow label(pii) flow_to sink(*) if propagate(label=pii) to_output.");
    assert.equal((pol.rules[0].propagate as PropagateExpr).toOutput, true);
  });
});

describe("parsePolicy — require rule", () => {
  test("require provenance_coverage", () => {
    const pol = parsePolicy("require provenance_coverage(0.9) at sink(*).");
    const r = pol.rules[0];
    assert.equal(r.kind, "require");
    assert.equal(r.requirement, "provenance_coverage");
    assert.equal(r.requirementArg, 0.9);
  });

  test("require attestation signed=true", () => {
    const pol = parsePolicy("require attestation(signed=true) at sink(*).");
    const r = pol.rules[0];
    assert.equal(r.requirement, "attestation_signed");
    assert.equal(r.requirementArg, true);
  });
});

describe("parsePolicy — config rule", () => {
  test("simple config", () => {
    const pol = parsePolicy(`config embedding_theta = 0.78.`);
    assert.equal(pol.config.length, 1);
    assert.equal(pol.config[0].key, "embedding_theta");
    assert.equal(pol.config[0].value, 0.78);
  });

  test("config for task", () => {
    const pol = parsePolicy(`config embedding_theta = 0.9 for task("summarise").`);
    assert.equal(pol.config[0].task, "summarise");
  });
});

describe("parsePolicy — temporal rule", () => {
  test("require event before sink", () => {
    const pol = parsePolicy("require authority_check before tool(send_email).");
    assert.equal(pol.temporalRules.length, 1);
    const t = pol.temporalRules[0];
    assert.equal(t.requiredEvent.kind, "event");
    assert.equal(t.requiredEvent.pattern, "authority_check");
    assert.equal(t.sink.kind, "tool");
  });

  test("require event before sink when event preceded", () => {
    const pol = parsePolicy("require authority_check before tool(*) when pii_detected preceded.");
    const t = pol.temporalRules[0];
    assert.ok(t.whenPreceded);
    assert.equal(t.whenPreceded!.pattern, "pii_detected");
  });
});

describe("parsePolicy — sink prefix wildcard", () => {
  test("tool(send_*) prefix pattern", () => {
    const pol = parsePolicy("forbid label(pii) flow_to tool(send_*).");
    assert.equal(pol.rules[0].sink.pattern, "send_*");
  });
});

describe("parsePolicy — multiple rules", () => {
  test("two forbid rules", () => {
    const src = [
      "forbid label(pii) flow_to sink(send_email).",
      "forbid label(secret) flow_to tool(*).",
    ].join("\n");
    const pol = parsePolicy(src);
    assert.equal(pol.rules.length, 2);
  });

  test("comments are ignored", () => {
    const pol = parsePolicy("# a comment\nforbid label(pii) flow_to sink(*).");
    assert.equal(pol.rules.length, 1);
  });
});

// ---------------------------------------------------------------------------
// PolicySyntaxError
// ---------------------------------------------------------------------------

describe("PolicySyntaxError", () => {
  test("thrown on invalid syntax", () => {
    assert.throws(() => parsePolicy("forbid BADKEYWORD"), PolicySyntaxError);
  });

  test("has line and col", () => {
    try {
      parsePolicy("forbid label(pii) flow_to WRONGKW(*).");
      assert.fail("expected error");
    } catch (e) {
      assert.ok(e instanceof PolicySyntaxError);
      assert.ok(e.line > 0);
      assert.ok(e.col > 0);
    }
  });
});

// ---------------------------------------------------------------------------
// SinkPredicate.matches
// ---------------------------------------------------------------------------

describe("SinkPredicate.matches", () => {
  test("exact match", () => {
    const sp = new SinkPredicate("sink", "send_email");
    assert.equal(sp.matches({ kind: "sink", name: "send_email" }), true);
    assert.equal(sp.matches({ kind: "sink", name: "other" }), false);
    assert.equal(sp.matches({ kind: "tool", name: "send_email" }), false);
  });

  test("wildcard *", () => {
    const sp = new SinkPredicate("tool", "*");
    assert.equal(sp.matches({ kind: "tool", name: "anything" }), true);
  });

  test("prefix pattern send_*", () => {
    const sp = new SinkPredicate("tool", "send_*");
    assert.equal(sp.matches({ kind: "tool", name: "send_email" }), true);
    assert.equal(sp.matches({ kind: "tool", name: "send_sms" }), true);
    assert.equal(sp.matches({ kind: "tool", name: "read_file" }), false);
  });
});

// ---------------------------------------------------------------------------
// Policy.evaluateFlow
// ---------------------------------------------------------------------------

describe("Policy.evaluateFlow", () => {
  test("forbid fires on matching labels and sink", () => {
    const pol = parsePolicy("forbid label(pii) flow_to sink(send_email).");
    const labels = new LabelSet([new Label("pii")]);
    const decisions = pol.evaluateFlow(labels, { kind: "sink", name: "send_email" });
    assert.equal(decisions.length, 1);
    assert.equal(decisions[0][1], Decision.FORBID);
  });

  test("no match on wrong label", () => {
    const pol = parsePolicy("forbid label(pii) flow_to sink(send_email).");
    const labels = new LabelSet([new Label("secret", "secret")]);
    const decisions = pol.evaluateFlow(labels, { kind: "sink", name: "send_email" });
    assert.equal(decisions.length, 0);
  });

  test("no match on wrong sink", () => {
    const pol = parsePolicy("forbid label(pii) flow_to sink(send_email).");
    const labels = new LabelSet([new Label("pii")]);
    const decisions = pol.evaluateFlow(labels, { kind: "sink", name: "other_sink" });
    assert.equal(decisions.length, 0);
  });

  test("condition filters out non-matching context", () => {
    const pol = parsePolicy(`forbid label(pii) flow_to sink(*) where role == "admin".`);
    const labels = new LabelSet([new Label("pii")]);
    const noCtx = pol.evaluateFlow(labels, { kind: "sink", name: "x" });
    assert.equal(noCtx.length, 0);
    const withCtx = pol.evaluateFlow(labels, { kind: "sink", name: "x", ctx: { role: "admin" } });
    assert.equal(withCtx.length, 1);
  });

  test("propagate clause: rule only fires when marker preserved", () => {
    const pol = parsePolicy("allow label(pii) flow_to sink(*) if propagate(label=pii).");
    const labels = new LabelSet([new Label("pii")]);
    const noMarker = pol.evaluateFlow(labels, { kind: "sink", name: "x" });
    assert.equal(noMarker.length, 0);
    const withMarker = pol.evaluateFlow(labels, {
      kind: "sink", name: "x", markersPreserved: ["pii"],
    });
    assert.equal(withMarker.length, 1);
  });
});

// ---------------------------------------------------------------------------
// combineDecisions
// ---------------------------------------------------------------------------

describe("combineDecisions", () => {
  test("empty → ALLOW", () => {
    assert.equal(combineDecisions([]), Decision.ALLOW);
  });

  test("FORBID wins over ALLOW", () => {
    const pol = new Policy();
    const sink = new SinkPredicate("sink", "*");
    const rAllow = { kind: "allow" as const, label: new AtomLabel("pii"), sink, condition: null, propagate: null, requirement: null, requirementArg: null, raw: "", line: 0 };
    const rForbid = { kind: "forbid" as const, label: new AtomLabel("pii"), sink, condition: null, propagate: null, requirement: null, requirementArg: null, raw: "", line: 0 };
    assert.equal(
      combineDecisions([[rAllow, Decision.ALLOW], [rForbid, Decision.FORBID]]),
      Decision.FORBID,
    );
  });

  test("REDACT wins over ALLOW but loses to FORBID", () => {
    const sink = new SinkPredicate("sink", "*");
    const r = { kind: "redact" as const, label: new AtomLabel("pii"), sink, condition: null, propagate: null, requirement: null, requirementArg: null, raw: "", line: 0 };
    assert.equal(
      combineDecisions([[r, Decision.REDACT], [r, Decision.ALLOW]]),
      Decision.REDACT,
    );
    assert.equal(
      combineDecisions([[r, Decision.REDACT], [r, Decision.FORBID]]),
      Decision.FORBID,
    );
  });
});

// ---------------------------------------------------------------------------
// Policy.toDict / fromDict round-trip
// ---------------------------------------------------------------------------

describe("Policy round-trip toDict/fromDict", () => {
  test("round-trip preserves rules", () => {
    const src = "forbid label(pii) or label(secret) flow_to tool(*) where role == \"admin\".";
    const pol = parsePolicy(src);
    const restored = Policy.fromDict(pol.toDict() as Record<string, unknown>);
    assert.equal(restored.rules.length, 1);
    const labels = new LabelSet([new Label("pii")]);
    const d1 = pol.evaluateFlow(labels, { kind: "tool", name: "any", ctx: { role: "admin" } });
    const d2 = restored.evaluateFlow(labels, { kind: "tool", name: "any", ctx: { role: "admin" } });
    assert.equal(d1.length, d2.length);
    assert.equal(d1[0][1], d2[0][1]);
  });
});

// ---------------------------------------------------------------------------
// Policy.getConfig
// ---------------------------------------------------------------------------

describe("Policy.getConfig", () => {
  test("returns configured value", () => {
    const pol = parsePolicy("config theta = 0.78.");
    assert.equal(pol.getConfig("theta"), 0.78);
  });

  test("returns default when key absent", () => {
    const pol = new Policy();
    assert.equal(pol.getConfig("missing", null, "fallback"), "fallback");
  });

  test("task-specific config overrides default", () => {
    const pol = parsePolicy(`
      config theta = 0.78.
      config theta = 0.9 for task("summarise").
    `);
    // getConfig("theta") with no task matches only entries where task is null
    assert.equal(pol.getConfig("theta"), 0.78);
    // getConfig("theta", "summarise") matches both; last-match wins → 0.9
    assert.equal(pol.getConfig("theta", "summarise"), 0.9);
  });
});
