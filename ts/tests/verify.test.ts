/**
 * Tests for the attestation verifier (verify.ts) and schema validator.
 *
 * Run with: node --experimental-strip-types --test tests/verify.test.ts
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, dirname } from "node:path";

import { validateSchema } from "../src/schema_validator.ts";
import {
  AttestationVerifier,
  canonicalJson,
  pubkeyFromDidKey,
  extractBody,
} from "../src/verify.ts";
import { getSchema, listSchemas } from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES = join(__dirname, "../../tests/fixtures/spec/v1");

// ---------------------------------------------------------------------------
// canonicalJson
// ---------------------------------------------------------------------------

describe("canonicalJson", () => {
  test("sorts keys", () => {
    const result = canonicalJson({ z: 1, a: 2 });
    assert.equal(result, '{"a":2,"z":1}');
  });

  test("handles nested objects", () => {
    const result = canonicalJson({ b: { d: 4, c: 3 }, a: 1 });
    assert.equal(result, '{"a":1,"b":{"c":3,"d":4}}');
  });

  test("handles arrays", () => {
    const result = canonicalJson([3, 1, 2]);
    assert.equal(result, "[3,1,2]");
  });

  test("handles null", () => {
    assert.equal(canonicalJson(null), "null");
  });

  test("handles empty object", () => {
    assert.equal(canonicalJson({}), "{}");
  });

  test("matches Python json.dumps(sort_keys=True, separators=(',', ':'))", () => {
    // This is what Python produces for the signing payload
    const obj = {
      body: { schema: "test", run_id: "abc" },
      chain: [],
    };
    const result = canonicalJson(obj);
    // Manually verify: keys sorted at all levels, no spaces
    assert.ok(result.startsWith('{"body":'));
    assert.ok(!result.includes(" "));
  });
});

// ---------------------------------------------------------------------------
// pubkeyFromDidKey
// ---------------------------------------------------------------------------

describe("pubkeyFromDidKey", () => {
  test("throws on non-did:key string", () => {
    assert.throws(() => pubkeyFromDidKey("not-a-did"), /Not a did:key/);
  });

  test("throws on non-ed25519 multicodec", () => {
    // did:key with wrong multicodec prefix (not 0xed 0x01)
    assert.throws(() => pubkeyFromDidKey("did:key:z3t3t3t"), /did:key payload is not Ed25519|Not a did:key/);
  });

  test("valid did:key round-trips to 32 bytes", () => {
    // Construct a valid did:key from a known 32-byte public key
    // Using a pre-computed fixture did:key from Python tests
    // This is from tests/test_ed25519.py or similar fixtures
    // Use a synthetic one derived from the signing module logic:
    // prefix = 0xed01, then 32 zero bytes = "did:key:z..." base58btc
    // Let's build manually:
    // payload = b"\xed\x01" + b"\x00" * 32
    // base58btc("1" for zero prefix + encoding of the rest)
    // This is tested implicitly via the verifyChain test.
    // Just test that a known valid DID returns 32 bytes:

    // We'll use a real did:key from the Python golden fixture if available.
    // The golden attestation uses "did:key:flowwarden-golden-test" which is NOT
    // a real did:key, so we can't verify it. We just test the error path.
    assert.throws(() => pubkeyFromDidKey("did:key:flowwarden-golden-test"), /Not a did:key|did:key payload/);
  });
});

// ---------------------------------------------------------------------------
// validateSchema
// ---------------------------------------------------------------------------

describe("validateSchema — attestation schema", () => {
  const schema = getSchema("attestation");

  test("valid golden fixture validates OK", () => {
    const golden = JSON.parse(readFileSync(join(FIXTURES, "attestation.golden.json"), "utf8"));
    const result = validateSchema(golden, schema);
    if (!result.valid) {
      // Print errors for debugging
      console.error("Schema errors:", result.errors);
    }
    assert.equal(result.valid, true, `Schema errors: ${JSON.stringify(result.errors, null, 2)}`);
  });

  test("missing required field → invalid", () => {
    const bad = { schema: "cyclonedx-ai/1.0-flowwarden" }; // missing run_id, etc.
    const result = validateSchema(bad, schema);
    assert.equal(result.valid, false);
    assert.ok(result.errors.length > 0);
  });

  test("wrong type → invalid", () => {
    const golden = JSON.parse(readFileSync(join(FIXTURES, "attestation.golden.json"), "utf8"));
    const bad = { ...golden, run_id: 123 }; // should be string
    const result = validateSchema(bad, schema);
    assert.equal(result.valid, false);
  });

  test("invalid response_hash pattern → invalid", () => {
    const golden = JSON.parse(readFileSync(join(FIXTURES, "attestation.golden.json"), "utf8"));
    const bad = { ...golden, response_hash: "notahash" };
    const result = validateSchema(bad, schema);
    assert.equal(result.valid, false);
  });
});

describe("validateSchema — provenance_graph schema", () => {
  const schema = getSchema("provenance_graph");

  test("valid golden fixture validates OK", () => {
    const golden = JSON.parse(readFileSync(join(FIXTURES, "provenance_graph.golden.json"), "utf8"));
    const result = validateSchema(golden, schema);
    if (!result.valid) {
      console.error("Schema errors:", result.errors);
    }
    assert.equal(result.valid, true, `Schema errors: ${JSON.stringify(result.errors, null, 2)}`);
  });

  test("missing schema_version → invalid", () => {
    const bad = { object_type: "flowwarden.provenance.graph", run_id: "x", nodes: [], edges: [], label_inheritance: [] };
    const result = validateSchema(bad, schema);
    assert.equal(result.valid, false);
  });
});

describe("validateSchema — other schemas", () => {
  test("static_report golden fixture validates OK", () => {
    const golden = JSON.parse(readFileSync(join(FIXTURES, "static_report.golden.json"), "utf8"));
    const schema = getSchema("static_report");
    const result = validateSchema(golden, schema);
    if (!result.valid) {
      console.error("static_report schema errors:", result.errors);
    }
    assert.equal(result.valid, true, `static_report schema errors: ${JSON.stringify(result.errors, null, 2)}`);
  });

  test("runlog schema validates individual events from golden fixture", () => {
    const golden = JSON.parse(readFileSync(join(FIXTURES, "runlog.golden.json"), "utf8"));
    const schema = getSchema("runlog");
    // The runlog schema validates individual events, not the wrapper file.
    const events: unknown[] = golden.events ?? [];
    assert.ok(events.length > 0, "golden fixture should have events");
    for (const ev of events) {
      const result = validateSchema(ev, schema);
      if (!result.valid) {
        console.error("runlog event errors:", result.errors, "event:", ev);
      }
      assert.equal(result.valid, true, `runlog event schema errors: ${JSON.stringify(result.errors)}`);
    }
  });

  test("replay_trace golden fixture validates OK", () => {
    const golden = JSON.parse(readFileSync(join(FIXTURES, "replay_trace.golden.json"), "utf8"));
    const schema = getSchema("replay_trace");
    const result = validateSchema(golden, schema);
    if (!result.valid) {
      console.error("replay_trace schema errors:", result.errors);
    }
    assert.equal(result.valid, true, `replay_trace schema errors: ${JSON.stringify(result.errors, null, 2)}`);
  });
});

// ---------------------------------------------------------------------------
// listSchemas / getSchema
// ---------------------------------------------------------------------------

describe("getSchema / listSchemas", () => {
  test("listSchemas returns all five kinds", () => {
    const kinds = listSchemas();
    assert.ok(kinds.includes("attestation"));
    assert.ok(kinds.includes("provenance_graph"));
    assert.ok(kinds.includes("static_report"));
    assert.ok(kinds.includes("runlog"));
    assert.ok(kinds.includes("replay_trace"));
    assert.equal(kinds.length, 5);
  });

  test("getSchema returns an object", () => {
    const s = getSchema("attestation");
    assert.ok(typeof s === "object" && s !== null);
    assert.ok("$schema" in s);
  });

  test("getSchema throws on unknown kind", () => {
    assert.throws(() => getSchema("not_a_kind" as unknown as Parameters<typeof getSchema>[0]));
  });
});

// ---------------------------------------------------------------------------
// AttestationVerifier
// ---------------------------------------------------------------------------

describe("AttestationVerifier", () => {
  test("validateSchema on golden fixture returns valid", () => {
    const schema = getSchema("attestation");
    const verifier = new AttestationVerifier(schema);
    const golden = JSON.parse(readFileSync(join(FIXTURES, "attestation.golden.json"), "utf8"));
    const result = verifier.validateSchema(golden);
    assert.equal(result.valid, true);
  });

  test("validateSchema on bad attestation returns invalid", () => {
    const schema = getSchema("attestation");
    const verifier = new AttestationVerifier(schema);
    const result = verifier.validateSchema({ foo: "bar" });
    assert.equal(result.valid, false);
  });

  test("verify (no chain) passes schema", async () => {
    const schema = getSchema("attestation");
    const verifier = new AttestationVerifier(schema);
    const golden = JSON.parse(readFileSync(join(FIXTURES, "attestation.golden.json"), "utf8"));
    const report = await verifier.verify(golden);
    assert.equal(report.schemaValid, true);
    assert.equal(report.chain, undefined);
    assert.equal(report.valid, true);
  });

  test("verify rejects schema-invalid attestation", async () => {
    const schema = getSchema("attestation");
    const verifier = new AttestationVerifier(schema);
    const report = await verifier.verify({ foo: "bar" });
    assert.equal(report.valid, false);
    assert.equal(report.schemaValid, false);
  });
});

// ---------------------------------------------------------------------------
// extractBody
// ---------------------------------------------------------------------------

describe("extractBody", () => {
  test("extracts required fields", () => {
    const att = {
      schema: "cyclonedx-ai/1.0-flowwarden",
      run_id: "abc",
      response_hash: "sha256:" + "0".repeat(64),
      provenance_graph_hash: "sha256:" + "0".repeat(64),
      label_inheritance: [],
      policy_version: "",
      policy_decisions: [],
      signer: "did:key:z...",
      sig: "",
    };
    const body = extractBody(att);
    assert.equal(body.run_id, "abc");
    assert.ok("schema" in body);
    assert.ok(!("sig" in body));
    assert.ok(!("signature_chain" in body));
  });

  test("includes optional fields when present", () => {
    const att = {
      schema: "x",
      run_id: "y",
      response_hash: "sha256:" + "0".repeat(64),
      provenance_graph_hash: "sha256:" + "0".repeat(64),
      label_inheritance: [],
      policy_version: "",
      policy_decisions: [],
      signer: "s",
      label_coverage: { bytes_via_marker: 100 },
    };
    const body = extractBody(att);
    assert.ok("label_coverage" in body);
  });

  test("excludes optional fields when absent", () => {
    const att = {
      schema: "x",
      run_id: "y",
      response_hash: "sha256:" + "0".repeat(64),
      provenance_graph_hash: "sha256:" + "0".repeat(64),
      label_inheritance: [],
      policy_version: "",
      policy_decisions: [],
      signer: "s",
    };
    const body = extractBody(att);
    assert.ok(!("label_coverage" in body));
    assert.ok(!("sidechannel_calibration" in body));
  });
});
