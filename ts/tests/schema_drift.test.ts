/**
 * Schema drift guard: verifies that the JSON schemas in ts/src/schemas/v1/
 * are byte-identical to their source in flowwarden/spec/schemas/v1/.
 *
 * Run with: node --experimental-strip-types --test tests/schema_drift.test.ts
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, dirname } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));

const TS_SCHEMAS = join(__dirname, "../src/schemas/v1");
const PY_SCHEMAS = join(__dirname, "../../flowwarden/spec/schemas/v1");

const SCHEMA_FILES = [
  "attestation.schema.json",
  "provenance_graph.schema.json",
  "static_report.schema.json",
  "runlog.schema.json",
  "replay_trace.schema.json",
];

describe("Schema drift guard", () => {
  for (const filename of SCHEMA_FILES) {
    test(`${filename} matches Python source`, () => {
      const tsContent = readFileSync(join(TS_SCHEMAS, filename), "utf8");
      const pyContent = readFileSync(join(PY_SCHEMAS, filename), "utf8");
      assert.equal(tsContent, pyContent, `${filename} has drifted from the Python source`);
    });
  }
});
