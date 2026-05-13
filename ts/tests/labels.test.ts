/**
 * Tests for the Label model (labels.ts).
 *
 * Run with: node --experimental-strip-types --test tests/labels.test.ts
 */
import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { Label, LabelSet, Lattice, LEVEL_ORDER } from "../src/labels.ts";

describe("LEVEL_ORDER", () => {
  test("correct values", () => {
    assert.equal(LEVEL_ORDER.public, 0);
    assert.equal(LEVEL_ORDER.internal, 1);
    assert.equal(LEVEL_ORDER.confidential, 2);
    assert.equal(LEVEL_ORDER.restricted, 3);
    assert.equal(LEVEL_ORDER.secret, 4);
  });
});

describe("Label construction", () => {
  test("default level is internal", () => {
    const l = new Label("pii");
    assert.equal(l.level, "internal");
    assert.equal(l.name, "pii");
    assert.equal(l.role, null);
    assert.deepEqual([...l.attrs], []);
  });

  test("rejects unknown levels", () => {
    assert.throws(() => new Label("x", "ultra"), /level must be one of/);
  });

  test("attrs are sorted on construction", () => {
    const l = new Label("pii", "internal", null, [["z", "1"], ["a", "2"]]);
    assert.deepEqual([...l.attrs], [["a", "2"], ["z", "1"]]);
  });

  test("equal labels have the same key", () => {
    const a = new Label("pii", "internal", null, [["z", "1"], ["a", "2"]]);
    const b = new Label("pii", "internal", null, [["a", "2"], ["z", "1"]]);
    assert.equal(a.key, b.key);
  });

  test("different levels produce different keys", () => {
    const a = new Label("pii", "internal");
    const b = new Label("pii", "secret");
    assert.notEqual(a.key, b.key);
  });

  test("toString with attrs", () => {
    const l = new Label("pii", "internal", null, [["tenant", "acme"]]);
    assert.equal(l.toString(), "pii[tenant=acme]");
  });

  test("toString without attrs", () => {
    assert.equal(new Label("pii").toString(), "pii");
  });
});

describe("Label.fromStr", () => {
  test("plain name", () => {
    const l = Label.fromStr("pii");
    assert.equal(l.name, "pii");
    assert.deepEqual([...l.attrs], []);
  });

  test("key=value form", () => {
    const l = Label.fromStr("tenant=acme");
    assert.equal(l.name, "tenant");
    assert.deepEqual([...l.attrs], [["tenant", "acme"]]);
  });

  test("strips whitespace", () => {
    const l = Label.fromStr("  pii  ");
    assert.equal(l.name, "pii");
  });
});

describe("Label.matches", () => {
  test("exact name match", () => {
    const l = new Label("pii");
    assert.equal(l.matches("pii"), true);
    assert.equal(l.matches("secret"), false);
  });

  test("wildcard * matches any name", () => {
    const l = new Label("pii");
    assert.equal(l.matches(new Label("*")), true);
  });

  test("attr subset match", () => {
    const l = new Label("pii", "internal", null, [["tenant", "acme"]]);
    const pattern = new Label("pii", "internal", null, [["tenant", "acme"]]);
    const noMatch = new Label("pii", "internal", null, [["tenant", "other"]]);
    assert.equal(l.matches(pattern), true);
    assert.equal(l.matches(noMatch), false);
  });

  test("pattern with no attrs matches label with attrs", () => {
    const l = new Label("pii", "internal", null, [["tenant", "acme"]]);
    assert.equal(l.matches(new Label("pii")), true);
  });
});

describe("LabelSet", () => {
  test("empty set", () => {
    const s = new LabelSet();
    assert.equal(s.size, 0);
    assert.equal(s.matchesAny("pii"), false);
  });

  test("join (union)", () => {
    const a = new LabelSet([new Label("pii")]);
    const b = new LabelSet([new Label("secret", "secret")]);
    const c = a.join(b);
    assert.equal(c.size, 2);
  });

  test("meet (intersection)", () => {
    const pii = new Label("pii");
    const secret = new Label("secret", "secret");
    const a = new LabelSet([pii, secret]);
    const b = new LabelSet([pii]);
    const c = a.meet(b);
    assert.equal(c.size, 1);
    assert.equal(c.matchesAny("pii"), true);
    assert.equal(c.matchesAny("secret"), false);
  });

  test("deduplicates equal labels", () => {
    const a = new Label("pii");
    const b = new Label("pii"); // same key
    const s = new LabelSet([a, b]);
    assert.equal(s.size, 1);
  });

  test("matchesAny wildcard", () => {
    const s = new LabelSet([new Label("pii"), new Label("secret", "secret")]);
    assert.equal(s.matchesAny(new Label("*")), true);
  });

  test("names()", () => {
    const s = new LabelSet([new Label("pii"), new Label("secret", "secret")]);
    assert.deepEqual(s.names(), new Set(["pii", "secret"]));
  });

  test("JSON round-trip", () => {
    const orig = new LabelSet([
      new Label("pii", "internal"),
      new Label("secret", "secret"),
    ]);
    const json = orig.toJSON();
    const restored = LabelSet.fromJSON(json);
    assert.equal(restored.size, orig.size);
    assert.equal(restored.matchesAny("pii"), true);
    assert.equal(restored.matchesAny("secret"), true);
  });
});

describe("Lattice", () => {
  test("flowsTo honours level order", () => {
    const lat = new Lattice();
    const pub = new Label("x", "public");
    const sec = new Label("y", "secret");
    assert.equal(lat.flowsTo(pub, sec), true);   // public → secret: OK
    assert.equal(lat.flowsTo(sec, pub), false);  // secret → public: forbidden
    assert.equal(lat.flowsTo(pub, pub), true);   // same level: OK
  });

  test("register and retrieval", () => {
    const lat = new Lattice();
    const pii = new Label("pii");
    lat.register(pii);
    assert.equal(lat.has("pii"), true);
    assert.equal(lat.get("pii")?.name, "pii");
  });

  test("double-register same label is a no-op", () => {
    const lat = new Lattice();
    const pii = new Label("pii");
    lat.register(pii);
    lat.register(pii); // should not throw
  });

  test("redefining to different label throws", () => {
    const lat = new Lattice();
    lat.register(new Label("pii", "internal"));
    assert.throws(
      () => lat.register(new Label("pii", "secret")),
      /already registered/,
    );
  });

  test("leastUpperBound", () => {
    const lat = new Lattice();
    const pub = new Label("x", "public");
    const conf = new Label("y", "confidential");
    const sec = new Label("z", "secret");
    const lub = lat.leastUpperBound([pub, conf, sec]);
    assert.equal(lub?.level, "secret");
  });

  test("leastUpperBound on empty returns null", () => {
    const lat = new Lattice();
    assert.equal(lat.leastUpperBound([]), null);
  });
});
