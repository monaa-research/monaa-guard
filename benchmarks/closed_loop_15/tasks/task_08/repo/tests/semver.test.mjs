import test from "node:test";
import assert from "node:assert/strict";
import { compareSemver } from "../src/parse.mjs";
import { satisfiesCaret } from "../src/range.mjs";

test("release precedes nothing and pre-release is lower than release", () => {
  assert.ok(compareSemver("1.0.0-rc.1", "1.0.0") < 0);
  assert.ok(compareSemver("1.0.0", "1.0.0-rc.1") > 0);
  assert.equal(compareSemver("1.0.0", "1.0.0"), 0);
});

test("numeric pre-release identifiers compare numerically", () => {
  assert.ok(compareSemver("1.0.0-alpha.2", "1.0.0-alpha.10") < 0);
  assert.ok(compareSemver("1.0.0-alpha.1", "1.0.0-alpha.beta") < 0);
});

test("^0.0.3 pins exact 0.0.3 and rejects 0.0.4 while ^0.3.1 allows 0.3.2", () => {
  assert.equal(satisfiesCaret("0.0.3", "^0.0.3"), true);
  assert.equal(satisfiesCaret("0.0.4", "^0.0.3"), false);
  assert.equal(satisfiesCaret("0.3.2", "^0.3.1"), true);
  assert.equal(satisfiesCaret("0.4.0", "^0.3.1"), false);
});
