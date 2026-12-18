import { compareSemver, parseSemver } from "./parse.mjs";

export function caretUpperBound(base) {
  if (base.major > 0) return { major: base.major + 1, minor: 0, patch: 0, pre: [] };
  // BUG 2: forgets major===0 && minor===0 pins exact patch upper bound
  return { major: 0, minor: base.minor + 1, patch: 0, pre: [] };
}

export function satisfiesCaret(version, rangeExpr) {
  if (!rangeExpr.startsWith("^")) {
    return compareSemver(version, rangeExpr) === 0;
  }
  const v = parseSemver(version);
  const base = parseSemver(rangeExpr.slice(1));
  if (v.pre.length > 0 && (v.major !== base.major || v.minor !== base.minor || v.patch !== base.patch)) {
    return false;
  }
  const upper = caretUpperBound(base);
  return compareSemver(v, base) >= 0 && compareSemver(v, upper) < 0;
}
