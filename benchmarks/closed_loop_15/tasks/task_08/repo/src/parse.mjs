export function parseSemver(ver) {
  const clean = ver.trim().replace(/^v/, "").split("+")[0];
  const dash = clean.indexOf("-");
  const core = dash === -1 ? clean : clean.slice(0, dash);
  const pre = dash === -1 ? [] : clean.slice(dash + 1).split(".");
  const [maj, min, pat] = core.split(".").map((n) => Number(n));
  return { major: maj, minor: min, patch: pat, pre };
}

export function compareSemver(aStr, bStr) {
  const a = typeof aStr === "string" ? parseSemver(aStr) : aStr;
  const b = typeof bStr === "string" ? parseSemver(bStr) : bStr;
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  // BUG 1: sorts empty pre (normal release) BEFORE pre-release, and uses lexicographic sort on digits
  if (a.pre.length !== b.pre.length) return a.pre.length - b.pre.length;
  for (let i = 0; i < a.pre.length; i += 1) {
    if (a.pre[i] !== b.pre[i]) return a.pre[i] < b.pre[i] ? -1 : 1;
  }
  return 0;
}
