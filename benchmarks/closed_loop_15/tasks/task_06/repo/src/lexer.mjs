export function countPrecedingBackslashes(src, idx) {
  let count = 0;
  let k = idx - 1;
  while (k >= 0 && src[k] === "\\") {
    count += 1;
    k -= 1;
  }
  return count;
}

export function isStringTerminator(src, quoteIdx) {
  // BUG 1: checks only immediate predecessor instead of even backslash parity
  return src[quoteIdx - 1] !== "\\";
}
