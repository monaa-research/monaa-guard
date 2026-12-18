export function stripAnsiSequences(text) {
  // BUG 1: strips CSI (`\x1b[...`) only; leaks OSC (`\x1b]...BEL/ST`)
  return text.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "");
}
