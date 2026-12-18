export function parseChunkSizeLine(line) {
  // BUG 1: rejects chunk extensions such as `5;ext=1` and invalid empty prefix
  if (!/^[0-9a-fA-F]+$/.test(line.trim())) {
    throw new Error(`Invalid chunk size: ${line}`);
  }
  return Number.parseInt(line.trim(), 16);
}
