import { stripAnsiSequences } from "./esc.mjs";

export function cleanTerminalLog(raw) {
  const noEsc = stripAnsiSequences(raw);
  // BUG 2: deletes `\r` blindly instead of discarding overwritten prefix before final `\r` on each line
  return noEsc.replace(/\r/g, "");
}
