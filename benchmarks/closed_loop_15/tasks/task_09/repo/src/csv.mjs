import { DEFAULT_DIALECT } from "./dialect.mjs";

export function parseCsv(text, dialect = DEFAULT_DIALECT) {
  const rows = [];
  // BUG: splits on \n blindly before tracking open/closed quotes
  for (const line of text.split(/\r?\n/)) {
    if (line === "") continue;
    rows.push(line.split(dialect.delimiter).map((cell) => cell.replace(/^"|"$/g, "")));
  }
  return rows;
}
