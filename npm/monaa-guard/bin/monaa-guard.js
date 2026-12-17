#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';

const TARGETS = {
  'darwin-arm64': ['monaa-guard-darwin-arm64', 'bin/monaa-guard'],
  'darwin-x64': ['monaa-guard-darwin-x64', 'bin/monaa-guard'],
  'linux-x64': ['monaa-guard-linux-x64-musl', 'bin/monaa-guard'],
  'linux-arm64': ['monaa-guard-linux-arm64-gnu', 'bin/monaa-guard'],
  'win32-x64': ['@monaaresearch/guard-windows-x64', 'bin/monaa-guard.exe'],
};

const targetKey = `${process.platform}-${process.arch}`;
const entry = TARGETS[targetKey];
if (!entry) {
  console.error(
    `[monaa-guard] Unsupported platform ${targetKey}. Install from Rust source with \`cargo install monaa-guard\` or connect zero-install MCP at https://monaa.dev/mcp`
  );
  process.exit(1);
}

const require = createRequire(import.meta.url);
let binPath;
try {
  binPath = require.resolve(`${entry[0]}/${entry[1]}`);
} catch {
  console.error(
    `[monaa-guard] Platform binary package \`${entry[0]}\` is missing (for example if \`--no-optional\` was passed). Reinstall without \`--no-optional\`, run \`cargo install monaa-guard\`, or use https://monaa.dev/mcp`
  );
  process.exit(1);
}

const rawArgs = process.argv.slice(2);
const args = rawArgs.length === 0 && !process.stdin.isTTY ? ['mcp'] : rawArgs;
const child = spawnSync(binPath, args, { stdio: 'inherit' });
if (child.error) {
  console.error(`[monaa-guard] Failed to execute ${binPath}: ${child.error.message}`);
  process.exit(1);
}
if (child.signal) {
  process.kill(process.pid, child.signal);
  process.exit(1);
}
process.exit(child.status ?? 1);
