"use strict";

const MAGIC = [0x4d4f4e41, 0x41475753, 0x56303332, 0xcafef00d];
const OP_COMPACT = 1;
const OP_CHECK_SAFETY = 2;
const OP_RESERVE_INPUT = 3;

const PLATFORM_TARGETS = {
  "darwin-arm64": ["monaa-guard-darwin-arm64", "bin/monaa-guard"],
  "darwin-x64": ["monaa-guard-darwin-x64", "bin/monaa-guard"],
  "linux-x64": ["monaa-guard-linux-x64-musl", "bin/monaa-guard"],
  "linux-arm64": ["monaa-guard-linux-arm64-gnu", "bin/monaa-guard"],
  "win32-x64": ["@monaaresearch/guard-windows-x64", "bin/monaa-guard.exe"],
};

function resolveDefaultBinaryPath() {
  if (typeof process !== "undefined" && process.env && process.env.MONAA_GUARD_BIN) {
    return process.env.MONAA_GUARD_BIN;
  }
  if (typeof process === "undefined") return null;
  const target = PLATFORM_TARGETS[`${process.platform}-${process.arch}`];
  if (target) {
    try {
      return require.resolve(`${target[0]}/${target[1]}`);
    } catch (_) {
      // Optional binary not installed; fall back cleanly.
    }
  }
  const path = require("node:path");
  const fs = require("node:fs");
  const repoLocal = path.resolve(__dirname, "../../../target/release/monaa-guard");
  if (fs.existsSync(repoLocal)) return repoLocal;
  return null;
}

/**
 * Loads the pure `#![forbid(unsafe_code)]` Rust `.wasm` edge core via `WebAssembly.instantiate`
 * with zero `child_process` imports (Node, Cloudflare Workers, & Vercel Edge compatible).
 */
async function loadWasmEngine(wasmPathOrBytes) {
  let compiled;
  if (typeof WebAssembly !== "object") {
    throw new Error("WebAssembly runtime is unavailable in this environment");
  }
  if (wasmPathOrBytes instanceof WebAssembly.Module) {
    compiled = await WebAssembly.instantiate(wasmPathOrBytes, {});
  } else {
    let rawBytes;
    if (wasmPathOrBytes instanceof ArrayBuffer || ArrayBuffer.isView(wasmPathOrBytes)) {
      rawBytes = wasmPathOrBytes;
    } else {
      const fs = require("node:fs");
      const path = require("node:path");
      const resolvedPath =
        typeof wasmPathOrBytes === "string" && wasmPathOrBytes.length > 0
          ? wasmPathOrBytes
          : path.resolve(__dirname, "../wasm/monaa_guard_wasm.wasm");
      rawBytes = fs.readFileSync(resolvedPath);
    }
    const result = await WebAssembly.instantiate(rawBytes, {});
    compiled = result.instance || result;
  }

  const exports = compiled.exports;
  if (!exports || typeof exports.main !== "function" || !exports.memory) {
    throw new Error("Invalid monaa_guard_wasm.wasm module: missing `main` or `memory` exports");
  }

  exports.main(0, 0);
  const initView = new Uint32Array(exports.memory.buffer);
  let headerWordOffset = -1;
  for (let i = 0; i + 10 <= initView.length; i++) {
    if (
      initView[i] === MAGIC[0] &&
      initView[i + 1] === MAGIC[1] &&
      initView[i + 2] === MAGIC[2] &&
      initView[i + 3] === MAGIC[3]
    ) {
      headerWordOffset = i;
      break;
    }
  }
  if (headerWordOffset < 0) {
    throw new Error("Failed to locate safe WASM arena header in linear memory");
  }

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function invokeArena(op, payloadText) {
    const encoded = encoder.encode(String(payloadText ?? ""));
    let u32 = new Uint32Array(exports.memory.buffer);
    const curCap = u32[headerWordOffset + 8];
    if (encoded.length > curCap) {
      u32[headerWordOffset + 5] = encoded.length;
      u32[headerWordOffset + 4] = OP_RESERVE_INPUT;
      exports.main(0, 0);
      u32 = new Uint32Array(exports.memory.buffer);
    }
    const inPtr = u32[headerWordOffset + 7];
    const maxCap = u32[headerWordOffset + 8];
    const writeLen = Math.min(encoded.length, maxCap);
    new Uint8Array(exports.memory.buffer, inPtr, writeLen).set(encoded.subarray(0, writeLen));
    u32[headerWordOffset + 5] = writeLen;
    u32[headerWordOffset + 4] = op;
    exports.main(0, 0);

    const after = new Uint32Array(exports.memory.buffer);
    const outPtr = after[headerWordOffset + 9];
    const outLen = after[headerWordOffset + 6];
    if (outLen === 0) return "";
    return decoder.decode(new Uint8Array(exports.memory.buffer, outPtr, outLen));
  }

  return {
    compactPayload(text) {
      return invokeArena(OP_COMPACT, text);
    },
    checkSafety(command, toolName = "bash") {
      const jsonOut = invokeArena(
        OP_CHECK_SAFETY,
        JSON.stringify({ tool_name: String(toolName || "bash"), command: String(command ?? "") })
      );
      try {
        const parsed = JSON.parse(jsonOut);
        return {
          allowed: Boolean(parsed.allowed),
          code: typeof parsed.code === "number" ? parsed.code : parsed.allowed ? 0 : -32022,
          decision: parsed.allowed ? "ALLOW" : "BLOCK",
          verdict: parsed.allowed ? "ALLOW" : "BLOCK",
          ruleId: String(parsed.rule_id || (parsed.allowed ? "NONE" : "WIRE-BLOCK")),
          reason: String(parsed.reason || ""),
        };
      } catch (err) {
        return {
          allowed: false,
          code: -32022,
          decision: "BLOCK",
          verdict: "BLOCK",
          ruleId: "WASM-PARSE-ERROR",
          reason: String(err && err.message ? err.message : err),
        };
      }
    },
  };
}

class WarmStdioWorker {
  constructor(binaryPath, compactSchema = false) {
    this.binaryPath = binaryPath;
    this.compactSchema = Boolean(compactSchema);
    this.child = null;
    this.initPromise = null;
    this.nextId = 1;
    this.pending = new Map();
    this.stdoutBuf = "";
    this.closed = false;
  }

  pid() {
    return this.child && !this.child.killed && this.child.exitCode === null ? this.child.pid : null;
  }

  ensureStarted() {
    if (this.closed) {
      return Promise.reject(new Error("monaa-guard SDK client has been closed"));
    }
    if (this.initPromise) return this.initPromise;

    const { spawn } = require("node:child_process");
    const args = this.compactSchema ? ["mcp", "--compact-schema"] : ["mcp"];
    const child = spawn(this.binaryPath, args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.child = child;
    this.stdoutBuf = "";

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      this.stdoutBuf += chunk;
      let idx;
      while ((idx = this.stdoutBuf.indexOf("\n")) !== -1) {
        const line = this.stdoutBuf.slice(0, idx).trim();
        this.stdoutBuf = this.stdoutBuf.slice(idx + 1);
        if (!line || !line.startsWith("{")) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch (_) {
          continue;
        }
        const reqId = msg && msg.id;
        if (reqId !== undefined && reqId !== null && this.pending.has(reqId)) {
          const entry = this.pending.get(reqId);
          this.pending.delete(reqId);
          entry.resolve(msg);
        }
      }
    });

    const failAll = (err) => {
      this.child = null;
      this.initPromise = null;
      for (const [, entry] of this.pending) {
        entry.reject(err);
      }
      this.pending.clear();
    };

    child.on("error", (err) => failAll(err));
    child.on("exit", (code, signal) => {
      if (this.pending.size > 0) {
        failAll(new Error(`monaa-guard mcp exited unexpectedly (code=${code}, signal=${signal})`));
      }
      this.child = null;
      this.initPromise = null;
    });

    this.initPromise = this._rawSend(0, "initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "monaa-guard-sdk", version: "0.3.2" },
    }).then((resp) => {
      if (resp && resp.error) {
        throw new Error(`MCP initialize error ${resp.error.code}: ${resp.error.message}`);
      }
      return resp;
    });

    return this.initPromise;
  }

  _rawSend(id, method, params) {
    return new Promise((resolve, reject) => {
      if (!this.child || !this.child.stdin || this.child.stdin.destroyed) {
        reject(new Error("monaa-guard worker stdin is unavailable"));
        return;
      }
      this.pending.set(id, { resolve, reject });
      const line = JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n";
      this.child.stdin.write(line, "utf8", (err) => {
        if (err && this.pending.has(id)) {
          this.pending.delete(id);
          reject(err);
        }
      });
    });
  }

  async callTool(name, args) {
    await this.ensureStarted();
    const id = this.nextId++;
    const resp = await this._rawSend(id, "tools/call", { name, arguments: args });
    if (resp && resp.error) {
      const e = new Error(`MCP ${name} error ${resp.error.code}: ${resp.error.message}`);
      e.code = resp.error.code;
      throw e;
    }
    return (resp && resp.result) || {};
  }

  async close() {
    this.closed = true;
    const child = this.child;
    if (!child) return;
    await new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (!settled) {
          settled = true;
          clearTimeout(killTimer);
          resolve();
        }
      };
      const killTimer = setTimeout(() => {
        if (!child.killed && child.exitCode === null) {
          try {
            child.kill("SIGTERM");
          } catch (_) {}
        }
        done();
      }, 200);
      if (typeof killTimer.unref === "function") killTimer.unref();
      child.once("exit", done);
      try {
        if (child.stdin && !child.stdin.destroyed) child.stdin.end();
      } catch (_) {
        done();
      }
    });
    this.child = null;
    this.initPromise = null;
  }
}

function createMonaaSdk(options = {}) {
  const autoFallbackWasm = options.autoFallbackWasm !== false;
  const binPath = options.binaryPath || resolveDefaultBinaryPath();
  const worker = binPath ? new WarmStdioWorker(binPath, options.compactSchema) : null;
  let wasmPromise = null;

  async function getWasm() {
    if (!wasmPromise) {
      wasmPromise = loadWasmEngine(options.wasmPathOrBytes);
    }
    return wasmPromise;
  }

  async function compactPayload(text, compactOpts = {}) {
    const raw = String(text ?? "");
    if (worker) {
      try {
        const rpcArgs = {
          content: raw,
          record_savings: Boolean(compactOpts.recordSavings),
        };
        if (typeof compactOpts.query === "string" && compactOpts.query.trim()) {
          rpcArgs.query = compactOpts.query;
        }
        if (typeof compactOpts.tokenBudget === "number" && compactOpts.tokenBudget > 0) {
          rpcArgs.token_budget = Math.floor(compactOpts.tokenBudget);
        }
        const result = await worker.callTool("monaa_compact_payload", rpcArgs);
        const sc = result.structuredContent || {};
        if (typeof sc.compacted_text === "string") return sc.compacted_text;
        const firstText = result.content && result.content[0] && result.content[0].text;
        if (typeof firstText === "string") return firstText;
        return raw;
      } catch (err) {
        if (!autoFallbackWasm || (err && err.code === -32022)) throw err;
      }
    }
    const wasm = await getWasm();
    return wasm.compactPayload(raw);
  }

  async function checkSafety(commandOrPath, toolName = "bash") {
    const cand = String(commandOrPath ?? "");
    const tName = String(toolName || "bash");
    if (worker) {
      try {
        const result = await worker.callTool("monaa_check_command_safety", {
          candidate_input: cand,
          tool_name: tName,
        });
        const sc = result.structuredContent || {};
        return {
          allowed: Boolean(sc.allowed),
          code: typeof sc.rpc_code === "number" ? sc.rpc_code : sc.allowed ? 0 : -32022,
          decision: sc.allowed ? "ALLOW" : "BLOCK",
          verdict: sc.allowed ? "ALLOW" : "BLOCK",
          ruleId: String(sc.rule_id || (sc.allowed ? "NONE" : "WIRE-BLOCK")),
          reason: String(sc.reason || ""),
          matchedSpan: typeof sc.matched_span === "string" ? sc.matched_span : undefined,
          remediation: typeof sc.remediation === "string" ? sc.remediation : undefined,
          latencyUs: typeof sc.latency_us === "number" ? sc.latency_us : undefined,
        };
      } catch (err) {
        if (!autoFallbackWasm) throw err;
      }
    }
    const wasm = await getWasm();
    return wasm.checkSafety(cand, tName);
  }

  function hasToolResultBlock(msg) {
    if (!msg || typeof msg !== "object") return false;
    if (msg.role === "tool") return true;
    if (msg.role === "user" && Array.isArray(msg.content)) {
      return msg.content.some((b) => b && typeof b === "object" && b.type === "tool_result");
    }
    return false;
  }

  async function preflightTrailingCommands(msg) {
    if (!msg || typeof msg !== "object") return;
    if (msg.role === "assistant" && Array.isArray(msg.tool_calls)) {
      for (const tc of msg.tool_calls) {
        const fn = tc && tc.function;
        if (!fn || typeof fn.arguments !== "string") continue;
        let parsedArgs;
        try {
          parsedArgs = JSON.parse(fn.arguments);
        } catch (_) {
          continue;
        }
        const cand = parsedArgs && (parsedArgs.command || parsedArgs.cmd || parsedArgs.path || parsedArgs.file_path);
        if (typeof cand === "string" && cand.trim()) {
          const verdict = await checkSafety(cand, String(fn.name || "bash"));
          if (!verdict.allowed) {
            const err = new Error(`Blocked tool_call (${verdict.code}): ${verdict.reason}`);
            err.code = verdict.code;
            throw err;
          }
        }
      }
    }
    if (Array.isArray(msg.content)) {
      for (const blk of msg.content) {
        if (blk && blk.type === "tool_use" && blk.input && typeof blk.input === "object") {
          const cand = blk.input.command || blk.input.cmd || blk.input.path || blk.input.file_path;
          if (typeof cand === "string" && cand.trim()) {
            const verdict = await checkSafety(cand, String(blk.name || "bash"));
            if (!verdict.allowed) {
              const err = new Error(`Blocked tool_use (${verdict.code}): ${verdict.reason}`);
              err.code = verdict.code;
              throw err;
            }
          }
        }
      }
    }
  }

  async function compactSingleToolTurn(msg, opts = {}) {
    const minChars = typeof opts.minChars === "number" ? opts.minChars : 256;
    if (!msg || typeof msg !== "object") return msg;
    if (msg.role === "tool") {
      if (typeof msg.content === "string" && msg.content.length >= minChars) {
        const compacted = await compactPayload(msg.content, opts);
        return Object.assign({}, msg, { content: compacted });
      }
      if (Array.isArray(msg.content)) {
        const nextBlocks = await Promise.all(
          msg.content.map(async (b) => {
            if (!b || typeof b !== "object") return b;
            if (typeof b.result === "string" && b.result.length >= minChars) {
              const c = await compactPayload(b.result, opts);
              return Object.assign({}, b, { result: c });
            }
            if (b.output && typeof b.output.value === "string" && b.output.value.length >= minChars) {
              const c = await compactPayload(b.output.value, opts);
              return Object.assign({}, b, { output: Object.assign({}, b.output, { value: c }) });
            }
            if (typeof b.text === "string" && b.text.length >= minChars) {
              const c = await compactPayload(b.text, opts);
              return Object.assign({}, b, { text: c });
            }
            return b;
          })
        );
        return Object.assign({}, msg, { content: nextBlocks });
      }
      return msg;
    }

    if (msg.role === "user" && Array.isArray(msg.content)) {
      const nextBlocks = await Promise.all(
        msg.content.map(async (b) => {
          if (!b || typeof b !== "object" || b.type !== "tool_result") return b;
          if (typeof b.content === "string" && b.content.length >= minChars) {
            const c = await compactPayload(b.content, opts);
            return Object.assign({}, b, { content: c });
          }
          if (Array.isArray(b.content)) {
            const nested = await Promise.all(
              b.content.map(async (nb) => {
                if (nb && nb.type === "text" && typeof nb.text === "string" && nb.text.length >= minChars) {
                  const c = await compactPayload(nb.text, opts);
                  return Object.assign({}, nb, { text: c });
                }
                return nb;
              })
            );
            return Object.assign({}, b, { content: nested });
          }
          return b;
        })
      );
      return Object.assign({}, msg, { content: nextBlocks });
    }
    return msg;
  }

  /**
   * Prefix-cache-safe trailing-turn compaction: preserves `messages[0 .. lastToolIdx - 1]`
   * 100% byte-for-byte untouched so prompt cache prefixes remain valid.
   */
  async function compactTrailingMessages(messages, opts = {}) {
    if (!Array.isArray(messages) || messages.length === 0) return messages;
    let lastToolIdx = -1;
    for (let i = messages.length - 1; i >= 0; i--) {
      if (hasToolResultBlock(messages[i])) {
        lastToolIdx = i;
        break;
      }
    }
    if (lastToolIdx < 0) return messages;
    const out = messages.slice();
    out[lastToolIdx] = await compactSingleToolTurn(messages[lastToolIdx], opts);
    return out;
  }

  function createGuardedFetch(baseFetch, fetchOpts = {}) {
    const impl = baseFetch || (typeof fetch === "function" ? fetch : null);
    if (!impl) {
      throw new Error("No `fetch` implementation available for createGuardedFetch");
    }
    return async function guardedFetch(url, init) {
      if (
        init &&
        String(init.method || "GET").toUpperCase() === "POST" &&
        typeof init.body === "string"
      ) {
        let parsed;
        try {
          parsed = JSON.parse(init.body);
        } catch (_) {
          return impl(url, init);
        }

        if (parsed && typeof parsed === "object") {
          let mutated = false;
          if (Array.isArray(parsed.messages) && parsed.messages.length > 0) {
            if (fetchOpts.preflightSafety !== false) {
              await preflightTrailingCommands(parsed.messages[parsed.messages.length - 1]);
            }
            const nextMsgs = await compactTrailingMessages(parsed.messages, fetchOpts);
            if (nextMsgs !== parsed.messages) {
              parsed.messages = nextMsgs;
              mutated = true;
            }
          } else if (Array.isArray(parsed.input) && parsed.input.length > 0) {
            const minChars = typeof fetchOpts.minChars === "number" ? fetchOpts.minChars : 256;
            let lastOutIdx = -1;
            for (let i = parsed.input.length - 1; i >= 0; i--) {
              const item = parsed.input[i];
              if (item && item.type === "function_call_output") {
                lastOutIdx = i;
                break;
              }
            }
            if (lastOutIdx >= 0) {
              const item = parsed.input[lastOutIdx];
              if (typeof item.output === "string" && item.output.length >= minChars) {
                const c = await compactPayload(item.output, fetchOpts);
                const nextInput = parsed.input.slice();
                nextInput[lastOutIdx] = Object.assign({}, item, { output: c });
                parsed.input = nextInput;
                mutated = true;
              }
            }
          }

          if (mutated) {
            const nextInit = Object.assign({}, init, { body: JSON.stringify(parsed) });
            return impl(url, nextInit);
          }
        }
      }
      return impl(url, init);
    };
  }

  function vercelMiddleware(mwOpts = {}) {
    return {
      specificationVersion: "v2",
      async transformParams({ params }) {
        if (!params || !Array.isArray(params.prompt)) return params;
        const prompt = params.prompt;
        let lastToolIdx = -1;
        for (let i = prompt.length - 1; i >= 0; i--) {
          if (prompt[i] && prompt[i].role === "tool") {
            lastToolIdx = i;
            break;
          }
        }
        if (lastToolIdx < 0) return params;
        const nextPrompt = prompt.slice();
        nextPrompt[lastToolIdx] = await compactSingleToolTurn(prompt[lastToolIdx], {
          query: mwOpts.query,
          tokenBudget: mwOpts.tokenBudget,
          minChars: 256,
        });
        return Object.assign({}, params, { prompt: nextPrompt });
      },
    };
  }

  return {
    workerPid() {
      return worker ? worker.pid() : null;
    },
    compactPayload,
    checkSafety,
    createGuardedFetch,
    vercelMiddleware,
    compactTrailingMessages,
    async close() {
      if (worker) await worker.close();
    },
  };
}

module.exports = {
  createMonaaSdk,
  loadWasmEngine,
};
