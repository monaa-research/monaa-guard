export interface MonaaSdkOptions {
  /** Explicit path to the native `monaa-guard` binary. */
  binaryPath?: string;
  /** Fall back automatically to the bundled zero-unsafe `.wasm` engine when no native binary is available (default: `true`). */
  autoFallbackWasm?: boolean;
  /** Compact schema mode passed to standalone MCP stdio worker (`false` default). */
  compactSchema?: boolean;
  /** Optional custom `.wasm` bytes or path passed to WASM fallback. */
  wasmPathOrBytes?: string | Uint8Array | ArrayBuffer | WebAssembly.Module;
}

export interface CompactOptions {
  /** Optional BM25F focus query string to prune irrelevant blocks cleanly inside `tokenBudget`. */
  query?: string;
  /** Optional target token budget passed to `monaa_compact_payload`. */
  tokenBudget?: number;
  /** Override savings ledger recording (`false` default for SDK calls). */
  recordSavings?: boolean;
}

export interface SafetyResult {
  allowed: boolean;
  code: number;
  decision: "ALLOW" | "BLOCK";
  verdict: "ALLOW" | "BLOCK";
  ruleId: string;
  reason: string;
  matchedSpan?: string;
  remediation?: string;
  latencyUs?: number;
}

export interface VercelMiddlewareOptions {
  query?: string;
  tokenBudget?: number;
}

export interface VercelLanguageModelMiddleware {
  specificationVersion: "v2";
  transformParams<T extends { prompt?: unknown[] }>(args: { params: T }): Promise<T>;
}

export interface GuardedFetchOptions {
  /** Minimum character threshold before compacting a trailing tool turn (default: `256`). */
  minChars?: number;
  /** Optional query passed to `compactPayload` for trailing tool turns. */
  query?: string;
  /** Optional token budget for trailing tool compaction. */
  tokenBudget?: number;
  /** Enable pre-flight `-32022` check on outgoing trailing tool call command/path arguments (default: `true`). */
  preflightSafety?: boolean;
}

export interface MonaaWasmEngine {
  compactPayload(text: string): string;
  checkSafety(command: string, toolName?: string): SafetyResult;
}

export interface MonaaSdkClient {
  workerPid(): number | null;
  compactPayload(text: string, options?: CompactOptions): Promise<string>;
  checkSafety(commandOrPath: string, toolName?: string): Promise<SafetyResult>;
  createGuardedFetch(
    baseFetch?: typeof fetch,
    options?: GuardedFetchOptions
  ): typeof fetch;
  vercelMiddleware(options?: VercelMiddlewareOptions): VercelLanguageModelMiddleware;
  compactTrailingMessages<T extends Record<string, unknown>>(
    messages: T[],
    options?: CompactOptions & { minChars?: number }
  ): Promise<T[]>;
  close(): Promise<void>;
}

export function loadWasmEngine(
  wasmPathOrBytes?: string | Uint8Array | ArrayBuffer | WebAssembly.Module
): Promise<MonaaWasmEngine>;

export function createMonaaSdk(options?: MonaaSdkOptions): MonaaSdkClient;
