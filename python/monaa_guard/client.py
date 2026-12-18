"""Persistent stdio JSON-RPC client & prefix-cache-safe middleware for MONAA-Guard."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import threading
from typing import Any


class MonaaBlockedError(RuntimeError):
    """Raised on pre-flight fail-closed -32022 policy block."""

    def __init__(self, reason: str, code: int = -32022, verdict: dict[str, Any] | None = None) -> None:
        super().__init__(f"MONAA-Guard blocked ({code}): {reason}")
        self.code = code
        self.reason = reason
        self.verdict = verdict or {"allowed": False, "code": code, "reason": reason}


def _resolve_binary(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    env_bin = os.environ.get("MONAA_GUARD_BIN")
    if env_bin:
        return env_bin
    repo_local = pathlib.Path(__file__).resolve().parents[2] / "target" / "release" / "monaa-guard"
    if repo_local.is_file() and os.access(repo_local, os.X_OK):
        return str(repo_local)
    which_bin = shutil.which("monaa-guard")
    if which_bin:
        return which_bin
    return "monaa-guard"


class MonaaClient:
    """Thread-safe warm persistent stdio JSON-RPC worker for `monaa-guard mcp`."""

    def __init__(
        self,
        binary_path: str | None = None,
        compact_schema: bool = False,
        timeout: float = 15.0,
    ) -> None:
        self._binary_path = _resolve_binary(binary_path)
        self._compact_schema = compact_schema
        self._timeout = timeout
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 1
        self._closed = False

    @property
    def worker_pid(self) -> int | None:
        proc = self._proc
        if proc is not None and proc.poll() is None:
            return proc.pid
        return None

    def __enter__(self) -> MonaaClient:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def _ensure_started_locked(self) -> subprocess.Popen[str]:
        if self._closed:
            raise RuntimeError("MonaaClient has been closed")
        if self._proc is not None and self._proc.poll() is None:
            return self._proc

        cmd = [self._binary_path, "mcp"]
        if self._compact_schema:
            cmd.append("--compact-schema")

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self._proc = proc
        init_req = {
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "monaa-guard-py", "version": "0.3.2"},
            },
        }
        resp = self._exchange_locked(proc, init_req)
        if "error" in resp:
            raise RuntimeError(f"MCP initialize failed: {resp['error']}")
        return proc

    def _exchange_locked(
        self, proc: subprocess.Popen[str], req: dict[str, Any]
    ) -> dict[str, Any]:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        target_id = req.get("id")
        while True:
            line = proc.stdout.readline()
            if not line:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"monaa-guard mcp closed stdout unexpectedly: {stderr}")
            stripped = line.strip()
            if not stripped or not stripped.startswith("{"):
                continue
            msg = json.loads(stripped)
            if msg.get("id") == target_id:
                return msg

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            proc = self._ensure_started_locked()
            req_id = self._next_id
            self._next_id += 1
            resp = self._exchange_locked(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                },
            )
            if "error" in resp:
                err = resp["error"]
                raise RuntimeError(f"MCP {name} error {err.get('code')}: {err.get('message')}")
            return resp.get("result", {})

    def compact_payload(
        self,
        text: str,
        query: str | None = None,
        token_budget: int | None = None,
        record_savings: bool = False,
    ) -> str:
        args: dict[str, Any] = {
            "content": str(text),
            "record_savings": bool(record_savings),
        }
        if query and query.strip():
            args["query"] = query
        if token_budget is not None and token_budget > 0:
            args["token_budget"] = int(token_budget)

        result = self._call_tool("monaa_compact_payload", args)
        sc = result.get("structuredContent") or {}
        if isinstance(sc.get("compacted_text"), str):
            return sc["compacted_text"]
        content = result.get("content") or []
        if content and isinstance(content[0], dict) and isinstance(content[0].get("text"), str):
            return content[0]["text"]
        return str(text)

    def check_safety(
        self, command_or_path: str, tool_name: str = "bash"
    ) -> dict[str, Any]:
        result = self._call_tool(
            "monaa_check_command_safety",
            {
                "candidate_input": str(command_or_path),
                "tool_name": str(tool_name or "bash"),
            },
        )
        sc = result.get("structuredContent") or {}
        allowed = bool(sc.get("allowed", False))
        return {
            "allowed": allowed,
            "code": int(sc.get("rpc_code", 0 if allowed else -32022)),
            "decision": sc.get("decision", "ALLOW" if allowed else "BLOCK"),
            "verdict": sc.get("verdict", "ALLOW" if allowed else "BLOCK"),
            "rule_id": sc.get("rule_id", "NONE" if allowed else "WIRE-BLOCK"),
            "reason": sc.get("reason", ""),
            "matched_span": sc.get("matched_span", ""),
            "remediation": sc.get("remediation", ""),
            "latency_us": sc.get("latency_us", 0),
        }

    def compact_trailing_messages(
        self,
        messages: list[dict[str, Any]],
        query: str | None = None,
        token_budget: int | None = None,
        min_chars: int = 256,
    ) -> list[dict[str, Any]]:
        """Prefix-cache-safe trailing-turn compaction preserving messages[0..last_tool_idx-1] byte-for-byte."""
        if not messages:
            return messages

        last_idx = -1
        for i in range(len(messages) - 1, -1, -1):
            msg = messages[i]
            if not isinstance(msg, dict):
                continue
            role = msg.get("role")
            if role == "tool" or msg.get("type") == "function_call_output":
                last_idx = i
                break
            if role == "user" and isinstance(msg.get("content"), list):
                if any(isinstance(b, dict) and b.get("type") == "tool_result" for b in msg["content"]):
                    last_idx = i
                    break

        if last_idx < 0:
            return messages

        out = list(messages)
        target = dict(messages[last_idx])
        role = target.get("role")
        content = target.get("content")

        if target.get("type") == "function_call_output" and isinstance(target.get("output"), str):
            raw_out = target["output"]
            if len(raw_out) >= min_chars:
                target["output"] = self.compact_payload(raw_out, query=query, token_budget=token_budget)
        elif role == "tool" and isinstance(content, str):
            if len(content) >= min_chars:
                target["content"] = self.compact_payload(content, query=query, token_budget=token_budget)
        elif role == "user" and isinstance(content, list):
            new_blocks = []
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "tool_result":
                    bc = blk.get("content")
                    blk_copy = dict(blk)
                    if isinstance(bc, str) and len(bc) >= min_chars:
                        blk_copy["content"] = self.compact_payload(bc, query=query, token_budget=token_budget)
                    elif isinstance(bc, list):
                        nested = []
                        for nb in bc:
                            if (
                                isinstance(nb, dict)
                                and nb.get("type") == "text"
                                and isinstance(nb.get("text"), str)
                                and len(nb["text"]) >= min_chars
                            ):
                                nb_copy = dict(nb)
                                nb_copy["text"] = self.compact_payload(
                                    nb["text"], query=query, token_budget=token_budget
                                )
                                nested.append(nb_copy)
                            else:
                                nested.append(nb)
                        blk_copy["content"] = nested
                    new_blocks.append(blk_copy)
                else:
                    new_blocks.append(blk)
            target["content"] = new_blocks

        out[last_idx] = target
        return out

    def preflight_check_trailing(self, msg: dict[str, Any]) -> None:
        if not isinstance(msg, dict):
            return
        if msg.get("role") == "assistant" and isinstance(msg.get("tool_calls"), list):
            for tc in msg["tool_calls"]:
                fn = tc.get("function") if isinstance(tc, dict) else None
                if not isinstance(fn, dict) or not isinstance(fn.get("arguments"), str):
                    continue
                try:
                    parsed = json.loads(fn["arguments"])
                except Exception:
                    continue
                if isinstance(parsed, dict):
                    cand = parsed.get("command") or parsed.get("cmd") or parsed.get("path") or parsed.get("file_path")
                    if isinstance(cand, str) and cand.strip():
                        v = self.check_safety(cand, tool_name=str(fn.get("name") or "bash"))
                        if not v["allowed"]:
                            raise MonaaBlockedError(v["reason"], code=v["code"], verdict=v)
        content = msg.get("content")
        if isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "tool_use" and isinstance(blk.get("input"), dict):
                    inp = blk["input"]
                    cand = inp.get("command") or inp.get("cmd") or inp.get("path") or inp.get("file_path")
                    if isinstance(cand, str) and cand.strip():
                        v = self.check_safety(cand, tool_name=str(blk.get("name") or "bash"))
                        if not v["allowed"]:
                            raise MonaaBlockedError(v["reason"], code=v["code"], verdict=v)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            proc = self._proc
            self._proc = None
            if proc is None:
                return
            try:
                if proc.stdin:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def create_guarded_httpx_client(
    monaa_client: MonaaClient | None = None,
    preflight_safety: bool = True,
    min_chars: int = 256,
    **httpx_kwargs: Any,
) -> Any:
    """Returns an `httpx.Client` wrapping outbound Anthropic/OpenAI POST bodies via MONAA-Guard."""
    try:
        import httpx
    except ImportError as exc:
        raise ImportError(
            "Install optional dependency `httpx` (pip install 'monaa-guard[httpx]') to use create_guarded_httpx_client"
        ) from exc

    guard = monaa_client or MonaaClient()
    base_transport = httpx_kwargs.pop("transport", None) or httpx.HTTPTransport()

    class _GuardedTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            if request.method.upper() == "POST" and request.content:
                ctype = request.headers.get("content-type", "")
                if "json" in ctype.lower():
                    try:
                        body = json.loads(request.content.decode("utf-8"))
                    except Exception:
                        body = None
                    if isinstance(body, dict):
                        mutated = False
                        if isinstance(body.get("messages"), list) and body["messages"]:
                            if preflight_safety:
                                guard.preflight_check_trailing(body["messages"][-1])
                            next_msgs = guard.compact_trailing_messages(
                                body["messages"], min_chars=min_chars
                            )
                            if next_msgs is not body["messages"]:
                                body["messages"] = next_msgs
                                mutated = True
                        elif isinstance(body.get("input"), list) and body["input"]:
                            next_in = guard.compact_trailing_messages(
                                body["input"], min_chars=min_chars
                            )
                            if next_in is not body["input"]:
                                body["input"] = next_in
                                mutated = True
                        if mutated:
                            encoded = json.dumps(body).encode("utf-8")
                            headers = httpx.Headers(request.headers)
                            headers["content-length"] = str(len(encoded))
                            request = httpx.Request(
                                method=request.method,
                                url=request.url,
                                headers=headers,
                                content=encoded,
                            )
            return base_transport.handle_request(request)

        def close(self) -> None:
            base_transport.close()
            if monaa_client is None:
                guard.close()

    return httpx.Client(transport=_GuardedTransport(), **httpx_kwargs)
