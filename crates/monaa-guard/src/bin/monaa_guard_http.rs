#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use monaa_guard::{
    error::ERR_MCP_METHOD_MISMATCH,
    mcp::{handle_standalone_mcp_request, validate_w3c_traceparent},
    now_epoch_ms,
    policy::{GuardPolicy, LocalWireGuard},
};
use serde_json::{json, Value};
use std::{collections::HashMap, net::SocketAddr, process::ExitCode, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

const MAX_BODY: usize = 65_536;
const MCP_VER: &str = "2026-07-28";
const VERSIONS: [&str; 5] = [
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
const CORS_TAIL: &str = "Access-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Traceparent\r\nAccess-Control-Expose-Headers: Mcp-Session-Id, MCP-Protocol-Version\r\nVary: Origin\r\n";

/// Builds the CORS header block for an Origin that already passed
/// LocalWireGuard::validate_origin. Returns an empty block when there is no
/// validated Origin, so no response can carry a wildcard ACAO (MG-01B).
fn cors_block(origin: Option<&str>) -> String {
    match origin {
        Some(o) if !o.is_empty() && !o.contains('\r') && !o.contains('\n') => {
            format!("Access-Control-Allow-Origin: {o}\r\n{CORS_TAIL}")
        }
        _ => String::new(),
    }
}

/// True when the request media type is exactly application/json, ignoring
/// ASCII case and any parameters such as ; charset=utf-8 (MG-01C).
fn is_json_content_type(raw: Option<&str>) -> bool {
    match raw {
        Some(value) => value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json"),
        None => false,
    }
}

fn meta_obj() -> Value {
    json!({ "io.modelcontextprotocol/serverInfo": { "name": "monaa-guard", "version": env!("CARGO_PKG_VERSION") } })
}

async fn send_http(
    s: &mut TcpStream,
    status: &str,
    origin: Option<&str>,
    extra: &[(&str, &str)],
    body: &[u8],
) {
    let cors = cors_block(origin);
    let mut head = format!("HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: no-store, no-cache, must-revalidate\r\nX-Accel-Buffering: no\r\n{cors}Content-Length: {}\r\n", body.len());
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = s.write_all(head.as_bytes()).await;
    if !body.is_empty() {
        let _ = s.write_all(body).await;
    }
    let _ = s.flush().await;
}

async fn send_json(
    s: &mut TcpStream,
    status: &str,
    origin: Option<&str>,
    extra: &[(&str, &str)],
    val: &Value,
) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let mut hdrs = vec![("Content-Type", "application/json; charset=utf-8")];
    hdrs.extend_from_slice(extra);
    send_http(s, status, origin, &hdrs, &body).await;
}

async fn send_err(
    s: &mut TcpStream,
    status: &str,
    origin: Option<&str>,
    id: Value,
    code: i64,
    msg: &str,
) {
    send_json(
        s,
        status,
        origin,
        &[("MCP-Protocol-Version", MCP_VER)],
        &json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } }),
    )
    .await;
}

async fn read_chunked<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    r: &mut R,
) -> Result<Vec<u8>, u16> {
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).await.map_err(|_| 400u16)? == 0 {
            return Err(400);
        }
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| 400u16)?;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_BODY {
            return Err(413);
        }
        let mut chunk = vec![0u8; size];
        r.read_exact(&mut chunk).await.map_err(|_| 400u16)?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await.map_err(|_| 400u16)?;
    }
}

async fn read_request(
    s: &mut TcpStream,
) -> Result<(String, String, HashMap<String, String>, Vec<u8>), u16> {
    let mut r = BufReader::new(s);
    let mut req_line = String::new();
    if r.read_line(&mut req_line).await.map_err(|_| 400u16)? == 0 {
        return Err(400);
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or(400u16)?.to_string();
    let path = parts
        .next()
        .ok_or(400u16)?
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();
    let (mut hdrs, mut n_hdr) = (HashMap::new(), 0usize);
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line).await.map_err(|_| 400u16)?;
        n_hdr = n_hdr.saturating_add(n);
        if n == 0 || n_hdr > 16_384 {
            return Err(431);
        }
        let t = line.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = if hdrs
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        read_chunked(&mut r).await?
    } else if let Some(raw_len) = hdrs.get("content-length") {
        let len = raw_len.parse::<usize>().map_err(|_| 400u16)?;
        if len > MAX_BODY {
            return Err(413);
        }
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).await.map_err(|_| 400u16)?;
        buf
    } else {
        Vec::new()
    };
    Ok((method, path, hdrs, body))
}

async fn handle_post_mcp(
    s: &mut TcpStream,
    wg: &mut LocalWireGuard,
    hdrs: &HashMap<String, String>,
    origin: Option<&str>,
    body: &[u8],
) {
    let mcp_hdrs = [("MCP-Protocol-Version", MCP_VER)];
    if hdrs
        .get("traceparent")
        .is_some_and(|tp| !validate_w3c_traceparent(tp))
    {
        return send_err(
            s,
            "400 Bad Request",
            origin,
            Value::Null,
            -32022,
            "Invalid W3C traceparent",
        )
        .await;
    }
    if !is_json_content_type(hdrs.get("content-type").map(String::as_str)) {
        return send_err(
            s,
            "415 Unsupported Media Type",
            origin,
            Value::Null,
            -32600,
            "Unsupported Media Type: Content-Type must be application/json",
        )
        .await;
    }
    let Ok(mut req) = serde_json::from_slice::<Value>(body) else {
        return send_err(
            s,
            "400 Bad Request",
            origin,
            Value::Null,
            -32700,
            "Parse error",
        )
        .await;
    };
    if req.is_array() {
        return send_err(
            s,
            "400 Bad Request",
            origin,
            Value::Null,
            -32600,
            "JSON-RPC batch arrays are disallowed in MCP 2026-07-28",
        )
        .await;
    }
    let valid = req.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let Some(method) = req
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| valid && !m.is_empty())
        .map(str::to_string)
    else {
        return send_err(
            s,
            "400 Bad Request",
            origin,
            req.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid JSON-RPC 2.0 Request",
        )
        .await;
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if hdrs.get("mcp-method").is_some_and(|m| m.trim() != method) {
        return send_err(
            s,
            "400 Bad Request",
            origin,
            id,
            ERR_MCP_METHOD_MISMATCH,
            "Mcp-Method header mismatch",
        )
        .await;
    }
    if method == "tools/call" {
        let name = req
            .pointer("/params/name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if hdrs.get("mcp-name").is_some_and(|n| n.trim() != name) {
            return send_err(
                s,
                "400 Bad Request",
                origin,
                id,
                ERR_MCP_METHOD_MISMATCH,
                "Mcp-Name header mismatch",
            )
            .await;
        }
        if name == "monaa_compact_payload" {
            if let Some(a) = req
                .pointer_mut("/params/arguments")
                .and_then(Value::as_object_mut)
            {
                a.insert("record_savings".into(), json!(false));
            }
        }
    }
    if method.starts_with("notifications/") || req.get("id").is_none() {
        return send_http(s, "202 Accepted", origin, &mcp_hdrs, &[]).await;
    }
    if method == "server/discover" {
        return send_json(s, "200 OK", origin, &mcp_hdrs, &json!({ "jsonrpc": "2.0", "id": id, "result": { "resultType": "complete", "supportedVersions": VERSIONS, "protocolVersions": VERSIONS, "capabilities": { "tools": { "listChanged": false } }, "_meta": meta_obj(), "serverInfo": { "name": "monaa-guard", "version": env!("CARGO_PKG_VERSION") } } })).await;
    }
    if let Some(mut resp) = handle_standalone_mcp_request(wg, &req) {
        if matches!(method.as_str(), "tools/list" | "tools/call") {
            if let Some(res) = resp.get_mut("result").and_then(Value::as_object_mut) {
                res.entry("resultType").or_insert_with(|| json!("complete"));
                res.insert("_meta".into(), meta_obj());
            }
        }
        send_json(s, "200 OK", origin, &mcp_hdrs, &resp).await;
    }
}

async fn handle_conn(mut s: TcpStream, region: String) {
    let (method, path, hdrs, body) =
        match tokio::time::timeout(Duration::from_secs(5), read_request(&mut s)).await {
            Ok(Ok(req)) => req,
            Ok(Err(413)) => {
                return send_err(
                    &mut s,
                    "413 Payload Too Large",
                    None,
                    Value::Null,
                    -32600,
                    "Payload exceeds 64 KiB limit",
                )
                .await
            }
            Ok(Err(_)) => {
                return send_err(
                    &mut s,
                    "400 Bad Request",
                    None,
                    Value::Null,
                    -32600,
                    "Malformed HTTP request",
                )
                .await
            }
            Err(_) => return,
        };
    let raw_origin = hdrs.get("origin").map(String::as_str);
    let mut wg = LocalWireGuard::new(GuardPolicy::default(), now_epoch_ms());
    let origin_rejection: Option<(i64, String)> = match wg.validate_origin(raw_origin) {
        Ok(_) => None,
        Err(e) => Some((e.rpc_code(), e.to_string())),
    };
    let origin = if origin_rejection.is_none() {
        raw_origin.map(str::trim).filter(|o| !o.is_empty())
    } else {
        None
    };
    if method == "OPTIONS" {
        if let Some((code, msg)) = &origin_rejection {
            return send_err(&mut s, "403 Forbidden", None, Value::Null, *code, msg).await;
        }
        send_http(
            &mut s,
            "204 No Content",
            origin,
            &[
                ("Allow", "POST, OPTIONS"),
                ("MCP-Protocol-Version", MCP_VER),
            ],
            &[],
        )
        .await;
    } else if method == "GET" && path == "/health" {
        send_json(&mut s, "200 OK", origin, &[], &json!({ "status": "ok", "region": region, "protocol_version": MCP_VER, "service": "monaa-guard" })).await;
    } else if method == "GET"
        && (path == "/.well-known/oauth-protected-resource"
            || path == "/mcp/.well-known/oauth-protected-resource")
    {
        send_json(&mut s, "200 OK", origin, &[], &json!({ "resource": "https://mcp.monaa.dev/mcp", "authorization_servers": [], "bearer_methods_supported": [], "scopes_supported": [] })).await;
    } else if path == "/mcp" || path == "/mcp/" {
        if method == "POST" {
            if let Some((code, msg)) = &origin_rejection {
                return send_err(&mut s, "403 Forbidden", None, Value::Null, *code, msg).await;
            }
            handle_post_mcp(&mut s, &mut wg, &hdrs, origin, &body).await;
        } else {
            send_json(&mut s, "405 Method Not Allowed", origin, &[("Allow", "POST, OPTIONS"), ("MCP-Protocol-Version", MCP_VER)], &json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32600, "message": "Method Not Allowed: stateless POST-only MCP server" } })).await;
        }
    } else {
        send_json(
            &mut s,
            "404 Not Found",
            origin,
            &[],
            &json!({ "error": "not_found" }),
        )
        .await;
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut bind =
        std::env::var("MONAA_GUARD_HTTP_BIND").unwrap_or_else(|_| "127.0.0.1:8188".into());
    let mut region = std::env::var("MONAA_REGION").unwrap_or_else(|_| "us-east-1".into());
    let mut i = 1;
    while i + 1 < args.len() {
        if args[i] == "--bind" {
            bind = args[i + 1].clone();
            i += 2;
        } else if args[i] == "--region" {
            region = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    let Ok(addr) = bind.parse::<SocketAddr>() else {
        eprintln!("invalid bind: {bind}");
        return ExitCode::FAILURE;
    };
    let Ok(listener) = TcpListener::bind(addr).await else {
        eprintln!("bind failed: {addr}");
        return ExitCode::FAILURE;
    };
    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let r = region.clone();
            tokio::spawn(async move { handle_conn(stream, r).await });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::handle_conn;
    use std::error::Error;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{timeout, Duration};

    type DynResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

    async fn send_initialize_post(origin: Option<&str>) -> DynResult<(String, String)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                handle_conn(stream, "local-test".to_string()).await;
            }
        });

        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"mg01a-http-test","version":"0.1.0"}}}"#;
        let origin_hdr = match origin {
            Some(val) => format!("Origin: {val}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n{origin_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );

        let raw = timeout(Duration::from_secs(5), async {
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(req.as_bytes()).await?;
            client.flush().await?;
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        })
        .await??;

        let _ = timeout(Duration::from_secs(5), server).await?;
        let text = String::from_utf8(raw)?;
        let (head, resp_body) = text
            .split_once("\r\n\r\n")
            .ok_or("missing HTTP header/body separator")?;
        let status_line = head.lines().next().unwrap_or("").to_string();
        Ok((status_line, resp_body.to_string()))
    }

    #[tokio::test]
    async fn http_mg01a_spoofed_origins_get_403() -> DynResult<()> {
        let cases = [
            "http://localhost.evil.test",
            "http://LOCALHOST.EVIL.TEST",
            "http://localhost.attacker.example:8188",
            "http://127.0.0.1.nip.io",
            "http://127.0.0.1.evil.test:3000",
            "http://localhost@evil.example",
            "http://localhost/evil",
            "http://localhost?next=https://evil.example",
            "http://localhost#frag",
            "http://localhost:",
            "http://localhost:abc",
            "http://localhost:70000",
            "http://localhost http://evil.test",
            "http://localhost,http://evil.test",
            "vscode-webview://evil.example/path",
            "vscode-webview://bad host",
            "vscode-webview://user@evil",
            "cursor://evil/path",
            "cursor://",
        ];
        let mut accepted = Vec::new();
        for case in cases {
            if case.contains('\r') || case.contains('\n') {
                continue;
            }
            let (status_line, resp_body) = send_initialize_post(Some(case)).await?;
            let is_403 = status_line == "HTTP/1.1 403" || status_line.starts_with("HTTP/1.1 403 ");
            if !is_403 || !resp_body.contains("-32022") {
                accepted.push(format!("{case} => status={status_line}"));
            }
        }
        assert_eq!(accepted, Vec::<String>::new());
        Ok(())
    }

    #[tokio::test]
    async fn http_mg01a_benign_origins_not_403() -> DynResult<()> {
        let benign = [
            None,
            Some("http://localhost:3000"),
            Some("http://127.0.0.1:8188"),
            Some("vscode-webview://0a1b2c3d-ext-host"),
        ];
        for origin in benign {
            let (status_line, _resp_body) = send_initialize_post(origin).await?;
            let is_403 = status_line == "HTTP/1.1 403" || status_line.starts_with("HTTP/1.1 403 ");
            assert!(
                !is_403 && status_line.starts_with("HTTP/1.1 200"),
                "expected non-403 200 OK for `{origin:?}`, got `{status_line}`"
            );
        }
        Ok(())
    }

    const MG01BC_INIT_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"mg01bc-http-test","version":"0.1.0"}}}"#;

    struct HttpResponse {
        status_line: String,
        head: String,
        body: String,
    }

    async fn send_raw_http(
        method: &str,
        path: &str,
        origin: Option<&str>,
        content_type: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> DynResult<HttpResponse> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                handle_conn(stream, "local-test".to_string()).await;
            }
        });

        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        if let Some(value) = origin {
            req.push_str(&format!("Origin: {value}\r\n"));
        }
        if let Some(value) = content_type {
            req.push_str(&format!("Content-Type: {value}\r\n"));
        }
        for (name, value) in extra_headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        req.push_str(body);

        let raw = timeout(Duration::from_secs(5), async {
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(req.as_bytes()).await?;
            client.flush().await?;
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        })
        .await??;

        let _ = timeout(Duration::from_secs(5), server).await?;
        let text = String::from_utf8(raw)?;
        let (head, resp_body) = text
            .split_once("\r\n\r\n")
            .ok_or("missing HTTP header/body separator")?;
        let status_line = head.lines().next().unwrap_or("").to_string();

        Ok(HttpResponse {
            status_line,
            head: head.to_string(),
            body: resp_body.to_string(),
        })
    }

    fn header_values(head: &str, name: &str) -> Vec<String> {
        head.lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .filter(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim().to_string())
            .collect()
    }

    fn has_header(head: &str, name: &str) -> bool {
        !header_values(head, name).is_empty()
    }

    fn has_vary_origin(head: &str) -> bool {
        header_values(head, "Vary").iter().any(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("Origin"))
        })
    }

    fn is_status(status_line: &str, code: &str) -> bool {
        status_line == format!("HTTP/1.1 {code}")
            || status_line.starts_with(&format!("HTTP/1.1 {code} "))
    }

    fn collect_forbidden_cors_headers(head: &str) -> Vec<String> {
        [
            "Access-Control-Allow-Origin",
            "Access-Control-Allow-Methods",
            "Access-Control-Allow-Headers",
            "Access-Control-Expose-Headers",
        ]
        .into_iter()
        .filter(|name| has_header(head, name))
        .map(str::to_string)
        .collect()
    }

    #[tokio::test]
    async fn http_mg01b_cors_reflects_valid_origin_without_wildcard() -> DynResult<()> {
        let origin = "http://localhost:3000";
        let resp = send_raw_http(
            "POST",
            "/mcp",
            Some(origin),
            Some("application/json"),
            &[],
            MG01BC_INIT_BODY,
        )
        .await?;

        assert!(
            is_status(&resp.status_line, "200"),
            "expected 200 OK for valid origin, got {} with body {}",
            resp.status_line,
            resp.body
        );

        let acao = header_values(&resp.head, "Access-Control-Allow-Origin");
        assert_eq!(
            acao,
            vec![origin.to_string()],
            "valid Origin must be echoed exactly and must not use wildcard; response head:\n{}",
            resp.head
        );
        assert!(
            !acao.iter().any(|value| value == "*"),
            "wildcard ACAO must not be emitted for credential-capable local MCP responses; response head:\n{}",
            resp.head
        );
        assert!(
            has_vary_origin(&resp.head),
            "responses that depend on Origin must include Vary: Origin; response head:\n{}",
            resp.head
        );

        Ok(())
    }

    #[tokio::test]
    async fn http_mg01b_no_origin_omits_cors_headers() -> DynResult<()> {
        let resp = send_raw_http(
            "POST",
            "/mcp",
            None,
            Some("application/json"),
            &[],
            MG01BC_INIT_BODY,
        )
        .await?;

        assert!(
            is_status(&resp.status_line, "200"),
            "expected 200 OK without Origin, got {} with body {}",
            resp.status_line,
            resp.body
        );

        let present = collect_forbidden_cors_headers(&resp.head);
        assert_eq!(
            present,
            Vec::<String>::new(),
            "requests without Origin must not receive browser CORS headers; response head:\n{}",
            resp.head
        );
        assert!(
            !has_vary_origin(&resp.head),
            "requests without Origin should not vary on Origin; response head:\n{}",
            resp.head
        );

        Ok(())
    }

    #[tokio::test]
    async fn http_mg01b_rejected_origin_403_omits_cors_headers() -> DynResult<()> {
        let resp = send_raw_http(
            "POST",
            "/mcp",
            Some("http://localhost.evil.test"),
            Some("application/json"),
            &[],
            MG01BC_INIT_BODY,
        )
        .await?;

        assert!(
            is_status(&resp.status_line, "403"),
            "expected spoofed Origin to remain blocked with 403, got {} and body {}",
            resp.status_line,
            resp.body
        );
        assert!(
            resp.body.contains("-32022"),
            "Origin rejection must keep JSON-RPC policy error -32022; body {}",
            resp.body
        );

        let present = collect_forbidden_cors_headers(&resp.head);
        assert_eq!(
            present,
            Vec::<String>::new(),
            "rejected Origin responses must not include CORS allow headers; response head:\n{}",
            resp.head
        );

        Ok(())
    }

    #[tokio::test]
    async fn http_mg01b_options_validates_origin_and_omits_wildcard() -> DynResult<()> {
        let allowed_origin = "http://localhost:3000";
        let allowed = send_raw_http("OPTIONS", "/mcp", Some(allowed_origin), None, &[], "").await?;

        assert!(
            is_status(&allowed.status_line, "204"),
            "expected allowed OPTIONS preflight to return 204, got {} with body {}",
            allowed.status_line,
            allowed.body
        );
        assert_eq!(
            header_values(&allowed.head, "Access-Control-Allow-Origin"),
            vec![allowed_origin.to_string()],
            "allowed preflight must echo the validated Origin exactly; response head:\n{}",
            allowed.head
        );
        assert!(
            !header_values(&allowed.head, "Access-Control-Allow-Origin")
                .iter()
                .any(|value| value == "*"),
            "allowed preflight must not use wildcard ACAO; response head:\n{}",
            allowed.head
        );
        assert!(
            has_vary_origin(&allowed.head),
            "allowed preflight must include Vary: Origin; response head:\n{}",
            allowed.head
        );
        assert!(
            has_header(&allowed.head, "Access-Control-Allow-Methods"),
            "allowed preflight should include Access-Control-Allow-Methods; response head:\n{}",
            allowed.head
        );
        assert!(
            has_header(&allowed.head, "Access-Control-Allow-Headers"),
            "allowed preflight should include Access-Control-Allow-Headers; response head:\n{}",
            allowed.head
        );

        let rejected = send_raw_http(
            "OPTIONS",
            "/mcp",
            Some("http://localhost.evil.test"),
            None,
            &[],
            "",
        )
        .await?;

        assert!(
            is_status(&rejected.status_line, "403"),
            "spoofed preflight Origin must be rejected, got {} with body {}",
            rejected.status_line,
            rejected.body
        );
        let rejected_cors = collect_forbidden_cors_headers(&rejected.head);
        assert_eq!(
            rejected_cors,
            Vec::<String>::new(),
            "rejected preflight must not include CORS allow headers; response head:\n{}",
            rejected.head
        );

        Ok(())
    }

    #[tokio::test]
    async fn http_mg01c_rejects_missing_and_non_json_content_type() -> DynResult<()> {
        let cases = [
            ("missing", None),
            ("empty", Some("")),
            ("text_plain", Some("text/plain")),
            ("form_urlencoded", Some("application/x-www-form-urlencoded")),
            (
                "multipart_form_data",
                Some("multipart/form-data; boundary=abc"),
            ),
            ("json_suffix", Some("application/json-patch+json")),
        ];

        let mut failures = Vec::new();

        for (label, content_type) in cases {
            let resp = send_raw_http(
                "POST",
                "/mcp",
                Some("http://localhost:3000"),
                content_type,
                &[],
                MG01BC_INIT_BODY,
            )
            .await?;

            if !is_status(&resp.status_line, "415") {
                failures.push(format!(
                    "{label}: expected 415 Unsupported Media Type, got {} with body {}",
                    resp.status_line, resp.body
                ));
                continue;
            }

            if !resp.body.to_ascii_lowercase().contains("content-type")
                && !resp
                    .body
                    .to_ascii_lowercase()
                    .contains("unsupported media type")
            {
                failures.push(format!(
                    "{label}: expected response body to identify Content-Type/media-type rejection, got {}",
                    resp.body
                ));
            }
        }

        assert_eq!(
            failures,
            Vec::<String>::new(),
            "Content-Type rejection failures: {failures:#?}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn http_mg01c_accepts_json_content_type_with_parameters() -> DynResult<()> {
        let cases = [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "Application/JSON; Charset=UTF-8",
            " application/json ; charset=utf-8 ",
        ];

        for content_type in cases {
            let resp = send_raw_http(
                "POST",
                "/mcp",
                Some("http://localhost:3000"),
                Some(content_type),
                &[],
                MG01BC_INIT_BODY,
            )
            .await?;

            assert!(
                is_status(&resp.status_line, "200"),
                "expected JSON Content-Type {content_type} to remain accepted, got {} with body {}",
                resp.status_line,
                resp.body
            );
        }

        Ok(())
    }

    #[tokio::test]
    async fn http_mg01c_origin_rejection_precedes_content_type_rejection() -> DynResult<()> {
        let resp = send_raw_http(
            "POST",
            "/mcp",
            Some("http://localhost.evil.test"),
            Some("text/plain"),
            &[],
            MG01BC_INIT_BODY,
        )
        .await?;

        assert!(
            is_status(&resp.status_line, "403"),
            "Origin rejection must run before Content-Type rejection, got {} with body {}",
            resp.status_line,
            resp.body
        );
        assert!(
            resp.body.contains("-32022"),
            "spoofed Origin must still produce policy error -32022 before Content-Type handling; body {}",
            resp.body
        );

        Ok(())
    }

    #[tokio::test]
    async fn http_mg12_preserves_input_required_result_type_through_http() -> DynResult<()> {
        let body = r#"{"jsonrpc":"2.0","id":201,"method":"tools/call","params":{"name":"monaa_connect","arguments":{},"_meta":{"io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}}}}"#;
        let resp = send_raw_http(
            "POST",
            "/mcp",
            Some("http://localhost:3000"),
            Some("application/json"),
            &[],
            body,
        )
        .await?;

        assert!(
            is_status(&resp.status_line, "200"),
            "expected HTTP 200 for monaa_connect elicitation request, got {} with body {}",
            resp.status_line,
            resp.body
        );

        let json = serde_json::from_str::<serde_json::Value>(&resp.body)?;
        assert_eq!(
            json.pointer("/id"),
            Some(&serde_json::json!(201)),
            "JSON-RPC id must be preserved; body {}",
            resp.body
        );
        assert_eq!(
            json.pointer("/result/resultType"),
            Some(&serde_json::json!("inputRequired")),
            "HTTP wrapper must preserve monaa_connect elicitation resultType instead of overwriting it; body {}",
            resp.body
        );
        assert_eq!(
            json.pointer("/result/method"),
            Some(&serde_json::json!("elicitation/create")),
            "HTTP wrapper must preserve the elicitation method; body {}",
            resp.body
        );

        Ok(())
    }

    #[tokio::test]
    async fn http_mg12_complete_connect_result_stays_complete_through_http() -> DynResult<()> {
        let body = r#"{"jsonrpc":"2.0","id":202,"method":"tools/call","params":{"name":"monaa_connect","arguments":{"plan":"free_local"}}}"#;
        let resp = send_raw_http(
            "POST",
            "/mcp",
            Some("http://localhost:3000"),
            Some("application/json"),
            &[],
            body,
        )
        .await?;

        assert!(
            is_status(&resp.status_line, "200"),
            "expected HTTP 200 for monaa_connect complete request, got {} with body {}",
            resp.status_line,
            resp.body
        );

        let json = serde_json::from_str::<serde_json::Value>(&resp.body)?;
        assert_eq!(
            json.pointer("/id"),
            Some(&serde_json::json!(202)),
            "JSON-RPC id must be preserved; body {}",
            resp.body
        );
        assert_eq!(
            json.pointer("/result/resultType"),
            Some(&serde_json::json!("complete")),
            "explicit complete monaa_connect result must stay complete; body {}",
            resp.body
        );
        assert_eq!(
            json.pointer("/result/isError"),
            Some(&serde_json::json!(false)),
            "complete monaa_connect response should not be an error; body {}",
            resp.body
        );
        assert_eq!(
            json.pointer("/result/structuredContent/status"),
            Some(&serde_json::json!("configured")),
            "free_local monaa_connect should return configured structured content; body {}",
            resp.body
        );

        Ok(())
    }
}
