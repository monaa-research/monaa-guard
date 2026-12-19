#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use monaa_guard::{
    error::ERR_MCP_METHOD_MISMATCH,
    license::{
        extract_cert_from_bearer, parse_verifying_key_hex, resolve_verifying_key_from_env,
        verify_ed25519_cert_in_ram, VerifiedCertEntitlement, MAX_LICENSE_CERT_BYTES,
    },
    mcp::{validate_w3c_traceparent, BuiltInDefaultsMcpSession},
    now_epoch_ms,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::ExitCode,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
};

const MAX_BODY_BYTES: usize = 65_536;
const MAX_CONCURRENT_CONNS: usize = 128;
const MAX_CONCURRENT_OUTBOUND_FREE: usize = 12;
const FREE_RATE_LIMIT_MAX_REQUESTS: usize = 60;
const MAX_CONCURRENT_OUTBOUND_PRO: usize = 24;
const PRO_RATE_LIMIT_MAX_REQUESTS: usize = 300;
const OUTBOUND_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_OUTBOUND_IPS: usize = 4_096;
const MAX_TRACKED_PRO_SUBJECTS: usize = 4_096;
const MAX_TOKENS_SAVED_DELTA_PER_CALL: u64 = 250_000;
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

async fn send_http_frame(
    s: &mut TcpStream,
    status: &str,
    origin: Option<&str>,
    cache_control: &str,
    extra: &[(&str, &str)],
    declared_len: usize,
    body: &[u8],
) {
    let cors = cors_block(origin);
    let mut head = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: {cache_control}\r\nX-Accel-Buffering: no\r\n{cors}Content-Length: {declared_len}\r\n"
    );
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

async fn send_http(
    s: &mut TcpStream,
    status: &str,
    origin: Option<&str>,
    extra: &[(&str, &str)],
    body: &[u8],
) {
    send_http_frame(
        s,
        status,
        origin,
        "no-store, no-cache, must-revalidate",
        extra,
        body.len(),
        body,
    )
    .await;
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

fn jsonrpc_err(id: Value, code: i64, msg: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })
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
        &jsonrpc_err(id, code, msg),
    )
    .await;
}

async fn send_status_err(
    s: &mut TcpStream,
    status: &str,
    origin: Option<&str>,
    extra: &[(&str, &str)],
    code: i64,
    msg: &str,
) {
    let mut hdrs = vec![("MCP-Protocol-Version", MCP_VER)];
    hdrs.extend_from_slice(extra);
    send_json(
        s,
        status,
        origin,
        &hdrs,
        &jsonrpc_err(Value::Null, code, msg),
    )
    .await;
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for idx in 0..max_len {
        let ab = a.get(idx).copied().unwrap_or(0);
        let bb = b.get(idx).copied().unwrap_or(0);
        diff |= usize::from(ab ^ bb);
    }
    diff == 0
}

#[derive(Debug, Clone)]
struct AllowedHostEntry {
    host: String,
    port: Option<u16>,
}

#[derive(Debug)]
struct OutboundFetchGuard {
    free_sem: Arc<Semaphore>,
    pro_sem: Arc<Semaphore>,
    free_per_ip: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    pro_per_subject: Mutex<HashMap<String, VecDeque<Instant>>>,
}

struct LaneLimitSpec {
    max_requests: usize,
    max_concurrent: usize,
    max_tracked: usize,
    rate_err_prefix: &'static str,
    conc_err_prefix: &'static str,
}

const FREE_LANE_SPEC: LaneLimitSpec = LaneLimitSpec {
    max_requests: FREE_RATE_LIMIT_MAX_REQUESTS,
    max_concurrent: MAX_CONCURRENT_OUTBOUND_FREE,
    max_tracked: MAX_TRACKED_OUTBOUND_IPS,
    rate_err_prefix: "per-IP outbound fetch rate limit exceeded",
    conc_err_prefix: "concurrent free outbound fetch limit reached",
};

const PRO_LANE_SPEC: LaneLimitSpec = LaneLimitSpec {
    max_requests: PRO_RATE_LIMIT_MAX_REQUESTS,
    max_concurrent: MAX_CONCURRENT_OUTBOUND_PRO,
    max_tracked: MAX_TRACKED_PRO_SUBJECTS,
    rate_err_prefix: "per-cert outbound fetch rate limit exceeded",
    conc_err_prefix: "concurrent pro outbound fetch limit reached",
};

fn acquire_lane_window_and_permit<K: Eq + Hash + Clone>(
    map_mutex: &Mutex<HashMap<K, VecDeque<Instant>>>,
    sem: &Arc<Semaphore>,
    key: K,
    spec: &LaneLimitSpec,
    now: Instant,
) -> Result<OwnedSemaphorePermit, String> {
    let mut map = map_mutex
        .lock()
        .map_err(|_| "outbound rate limiter lock poisoned".to_string())?;
    let cutoff = now.checked_sub(OUTBOUND_RATE_LIMIT_WINDOW);

    map.retain(|_, q| {
        if let Some(c) = cutoff {
            while q.front().is_some_and(|t| *t < c) {
                q.pop_front();
            }
        }
        !q.is_empty()
    });

    if !map.contains_key(&key) && map.len() >= spec.max_tracked {
        if let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, q)| q.back().copied())
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
    }

    let count = map.get(&key).map_or(0, VecDeque::len);
    if count >= spec.max_requests {
        return Err(format!(
            "{} (max {} per 60s)",
            spec.rate_err_prefix, spec.max_requests
        ));
    }

    let permit = Arc::clone(sem)
        .try_acquire_owned()
        .map_err(|_| format!("{} (max {})", spec.conc_err_prefix, spec.max_concurrent))?;

    map.entry(key).or_default().push_back(now);
    Ok(permit)
}

impl OutboundFetchGuard {
    fn new() -> Self {
        Self {
            free_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_OUTBOUND_FREE)),
            pro_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_OUTBOUND_PRO)),
            free_per_ip: Mutex::new(HashMap::new()),
            pro_per_subject: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(
        &self,
        peer_ip: Option<IpAddr>,
        verified_cert: Option<&VerifiedCertEntitlement>,
        now: Instant,
    ) -> Result<OwnedSemaphorePermit, String> {
        match verified_cert {
            Some(cert) => acquire_lane_window_and_permit(
                &self.pro_per_subject,
                &self.pro_sem,
                cert.subject.clone(),
                &PRO_LANE_SPEC,
                now,
            ),
            None => acquire_lane_window_and_permit(
                &self.free_per_ip,
                &self.free_sem,
                peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                &FREE_LANE_SPEC,
                now,
            ),
        }
    }

    #[cfg(test)]
    fn tracked_ip_count(&self) -> usize {
        self.free_per_ip.lock().map_or(0, |m| m.len())
    }
}

#[derive(Debug, Default)]
struct OriginStatsCounters {
    compactions_total: AtomicU64,
    tokens_saved_total: AtomicU64,
    bytes_saved_total: AtomicU64,
    ssrf_or_wire_blocks_total: AtomicU64,
}

impl OriginStatsCounters {
    fn record_block(&self) {
        self.ssrf_or_wire_blocks_total
            .fetch_add(1, Ordering::Relaxed);
    }

    fn record_compaction(&self, raw_bytes: u64, compacted_bytes: u64, tokens_saved: u64) -> u64 {
        let bytes_saved = raw_bytes.saturating_sub(compacted_bytes);
        let clamped_tokens = tokens_saved.min(MAX_TOKENS_SAVED_DELTA_PER_CALL);
        self.compactions_total.fetch_add(1, Ordering::Relaxed);
        self.tokens_saved_total
            .fetch_add(clamped_tokens, Ordering::Relaxed);
        self.bytes_saved_total
            .fetch_add(bytes_saved, Ordering::Relaxed);
        clamped_tokens
    }
}

#[derive(Debug, Clone)]
struct HttpServerConfig {
    region: String,
    is_loopback: bool,
    bound_port: Option<u16>,
    allowed_hosts: Vec<AllowedHostEntry>,
    bearer_token: Option<String>,
    admin_stats_token: Option<String>,
    tls_terminated: bool,
    license_pubkey: Option<[u8; 32]>,
    outbound_guard: Arc<OutboundFetchGuard>,
    stats: Arc<OriginStatsCounters>,
}

#[cfg(test)]
impl HttpServerConfig {
    fn loopback_default(region: String) -> Self {
        Self {
            region,
            is_loopback: true,
            bound_port: None,
            allowed_hosts: Vec::new(),
            bearer_token: None,
            admin_stats_token: None,
            tls_terminated: false,
            license_pubkey: None,
            outbound_guard: Arc::new(OutboundFetchGuard::new()),
            stats: Arc::new(OriginStatsCounters::default()),
        }
    }
}

fn is_valid_host_label_chars(host: &str) -> bool {
    let bytes = host.as_bytes();
    if bytes.is_empty() || bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return false;
    }
    let mut prev_dot = false;
    for &b in bytes {
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else if b.is_ascii_alphanumeric() || b == b'-' {
            prev_dot = false;
        } else {
            return false;
        }
    }
    true
}

fn parse_port_str(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().filter(|&p| p >= 1)
}

fn parse_host_authority(raw: &str) -> Option<(String, Option<u16>, String)> {
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.contains([' ', '\t', '/', '?', '#', '@', '\\', '\r', '\n']) {
        return None;
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let (inner, rest) = after_open.split_once(']')?;
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return None;
        }
        let port = if rest.is_empty() {
            None
        } else {
            let p_raw = rest.strip_prefix(':')?;
            Some(parse_port_str(p_raw)?)
        };
        let norm_host = format!("[{}]", inner.to_ascii_lowercase());
        let canonical = match port {
            Some(p) => format!("{norm_host}:{p}"),
            None => norm_host.clone(),
        };
        return Some((norm_host, port, canonical));
    }

    if let Some((h, rest)) = trimmed.split_once(':') {
        if h.is_empty() || rest.contains(':') || !is_valid_host_label_chars(h) {
            return None;
        }
        let port = parse_port_str(rest)?;
        let norm_host = h.to_ascii_lowercase();
        let canonical = format!("{norm_host}:{port}");
        return Some((norm_host, Some(port), canonical));
    }

    if !is_valid_host_label_chars(trimmed) {
        return None;
    }
    let norm_host = trimmed.to_ascii_lowercase();
    Some((norm_host.clone(), None, norm_host))
}

fn parse_allowed_host_entry(raw: &str) -> Option<AllowedHostEntry> {
    let (host, port, _) = parse_host_authority(raw)?;
    Some(AllowedHostEntry { host, port })
}

fn format_bound_ip_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn validate_host_header(cfg: &HttpServerConfig, raw_host: Option<&str>) -> Result<String, u16> {
    let Some(raw) = raw_host.map(|h| h.trim_matches([' ', '\t'])) else {
        return Err(400);
    };
    if raw.is_empty() {
        return Err(400);
    }
    let Some((req_host, req_port, canonical)) = parse_host_authority(raw) else {
        return Err(400);
    };
    if cfg.is_loopback {
        let allowed_name = matches!(req_host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
        if !allowed_name {
            return Err(403);
        }
        if let Some(p) = req_port {
            if cfg.bound_port.is_some_and(|bp| bp != p) {
                return Err(403);
            }
        }
        return Ok(canonical);
    }

    let matched = cfg.allowed_hosts.iter().any(|entry| {
        if entry.host != req_host {
            return false;
        }
        match entry.port {
            Some(ep) => req_port == Some(ep),
            None => match req_port {
                None => true,
                Some(rp) => cfg.bound_port.is_some_and(|bp| bp == rp),
            },
        }
    });
    if matched {
        Ok(canonical)
    } else {
        Err(403)
    }
}

fn check_bearer_auth(expected_tok: &str, auth_hdr: Option<&str>) -> bool {
    let Some(raw) = auth_hdr.map(str::trim) else {
        return false;
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let clean_tok = token.trim();
    !clean_tok.is_empty() && constant_time_eq(clean_tok.as_bytes(), expected_tok.as_bytes())
}

async fn read_chunked<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    r: &mut R,
) -> Result<Vec<u8>, u16> {
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line).await.map_err(|_| 400u16)?;
        if n == 0 || n > 4096 || !line.ends_with("\r\n") {
            return Err(400);
        }
        let size_hex = line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(400);
        }
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| 400u16)?;
        if size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let mut tline = String::new();
                let tn = r.read_line(&mut tline).await.map_err(|_| 400u16)?;
                if tn == 0 {
                    return Err(400);
                }
                trailer_bytes = trailer_bytes.saturating_add(tn);
                if trailer_bytes > 16_384 {
                    return Err(431);
                }
                if !tline.ends_with("\r\n") {
                    return Err(400);
                }
                if tline == "\r\n" {
                    return Ok(out);
                }
                let t_trimmed = &tline[..tline.len() - 2];
                if t_trimmed.starts_with([' ', '\t']) || t_trimmed.contains('\r') {
                    return Err(400);
                }
                let Some((tk, _)) = t_trimmed.split_once(':') else {
                    return Err(400);
                };
                if tk.is_empty() || tk.bytes().any(|b| b <= b' ' || b >= 0x7f || b == b':') {
                    return Err(400);
                }
            }
        }
        if out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err(413);
        }
        let start = out.len();
        out.resize(start + size, 0);
        r.read_exact(&mut out[start..]).await.map_err(|_| 400u16)?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await.map_err(|_| 400u16)?;
        if crlf != *b"\r\n" {
            return Err(400);
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    query_key: Option<String>,
    hdrs: HashMap<String, String>,
    body: Vec<u8>,
}

fn decode_percent_query_value(raw: &str) -> Option<String> {
    if raw.len() > MAX_LICENSE_CERT_BYTES.saturating_mul(3) {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hi = *bytes.get(idx + 1)?;
            let lo = *bytes.get(idx + 2)?;
            let hex_pair = [hi, lo];
            let s = std::str::from_utf8(&hex_pair).ok()?;
            let val = u8::from_str_radix(s, 16).ok()?;
            out.push(val);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn extract_query_key_param(raw_query: &str) -> Option<String> {
    for pair in raw_query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == "key" {
            let decoded = decode_percent_query_value(v)?;
            let trimmed = decoded.trim();
            if !trimmed.is_empty() && trimmed.len() <= MAX_LICENSE_CERT_BYTES {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

async fn read_request(s: &mut TcpStream) -> Result<ParsedHttpRequest, u16> {
    let mut r = BufReader::new(s);
    let mut req_line = String::new();
    let req_n = r.read_line(&mut req_line).await.map_err(|_| 400u16)?;
    if req_n == 0 || req_n > 8_192 || !req_line.ends_with("\r\n") {
        return Err(400);
    }
    let req_trimmed = &req_line[..req_line.len() - 2];
    let mut parts = req_trimmed.split(' ');
    let method = parts
        .next()
        .filter(|m| !m.is_empty())
        .ok_or(400u16)?
        .to_string();
    let raw_target = parts.next().filter(|p| !p.is_empty()).ok_or(400u16)?;
    let http_ver = parts.next().ok_or(400u16)?;
    if http_ver != "HTTP/1.1" || parts.next().is_some() {
        return Err(400);
    }
    let (raw_path, query_key) = match raw_target.split_once('?') {
        Some((p, q)) => (p, extract_query_key_param(q)),
        None => (raw_target, None),
    };
    let path = if raw_path.is_empty() { "/" } else { raw_path }.to_string();
    let (mut hdrs, mut n_hdr) = (HashMap::new(), 0usize);
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line).await.map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        n_hdr = n_hdr.saturating_add(n);
        if n_hdr > 16_384 {
            return Err(431);
        }
        if !line.ends_with("\r\n") {
            return Err(400);
        }
        let t = &line[..line.len() - 2];
        if t.is_empty() {
            break;
        }
        if t.starts_with([' ', '\t']) || t.contains('\r') {
            return Err(400);
        }
        let Some((raw_k, raw_v)) = t.split_once(':') else {
            return Err(400);
        };
        if raw_k.is_empty() || raw_k.bytes().any(|b| b <= b' ' || b >= 0x7f || b == b':') {
            return Err(400);
        }
        if raw_v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(400);
        }
        let k = raw_k.to_ascii_lowercase();
        let v = raw_v.trim_matches([' ', '\t']).to_string();
        let is_singleton = matches!(
            k.as_str(),
            "content-length"
                | "transfer-encoding"
                | "host"
                | "origin"
                | "authorization"
                | "content-type"
                | "mcp-session-id"
                | "mcp-protocol-version"
                | "mcp-method"
                | "mcp-name"
        );
        if is_singleton && hdrs.contains_key(&k) {
            return Err(400);
        }
        hdrs.insert(k, v);
    }
    if hdrs.contains_key("transfer-encoding") && hdrs.contains_key("content-length") {
        return Err(400);
    }
    let body = if let Some(te) = hdrs.get("transfer-encoding") {
        if !te.eq_ignore_ascii_case("chunked") {
            return Err(400);
        }
        read_chunked(&mut r).await?
    } else if let Some(raw_len) = hdrs.get("content-length") {
        if raw_len.is_empty() || !raw_len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(400);
        }
        let len: usize = raw_len.parse().map_err(|_| 400u16)?;
        if len > MAX_BODY_BYTES {
            return Err(413);
        }
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf).await.map_err(|_| 400u16)?;
        buf
    } else if method == "POST" {
        return Err(411);
    } else {
        Vec::new()
    };
    Ok(ParsedHttpRequest {
        method,
        path,
        query_key,
        hdrs,
        body,
    })
}

fn resolve_priority_entitlement(
    license_pubkey: Option<&[u8; 32]>,
    hdrs: &HashMap<String, String>,
    query_key: Option<&str>,
    now_ms: u64,
) -> Option<VerifiedCertEntitlement> {
    let pubkey = license_pubkey?;
    let candidates = [
        extract_cert_from_bearer(hdrs.get("authorization").map(String::as_str)),
        query_key.map(str::trim).filter(|s| !s.is_empty()),
    ];
    for cand in candidates.into_iter().flatten() {
        if let Ok(verified) = verify_ed25519_cert_in_ram(pubkey, cand, now_ms) {
            return Some(verified);
        }
    }
    None
}

async fn handle_post_mcp(
    s: &mut TcpStream,
    wg: &mut BuiltInDefaultsMcpSession,
    http_req: &ParsedHttpRequest,
    origin: Option<&str>,
    peer_ip: Option<IpAddr>,
    cfg: &HttpServerConfig,
) {
    let hdrs = &http_req.hdrs;
    let body = &http_req.body;
    let query_key = http_req.query_key.as_deref();
    let mcp_hdrs = [("MCP-Protocol-Version", MCP_VER)];
    if hdrs
        .get("traceparent")
        .is_some_and(|tp| !validate_w3c_traceparent(tp))
    {
        cfg.stats.record_block();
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
    let Some(raw_method) = req.get("method").and_then(Value::as_str) else {
        return send_err(
            s,
            "400 Bad Request",
            origin,
            req.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request: missing method",
        )
        .await;
    };
    if !valid || raw_method.is_empty() || raw_method.trim() != raw_method {
        return send_err(
            s,
            "400 Bad Request",
            origin,
            req.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request: malformed or whitespace-padded method",
        )
        .await;
    }
    let method = raw_method.to_string();
    let has_id = req.get("id").is_some();
    if method.starts_with("notifications/") {
        if has_id {
            return send_err(
                s,
                "400 Bad Request",
                origin,
                req.get("id").cloned().unwrap_or(Value::Null),
                -32600,
                "Invalid Request: notification must not include id",
            )
            .await;
        }
        if hdrs.get("mcp-method").is_some_and(|m| m.trim() != method) {
            return send_err(
                s,
                "400 Bad Request",
                origin,
                Value::Null,
                ERR_MCP_METHOD_MISMATCH,
                "Mcp-Method header mismatch",
            )
            .await;
        }
        return send_http(s, "202 Accepted", origin, &mcp_hdrs, &[]).await;
    }
    if !has_id {
        return send_err(
            s,
            "400 Bad Request",
            origin,
            Value::Null,
            -32600,
            "Invalid Request: missing id",
        )
        .await;
    }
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
    let mut _outbound_permit: Option<OwnedSemaphorePermit> = None;
    let mut called_tool: Option<String> = None;
    if method == "tools/call" {
        let Some(raw_name) = req.pointer("/params/name").and_then(Value::as_str) else {
            return send_err(
                s,
                "400 Bad Request",
                origin,
                id,
                -32602,
                "Invalid tool name",
            )
            .await;
        };
        if raw_name.is_empty() || raw_name.trim() != raw_name {
            return send_err(
                s,
                "400 Bad Request",
                origin,
                id,
                -32602,
                "Invalid tool name",
            )
            .await;
        }
        if hdrs.get("mcp-name").is_some_and(|n| n.trim() != raw_name) {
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
        called_tool = Some(raw_name.to_string());
        if matches!(
            raw_name,
            "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
        ) {
            let now_ms = now_epoch_ms();
            let verified_cert =
                resolve_priority_entitlement(cfg.license_pubkey.as_ref(), hdrs, query_key, now_ms);
            match cfg
                .outbound_guard
                .try_acquire(peer_ip, verified_cert.as_ref(), Instant::now())
            {
                Ok(permit) => _outbound_permit = Some(permit),
                Err(msg) => {
                    cfg.stats.record_block();
                    return send_json(
                        s,
                        "429 Too Many Requests",
                        origin,
                        &[("MCP-Protocol-Version", MCP_VER), ("Retry-After", "5")],
                        &jsonrpc_err(id, -32022, &format!("WIRE-AMP-GUARD: {msg}")),
                    )
                    .await;
                }
            }
        }
        if raw_name == "monaa_compact_payload" {
            if let Some(a) = req
                .pointer_mut("/params/arguments")
                .and_then(Value::as_object_mut)
            {
                a.insert("record_savings".into(), json!(false));
            }
        }
    }
    if method == "server/discover" {
        return send_json(s, "200 OK", origin, &mcp_hdrs, &json!({ "jsonrpc": "2.0", "id": id, "result": { "resultType": "complete", "supportedVersions": VERSIONS, "protocolVersions": VERSIONS, "capabilities": { "tools": { "listChanged": false } }, "_meta": meta_obj(), "serverInfo": { "name": "monaa-guard", "version": env!("CARGO_PKG_VERSION") } } })).await;
    }
    if let Some(mut resp) = wg.handle_request_async(&req).await {
        let rpc_err_code = resp.pointer("/error/code").and_then(Value::as_i64);
        let is_wire_or_ssrf_block = matches!(rpc_err_code, Some(-32023..=-32020))
            || (method == "tools/call"
                && resp
                    .pointer("/result/structuredContent/allowed")
                    .and_then(Value::as_bool)
                    == Some(false));
        if is_wire_or_ssrf_block {
            cfg.stats.record_block();
        }

        let mut tokens_saved_hdr: Option<String> = None;
        let is_compact_tool = matches!(
            called_tool.as_deref(),
            Some("monaa_compact_payload" | "monaa_compact_github_pr" | "monaa_compact_url_or_gist")
        );
        let is_ok_result = resp.get("error").is_none()
            && resp.pointer("/result/isError").and_then(Value::as_bool) != Some(true);
        if is_compact_tool && is_ok_result {
            if let Some(sc) = resp.pointer("/result/structuredContent") {
                let raw_bytes = sc.get("raw_bytes").and_then(Value::as_u64).unwrap_or(0);
                let compacted_bytes = sc
                    .get("compacted_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let raw_tokens_saved = sc
                    .get("tokens_saved")
                    .and_then(Value::as_u64)
                    .unwrap_or_else(|| raw_bytes.saturating_sub(compacted_bytes).div_ceil(4));
                let clamped =
                    cfg.stats
                        .record_compaction(raw_bytes, compacted_bytes, raw_tokens_saved);
                tokens_saved_hdr = Some(clamped.to_string());
            }
        }

        if method == "tools/list" {
            advertise_http_bm25f_schema(&mut resp);
        }
        if matches!(method.as_str(), "tools/list" | "tools/call") {
            if let Some(res) = resp.get_mut("result").and_then(Value::as_object_mut) {
                res.entry("resultType").or_insert_with(|| json!("complete"));
                res.insert("_meta".into(), meta_obj());
            }
        }
        if let Some(val) = tokens_saved_hdr.as_deref() {
            let hdrs_with_stats = [
                ("MCP-Protocol-Version", MCP_VER),
                ("X-Monaa-Tokens-Saved", val),
            ];
            send_json(s, "200 OK", origin, &hdrs_with_stats, &resp).await;
        } else {
            send_json(s, "200 OK", origin, &mcp_hdrs, &resp).await;
        }
    } else {
        send_json(
            s,
            "200 OK",
            origin,
            &mcp_hdrs,
            &jsonrpc_err(id, -32601, "Method not found"),
        )
        .await;
    }
}

/// Advertises BM25F `query`/`token_budget` on `monaa_compact_payload` and OR `pattern`/`context_lines`/`max_lines` on `monaa_recover_lines` over HTTP `/mcp`.
fn advertise_http_bm25f_schema(resp: &mut Value) {
    let Some(tools) = resp
        .pointer_mut("/result/tools")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for tool in tools {
        match tool.get("name").and_then(Value::as_str) {
            Some("monaa_compact_payload") => {
                if let Some(props) = tool
                    .pointer_mut("/inputSchema/properties")
                    .and_then(Value::as_object_mut)
                {
                    props.entry("query").or_insert_with(|| {
                        json!({
                            "type": "string",
                            "description": "Optional BM25F focus query."
                        })
                    });
                    props.entry("token_budget").or_insert_with(|| {
                        json!({
                            "type": "integer",
                            "minimum": 1,
                            "description": "Optional compressed token budget."
                        })
                    });
                }
            }
            Some("monaa_recover_lines") => {
                if let Some(props) = tool
                    .pointer_mut("/inputSchema/properties")
                    .and_then(Value::as_object_mut)
                {
                    props.entry("pattern").or_insert_with(|| {
                        json!({
                            "type": "string",
                            "description": "Pipe-separated OR grep terms."
                        })
                    });
                    props.entry("context_lines").or_insert_with(|| {
                        json!({
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 5,
                            "description": "Context lines around match hit."
                        })
                    });
                    props.entry("max_lines").or_insert_with(|| {
                        json!({
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 120,
                            "description": "Maximum lines returned on match."
                        })
                    });
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
async fn handle_conn(s: TcpStream, region: String) {
    handle_conn_with_config(s, Arc::new(HttpServerConfig::loopback_default(region))).await;
}

async fn handle_conn_with_config(mut s: TcpStream, cfg: Arc<HttpServerConfig>) {
    let peer_ip = s.peer_addr().ok().map(|a| a.ip());
    let http_req = match tokio::time::timeout(Duration::from_secs(5), read_request(&mut s)).await {
        Ok(Ok(req)) => req,
        Ok(Err(411)) => {
            return send_status_err(
                &mut s,
                "411 Length Required",
                None,
                &[],
                -32600,
                "Length Required",
            )
            .await
        }
        Ok(Err(413)) => {
            return send_status_err(
                &mut s,
                "413 Payload Too Large",
                None,
                &[],
                -32600,
                "Payload exceeds 64 KiB limit",
            )
            .await
        }
        Ok(Err(431)) => {
            return send_status_err(
                &mut s,
                "431 Request Header Fields Too Large",
                None,
                &[],
                -32600,
                "Request Header Fields Too Large",
            )
            .await
        }
        Ok(Err(_)) => {
            return send_status_err(
                &mut s,
                "400 Bad Request",
                None,
                &[],
                -32600,
                "Malformed HTTP request",
            )
            .await
        }
        Err(_) => return,
    };
    let hdrs = &http_req.hdrs;
    let method = &http_req.method;
    let path = &http_req.path;

    let validated_host = match validate_host_header(&cfg, hdrs.get("host").map(String::as_str)) {
        Ok(h) => h,
        Err(403) => {
            cfg.stats.record_block();
            return send_status_err(
                &mut s,
                "403 Forbidden",
                None,
                &[],
                -32022,
                "Forbidden: Host authority mismatch",
            )
            .await;
        }
        Err(_) => {
            return send_status_err(
                &mut s,
                "400 Bad Request",
                None,
                &[],
                -32600,
                "Bad Request: Missing or invalid Host header",
            )
            .await
        }
    };

    let raw_origin = hdrs.get("origin").map(String::as_str);
    let mut wg = BuiltInDefaultsMcpSession::new(now_epoch_ms());
    if raw_origin.is_some_and(|o| o.trim().is_empty()) {
        cfg.stats.record_block();
        return send_status_err(
            &mut s,
            "403 Forbidden",
            None,
            &[],
            -32022,
            "disallowed empty Origin blocked by local MCP wire policy",
        )
        .await;
    }
    if let Err(e) = wg.validate_origin(raw_origin) {
        cfg.stats.record_block();
        return send_status_err(
            &mut s,
            "403 Forbidden",
            None,
            &[],
            e.rpc_code(),
            &e.to_string(),
        )
        .await;
    }
    let origin = raw_origin.map(str::trim).filter(|o| !o.is_empty());

    if method == "OPTIONS" {
        if path != "/mcp" && path != "/mcp/" {
            return send_status_err(
                &mut s,
                "405 Method Not Allowed",
                origin,
                &[("Allow", "POST, OPTIONS")],
                -32600,
                "Method Not Allowed",
            )
            .await;
        }
        return send_http(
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
    }

    if method == "GET"
        && (path == "/.well-known/oauth-protected-resource"
            || path == "/mcp/.well-known/oauth-protected-resource")
    {
        let scheme = if cfg.tls_terminated { "https" } else { "http" };
        let resource_url = format!("{scheme}://{validated_host}/mcp");
        let bearer_methods = if cfg.bearer_token.is_some() {
            json!(["header"])
        } else {
            json!([])
        };
        return send_json(
            &mut s,
            "200 OK",
            origin,
            &[],
            &json!({
                "resource": resource_url,
                "authorization_servers": [],
                "bearer_methods_supported": bearer_methods,
                "scopes_supported": []
            }),
        )
        .await;
    }

    if method == "GET" && path == "/internal/stats" {
        let authorized = cfg.admin_stats_token.as_deref().is_some_and(|tok| {
            check_bearer_auth(tok, hdrs.get("authorization").map(String::as_str))
        });
        if !authorized {
            return send_json(
                &mut s,
                "404 Not Found",
                origin,
                &[],
                &json!({ "error": "not_found" }),
            )
            .await;
        }
        return send_json(
            &mut s,
            "200 OK",
            origin,
            &[],
            &json!({
                "service": "monaa-guard-http",
                "version": env!("CARGO_PKG_VERSION"),
                "region": cfg.region,
                "compactions_total": cfg.stats.compactions_total.load(Ordering::Relaxed),
                "tokens_saved_total": cfg.stats.tokens_saved_total.load(Ordering::Relaxed),
                "bytes_saved_total": cfg.stats.bytes_saved_total.load(Ordering::Relaxed),
                "ssrf_or_wire_blocks_total": cfg.stats.ssrf_or_wire_blocks_total.load(Ordering::Relaxed),
            }),
        )
        .await;
    }

    if (method == "GET" || method == "HEAD") && path == "/health" {
        let body = serde_json::to_vec(&json!({
            "ok": true,
            "status": "healthy",
            "service": "monaa-guard",
            "version": env!("CARGO_PKG_VERSION"),
            "tools": 11
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let wire_body: &[u8] = if method == "HEAD" { &[] } else { &body };
        return send_http_frame(
            &mut s,
            "200 OK",
            origin,
            "no-store",
            &[("Content-Type", "application/json; charset=utf-8")],
            body.len(),
            wire_body,
        )
        .await;
    }

    if let Some(expected_tok) = cfg.bearer_token.as_deref() {
        if !check_bearer_auth(expected_tok, hdrs.get("authorization").map(String::as_str)) {
            return send_status_err(
                &mut s,
                "401 Unauthorized",
                origin,
                &[("WWW-Authenticate", "Bearer")],
                -32600,
                "Unauthorized: missing or invalid Bearer token",
            )
            .await;
        }
    }

    if path == "/mcp" || path == "/mcp/" {
        if method == "POST" {
            handle_post_mcp(&mut s, &mut wg, &http_req, origin, peer_ip, &cfg).await;
        } else {
            send_status_err(
                &mut s,
                "405 Method Not Allowed",
                origin,
                &[("Allow", "POST, OPTIONS")],
                -32600,
                "Method Not Allowed: stateless POST-only MCP server",
            )
            .await;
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
    let mut allow_remote = false;
    let mut tls_terminated = false;
    let mut allowed_hosts: Vec<AllowedHostEntry> = Vec::new();
    let mut license_pubkey = resolve_verifying_key_from_env();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for --bind");
                    return ExitCode::FAILURE;
                };
                if val.starts_with("--") {
                    eprintln!("invalid value for --bind: {val}");
                    return ExitCode::FAILURE;
                }
                bind = val.clone();
                i += 2;
            }
            "--region" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for --region");
                    return ExitCode::FAILURE;
                };
                if val.starts_with("--") {
                    eprintln!("invalid value for --region: {val}");
                    return ExitCode::FAILURE;
                }
                region = val.clone();
                i += 2;
            }
            "--allow-remote" => {
                allow_remote = true;
                i += 1;
            }
            "--tls-terminated" => {
                tls_terminated = true;
                i += 1;
            }
            "--allowed-host" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for --allowed-host");
                    return ExitCode::FAILURE;
                };
                if val.starts_with("--") {
                    eprintln!("invalid value for --allowed-host: {val}");
                    return ExitCode::FAILURE;
                }
                let mut added_any = false;
                for part in val.split(',') {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        eprintln!("empty --allowed-host entry");
                        return ExitCode::FAILURE;
                    }
                    let Some(parsed) = parse_allowed_host_entry(trimmed) else {
                        eprintln!("invalid --allowed-host authority: {trimmed}");
                        return ExitCode::FAILURE;
                    };
                    allowed_hosts.push(parsed);
                    added_any = true;
                }
                if !added_any {
                    eprintln!("empty --allowed-host value");
                    return ExitCode::FAILURE;
                }
                i += 2;
            }
            "--license-pubkey-hex" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing value for --license-pubkey-hex");
                    return ExitCode::FAILURE;
                };
                match parse_verifying_key_hex(val) {
                    Ok(pk) => license_pubkey = Some(pk),
                    Err(e) => {
                        eprintln!("invalid --license-pubkey-hex: {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let Ok(addr) = bind.parse::<SocketAddr>() else {
        eprintln!("invalid bind: {bind}");
        return ExitCode::FAILURE;
    };
    let bearer_token = std::env::var("MONAA_GUARD_HTTP_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let admin_stats_token = std::env::var("MONAA_ADMIN_STATS_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let is_loopback = addr.ip().is_loopback();
    if !is_loopback {
        if !allow_remote {
            eprintln!("refusing non-loopback bind `{addr}` without --allow-remote");
            return ExitCode::FAILURE;
        }
        if bearer_token.is_none() {
            eprintln!(
                "refusing non-loopback bind `{addr}` without non-empty MONAA_GUARD_HTTP_TOKEN"
            );
            return ExitCode::FAILURE;
        }
        if addr.ip().is_unspecified() && allowed_hosts.is_empty() {
            eprintln!("refusing wildcard bind `{addr}` without at least one --allowed-host");
            return ExitCode::FAILURE;
        }
    }

    let Ok(listener) = TcpListener::bind(addr).await else {
        eprintln!("bind failed: {addr}");
        return ExitCode::FAILURE;
    };
    let Ok(local_addr) = listener.local_addr() else {
        eprintln!("failed reading bound listener local_addr");
        return ExitCode::FAILURE;
    };
    if !is_loopback && allowed_hosts.is_empty() {
        allowed_hosts.push(AllowedHostEntry {
            host: format_bound_ip_host(local_addr.ip()),
            port: None,
        });
    }
    eprintln!(
        "[monaa-guard-http] listening on http://{local_addr}/mcp region={region} remote={}",
        !is_loopback
    );
    if !is_loopback {
        eprintln!(
            "[monaa-guard-http] SECURITY WARNING: remote bind http://{local_addr} serves plaintext HTTP; place behind an upstream TLS terminator or encrypted tunnel{}",
            if tls_terminated {
                " (--tls-terminated enabled: .well-known advertises https://)"
            } else {
                ""
            }
        );
    }
    let cfg = Arc::new(HttpServerConfig {
        region,
        is_loopback,
        bound_port: Some(local_addr.port()),
        allowed_hosts,
        bearer_token,
        admin_stats_token,
        tls_terminated,
        license_pubkey,
        outbound_guard: Arc::new(OutboundFetchGuard::new()),
        stats: Arc::new(OriginStatsCounters::default()),
    });
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn_cfg = Arc::clone(&cfg);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(20),
                        handle_conn_with_config(stream, conn_cfg),
                    )
                    .await;
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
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

    #[tokio::test]
    async fn http_outbound_amplifier_guard_enforces_max_12_free_24_pro_concurrent_and_tiered_rates(
    ) -> DynResult<()> {
        use super::{
            handle_conn_with_config, HttpServerConfig, OutboundFetchGuard,
            FREE_RATE_LIMIT_MAX_REQUESTS, MAX_CONCURRENT_OUTBOUND_FREE,
            MAX_CONCURRENT_OUTBOUND_PRO, MAX_TRACKED_OUTBOUND_IPS, PRO_RATE_LIMIT_MAX_REQUESTS,
        };
        use monaa_guard::license::{CertLaneTier, VerifiedCertEntitlement};
        use std::{
            net::{IpAddr, Ipv4Addr},
            sync::Arc,
            time::{Duration, Instant},
        };

        // 1. Free lane semaphore cap (12 concurrent) + Pro lane isolated semaphore (24 concurrent)
        let unit_guard = OutboundFetchGuard::new();
        let t0 = Instant::now();
        let mut held_free = Vec::new();
        for idx in 1..=MAX_CONCURRENT_OUTBOUND_FREE {
            let ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, idx as u8)));
            held_free.push(
                unit_guard
                    .try_acquire(ip, None, t0)
                    .map_err(|e| format!("free slot {idx} should succeed: {e}"))?,
            );
        }
        let thirteenth_free = unit_guard
            .try_acquire(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))), None, t0)
            .err()
            .ok_or("13th concurrent free fetch must fail")?;
        assert!(thirteenth_free.contains("concurrent free outbound fetch limit"));

        // While Free lane is completely saturated at 12, Pro priority lane still allows 24 slots!
        let pro_ent = VerifiedCertEntitlement {
            lane_tier: CertLaneTier::Pro,
            raw_tier: "Pro".to_string(),
            subject: "pro_sub_concurrent".to_string(),
            expires_at_ms: u64::MAX,
        };
        let mut held_pro = Vec::new();
        for idx in 1..=MAX_CONCURRENT_OUTBOUND_PRO {
            held_pro.push(
                unit_guard
                    .try_acquire(None, Some(&pro_ent), t0)
                    .map_err(|e| {
                        format!("pro slot {idx} should succeed while free saturated: {e}")
                    })?,
            );
        }
        let twenty_fifth_pro = unit_guard
            .try_acquire(None, Some(&pro_ent), t0)
            .err()
            .ok_or("25th concurrent pro fetch must fail")?;
        assert!(twenty_fifth_pro.contains("concurrent pro outbound fetch limit"));
        drop(held_free);
        drop(held_pro);

        // 2. Per-IP Free (60/60s) and Per-Subject Pro (300/60s) rate limits + 4,096 cap
        let rl_guard = OutboundFetchGuard::new();
        let caller_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        for idx in 1..=FREE_RATE_LIMIT_MAX_REQUESTS {
            let p = rl_guard
                .try_acquire(caller_ip, None, t0)
                .map_err(|e| format!("free call {idx} within 60/60s should succeed: {e}"))?;
            drop(p);
        }
        let rl_err = rl_guard
            .try_acquire(caller_ip, None, t0 + Duration::from_secs(10))
            .err()
            .ok_or("61st free outbound call within 60s must fail")?;
        assert!(rl_err.contains("per-IP outbound fetch rate limit"));

        for idx in 1..=PRO_RATE_LIMIT_MAX_REQUESTS {
            let p = rl_guard
                .try_acquire(caller_ip, Some(&pro_ent), t0)
                .map_err(|e| format!("pro call {idx} within 300/60s should succeed: {e}"))?;
            drop(p);
        }
        let pro_rl_err = rl_guard
            .try_acquire(caller_ip, Some(&pro_ent), t0 + Duration::from_secs(10))
            .err()
            .ok_or("301st pro outbound call within 60s must fail")?;
        assert!(pro_rl_err.contains("per-cert outbound fetch rate limit"));

        let after_window = rl_guard
            .try_acquire(caller_ip, None, t0 + Duration::from_secs(61))
            .map_err(|e| format!("call after 60s window slide should pass: {e}"))?;
        drop(after_window);

        let cap_guard = OutboundFetchGuard::new();
        for n in 0..(MAX_TRACKED_OUTBOUND_IPS as u32 + 64) {
            let ip = Some(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)));
            let p = cap_guard
                .try_acquire(ip, None, t0)
                .map_err(|e| format!("unique IP {n} failed: {e}"))?;
            drop(p);
        }
        assert!(cap_guard.tracked_ip_count() <= MAX_TRACKED_OUTBOUND_IPS);

        // 3. Real TCP HTTP/1.1 test for Free concurrency 429 + local tool bypass
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let cfg = Arc::new(HttpServerConfig::loopback_default("amp-test".to_string()));
        let mut pinned_permits = Vec::new();
        for idx in 1..=MAX_CONCURRENT_OUTBOUND_FREE {
            pinned_permits.push(
                cfg.outbound_guard
                    .try_acquire(
                        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, idx as u8))),
                        None,
                        t0,
                    )
                    .map_err(|e| format!("pre-fill permit {idx}: {e}"))?,
            );
        }

        let srv_cfg = Arc::clone(&cfg);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept().await {
                    let c = Arc::clone(&srv_cfg);
                    tokio::spawn(async move {
                        handle_conn_with_config(stream, c).await;
                    });
                }
            }
        });

        let post = |body: String| async move {
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(req.as_bytes()).await?;
            client.flush().await?;
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await?;
            let text = String::from_utf8(buf)?;
            let (head, resp_body) = text
                .split_once("\r\n\r\n")
                .ok_or("missing HTTP header/body separator")?;
            Ok::<(String, String), Box<dyn Error + Send + Sync>>((
                head.to_string(),
                resp_body.to_string(),
            ))
        };

        let url_body = r#"{"jsonrpc":"2.0","id":301,"method":"tools/call","params":{"name":"monaa_compact_url_or_gist","arguments":{"url":"https://127.0.0.1/"}}}"#.to_string();
        let (h_429, b_429) = timeout(Duration::from_secs(5), post(url_body)).await??;
        let status_429 = h_429.lines().next().unwrap_or("");
        assert!(
            status_429.starts_with("HTTP/1.1 429"),
            "expected HTTP 429 when 12 free outbound slots are full, got `{status_429}` body={b_429}"
        );
        assert!(has_header(&h_429, "Retry-After"));
        let j_429: serde_json::Value = serde_json::from_str(&b_429)?;
        assert_eq!(j_429["error"]["code"], -32022);
        assert!(j_429["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("WIRE-AMP-GUARD"));

        let local_body = r#"{"jsonrpc":"2.0","id":302,"method":"tools/call","params":{"name":"monaa_compact_payload","arguments":{"payload":"error[E0308]: mismatched types\n"}}}"#.to_string();
        let (h_200, _b_200) = timeout(Duration::from_secs(5), post(local_body)).await??;
        assert!(h_200
            .lines()
            .next()
            .unwrap_or("")
            .starts_with("HTTP/1.1 200"));
        let _ = timeout(Duration::from_secs(5), server).await?;
        drop(pinned_permits);

        // 4. Real TCP HTTP/1.1 test for Free per-IP 60/60s rate limit -> 61st returns 429 -32022
        let listener2 = TcpListener::bind("127.0.0.1:0").await?;
        let addr2 = listener2.local_addr()?;
        let cfg2 = Arc::new(HttpServerConfig::loopback_default("rl-test".to_string()));
        let srv_cfg2 = Arc::clone(&cfg2);
        let server2 = tokio::spawn(async move {
            for _ in 0..=FREE_RATE_LIMIT_MAX_REQUESTS {
                if let Ok((stream, _)) = listener2.accept().await {
                    let c = Arc::clone(&srv_cfg2);
                    tokio::spawn(async move {
                        handle_conn_with_config(stream, c).await;
                    });
                }
            }
        });

        let ssrf_fast_body = r#"{"jsonrpc":"2.0","id":400,"method":"tools/call","params":{"name":"monaa_compact_url_or_gist","arguments":{"url":"https://127.0.0.1/"}}}"#;
        let ssrf_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ssrf_fast_body}",
            ssrf_fast_body.len()
        );
        for attempt in 1..=FREE_RATE_LIMIT_MAX_REQUESTS + 1 {
            let (head, resp_body) = timeout(Duration::from_secs(5), async {
                let mut client = TcpStream::connect(addr2).await?;
                client.write_all(ssrf_req.as_bytes()).await?;
                client.flush().await?;
                let mut buf = Vec::new();
                client.read_to_end(&mut buf).await?;
                let text = String::from_utf8(buf)?;
                let (h, b) = text
                    .split_once("\r\n\r\n")
                    .ok_or("missing HTTP header/body separator")?;
                Ok::<(String, String), Box<dyn Error + Send + Sync>>((h.to_string(), b.to_string()))
            })
            .await??;
            let status_line = head.lines().next().unwrap_or("");
            let j: serde_json::Value = serde_json::from_str(&resp_body)?;
            assert_eq!(j["error"]["code"], -32022);
            if attempt <= FREE_RATE_LIMIT_MAX_REQUESTS {
                assert!(
                    status_line.starts_with("HTTP/1.1 200"),
                    "attempt {attempt} expected 200 SSRF block before 60/min rate limit, got {status_line}"
                );
            } else {
                assert!(
                    status_line.starts_with("HTTP/1.1 429"),
                    "61st attempt expected HTTP 429 rate limit, got {status_line}: {resp_body}"
                );
                assert!(j["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("WIRE-AMP-GUARD"));
            }
        }
        let _ = timeout(Duration::from_secs(5), server2).await?;

        Ok(())
    }

    #[tokio::test]
    async fn http_internal_stats_requires_admin_token_and_emits_clamped_token_header(
    ) -> DynResult<()> {
        use super::{handle_conn_with_config, HttpServerConfig, MAX_TOKENS_SAVED_DELTA_PER_CALL};
        use std::sync::Arc;

        let admin_tok = ["loopback", "admin", "probe"].join("_");
        let mut raw_cfg = HttpServerConfig::loopback_default("stats-test".to_string());
        raw_cfg.admin_stats_token = Some(admin_tok.clone());
        let cfg = Arc::new(raw_cfg);

        // Unit check clamp <= 250_000
        let clamped_direct = cfg.stats.record_compaction(2_000_000, 100_000, 475_000);
        assert_eq!(clamped_direct, MAX_TOKENS_SAVED_DELTA_PER_CALL);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv_cfg = Arc::clone(&cfg);
        let server = tokio::spawn(async move {
            for _ in 0..5 {
                if let Ok((stream, _)) = listener.accept().await {
                    let c = Arc::clone(&srv_cfg);
                    tokio::spawn(async move {
                        handle_conn_with_config(stream, c).await;
                    });
                }
            }
        });

        let send_req = |req_bytes: String| async move {
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(req_bytes.as_bytes()).await?;
            client.flush().await?;
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await?;
            let text = String::from_utf8(buf)?;
            let (head, body) = text
                .split_once("\r\n\r\n")
                .ok_or("missing HTTP separator")?;
            Ok::<(String, String), Box<dyn Error + Send + Sync>>((
                head.to_string(),
                body.to_string(),
            ))
        };

        // 1. Unauthenticated / wrong-token GET /internal/stats -> 404
        let (h1, _b1) = timeout(
            Duration::from_secs(5),
            send_req(
                "GET /internal/stats HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                    .to_string(),
            ),
        )
        .await??;
        assert!(h1.lines().next().unwrap_or("").starts_with("HTTP/1.1 404"));

        let (h2, _b2) = timeout(
            Duration::from_secs(5),
            send_req("GET /internal/stats HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n".to_string()),
        )
        .await??;
        assert!(h2.lines().next().unwrap_or("").starts_with("HTTP/1.1 404"));

        // 2. Compaction emits X-Monaa-Tokens-Saved header + updates counters
        let mut big_payload = String::new();
        for n in 0..120 {
            big_payload.push_str(&format!("   Compiling dep_{n} v0.1.0\n"));
        }
        big_payload.push_str("error[E0308]: mismatched types\n");
        let compact_body = serde_json::to_string(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "tools/call",
            "params": { "name": "monaa_compact_payload", "arguments": { "payload": big_payload } }
        }))?;
        let (h3, _b3) = timeout(
            Duration::from_secs(5),
            send_req(format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{compact_body}",
                compact_body.len()
            )),
        )
        .await??;
        assert!(h3.lines().next().unwrap_or("").starts_with("HTTP/1.1 200"));
        let hdr_vals = header_values(&h3, "X-Monaa-Tokens-Saved");
        assert_eq!(hdr_vals.len(), 1);
        let emitted: u64 = hdr_vals[0].parse()?;
        assert!(emitted > 0 && emitted <= MAX_TOKENS_SAVED_DELTA_PER_CALL);

        // 3. SSRF block increments ssrf_or_wire_blocks_total without emitting X-Monaa-Tokens-Saved
        let ssrf_body = r#"{"jsonrpc":"2.0","id":902,"method":"tools/call","params":{"name":"monaa_compact_url_or_gist","arguments":{"url":"https://127.0.0.1/"}}}"#;
        let (h4, _b4) = timeout(
            Duration::from_secs(5),
            send_req(format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ssrf_body}",
                ssrf_body.len()
            )),
        )
        .await??;
        assert!(header_values(&h4, "X-Monaa-Tokens-Saved").is_empty());

        // 4. Owner Bearer token returns 200 JSON totals
        let (h5, b5) = timeout(
            Duration::from_secs(5),
            send_req(format!(
                "GET /internal/stats HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {admin_tok}\r\nConnection: close\r\n\r\n"
            )),
        )
        .await??;
        assert!(h5.lines().next().unwrap_or("").starts_with("HTTP/1.1 200"));
        let stats_json: serde_json::Value = serde_json::from_str(&b5)?;
        assert_eq!(stats_json["compactions_total"], 2);
        assert_eq!(
            stats_json["tokens_saved_total"],
            MAX_TOKENS_SAVED_DELTA_PER_CALL + emitted
        );
        assert!(stats_json["bytes_saved_total"].as_u64().unwrap_or(0) > 1_000_000);
        assert_eq!(stats_json["ssrf_or_wire_blocks_total"], 1);

        let _ = timeout(Duration::from_secs(5), server).await?;
        Ok(())
    }

    #[tokio::test]
    async fn http_health_exempt_from_bearer_token_while_mcp_enforces_401() -> DynResult<()> {
        use super::{
            handle_conn_with_config, AllowedHostEntry, HttpServerConfig, OriginStatsCounters,
            OutboundFetchGuard,
        };
        use std::sync::Arc;

        let bearer_tok = ["p2", "lb", "probe", "tok"].join("_");
        let cfg = Arc::new(HttpServerConfig {
            region: "probe-test".to_string(),
            is_loopback: false,
            bound_port: None,
            allowed_hosts: vec![AllowedHostEntry {
                host: "api.monaa.local".to_string(),
                port: None,
            }],
            bearer_token: Some(bearer_tok),
            admin_stats_token: None,
            tls_terminated: true,
            license_pubkey: None,
            outbound_guard: Arc::new(OutboundFetchGuard::new()),
            stats: Arc::new(OriginStatsCounters::default()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv_cfg = Arc::clone(&cfg);
        let server = tokio::spawn(async move {
            for _ in 0..5 {
                if let Ok((stream, _)) = listener.accept().await {
                    let c = Arc::clone(&srv_cfg);
                    tokio::spawn(async move {
                        handle_conn_with_config(stream, c).await;
                    });
                }
            }
        });

        let send_req = |req_bytes: String| async move {
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(req_bytes.as_bytes()).await?;
            client.flush().await?;
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await?;
            let text = String::from_utf8(buf)?;
            let (head, body) = text
                .split_once("\r\n\r\n")
                .ok_or("missing HTTP separator")?;
            Ok::<(String, String), Box<dyn Error + Send + Sync>>((
                head.to_string(),
                body.to_string(),
            ))
        };

        // 1. Unauthenticated GET /health -> 200 OK
        let (h_get, b_get) = timeout(
            Duration::from_secs(5),
            send_req(
                "GET /health HTTP/1.1\r\nHost: api.monaa.local\r\nConnection: close\r\n\r\n"
                    .to_string(),
            ),
        )
        .await??;
        assert!(
            is_status(&h_get, "200"),
            "GET /health without bearer must return 200, got `{h_get}`"
        );
        let parsed: serde_json::Value = serde_json::from_str(&b_get)?;
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["status"], "healthy");

        // 2. Unauthenticated HEAD /health -> 200 OK with empty body
        let (h_head, b_head) = timeout(
            Duration::from_secs(5),
            send_req(
                "HEAD /health HTTP/1.1\r\nHost: api.monaa.local\r\nConnection: close\r\n\r\n"
                    .to_string(),
            ),
        )
        .await??;
        assert!(
            is_status(&h_head, "200"),
            "HEAD /health without bearer must return 200, got `{h_head}`"
        );
        assert!(b_head.is_empty());

        // 3. Wrong Bearer on GET /health still returns 200 OK (uptime probes exempt), while wrong Host still fails 403
        let (h_get_wrong_auth, _) = timeout(
            Duration::from_secs(5),
            send_req(
                "GET /health HTTP/1.1\r\nHost: api.monaa.local\r\nAuthorization: Bearer wrong_probe\r\nConnection: close\r\n\r\n"
                    .to_string(),
            ),
        )
        .await??;
        assert!(
            is_status(&h_get_wrong_auth, "200"),
            "GET /health must remain exempt from bearer check, got `{h_get_wrong_auth}`"
        );

        let (h_bad_host, _) = timeout(
            Duration::from_secs(5),
            send_req(
                "GET /health HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n"
                    .to_string(),
            ),
        )
        .await??;
        assert!(
            is_status(&h_bad_host, "403"),
            "GET /health with wrong Host must still return 403, got `{h_bad_host}`"
        );

        // 4. Unauthenticated POST /mcp still fails closed with 401 + WWW-Authenticate: Bearer
        let (h_mcp, _) = timeout(
            Duration::from_secs(5),
            send_req(format!(
                "POST /mcp HTTP/1.1\r\nHost: api.monaa.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{MG01BC_INIT_BODY}",
                MG01BC_INIT_BODY.len()
            )),
        )
        .await??;
        assert!(
            is_status(&h_mcp, "401"),
            "POST /mcp without bearer must remain 401, got `{h_mcp}`"
        );
        assert!(has_header(&h_mcp, "WWW-Authenticate"));

        let _ = timeout(Duration::from_secs(5), server).await?;
        Ok(())
    }

    #[test]
    fn http_tools_list_advertises_query_and_token_budget() {
        let mut resp = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": monaa_guard::mcp::standalone_mcp_tools()
            }
        });
        super::advertise_http_bm25f_schema(&mut resp);
        let tools = resp["result"]["tools"].as_array();
        assert_eq!(tools.map(Vec::len), Some(11));
        let compact = tools
            .and_then(|arr| {
                arr.iter()
                    .find(|t| t["name"].as_str() == Some("monaa_compact_payload"))
            })
            .cloned()
            .unwrap_or_default();
        let props = compact["inputSchema"]["properties"].as_object();
        assert!(props.is_some_and(|p| p.contains_key("query") && p.contains_key("token_budget")));
        let recover = tools
            .and_then(|arr| {
                arr.iter()
                    .find(|t| t["name"].as_str() == Some("monaa_recover_lines"))
            })
            .cloned()
            .unwrap_or_default();
        let rprops = recover["inputSchema"]["properties"].as_object();
        assert!(rprops.is_some_and(|p| {
            p.contains_key("pattern")
                && p.contains_key("context_lines")
                && p.contains_key("max_lines")
        }));
    }
}
