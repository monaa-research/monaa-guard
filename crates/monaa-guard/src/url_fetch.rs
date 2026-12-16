use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::tls::Version;
use reqwest::{Client, StatusCode, Url};

use crate::compactor::compact_text_with_metrics;
use crate::error::{GuardError, ERR_POLICY_DENIED};
use crate::recovery::scrub_secrets;

/// Maximum response payload read into volatile RAM (`2 MiB`, `0` bytes written to disk).
pub const MAX_FETCH_BYTES: usize = 2 * 1024 * 1024;
/// Maximum manual redirect hops re-validated against SSRF rules.
pub const MAX_REDIRECT_HOPS: usize = 3;
/// TCP/TLS connect timeout in seconds.
pub const CONNECT_TIMEOUT_SECS: u64 = 5;
/// Per-read / socket read timeout in seconds.
pub const READ_TIMEOUT_SECS: u64 = 10;
/// Total single-hop HTTP timeout in seconds.
pub const TOTAL_REQUEST_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlToolError {
    SsrfBlocked(String),
    InvalidInput(String),
    FetchFailed(String),
}

impl UrlToolError {
    pub fn rpc_code(&self) -> i64 {
        match self {
            Self::SsrfBlocked(_) => ERR_POLICY_DENIED,
            Self::InvalidInput(_) => -32602,
            Self::FetchFailed(_) => -32603,
        }
    }

    pub fn to_guard_error(&self) -> GuardError {
        match self {
            Self::SsrfBlocked(msg) => GuardError::PolicyDenied(msg.clone()),
            Self::InvalidInput(msg) => GuardError::Config(msg.clone()),
            Self::FetchFailed(msg) => GuardError::CloudUnavailable(msg.clone()),
        }
    }
}

impl std::fmt::Display for UrlToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SsrfBlocked(msg) | Self::InvalidInput(msg) | Self::FetchFailed(msg) => {
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for UrlToolError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTarget {
    pub url: Url,
    pub host: String,
    pub resolved_addrs: Vec<SocketAddr>,
}

#[derive(Debug, Clone)]
pub struct HopResponse {
    pub status: u16,
    pub location: Option<String>,
    pub content_type: String,
    pub content_length: Option<u64>,
    pub chunks: VecDeque<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedUrlPayload {
    pub final_url: String,
    pub content_type: String,
    pub raw_bytes: usize,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactedUrlReport {
    pub source_url: String,
    pub content_kind: &'static str,
    pub mode: &'static str,
    pub raw_bytes: usize,
    pub compacted_bytes: usize,
    pub tokens_saved: usize,
    pub scrubbed_secrets_count: usize,
    pub preserved_anchors_count: usize,
    pub compacted_text: String,
}

pub trait HopFetcher: Sync {
    fn resolve_host(
        &self,
        host: &str,
    ) -> impl Future<Output = Result<Vec<SocketAddr>, UrlToolError>> + Send;

    fn send_hop(
        &self,
        target: &ValidatedTarget,
    ) -> impl Future<Output = Result<HopResponse, UrlToolError>> + Send;
}

pub struct ReqwestHopFetcher;

impl HopFetcher for ReqwestHopFetcher {
    async fn resolve_host(&self, host: &str) -> Result<Vec<SocketAddr>, UrlToolError> {
        let lookup = tokio::time::timeout(
            Duration::from_secs(CONNECT_TIMEOUT_SECS),
            tokio::net::lookup_host((host, 443)),
        )
        .await
        .map_err(|_| UrlToolError::FetchFailed(format!("DNS lookup timed out for `{host}`")))?
        .map_err(|e| UrlToolError::FetchFailed(format!("DNS lookup failed for `{host}`: {e}")))?;
        Ok(lookup.collect())
    }

    async fn send_hop(&self, target: &ValidatedTarget) -> Result<HopResponse, UrlToolError> {
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .min_tls_version(Version::TLS_1_2)
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .read_timeout(Duration::from_secs(READ_TIMEOUT_SECS))
            .timeout(Duration::from_secs(TOTAL_REQUEST_TIMEOUT_SECS))
            .user_agent(concat!("monaa-guard/", env!("CARGO_PKG_VERSION")));
        if target.host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&target.host, &target.resolved_addrs);
        }
        let client = builder
            .build()
            .map_err(|e| UrlToolError::FetchFailed(format!("HTTP client build failed: {e}")))?;

        let mut resp = client
            .get(target.url.clone())
            .send()
            .await
            .map_err(|e| UrlToolError::FetchFailed(format!("HTTPS fetch failed: {e}")))?;

        let status = resp.status();
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("text/plain")
            .to_string();
        let content_length = resp.content_length();

        if is_redirect_status(status.as_u16()) {
            return Ok(HopResponse {
                status: status.as_u16(),
                location,
                content_type,
                content_length,
                chunks: VecDeque::new(),
            });
        }

        if let Some(len) = content_length {
            if len > MAX_FETCH_BYTES as u64 {
                return Err(UrlToolError::FetchFailed(format!(
                    "response Content-Length ({len} bytes) exceeds 2 MiB limit"
                )));
            }
        }

        let mut chunks = VecDeque::new();
        let mut total = 0usize;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| UrlToolError::FetchFailed(format!("HTTPS stream read failed: {e}")))?
        {
            total = total.saturating_add(chunk.len());
            if total > MAX_FETCH_BYTES {
                return Err(UrlToolError::FetchFailed(format!(
                    "streamed response exceeds 2 MiB ({MAX_FETCH_BYTES} bytes) limit"
                )));
            }
            if !chunk.is_empty() {
                chunks.push_back(chunk.to_vec());
            }
        }

        Ok(HopResponse {
            status: status.as_u16(),
            location,
            content_type,
            content_length,
            chunks,
        })
    }
}

fn ssrf_blocked(reason: impl std::fmt::Display) -> UrlToolError {
    UrlToolError::SsrfBlocked(format!("WIRE-SSRF-BLOCKED: {reason}"))
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_this_network = o[0] == 0;
    let is_private_10 = o[0] == 10;
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
    let is_loopback = o[0] == 127;
    let is_link_local = o[0] == 169 && o[1] == 254;
    let is_private_172 = o[0] == 172 && (16..=31).contains(&o[1]);
    let is_ietf_prot = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_test_net_1 = o[0] == 192 && o[1] == 0 && o[2] == 2;
    let is_6to4_relay = o[0] == 192 && o[1] == 88 && o[2] == 99;
    let is_private_192 = o[0] == 192 && o[1] == 168;
    let is_bench = o[0] == 198 && (o[1] & 0xfe) == 18;
    let is_test_net_2 = o[0] == 198 && o[1] == 51 && o[2] == 100;
    let is_test_net_3 = o[0] == 203 && o[1] == 0 && o[2] == 113;
    let is_multicast_or_reserved = o[0] >= 224;

    is_this_network
        || is_private_10
        || is_cgnat
        || is_loopback
        || is_link_local
        || is_private_172
        || is_ietf_prot
        || is_test_net_1
        || is_6to4_relay
        || is_private_192
        || is_bench
        || is_test_net_2
        || is_test_net_3
        || is_multicast_or_reserved
}

fn extract_embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let seg = v6.segments();
    // IPv4-compatible (::/96)
    if seg[0..6] == [0, 0, 0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        ));
    }
    // NAT64 (64:ff9b::/96)
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        ));
    }
    // 6to4 (2002::/16)
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            (seg[1] & 0xff) as u8,
            (seg[2] >> 8) as u8,
            (seg[2] & 0xff) as u8,
        ));
    }
    None
}

fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    if let Some(embedded) = extract_embedded_v4(v6) {
        return is_blocked_v4(embedded);
    }
    let seg = v6.segments();
    let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
    let is_ula = (seg[0] & 0xfe00) == 0xfc00;
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
    let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
    let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    let is_doc_2001_db8 = seg[0] == 0x2001 && seg[1] == 0x0db8;
    let is_doc_3fff = seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000;

    v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || is_nat64_local
        || is_ula
        || is_link_local
        || is_site_local
        || is_discard
        || is_teredo
        || is_doc_2001_db8
        || is_doc_3fff
}

/// Returns `true` when an IP address belongs to loopback, private, link-local/IMDS, CGNAT, or reserved ranges.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

/// Validates a single resolved or literal IP address against SSRF ranges (`-32022` `WIRE-SSRF-BLOCKED`).
pub fn validate_ip(ip: IpAddr) -> Result<(), UrlToolError> {
    if is_blocked_ip(ip) {
        return Err(ssrf_blocked(format!(
            "destination IP `{ip}` is in a blocked private, loopback, link-local, or reserved range"
        )));
    }
    Ok(())
}

/// Validates all DNS-resolved `SocketAddr` entries, failing closed if empty or if any entry is blocked.
pub fn validate_resolved_addrs(addrs: &[SocketAddr]) -> Result<Vec<SocketAddr>, UrlToolError> {
    if addrs.is_empty() {
        return Err(ssrf_blocked("DNS resolution returned zero addresses"));
    }
    for addr in addrs {
        validate_ip(addr.ip())?;
    }
    let mut sorted = addrs.to_vec();
    sorted.sort_by_key(|a| a.is_ipv6());
    Ok(sorted)
}

fn is_blocked_hostname(host: &str) -> bool {
    host.is_empty()
        || host.contains('%')
        || host == "localhost"
        || host.ends_with(".localhost")
        || host == "local"
        || host.ends_with(".local")
        || host == "internal"
        || host.ends_with(".internal")
        || matches!(host, "metadata" | "metadata.goog" | "instance-data")
}

/// Validates URL syntax, scheme (`https` only), port (`443` only), credentials, and literal host/IP against SSRF.
pub fn validate_url_syntax(raw: &str) -> Result<Url, UrlToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(ssrf_blocked(
            "empty URL or illegal whitespace/control/backslash characters",
        ));
    }

    let Some((_, rest)) = trimmed.split_once("://") else {
        return Err(ssrf_blocked("URL must include explicit `https://` scheme"));
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let raw_authority = &rest[..authority_end];
    if raw_authority.contains('@') {
        return Err(ssrf_blocked(
            "embedded URL credentials (`@`) are prohibited",
        ));
    }

    let mut parsed = Url::parse(trimmed)
        .map_err(|e| ssrf_blocked(format!("malformed URL rejected by wire parser: {e}")))?;

    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return Err(ssrf_blocked(format!(
            "non-HTTPS scheme `{}` is prohibited (HTTPS port 443 only)",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ssrf_blocked(
            "embedded URL username/password credentials are prohibited",
        ));
    }
    match parsed.port() {
        None | Some(443) => {}
        Some(port) => {
            return Err(ssrf_blocked(format!(
                "non-443 port `{port}` is prohibited (HTTPS port 443 only)"
            )));
        }
    }
    if parsed.port_or_known_default() != Some(443) {
        return Err(ssrf_blocked("port must resolve to HTTPS 443"));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| ssrf_blocked("URL missing host"))?;
    let had_trailing_dot = raw_host.ends_with('.');
    let norm_host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if is_blocked_hostname(&norm_host) {
        return Err(ssrf_blocked(format!(
            "prohibited internal or local hostname `{norm_host}`"
        )));
    }

    let unbracketed = norm_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&norm_host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        validate_ip(ip)?;
    } else if had_trailing_dot {
        parsed
            .set_host(Some(&norm_host))
            .map_err(|_| ssrf_blocked("invalid normalized hostname"))?;
    }

    Ok(parsed)
}

fn path_segments(url: &Url) -> Vec<&str> {
    url.path()
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect()
}

fn is_valid_github_ident(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains('\\')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validates SSRF rules first, then normalizes public GitHub PR (`.../pull/<n>`) or commit (`.../commit/<sha>`) URLs to `.diff`.
pub fn normalize_github_pr_url(raw: &str) -> Result<Url, UrlToolError> {
    let url = validate_url_syntax(raw)?;
    let host = url
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    if host != "github.com" && host != "www.github.com" {
        return Err(UrlToolError::InvalidInput(format!(
            "monaa_compact_github_pr requires a `https://github.com/<owner>/<repo>/pull/<n>` or `/commit/<sha>` URL (got host `{host}`)"
        )));
    }

    let segs = path_segments(&url);
    if segs.len() < 4 || !is_valid_github_ident(segs[0]) || !is_valid_github_ident(segs[1]) {
        return Err(UrlToolError::InvalidInput(
            "monaa_compact_github_pr requires `https://github.com/<owner>/<repo>/pull/<n>` or `/commit/<sha>`"
                .to_string(),
        ));
    }

    let (owner, repo, kind, id_raw) = (segs[0], segs[1], segs[2], segs[3]);
    let normalized_path = match kind {
        "pull" => {
            let clean_num = id_raw
                .strip_suffix(".diff")
                .or_else(|| id_raw.strip_suffix(".patch"))
                .unwrap_or(id_raw);
            if clean_num.is_empty()
                || !clean_num.bytes().all(|b| b.is_ascii_digit())
                || clean_num.bytes().all(|b| b == b'0')
            {
                return Err(UrlToolError::InvalidInput(format!(
                    "invalid GitHub pull request number `{id_raw}`"
                )));
            }
            if segs.len() > 4 && !matches!(segs[4], "files" | "commits" | "checks") {
                return Err(UrlToolError::InvalidInput(
                    "unsupported GitHub pull request sub-path".to_string(),
                ));
            }
            format!("https://github.com/{owner}/{repo}/pull/{clean_num}.diff")
        }
        "commit" if segs.len() == 4 => {
            let clean_sha = id_raw
                .strip_suffix(".diff")
                .or_else(|| id_raw.strip_suffix(".patch"))
                .unwrap_or(id_raw);
            if !(7..=40).contains(&clean_sha.len())
                || !clean_sha.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(UrlToolError::InvalidInput(format!(
                    "invalid GitHub commit SHA `{id_raw}`"
                )));
            }
            format!("https://github.com/{owner}/{repo}/commit/{clean_sha}.diff")
        }
        _ => {
            return Err(UrlToolError::InvalidInput(
                "monaa_compact_github_pr requires `.../pull/<n>` or `.../commit/<sha>`".to_string(),
            ));
        }
    };

    Url::parse(&normalized_path)
        .map_err(|e| UrlToolError::InvalidInput(format!("normalized URL error: {e}")))
}

/// Validates SSRF rules first, then normalizes GitHub blob/raw or Gist URLs to raw endpoints (leaving public docs/logs intact).
pub fn normalize_url_or_gist(raw: &str) -> Result<Url, UrlToolError> {
    let url = validate_url_syntax(raw)?;
    let host = url
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    let segs = path_segments(&url);

    if (host == "github.com" || host == "www.github.com")
        && segs.len() >= 5
        && is_valid_github_ident(segs[0])
        && is_valid_github_ident(segs[1])
        && (segs[2] == "blob" || segs[2] == "raw")
        && segs[3..]
            .iter()
            .all(|s| !matches!(*s, "." | "..") && !s.contains('\\'))
    {
        let raw_url = format!(
            "https://raw.githubusercontent.com/{}/{}/{}",
            segs[0],
            segs[1],
            segs[3..].join("/")
        );
        return Url::parse(&raw_url)
            .map_err(|e| UrlToolError::InvalidInput(format!("normalized raw URL error: {e}")));
    }

    if host == "gist.github.com" && !segs.is_empty() {
        let normalized = if segs.len() == 1 && is_valid_github_ident(segs[0]) {
            format!("https://gist.githubusercontent.com/raw/{}", segs[0])
        } else if segs.len() >= 2
            && is_valid_github_ident(segs[0])
            && is_valid_github_ident(segs[1])
            && segs[2..]
                .iter()
                .all(|s| !matches!(*s, "." | "..") && !s.contains('\\'))
        {
            if segs.len() == 2 || (segs.len() == 3 && segs[2] == "raw") {
                format!(
                    "https://gist.githubusercontent.com/{}/{}/raw",
                    segs[0], segs[1]
                )
            } else if segs[2] == "raw" {
                format!(
                    "https://gist.githubusercontent.com/{}/{}/{}",
                    segs[0],
                    segs[1],
                    segs[2..].join("/")
                )
            } else if segs.len() == 3 && segs[2].bytes().all(|b| b.is_ascii_hexdigit()) {
                format!(
                    "https://gist.githubusercontent.com/{}/{}/raw/{}",
                    segs[0], segs[1], segs[2]
                )
            } else {
                url.to_string()
            }
        } else {
            url.to_string()
        };
        return Url::parse(&normalized)
            .map_err(|e| UrlToolError::InvalidInput(format!("normalized gist URL error: {e}")));
    }

    Ok(url)
}

fn is_redirect_status(status: u16) -> bool {
    matches!(
        StatusCode::from_u16(status).ok(),
        Some(
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        )
    )
}

async fn resolve_validated_target<F: HopFetcher>(
    url: Url,
    fetcher: &F,
) -> Result<ValidatedTarget, UrlToolError> {
    let raw_host = url.host_str().ok_or_else(|| ssrf_blocked("missing host"))?;
    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host);

    let addrs = if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        validate_ip(ip)?;
        vec![SocketAddr::new(ip, 443)]
    } else {
        let resolved = fetcher.resolve_host(&host).await?;
        validate_resolved_addrs(&resolved)?
    };

    Ok(ValidatedTarget {
        url,
        host,
        resolved_addrs: addrs,
    })
}

/// Fetches a validated HTTPS URL with DNS pinning, manual SSRF-checked redirects (<=3 hops), and a `2 MiB` RAM cap.
pub async fn fetch_url_with_fetcher<F: HopFetcher>(
    initial_url: Url,
    fetcher: &F,
) -> Result<FetchedUrlPayload, UrlToolError> {
    let mut current_url = initial_url;

    for hop in 0..=MAX_REDIRECT_HOPS {
        let target = resolve_validated_target(current_url.clone(), fetcher).await?;
        let mut resp = fetcher.send_hop(&target).await?;

        if is_redirect_status(resp.status) {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(ssrf_blocked(format!(
                    "exceeded maximum {MAX_REDIRECT_HOPS} redirect hops"
                )));
            }
            let loc = resp
                .location
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    UrlToolError::FetchFailed("redirect missing Location header".to_string())
                })?;
            let next = target
                .url
                .join(loc)
                .map_err(|e| ssrf_blocked(format!("invalid redirect Location `{loc}`: {e}")))?;
            current_url = validate_url_syntax(next.as_str())?;
            continue;
        }

        if !(200..300).contains(&resp.status) {
            return Err(UrlToolError::FetchFailed(format!(
                "remote HTTPS endpoint returned HTTP status {}",
                resp.status
            )));
        }

        if let Some(len) = resp.content_length {
            if len > MAX_FETCH_BYTES as u64 {
                return Err(UrlToolError::FetchFailed(format!(
                    "response Content-Length ({len} bytes) exceeds 2 MiB limit"
                )));
            }
        }

        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunks.pop_front() {
            let next_len = buf.len().saturating_add(chunk.len());
            if next_len > MAX_FETCH_BYTES {
                return Err(UrlToolError::FetchFailed(format!(
                    "streamed response exceeds 2 MiB ({MAX_FETCH_BYTES} bytes) limit"
                )));
            }
            if chunk.contains(&0) {
                return Err(UrlToolError::FetchFailed(
                    "binary NUL payload rejected by text compactor".to_string(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }

        let raw_bytes = buf.len();
        let text = String::from_utf8_lossy(&buf).into_owned();
        return Ok(FetchedUrlPayload {
            final_url: target.url.to_string(),
            content_type: resp.content_type,
            raw_bytes,
            text,
        });
    }

    Err(ssrf_blocked("exceeded maximum redirect hops"))
}

fn find_tag_close_gt(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_block_tag_name(tag_inner: &str) -> bool {
    let clean = tag_inner
        .trim()
        .trim_start_matches('/')
        .split(|c: char| c.is_whitespace() || c == '/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "p" | "div"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "li"
            | "tr"
            | "br"
            | "hr"
            | "pre"
            | "blockquote"
            | "section"
            | "article"
            | "header"
            | "main"
    )
}

fn decode_basic_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

fn looks_like_html_payload(content_type: &str, raw: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("text/html") || ct.contains("application/xhtml+xml") {
        return true;
    }
    let trimmed = raw.trim_start();
    if !trimmed.starts_with('<') {
        return false;
    }
    let head = trimmed
        .chars()
        .take(512)
        .collect::<String>()
        .to_ascii_lowercase();
    head.starts_with("<!doctype")
        || head.starts_with("<html")
        || head.contains("<head")
        || head.contains("<body")
        || head.contains("<script")
        || head.contains("<style")
        || head.contains("<div")
}

/// Strips HTML boilerplate (`<script>`, `<style>`, `<svg>`, `<noscript>`, comments, tags) cleanly into readable lines.
pub fn strip_html_boilerplate_and_tags(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut text_out = String::with_capacity(raw.len() / 2);
    let mut i = 0usize;

    while i < raw.len() {
        if lower_bytes[i] != b'<' {
            let next_lt = lower[i..]
                .find('<')
                .map_or(raw.len(), |rel| i.saturating_add(rel));
            text_out.push_str(&raw[i..next_lt]);
            i = next_lt;
            continue;
        }

        if lower[i..].starts_with("<!--") {
            if let Some(end_rel) = lower[i + 4..].find("-->") {
                i = i + 4 + end_rel + 3;
            } else {
                break;
            }
            continue;
        }

        let mut hidden_block: Option<(&str, usize)> = None;
        for (prefix, close_tag) in [
            ("<script", "</script>"),
            ("<style", "</style>"),
            ("<svg", "</svg>"),
            ("<noscript", "</noscript>"),
            ("<template", "</template>"),
        ] {
            if lower[i..].starts_with(prefix) {
                let after = i + prefix.len();
                if lower_bytes
                    .get(after)
                    .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
                {
                    hidden_block = Some((close_tag, after));
                    break;
                }
            }
        }

        if let Some((close_tag, after_name)) = hidden_block {
            if let Some(open_gt) = find_tag_close_gt(lower_bytes, after_name) {
                let mut before_gt = open_gt;
                while before_gt > after_name && lower_bytes[before_gt - 1].is_ascii_whitespace() {
                    before_gt -= 1;
                }
                if before_gt > after_name && lower_bytes[before_gt - 1] == b'/' {
                    i = open_gt + 1;
                    continue;
                }
                if let Some(end_rel) = lower[open_gt + 1..].find(close_tag) {
                    i = open_gt + 1 + end_rel + close_tag.len();
                    continue;
                }
            }
            break;
        }

        if let Some(gt) = find_tag_close_gt(lower_bytes, i + 1) {
            let inner = &raw[i + 1..gt];
            if is_block_tag_name(inner) && !text_out.ends_with('\n') {
                text_out.push('\n');
            }
            i = gt + 1;
        } else {
            text_out.push_str(&raw[i..]);
            break;
        }
    }

    let decoded = decode_basic_entities(&text_out);
    let mut lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;
    for raw_line in decoded.lines() {
        let collapsed: String = raw_line.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !lines.is_empty() {
                lines.push(String::new());
            }
            continue;
        }
        blank_run = 0;
        lines.push(collapsed);
    }
    lines.join("\n").trim().to_string()
}

pub fn validate_compact_mode(raw: Option<&str>) -> Result<&'static str, UrlToolError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok("terse"),
        Some(m) if m.eq_ignore_ascii_case("normal") => Ok("normal"),
        Some(m) if m.eq_ignore_ascii_case("terse") => Ok("terse"),
        Some(m) if m.eq_ignore_ascii_case("ultra") => Ok("ultra"),
        Some(other) => Err(UrlToolError::InvalidInput(format!(
            "invalid `mode` `{other}` (expected `normal`, `terse`, or `ultra`)"
        ))),
    }
}

fn apply_ultra_trim(text: &str) -> String {
    let had_nl = text.ends_with('\n');
    let compact = text
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = compact;
    if had_nl && !out.is_empty() {
        out.push('\n');
    }
    if out.len() <= text.len() {
        out
    } else {
        text.to_string()
    }
}

fn finalize_compacted_report(
    source_url: String,
    payload: FetchedUrlPayload,
    mode: &'static str,
    allow_html_strip: bool,
) -> CompactedUrlReport {
    let is_html = allow_html_strip && looks_like_html_payload(&payload.content_type, &payload.text);
    let content_kind = if is_html { "html" } else { "text" };
    let prepared = if is_html {
        strip_html_boilerplate_and_tags(&payload.text)
    } else {
        payload.text.clone()
    };

    let (scrubbed, scrubbed_cnt_1) = scrub_secrets(&prepared);
    let (mut compacted, metrics) = compact_text_with_metrics(&scrubbed);
    if mode == "ultra" {
        compacted = apply_ultra_trim(&compacted);
    }
    let (final_text, scrubbed_cnt_2) = scrub_secrets(&compacted);
    let total_scrubbed = scrubbed_cnt_1.saturating_add(scrubbed_cnt_2);

    let (raw_scrubbed, raw_scrubbed_cnt) = scrub_secrets(&payload.text);
    let raw_scrubbed_ceiling = if is_html && scrubbed_cnt_1 > raw_scrubbed_cnt {
        scrubbed.len()
    } else if is_html {
        scrubbed.len().min(raw_scrubbed.len())
    } else {
        raw_scrubbed.len()
    };

    let raw_bytes = payload.raw_bytes;
    let (final_safe, final_scrubbed_count) =
        if scrubbed_cnt_2 > 0 || final_text.len() <= raw_scrubbed_ceiling {
            (final_text, total_scrubbed)
        } else if is_html {
            (scrubbed, scrubbed_cnt_1)
        } else {
            (raw_scrubbed, raw_scrubbed_cnt)
        };

    let compacted_bytes = final_safe.len();
    let saved_bytes = raw_bytes.saturating_sub(compacted_bytes);
    let tokens_saved = saved_bytes.div_ceil(4);

    CompactedUrlReport {
        source_url,
        content_kind,
        mode,
        raw_bytes,
        compacted_bytes,
        tokens_saved,
        scrubbed_secrets_count: final_scrubbed_count,
        preserved_anchors_count: usize::try_from(metrics.preserved_anchors_count).unwrap_or(0),
        compacted_text: final_safe,
    }
}

/// Fetches, redacts, and compacts a public GitHub PR/commit diff using the provided `HopFetcher`.
pub async fn compact_github_pr_with_fetcher<F: HopFetcher>(
    raw_url: &str,
    raw_mode: &str,
    fetcher: &F,
) -> Result<CompactedUrlReport, UrlToolError> {
    let mode = validate_compact_mode(Some(raw_mode))?;
    let diff_url = normalize_github_pr_url(raw_url)?;
    let source_url = diff_url.to_string();
    let payload = fetch_url_with_fetcher(diff_url, fetcher).await?;
    Ok(finalize_compacted_report(source_url, payload, mode, false))
}

/// Fetches, normalizes (GitHub blob/gist), strips HTML boilerplate, redacts, and compacts a public URL using `HopFetcher`.
pub async fn compact_url_or_gist_with_fetcher<F: HopFetcher>(
    raw_url: &str,
    raw_mode: &str,
    fetcher: &F,
) -> Result<CompactedUrlReport, UrlToolError> {
    let mode = validate_compact_mode(Some(raw_mode))?;
    let normalized = normalize_url_or_gist(raw_url)?;
    let source_url = normalized.to_string();
    let payload = fetch_url_with_fetcher(normalized, fetcher).await?;
    Ok(finalize_compacted_report(source_url, payload, mode, true))
}

/// Production SSRF-safe GitHub PR/commit diff fetcher + redactor + compactor (`0` disk writes).
pub async fn compact_github_pr(
    raw_url: &str,
    raw_mode: &str,
) -> Result<CompactedUrlReport, UrlToolError> {
    compact_github_pr_with_fetcher(raw_url, raw_mode, &ReqwestHopFetcher).await
}

/// Production SSRF-safe public URL/gist/docs fetcher + HTML stripper + redactor + compactor (`0` disk writes).
pub async fn compact_url_or_gist(
    raw_url: &str,
    raw_mode: &str,
) -> Result<CompactedUrlReport, UrlToolError> {
    compact_url_or_gist_with_fetcher(raw_url, raw_mode, &ReqwestHopFetcher).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::REDACTED_MARKER;

    #[test]
    fn url_fetch_short_secret_non_inflation_upholds_raw_scrubbed_ceiling() {
        // Case 1a: Plain text with short secrets + compactable blank lines and trailing spaces.
        // Marker `[REDACTED_BY_MONAA_GUARD]` (25 B) exceeds `ab1` (3 B) and `short_sk` (9 B),
        // so post-redaction text > raw_bytes while compaction still shrinks below raw_scrubbed.
        let short_sk = concat!("sk-", "a1b2c3");
        let short_gh = concat!("ghp_", "x9y8z7");
        let pad_lines = "   keep line with trailing spaces   \n";
        let raw_plain = format!("API_KEY=ab1\ntoken_b={short_sk}\n\n\n\n{pad_lines}");
        let (raw_scrubbed, raw_scrub_cnt) = scrub_secrets(&raw_plain);
        assert_eq!(raw_scrub_cnt, 2);
        assert!(raw_scrubbed.len() > raw_plain.len());

        let report_plain = finalize_compacted_report(
            "https://docs.example.org/env.log".to_string(),
            FetchedUrlPayload {
                final_url: "https://docs.example.org/env.log".to_string(),
                content_type: "text/plain".to_string(),
                raw_bytes: raw_plain.len(),
                text: raw_plain,
            },
            "terse",
            true,
        );
        assert!(
            report_plain.compacted_text.len() <= raw_scrubbed.len(),
            "compacted len {} exceeded raw_scrubbed ceiling {}",
            report_plain.compacted_text.len(),
            raw_scrubbed.len()
        );
        assert!(
            report_plain.compacted_text.len() < raw_scrubbed.len(),
            "expected whitespace/blank-line compaction to shrink below raw_scrubbed ({} vs {})",
            report_plain.compacted_text.len(),
            raw_scrubbed.len()
        );
        assert!(!report_plain.compacted_text.contains("ab1"));
        assert!(!report_plain.compacted_text.contains(short_sk));
        assert_eq!(report_plain.tokens_saved, 0);

        // Case 1b: Adjacent short secrets where echo-folding would not shrink -> strict raw_scrubbed ceiling
        let raw_adj = format!("{short_sk}\n{short_gh}\n");
        let (adj_scrubbed, _) = scrub_secrets(&raw_adj);
        let report_adj = finalize_compacted_report(
            "https://docs.example.org/adj.log".to_string(),
            FetchedUrlPayload {
                final_url: "https://docs.example.org/adj.log".to_string(),
                content_type: "text/plain".to_string(),
                raw_bytes: raw_adj.len(),
                text: raw_adj,
            },
            "terse",
            true,
        );
        assert!(report_adj.compacted_text.len() <= adj_scrubbed.len());
        assert!(!report_adj.compacted_text.contains(short_sk));
        assert!(!report_adj.compacted_text.contains(short_gh));

        // Case 2: Minimal single short secret where no compaction applies -> exact raw_scrubbed parity
        let raw_tiny = concat!("Bearer ", "ab-12");
        let (tiny_scrubbed, _) = scrub_secrets(raw_tiny);
        let report_tiny = finalize_compacted_report(
            "https://docs.example.org/tiny.txt".to_string(),
            FetchedUrlPayload {
                final_url: "https://docs.example.org/tiny.txt".to_string(),
                content_type: "text/plain".to_string(),
                raw_bytes: raw_tiny.len(),
                text: raw_tiny.to_string(),
            },
            "ultra",
            true,
        );
        assert!(report_tiny.compacted_text.len() <= tiny_scrubbed.len());
        assert_eq!(report_tiny.compacted_text, REDACTED_MARKER);
        assert!(!report_tiny.compacted_text.contains("ab-12"));

        // Case 3: HTML with short secret -> must NOT fall back to unstripped `<p>...` HTML
        let raw_html = "<p>API_KEY=ab1</p>";
        let (html_raw_scrubbed, _) = scrub_secrets(raw_html);
        let report_html = finalize_compacted_report(
            "https://docs.example.org/short.html".to_string(),
            FetchedUrlPayload {
                final_url: "https://docs.example.org/short.html".to_string(),
                content_type: "text/html".to_string(),
                raw_bytes: raw_html.len(),
                text: raw_html.to_string(),
            },
            "terse",
            true,
        );
        assert!(report_html.compacted_text.len() <= html_raw_scrubbed.len());
        assert!(!report_html.compacted_text.contains("<p>"));
        assert!(!report_html.compacted_text.contains("ab1"));
        assert_eq!(
            report_html.compacted_text,
            format!("API_KEY={REDACTED_MARKER}")
        );

        // Case 4: ANSI-obfuscated short secret -> stripped + scrubbed without falling back to unredacted raw_scrubbed
        let raw_ansi = format!("sk-\x1b[31m{}\x1b[0m", "a1b2c3");
        let report_ansi = finalize_compacted_report(
            "https://docs.example.org/ansi.log".to_string(),
            FetchedUrlPayload {
                final_url: "https://docs.example.org/ansi.log".to_string(),
                content_type: "text/plain".to_string(),
                raw_bytes: raw_ansi.len(),
                text: raw_ansi,
            },
            "terse",
            false,
        );
        assert_eq!(report_ansi.compacted_text, REDACTED_MARKER);
        assert!(!report_ansi.compacted_text.contains("a1b2c3"));
    }
}
