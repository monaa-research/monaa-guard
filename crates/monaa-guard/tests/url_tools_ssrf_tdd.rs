#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::{BTreeSet, VecDeque};
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use monaa_guard::recovery::REDACTED_MARKER;
use monaa_guard::url_fetch::{
    compact_github_pr_with_fetcher, compact_url_or_gist_with_fetcher, normalize_github_pr_url,
    normalize_url_or_gist, validate_resolved_addrs, validate_url_syntax, HopFetcher, HopResponse,
    UrlToolError, ValidatedTarget, MAX_FETCH_BYTES,
};
use serde_json::{json, Value};

type DynResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

const ALL_11_TOOLS: [&str; 11] = [
    "monaa_check_command_safety",
    "monaa_compact_payload",
    "monaa_savings_report",
    "monaa_doctor",
    "monaa_inspect_policy",
    "monaa_route_effort",
    "monaa_evict_history",
    "monaa_recover_lines",
    "monaa_connect",
    "monaa_compact_github_pr",
    "monaa_compact_url_or_gist",
];

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> DynResult<Self> {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "monaa_url_tdd_{prefix}_{}_{}_{}",
            std::process::id(),
            seq,
            nanos
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn spawn(mut cmd: Command) -> DynResult<Self> {
        let child = cmd.spawn()?;
        Ok(Self { child: Some(child) })
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct MockHop {
    status: u16,
    location: Option<String>,
    content_type: String,
    content_length: Option<u64>,
    chunks: Vec<Vec<u8>>,
}

struct MockFetcher {
    hops: tokio::sync::Mutex<VecDeque<MockHop>>,
    seen_targets: tokio::sync::Mutex<Vec<String>>,
}

impl MockFetcher {
    fn new(hops: Vec<MockHop>) -> Self {
        Self {
            hops: tokio::sync::Mutex::new(hops.into()),
            seen_targets: tokio::sync::Mutex::new(Vec::new()),
        }
    }
}

impl HopFetcher for MockFetcher {
    async fn resolve_host(&self, host: &str) -> Result<Vec<SocketAddr>, UrlToolError> {
        let ip = if host.ends_with("github.com") || host.ends_with("githubusercontent.com") {
            IpAddr::V4(Ipv4Addr::new(140, 82, 113, 4))
        } else {
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
        };
        Ok(vec![SocketAddr::new(ip, 443)])
    }

    async fn send_hop(&self, target: &ValidatedTarget) -> Result<HopResponse, UrlToolError> {
        self.seen_targets
            .lock()
            .await
            .push(target.url.as_str().to_string());
        let hop = self
            .hops
            .lock()
            .await
            .pop_front()
            .ok_or_else(|| UrlToolError::FetchFailed("unexpected extra hop".to_string()))?;
        Ok(HopResponse {
            status: hop.status,
            location: hop.location,
            content_type: hop.content_type,
            content_length: hop.content_length,
            chunks: hop.chunks.into(),
        })
    }
}

fn run_stdio_mcp(
    args: &[&str],
    compact_env: Option<&str>,
    cwd: &Path,
    requests: &[Value],
) -> DynResult<Vec<Value>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_monaa-guard"));
    cmd.args(args)
        .current_dir(cwd)
        .env("HOME", cwd)
        .env("MONAA_GUARD_SAVINGS_PATH", cwd.join("savings.json"))
        .env_remove("MONAA_COMPACT_SCHEMA")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(val) = compact_env {
        cmd.env("MONAA_COMPACT_SCHEMA", val);
    }
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        for req in requests {
            writeln!(stdin, "{}", serde_json::to_string(req)?)?;
        }
        stdin.flush()?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "monaa-guard {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Vec<Value> = String::from_utf8(out.stdout)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(parsed)
}

fn spawn_http_server(cwd: &Path, compact_env: Option<&str>) -> DynResult<(SocketAddr, ChildGuard)> {
    let probe = TcpListener::bind("127.0.0.1:0")?;
    let addr = probe.local_addr()?;
    drop(probe);
    let bind_arg = addr.to_string();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_monaa-guard-http"));
    cmd.args(["--bind", &bind_arg])
        .current_dir(cwd)
        .env("HOME", cwd)
        .env_remove("MONAA_GUARD_HTTP_BIND")
        .env_remove("MONAA_GUARD_HTTP_TOKEN")
        .env_remove("MONAA_COMPACT_SCHEMA")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(val) = compact_env {
        cmd.env("MONAA_COMPACT_SCHEMA", val);
    }

    let mut guard = ChildGuard::spawn(cmd)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(child) = guard.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err_buf);
                }
                return Err(format!("monaa-guard-http exited early ({status}): {err_buf}").into());
            }
        }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
            drop(stream);
            return Ok((addr, guard));
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for monaa-guard-http on {addr}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn post_http_mcp(addr: SocketAddr, req_val: &Value) -> DynResult<Value> {
    let body = serde_json::to_string(req_val)?;
    let req_bytes = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(req_bytes.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8(raw)?;
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("missing HTTP separator in reply: {text}"))?;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 OK, got `{head}` with `{resp_body}`"
    );
    Ok(serde_json::from_str(resp_body)?)
}

#[tokio::test]
async fn ssrf_blocks_private_ips_schemes_ports_creds_and_open_redirects_with_32022() -> DynResult<()>
{
    let blocked_urls = [
        "https://127.0.0.1/org/repo/pull/1",
        "https://localhost/org/repo/pull/1",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/internal",
        "https://192.168.1.1/router",
        "https://172.16.0.1/private",
        "https://100.64.0.1/cgnat",
        "https://0.0.0.0/",
        "https://[::1]/",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://[::ffff:127.0.0.1]/",
        "https://fc00::1/",
        "https://[fe80::1]/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://localhost./org/repo/pull/1",
        "https://service.local/api",
        "https://[64:ff9b::a9fe:a9fe]/latest/meta-data",
        "https://[64:ff9b:1::1]/",
        "https://[2001:db8::1]/",
        "https://[2001::1]/",
        "https://198.18.0.1/",
        "https://240.0.0.1/",
        "https://255.255.255.255/",
        "https://0.1.2.3/",
        "https://192.0.2.1/",
        "https://198.51.100.1/",
        "https://203.0.113.1/",
        "https://[::127.0.0.1]/",
        "http://github.com/org/repo/pull/1",
        "https://github.com:8443/org/repo/pull/1",
        "https://github.com:80/org/repo/pull/1",
        "https://user:token@github.com/org/repo/pull/1",
        "https://@github.com/org/repo/pull/1",
    ];

    for bad_url in blocked_urls {
        let err = validate_url_syntax(bad_url)
            .err()
            .ok_or_else(|| format!("expected SSRF block for `{bad_url}`"))?;
        assert_eq!(err.rpc_code(), -32022, "bad rpc_code for `{bad_url}`");
        assert!(
            err.to_string().contains("WIRE-SSRF-BLOCKED"),
            "missing WIRE-SSRF-BLOCKED for `{bad_url}`: {err}"
        );
    }

    // DNS answer containing even one private/link-local IP must fail closed with -32022
    let mixed_dns = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(140, 82, 113, 4)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443),
    ];
    let dns_err = validate_resolved_addrs(&mixed_dns)
        .err()
        .ok_or("expected mixed public+IMDS DNS answer to block")?;
    assert_eq!(dns_err.rpc_code(), -32022);
    assert!(dns_err.to_string().contains("WIRE-SSRF-BLOCKED"));

    let v6_mapped_dns = [SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001)),
        443,
    )];
    let v6_err = validate_resolved_addrs(&v6_mapped_dns)
        .err()
        .ok_or("expected ::ffff:127.0.0.1 DNS answer to block")?;
    assert_eq!(v6_err.rpc_code(), -32022);

    // NAT64 64:ff9b::a9fe:a9fe and 2001:db8::1 DNS answers must block
    for bad_ip in [
        IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0xa9fe, 0xa9fe)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
    ] {
        let err = validate_resolved_addrs(&[SocketAddr::new(bad_ip, 443)])
            .err()
            .ok_or_else(|| format!("expected DNS IP `{bad_ip}` to block"))?;
        assert_eq!(err.rpc_code(), -32022);
    }

    // Dual-stack ordering: IPv4 addresses must be sorted ahead of IPv6 addresses while keeping order within family
    let v6_a = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        443,
    );
    let v4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(140, 82, 113, 4)), 443);
    let v6_b = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001)),
        443,
    );
    let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(185, 199, 108, 133)), 443);
    let sorted = validate_resolved_addrs(&[v6_a, v4_a, v6_b, v4_b])?;
    assert_eq!(sorted, vec![v4_a, v4_b, v6_a, v6_b]);

    // Relative protocol redirect, HTTP downgrade redirect, port-8443 redirect, and NAT64 redirect must all block
    for bad_loc in [
        "//169.254.169.254/latest/meta-data",
        "http://github.com/org/repo",
        "https://github.com:8443/org/repo",
        "https://[64:ff9b::a9fe:a9fe]/",
    ] {
        let rf = MockFetcher::new(vec![MockHop {
            status: 302,
            location: Some(bad_loc.to_string()),
            content_type: "text/plain".to_string(),
            content_length: Some(0),
            chunks: vec![],
        }]);
        let rerr = compact_url_or_gist_with_fetcher("https://docs.example.org/start", "terse", &rf)
            .await
            .err()
            .ok_or_else(|| format!("expected redirect to `{bad_loc}` to block"))?;
        assert_eq!(rerr.rpc_code(), -32022, "bad_loc={bad_loc}: {rerr}");
    }

    // Cross-host + relative redirect keeps pinning per hop and strips trailing dot from host
    let cross_fetcher = MockFetcher::new(vec![
        MockHop {
            status: 302,
            location: Some(
                "https://patch-diff.githubusercontent.com/raw/org/repo/pull/1.diff".to_string(),
            ),
            content_type: "text/plain".to_string(),
            content_length: Some(0),
            chunks: vec![],
        },
        MockHop {
            status: 302,
            location: Some("/raw/org/repo/pull/1.diff?alt=1".to_string()),
            content_type: "text/plain".to_string(),
            content_length: Some(0),
            chunks: vec![],
        },
        MockHop {
            status: 200,
            location: None,
            content_type: "text/plain".to_string(),
            content_length: Some(12),
            chunks: vec![b"diff --git\n".to_vec()],
        },
    ]);
    let cross_ok = compact_github_pr_with_fetcher(
        "https://github.com./org/repo/pull/1",
        "terse",
        &cross_fetcher,
    )
    .await?;
    assert_eq!(cross_ok.compacted_text, "diff --git\n");
    let seen = cross_fetcher.seen_targets.lock().await.clone();
    assert_eq!(
        seen,
        vec![
            "https://github.com/org/repo/pull/1.diff",
            "https://patch-diff.githubusercontent.com/raw/org/repo/pull/1.diff",
            "https://patch-diff.githubusercontent.com/raw/org/repo/pull/1.diff?alt=1",
        ]
    );

    // Open redirect from valid public GitHub URL -> 169.254.169.254 must fail closed on hop 1 without second request
    let redirect_fetcher = MockFetcher::new(vec![MockHop {
        status: 302,
        location: Some("https://169.254.169.254/latest/meta-data/iam/".to_string()),
        content_type: "text/html".to_string(),
        content_length: Some(0),
        chunks: vec![],
    }]);
    let redir_err = compact_url_or_gist_with_fetcher(
        "https://docs.example.org/redirect",
        "terse",
        &redirect_fetcher,
    )
    .await
    .err()
    .ok_or("expected redirect -> 169.254.169.254 to block")?;
    assert_eq!(redir_err.rpc_code(), -32022);
    assert!(redir_err.to_string().contains("WIRE-SSRF-BLOCKED"));
    assert_eq!(redirect_fetcher.seen_targets.lock().await.len(), 1);

    // Exceeding 3 redirect hops must block deterministically
    let loop_hops = (0..4)
        .map(|i| MockHop {
            status: 302,
            location: Some(format!("https://docs.example.org/hop/{}", i + 1)),
            content_type: "text/plain".to_string(),
            content_length: Some(0),
            chunks: vec![],
        })
        .collect();
    let loop_fetcher = MockFetcher::new(loop_hops);
    let loop_err =
        compact_url_or_gist_with_fetcher("https://docs.example.org/hop/0", "terse", &loop_fetcher)
            .await
            .err()
            .ok_or("expected >3 redirect hops to fail closed")?;
    assert_eq!(loop_err.rpc_code(), -32022);

    // End-to-end stdio + HTTP tools/call reject SSRF URLs with -32022 before network I/O
    let dir = TempDir::new("ssrf_wire")?;
    let ssrf_reqs: Vec<Value> = [
        ("monaa_compact_github_pr", "https://127.0.0.1/a/b/pull/1"),
        (
            "monaa_compact_github_pr",
            "https://169.254.169.254/a/b/pull/1",
        ),
        ("monaa_compact_url_or_gist", "https://10.0.0.1/secret"),
        ("monaa_compact_url_or_gist", "https://192.168.1.1/cfg"),
        ("monaa_compact_url_or_gist", "https://100.64.0.1/cgnat"),
        ("monaa_compact_url_or_gist", "https://[::1]/"),
        (
            "monaa_compact_url_or_gist",
            "https://[::ffff:169.254.169.254]/latest/meta-data",
        ),
        ("monaa_compact_url_or_gist", "http://github.com/a/b"),
        ("monaa_compact_url_or_gist", "https://github.com:8443/a/b"),
        (
            "monaa_compact_url_or_gist",
            "https://user:token@github.com/a/b",
        ),
        ("monaa_compact_url_or_gist", "https://localhost/test"),
    ]
    .iter()
    .enumerate()
    .map(|(i, (tool, url))| {
        json!({
            "jsonrpc": "2.0",
            "id": i + 1,
            "method": "tools/call",
            "params": { "name": tool, "arguments": { "url": url } }
        })
    })
    .collect();

    let stdio_resps = run_stdio_mcp(&["mcp"], None, &dir.path, &ssrf_reqs)?;
    assert_eq!(stdio_resps.len(), ssrf_reqs.len());
    for resp in &stdio_resps {
        assert_eq!(resp["error"]["code"], -32022, "stdio resp={resp}");
        assert!(
            resp["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("WIRE-SSRF-BLOCKED")),
            "stdio missing WIRE-SSRF-BLOCKED: {resp}"
        );
    }

    let (addr, _http_guard) = spawn_http_server(&dir.path, None)?;
    for req in &ssrf_reqs[..4] {
        let resp = post_http_mcp(addr, req)?;
        assert_eq!(resp["error"]["code"], -32022, "http resp={resp}");
        assert!(
            resp["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("WIRE-SSRF-BLOCKED")),
            "http missing WIRE-SSRF-BLOCKED: {resp}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn url_normalization_html_stripping_2mib_abort_and_secret_redaction() -> DynResult<()> {
    // 1. PR & commit URL normalization
    assert_eq!(
        normalize_github_pr_url("https://github.com/monaa-research/monaa-guard/pull/42")?.as_str(),
        "https://github.com/monaa-research/monaa-guard/pull/42.diff"
    );
    assert_eq!(
        normalize_github_pr_url(
            "https://www.github.com/monaa-research/monaa-guard/pull/42/files?w=1"
        )?
        .as_str(),
        "https://github.com/monaa-research/monaa-guard/pull/42.diff"
    );
    assert_eq!(
        normalize_github_pr_url("https://github.com/monaa-research/monaa-guard/commit/ce616c42")?
            .as_str(),
        "https://github.com/monaa-research/monaa-guard/commit/ce616c42.diff"
    );
    assert!(
        normalize_github_pr_url("https://github.com/monaa-research/monaa-guard/issues/1").is_err()
    );

    // 2. Blob & Gist URL normalization
    assert_eq!(
        normalize_url_or_gist(
            "https://github.com/monaa-research/monaa-guard/blob/main/src/lib.rs"
        )?
        .as_str(),
        "https://raw.githubusercontent.com/monaa-research/monaa-guard/main/src/lib.rs"
    );
    assert_eq!(
        normalize_url_or_gist("https://gist.github.com/octocat/aa5a315d61ae9438b18d")?.as_str(),
        "https://gist.githubusercontent.com/octocat/aa5a315d61ae9438b18d/raw"
    );

    // 3. GitHub PR diff compaction + secret redaction (zero disk writes)
    let gh_pat = concat!("ghp", "_1234567890abcdef123456");
    let fg_pat = concat!("github_pat", "_11ABCDEFG_9876543210");
    let ai_key = concat!("sk", "-proj-secret_openai_key_9999");
    let aws_id = concat!("AK", "IAIOSFODNN7EXAMPLE");
    let pem_begin = concat!("-----BEGIN RSA ", "PRIVATE ", "KEY-----");
    let pem_end = concat!("-----END RSA ", "PRIVATE ", "KEY-----");
    let mut noisy_diff = format!(
        "diff --git a/src/auth.rs b/src/auth.rs\n--- a/src/auth.rs\n+++ b/src/auth.rs\n@@ -1,5 +1,12 @@\n+const GH_PAT: &str = \"{gh_pat}\";\n+const FG_PAT: &str = \"{fg_pat}\";\n+const AI_KEY: &str = \"{ai_key}\";\n+const AWS_ID: &str = \"{aws_id}\";\n+{pem_begin}\n+MIIEowIBAAKCAQEAtestkeymaterial\n+{pem_end}\n",
    );
    for i in 0..35 {
        noisy_diff.push_str(&format!("Compiling crate_{i} v0.1.0\n"));
    }
    noisy_diff.push_str("error[E0308]: mismatched types in src/auth.rs:14:5\n");

    let pr_fetcher = MockFetcher::new(vec![MockHop {
        status: 200,
        location: None,
        content_type: "text/plain; charset=utf-8".to_string(),
        content_length: Some(noisy_diff.len() as u64),
        chunks: vec![noisy_diff.as_bytes().to_vec()],
    }]);
    let pr_report = compact_github_pr_with_fetcher(
        "https://github.com/monaa-research/monaa-guard/pull/7",
        "terse",
        &pr_fetcher,
    )
    .await?;
    assert_eq!(
        pr_report.source_url,
        "https://github.com/monaa-research/monaa-guard/pull/7.diff"
    );
    assert_eq!(pr_report.raw_bytes, noisy_diff.len());
    assert!(pr_report.compacted_bytes < pr_report.raw_bytes);
    assert!(pr_report.tokens_saved > 0);
    assert!(pr_report.scrubbed_secrets_count >= 5);
    for leaked in [
        gh_pat,
        fg_pat,
        ai_key,
        aws_id,
        "MIIEowIBAAKCAQEAtestkeymaterial",
    ] {
        assert!(
            !pr_report.compacted_text.contains(leaked),
            "secret leaked in compacted_text: {leaked}"
        );
    }
    assert!(pr_report.compacted_text.contains(REDACTED_MARKER));
    assert!(pr_report.compacted_text.contains("src/auth.rs:14:5"));

    // 4. HTML stripping + secret redaction via monaa_compact_url_or_gist
    let html_sk = concat!("sk", "-live-secret9999");
    let html_ghp = concat!("ghp", "_secretToken123456");
    let html_body = format!(
        "<!DOCTYPE html><html><head><script>window.__SECRET='{html_sk}';alert(1);</script><style>.nav{{display:none}}</style></head><body><h1>API Guide</h1><p>Use token: {html_ghp}</p>{}<p>Keep anchor src/main.rs:10:2</p></body></html>",
        (0..20).map(|i| format!("<div class=\"item\">item {i}</div>")).collect::<String>()
    );
    let html_fetcher = MockFetcher::new(vec![MockHop {
        status: 200,
        location: None,
        content_type: "text/html; charset=utf-8".to_string(),
        content_length: Some(html_body.len() as u64),
        chunks: vec![html_body.as_bytes().to_vec()],
    }]);
    let url_report =
        compact_url_or_gist_with_fetcher("https://docs.example.org/guide", "terse", &html_fetcher)
            .await?;
    assert_eq!(url_report.content_kind, "html");
    assert!(url_report.compacted_bytes < url_report.raw_bytes);
    assert!(!url_report.compacted_text.contains("<script"));
    assert!(!url_report.compacted_text.contains("alert(1)"));
    assert!(!url_report.compacted_text.contains("<style"));
    assert!(!url_report.compacted_text.contains(html_ghp));
    assert!(url_report.compacted_text.contains("API Guide"));
    assert!(url_report.compacted_text.contains(REDACTED_MARKER));

    // 5. > 2 MiB streaming abort (both via Content-Length and chunked stream without Content-Length)
    let over_cl_fetcher = MockFetcher::new(vec![MockHop {
        status: 200,
        location: None,
        content_type: "text/plain".to_string(),
        content_length: Some((MAX_FETCH_BYTES as u64) + 1),
        chunks: vec![vec![b'a'; 1024]],
    }]);
    let cl_err = compact_url_or_gist_with_fetcher(
        "https://docs.example.org/huge.log",
        "normal",
        &over_cl_fetcher,
    )
    .await
    .err()
    .ok_or("expected >2 MiB Content-Length to abort")?;
    assert!(cl_err.to_string().contains("2 MiB"));

    let chunk = vec![b'x'; 512 * 1024];
    let stream_fetcher = MockFetcher::new(vec![MockHop {
        status: 200,
        location: None,
        content_type: "text/plain".to_string(),
        content_length: None,
        chunks: vec![
            chunk.clone(),
            chunk.clone(),
            chunk.clone(),
            chunk.clone(),
            vec![b'y'],
        ],
    }]);
    let stream_err = compact_url_or_gist_with_fetcher(
        "https://docs.example.org/stream.log",
        "normal",
        &stream_fetcher,
    )
    .await
    .err()
    .ok_or("expected >2 MiB streamed body to abort")?;
    assert!(stream_err.to_string().contains("2 MiB"));

    Ok(())
}

#[test]
fn tools_list_exposes_11_tools_with_open_world_annotations_across_stdio_and_http() -> DynResult<()>
{
    let dir = TempDir::new("tools11")?;
    let list_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });

    let verify_tools = |tools: &[Value], compact: bool, label: &str| -> DynResult<()> {
        assert_eq!(tools.len(), 11, "{label}: expected 11 tools");
        let names: BTreeSet<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        let expected: BTreeSet<&str> = ALL_11_TOOLS.into_iter().collect();
        assert_eq!(names, expected, "{label}: tool set mismatch");

        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .ok_or("missing tool name")?;
            let ann = tool
                .get("annotations")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("{label}: missing annotations for {name}"))?;
            let is_open_world = matches!(
                name,
                "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
            );
            assert_eq!(
                ann.get("readOnlyHint").and_then(Value::as_bool),
                Some(true),
                "{label}: {name} readOnlyHint"
            );
            assert_eq!(
                ann.get("destructiveHint").and_then(Value::as_bool),
                Some(false),
                "{label}: {name} destructiveHint"
            );
            assert_eq!(
                ann.get("openWorldHint").and_then(Value::as_bool),
                Some(is_open_world),
                "{label}: {name} openWorldHint"
            );
            if !compact {
                assert_eq!(
                    ann.get("idempotentHint").and_then(Value::as_bool),
                    Some(true),
                    "{label}: {name} idempotentHint"
                );
            }
        }
        Ok(())
    };

    // Stdio full + compact
    let stdio_full = run_stdio_mcp(&["mcp"], None, &dir.path, std::slice::from_ref(&list_req))?;
    let stdio_full_tools = stdio_full[0]["result"]["tools"]
        .as_array()
        .ok_or("stdio full missing tools")?;
    verify_tools(stdio_full_tools, false, "stdio_full")?;

    let stdio_compact = run_stdio_mcp(
        &["mcp", "--compact-schema"],
        None,
        &dir.path,
        std::slice::from_ref(&list_req),
    )?;
    let stdio_compact_tools = stdio_compact[0]["result"]["tools"]
        .as_array()
        .ok_or("stdio compact missing tools")?;
    verify_tools(stdio_compact_tools, true, "stdio_compact")?;

    // HTTP full + compact
    {
        let (addr, _guard) = spawn_http_server(&dir.path, None)?;
        let resp = post_http_mcp(addr, &list_req)?;
        let tools = resp["result"]["tools"]
            .as_array()
            .ok_or("http full missing tools")?;
        verify_tools(tools, false, "http_full")?;
    }
    {
        let (addr, _guard) = spawn_http_server(&dir.path, Some("1"))?;
        let resp = post_http_mcp(addr, &list_req)?;
        let tools = resp["result"]["tools"]
            .as_array()
            .ok_or("http compact missing tools")?;
        verify_tools(tools, true, "http_compact")?;
    }

    // Schema bloat check: full 11-tool response must stay tight (<= 29_000 bytes)
    let full_bytes = serde_json::to_string(&stdio_full[0])?.len();
    assert!(
        full_bytes <= 29_000,
        "full 11-tool tools/list exceeded 29,000 B budget: {full_bytes} B"
    );

    Ok(())
}

#[test]
fn live_tcp_and_stdio_execute_url_tools_without_nested_tokio_panic() -> DynResult<()> {
    let dir = TempDir::new("live_exec")?;

    // 1. Over real TCP socket to monaa-guard-http: invalid PR path (-32602), live/async network dispatch (no panic!)
    let (addr, _http_guard) = spawn_http_server(&dir.path, None)?;
    let bad_pr_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "monaa_compact_github_pr",
            "arguments": { "url": "https://github.com/monaa-research/monaa-guard/issues/1" }
        }
    });
    let bad_pr_resp = post_http_mcp(addr, &bad_pr_req)?;
    assert_eq!(bad_pr_resp["error"]["code"], -32602);

    // Real async ReqwestHopFetcher dispatch inside monaa-guard-http Tokio runtime (no nested block_on panic)
    let nx_req = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "monaa_compact_url_or_gist",
            "arguments": { "url": "https://nonexistent.example.invalid/build.log", "mode": "terse" }
        }
    });
    let nx_resp = post_http_mcp(addr, &nx_req)?;
    assert!(
        nx_resp.get("error").is_some(),
        "expected clean JSON-RPC error without panic: {nx_resp}"
    );

    // Live public fetch against githubusercontent/github if reachable in environment
    let live_req = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "monaa_compact_url_or_gist",
            "arguments": {
                "url": "https://github.com/monaa-research/monaa-guard/blob/main/LICENSE",
                "mode": "terse"
            }
        }
    });
    let live_http_resp = post_http_mcp(addr, &live_req)?;
    if let Some(err_obj) = live_http_resp.get("error") {
        // Offline environment fallback: must fail cleanly with -32603, never -32022 or panic
        assert_eq!(
            err_obj["code"], -32603,
            "unexpected live err: {live_http_resp}"
        );
    } else {
        let sc = &live_http_resp["result"]["structuredContent"];
        assert!(sc["raw_bytes"].as_u64().unwrap_or(0) > 1_000);
        assert!(
            sc["compacted_bytes"].as_u64().unwrap_or(u64::MAX)
                <= sc["raw_bytes"].as_u64().unwrap_or(0)
        );
        assert!(sc["compacted_text"]
            .as_str()
            .unwrap_or("")
            .contains("Apache License"));
    }

    // Stdio monaa-guard mcp runs same async dispatch without nested Tokio panic
    let stdio_resps = run_stdio_mcp(&["mcp"], None, &dir.path, &[bad_pr_req, nx_req, live_req])?;
    assert_eq!(stdio_resps.len(), 3);
    assert_eq!(stdio_resps[0]["error"]["code"], -32602);
    assert!(stdio_resps[1].get("error").is_some());
    if let Some(err_obj) = stdio_resps[2].get("error") {
        assert_eq!(err_obj["code"], -32603);
    } else {
        assert!(
            stdio_resps[2]["result"]["structuredContent"]["compacted_text"]
                .as_str()
                .unwrap_or("")
                .contains("Apache License")
        );
    }

    Ok(())
}

fn spawn_http_server_with_env(
    cwd: &Path,
    extra_env: &[(&str, &str)],
) -> DynResult<(SocketAddr, ChildGuard)> {
    let probe = TcpListener::bind("127.0.0.1:0")?;
    let addr = probe.local_addr()?;
    drop(probe);
    let bind_arg = addr.to_string();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_monaa-guard-http"));
    cmd.args(["--bind", &bind_arg])
        .current_dir(cwd)
        .env("HOME", cwd)
        .env_remove("MONAA_GUARD_HTTP_BIND")
        .env_remove("MONAA_GUARD_HTTP_TOKEN")
        .env_remove("MONAA_COMPACT_SCHEMA")
        .env_remove("MONAA_LICENSE_PUBKEY_HEX")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut guard = ChildGuard::spawn(cmd)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(child) = guard.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err_buf);
                }
                return Err(format!("monaa-guard-http exited early ({status}): {err_buf}").into());
            }
        }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
            drop(stream);
            return Ok((addr, guard));
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for monaa-guard-http on {addr}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn send_http_target(
    addr: SocketAddr,
    method: &str,
    target: &str,
    auth_header: Option<&str>,
    raw_body: &str,
) -> DynResult<(String, String, Value)> {
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(auth) = auth_header {
        req.push_str(&format!("Authorization: {auth}\r\n"));
    }
    if method == "POST" {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            raw_body.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(raw_body);

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let full_text = String::from_utf8(raw)?;
    let (head, resp_body) = full_text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("missing HTTP separator in reply: {full_text}"))?;
    let status_line = head.lines().next().unwrap_or("").to_string();
    let json_val = serde_json::from_str(resp_body)
        .map_err(|e| format!("non-JSON HTTP body ({status_line}): {e}; body={resp_body}"))?;
    Ok((status_line, full_text, json_val))
}

fn mint_test_ed25519_cert(
    kp: &ring::signature::Ed25519KeyPair,
    claims: &Value,
) -> DynResult<String> {
    let claims_json = serde_json::to_vec(claims)?;
    let claims_b64 = monaa_guard::license::encode_base64url_no_pad(&claims_json);
    let sig = kp.sign(claims_b64.as_bytes());
    let sig_b64 = monaa_guard::license::encode_base64url_no_pad(sig.as_ref());
    Ok(format!("{claims_b64}.{sig_b64}"))
}

#[test]
fn valid_ed25519_trial_and_pro_certs_unlock_300_per_min_priority_lane_via_bearer_and_query_key(
) -> DynResult<()> {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let dir = TempDir::new("tier_pro_lane")?;
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "failed generating ed25519 keypair for pro lane test")?;
    let kp =
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "failed parsing ed25519 keypair")?;
    let pubkey_hex = hex::encode(kp.public_key().as_ref());

    let (addr, _http_guard) =
        spawn_http_server_with_env(&dir.path, &[("MONAA_LICENSE_PUBKEY_HEX", &pubkey_hex)])?;

    let now_ms = monaa_guard::now_epoch_ms();
    let trial_cert = mint_test_ed25519_cert(
        &kp,
        &json!({
            "tier": "Trial7dPro",
            "issued_at_ms": now_ms.saturating_sub(1_000),
            "expires_at_ms": now_ms + 604_800_000,
            "github_id_hash": "trial_subject_alpha"
        }),
    )?;
    let pro_cert = mint_test_ed25519_cert(
        &kp,
        &json!({
            "tier": "Pro",
            "issued_at_ms": now_ms.saturating_sub(1_000),
            "expires_at_ms": now_ms + 2_592_000_000u64,
            "sub": "pro_subject_beta"
        }),
    )?;

    let payload = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 701,
        "method": "tools/call",
        "params": {
            "name": "monaa_compact_url_or_gist",
            "arguments": { "url": "https://127.0.0.1/" }
        }
    }))?;

    // 1. Trial7dPro via `Authorization: Bearer <cert>` exceeds Free 60/min safely (75 calls pass rate gate)
    let auth_header = format!("Bearer {trial_cert}");
    for idx in 1..=75 {
        let (status, _raw, j) =
            send_http_target(addr, "POST", "/mcp", Some(&auth_header), &payload)?;
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "Trial7dPro bearer call {idx} should enter 300/min lane cleanly, got {status}: {j}"
        );
        assert_eq!(j["error"]["code"], -32022);
        assert!(
            j["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("WIRE-SSRF-BLOCKED"),
            "expected SSRF block (past rate guard), got: {j}"
        );
    }

    // 2. Pro cert via `?key=<cert>` unlocks full 300/min per-subject quota; 301st hits 429 -32022
    let query_target = format!("/mcp?key={pro_cert}");
    for idx in 1..=300 {
        let (status, _raw, j) = send_http_target(addr, "POST", &query_target, None, &payload)?;
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "Pro ?key= call {idx}/300 should stay under 300/min lane, got {status}: {j}"
        );
        assert_eq!(j["error"]["code"], -32022);
        assert!(j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("WIRE-SSRF-BLOCKED"));
    }

    let (status_301, _raw_301, j_301) =
        send_http_target(addr, "POST", &query_target, None, &payload)?;
    assert!(
        status_301.starts_with("HTTP/1.1 429"),
        "301st Pro ?key= call must hit 429 rate cap, got {status_301}: {j_301}"
    );
    assert_eq!(j_301["error"]["code"], -32022);
    assert!(j_301["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("WIRE-AMP-GUARD"));

    // 3. Unauthenticated Free IP lane stays isolated and unblocked when Pro subject hits 300
    let (free_status, _free_raw, free_j) = send_http_target(addr, "POST", "/mcp", None, &payload)?;
    assert!(free_status.starts_with("HTTP/1.1 200"));
    assert_eq!(free_j["error"]["code"], -32022);
    assert!(free_j["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("WIRE-SSRF-BLOCKED"));

    Ok(())
}

#[test]
fn forged_and_expired_certs_degrade_to_60_per_min_free_lane_and_strip_query_secret() -> DynResult<()>
{
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let dir = TempDir::new("forged_expired_lane")?;
    let rng = SystemRandom::new();

    let valid_pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "failed generating valid keypair")?;
    let valid_kp = Ed25519KeyPair::from_pkcs8(valid_pkcs8.as_ref())
        .map_err(|_| "failed parsing valid keypair")?;
    let valid_pubkey_hex = hex::encode(valid_kp.public_key().as_ref());

    let wrong_pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "failed generating wrong keypair")?;
    let wrong_kp = Ed25519KeyPair::from_pkcs8(wrong_pkcs8.as_ref())
        .map_err(|_| "failed parsing wrong keypair")?;

    let (addr, _http_guard) = spawn_http_server_with_env(
        &dir.path,
        &[("MONAA_LICENSE_PUBKEY_HEX", &valid_pubkey_hex)],
    )?;

    let now_ms = monaa_guard::now_epoch_ms();
    let forged_cert = mint_test_ed25519_cert(
        &wrong_kp,
        &json!({
            "tier": "Pro",
            "expires_at_ms": now_ms + 604_800_000,
            "sub": "CANARY_FORGED_SUB_DO_NOT_LEAK"
        }),
    )?;
    let expired_cert = mint_test_ed25519_cert(
        &valid_kp,
        &json!({
            "tier": "Trial7dPro",
            "issued_at_ms": now_ms.saturating_sub(1_000_000),
            "expires_at_ms": now_ms.saturating_sub(5_000),
            "github_id_hash": "CANARY_EXPIRED_SUB_DO_NOT_LEAK"
        }),
    )?;

    let payload = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 801,
        "method": "tools/call",
        "params": {
            "name": "monaa_compact_url_or_gist",
            "arguments": { "url": "https://127.0.0.1/" }
        }
    }))?;

    let assert_no_secret_leak = |raw_http: &str| {
        assert!(!raw_http.contains("?key="), "leaked ?key= in {raw_http}");
        assert!(!raw_http.contains(&forged_cert), "leaked forged cert");
        assert!(!raw_http.contains(&expired_cert), "leaked expired cert");
        assert!(!raw_http.contains("CANARY_FORGED_SUB_DO_NOT_LEAK"));
        assert!(!raw_http.contains("CANARY_EXPIRED_SUB_DO_NOT_LEAK"));
        assert!(!raw_http.contains("CANARY_RAW_QUERY_SECRET"));
    };

    let forged_query_target = format!("/mcp?key={forged_cert}");
    let expired_query_target = format!("/mcp?key={expired_cert}");
    let expired_bearer = format!("Bearer {expired_cert}");

    // Interleave forged + expired certs across 60 requests -> must degrade cleanly to Free 60/60s lane
    for idx in 1..=60 {
        let (target, auth) = match idx % 3 {
            0 => (forged_query_target.as_str(), None),
            1 => (expired_query_target.as_str(), None),
            _ => ("/mcp", Some(expired_bearer.as_str())),
        };
        let (status, raw_http, j) = send_http_target(addr, "POST", target, auth, &payload)?;
        assert_no_secret_leak(&raw_http);
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "attempt {idx}/60 should run on Free lane without crashing, got {status}: {j}"
        );
        assert_eq!(j["error"]["code"], -32022);
        assert!(j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("WIRE-SSRF-BLOCKED"));
    }

    // 61st request with expired cert must hit Free 60/min cap (429 -32022) and never leak `?key=`
    let (status_61, raw_61, j_61) =
        send_http_target(addr, "POST", &expired_query_target, None, &payload)?;
    assert_no_secret_leak(&raw_61);
    assert!(
        status_61.starts_with("HTTP/1.1 429"),
        "61st attempt must hit 60/min Free cap, got {status_61}: {j_61}"
    );
    assert_eq!(j_61["error"]["code"], -32022);
    assert!(j_61["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("max 60 per 60s"));

    // Error endpoints with `?key=` must also strip/never echo query secrets
    let (_s400, raw_400, _j400) = send_http_target(
        addr,
        "POST",
        "/mcp?key=CANARY_RAW_QUERY_SECRET",
        None,
        "{bad",
    )?;
    assert_no_secret_leak(&raw_400);

    let (s404, raw_404, _j404) = send_http_target(
        addr,
        "GET",
        "/unknown?key=CANARY_RAW_QUERY_SECRET",
        None,
        "",
    )?;
    assert!(s404.starts_with("HTTP/1.1 404"));
    assert_no_secret_leak(&raw_404);

    Ok(())
}
