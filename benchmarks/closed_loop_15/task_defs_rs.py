"""Five executable Rust bugfix repositories and long-horizon trajectories."""

RUST_TASKS = [
    {
        "id": "task_11",
        "name": "rs_window_agg",
        "language": "rust",
        "title": "Fix sliding window saturating underflow and inclusive cutoff boundary in ring aggregator",
        "test_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests",
        "problem_statement": (
            "Our sliding-window event counter panics with integer underflow when `now_ms < window_ms` "
            "and drops events sitting exactly on `now_ms - window_ms`. Fix `src/ring.rs`."
        ),
        "broken_files": {
            "src/ring.rs": r'''use std::collections::VecDeque;

pub struct SlidingWindow {
    window_ms: u64,
    events: VecDeque<(u64, u64)>,
    running_sum: u64,
}

impl SlidingWindow {
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms,
            events: VecDeque::new(),
            running_sum: 0,
        }
    }

    pub fn record(&mut self, ts_ms: u64, weight: u64) {
        self.events.push_back((ts_ms, weight));
        self.running_sum = self.running_sum.saturating_add(weight);
        self.evict(ts_ms);
    }

    pub fn evict(&mut self, now_ms: u64) {
        // BUG 1: panics on underflow when now_ms < self.window_ms
        let cutoff = now_ms - self.window_ms;
        // BUG 2: <= drops inclusive boundary sample ts == cutoff
        while let Some(&(ts, w)) = self.events.front() {
            if ts <= cutoff {
                self.events.pop_front();
                self.running_sum = self.running_sum.saturating_sub(w);
            } else {
                break;
            }
        }
    }

    pub fn total_in_window(&mut self, now_ms: u64) -> u64 {
        self.evict(now_ms);
        self.running_sum
    }
}
''',
            "src/lib.rs": r'''pub mod ring;
''',
            "tests/suite.rs": r'''#[path = "../src/lib.rs"]
mod dut;

use dut::ring::SlidingWindow;

#[test]
fn inclusive_cutoff_keeps_exact_boundary_sample() {
    let mut win = SlidingWindow::new(1_000);
    win.record(5_000, 10);
    win.record(5_500, 20);
    assert_eq!(win.total_in_window(6_000), 30);
    assert_eq!(win.total_in_window(6_001), 20);
}

#[test]
fn early_epoch_does_not_underflow() {
    let mut win = SlidingWindow::new(5_000);
    win.record(100, 7);
    win.record(400, 3);
    assert_eq!(win.total_in_window(500), 10);
}
''',
        },
        "fixed_files": {
            "src/ring.rs": r'''use std::collections::VecDeque;

pub struct SlidingWindow {
    window_ms: u64,
    events: VecDeque<(u64, u64)>,
    running_sum: u64,
}

impl SlidingWindow {
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms,
            events: VecDeque::new(),
            running_sum: 0,
        }
    }

    pub fn record(&mut self, ts_ms: u64, weight: u64) {
        self.events.push_back((ts_ms, weight));
        self.running_sum = self.running_sum.saturating_add(weight);
        self.evict(ts_ms);
    }

    pub fn evict(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        while let Some(&(ts, w)) = self.events.front() {
            if ts < cutoff {
                self.events.pop_front();
                self.running_sum = self.running_sum.saturating_sub(w);
            } else {
                break;
            }
        }
    }

    pub fn total_in_window(&mut self, now_ms: u64) -> u64 {
        self.evict(now_ms);
        self.running_sum
    }
}
''',
        },
        "steps": [
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("pre_test", None), "needles": ["inclusive_cutoff", "underflow"], "thought": "Running rustc test binary immediately triggers arithmetic underflow panic on early epochs and off-by-one boundary loss."},
            {"bash_cmd": "nl -ba src/ring.rs && nl -ba src/lib.rs", "artifact": ("repo_all", None), "query": "evict saturating_sub cutoff", "token_budget": 900, "needles": ["SlidingWindow", "evict"], "thought": "Reading src/ring.rs confirms unchecked subtraction and `<=` comparison in evict()."},
            {"bash_cmd": "cat crates/monaa-guard/src/telemetry.rs && cat Cargo.lock | head -n 480", "artifact": ("cargo_lock", (0, 150)), "query": "window_ms telemetry ring", "token_budget": 550, "needles": ["tokio"], "thought": "Reviewing workspace telemetry crates and dependency pinning in Cargo.lock."},
            {"bash_cmd": "cat crates/monaa-guard/src/stats.rs | head -n 450", "artifact": ("guard_src", "stats.rs:1-420"), "query": "window saturating cutoff", "token_budget": 550, "needles": ["stats"], "thought": "Checking rolling window conventions in stats.rs for consistent saturating arithmetic."},
            {"bash_cmd": "git show ceceb70 | head -n 450", "artifact": ("git_show", ("ceceb70", 20000)), "query": "telemetry sliding", "token_budget": 550, "needles": ["ceceb70"], "thought": "Inspecting ceceb70 diffs for time-window handling."},
            {"bash_cmd": "git diff -U3 src/ring.rs", "artifact": ("patch", None), "query": "saturating_sub ts < cutoff", "token_budget": 700, "needles": ["saturating_sub", "ts < cutoff"], "thought": "Patched src/ring.rs with saturating_sub and strict `<` eviction below inclusive cutoff."},
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("post_test", None), "needles": ["2 passed; 0 failed"], "thought": "Verified both Rust sliding-window boundary and underflow tests pass cleanly."},
        ],
    },
    {
        "id": "task_12",
        "name": "rs_nat64_cidr",
        "language": "rust",
        "title": "Fix IPv4-mapped IPv6, NAT64 64:ff9b::/96, ULA, and link-local SSRF guard",
        "test_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests",
        "problem_statement": (
            "Our URL SSRF IP classifier misses IPv4-mapped `::ffff:169.254.169.254`, "
            "NAT64 `64:ff9b::a9fe:a9fe`, ULA `fc00::/7`, and IPv6 link-local `fe80::/10`. "
            "Fix `src/ipv6.rs`."
        ),
        "broken_files": {
            "src/ipv6.rs": r'''use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn is_restricted_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
}

pub fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_v4(v4),
        // BUG: misses ::ffff:0:0/96 IPv4-mapped, 64:ff9b::/96 NAT64, fc00::/7 ULA, fe80::/10 link-local
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

pub fn extract_nat64_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let a = (seg[6] >> 8) as u8;
        let b = (seg[6] & 0xff) as u8;
        let c = (seg[7] >> 8) as u8;
        let d = (seg[7] & 0xff) as u8;
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    None
}
''',
            "src/lib.rs": r'''pub mod ipv6;
''',
            "tests/suite.rs": r'''#[path = "../src/lib.rs"]
mod dut;

use std::net::IpAddr;
use dut::ipv6::is_restricted_ip;

#[test]
fn blocks_imds_across_v4_mapped_and_nat64() {
    let v4: IpAddr = "169.254.169.254".parse().expect("valid");
    let mapped: IpAddr = "::ffff:169.254.169.254".parse().expect("valid");
    let nat64: IpAddr = "64:ff9b::a9fe:a9fe".parse().expect("valid");
    let cgnat_nat64: IpAddr = "64:ff9b::6440:0001".parse().expect("valid");
    assert!(is_restricted_ip(v4));
    assert!(is_restricted_ip(mapped));
    assert!(is_restricted_ip(nat64));
    assert!(is_restricted_ip(cgnat_nat64));
}

#[test]
fn blocks_ula_and_link_local_allows_public() {
    let ula: IpAddr = "fd12:3456:789a::1".parse().expect("valid");
    let ll: IpAddr = "fe80::1".parse().expect("valid");
    let pub_v6: IpAddr = "2606:4700:4700::1111".parse().expect("valid");
    let pub_nat64: IpAddr = "64:ff9b::0101:0101".parse().expect("valid");
    assert!(is_restricted_ip(ula));
    assert!(is_restricted_ip(ll));
    assert!(!is_restricted_ip(pub_v6));
    assert!(!is_restricted_ip(pub_nat64));
}
''',
        },
        "fixed_files": {
            "src/ipv6.rs": r'''use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn is_restricted_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
}

pub fn extract_nat64_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let a = (seg[6] >> 8) as u8;
        let b = (seg[6] & 0xff) as u8;
        let c = (seg[7] >> 8) as u8;
        let d = (seg[7] & 0xff) as u8;
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    None
}

pub fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_restricted_v4(mapped);
            }
            if let Some(nat64_v4) = extract_nat64_v4(v6) {
                return is_restricted_v4(nat64_v4);
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || is_ula || is_link_local
        }
    }
}
''',
        },
        "steps": [
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("pre_test", None), "needles": ["blocks_imds_across_v4_mapped_and_nat64", "blocks_ula_and_link_local"], "thought": "Tests fail because ::ffff:169.254.169.254, 64:ff9b::a9fe:a9fe, fd12::, and fe80::1 are classified as allowed."},
            {"bash_cmd": "nl -ba src/ipv6.rs && nl -ba src/lib.rs", "artifact": ("repo_all", None), "query": "extract_nat64_v4 to_ipv4_mapped is_restricted_ip", "token_budget": 900, "needles": ["extract_nat64_v4", "is_restricted_ip"], "thought": "src/ipv6.rs already defines extract_nat64_v4 helper but is_restricted_ip never delegates to it or to_ipv4_mapped()."},
            {"bash_cmd": "cat crates/monaa-guard/src/url_fetch.rs | head -n 480", "artifact": ("guard_src", "url_fetch.rs:1-420"), "query": "nat64 64:ff9b ipv4_mapped ssrf", "token_budget": 550, "needles": ["url_fetch"], "thought": "Checking monaa-guard SSRF defense in url_fetch.rs to match RFC 6052 well-known prefix rules."},
            # Intentional realistic tight-budget recovery step (#3 of 3):
            {"bash_cmd": "cat /Users/aniruddharoy/Desktop/monaa-mayo-cinema/package-lock.json | tail -n 1200", "artifact": ("npm_lock", (180, 285)), "query": "ipaddr net cidr", "token_budget": 110, "tight_recovery_step": True, "needles": [], "thought": "Tight budget truncated CIDR mask dependency table; calling monaa_recover_lines on omitted range to verify RFC 6598 mask."},
            {"bash_cmd": "cat Cargo.lock | sed -n '250,900p'", "artifact": ("cargo_lock", (60, 220)), "query": "ipnet url rustls", "token_budget": 550, "needles": ["ipnet"], "thought": "Inspecting Cargo.lock network crates before finalizing pure-std IPv6 SSRF patch."},
            {"bash_cmd": "git diff -U3 src/ipv6.rs", "artifact": ("patch", None), "query": "to_ipv4_mapped extract_nat64_v4 is_ula", "token_budget": 700, "needles": ["to_ipv4_mapped", "extract_nat64_v4"], "thought": "Wired IPv4-mapped, NAT64 64:ff9b::/96, ULA fc00::/7, and link-local fe80::/10 into is_restricted_ip."},
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("post_test", None), "needles": ["2 passed; 0 failed"], "thought": "Both SSRF IPv4-mapped, NAT64, ULA, and public-routing tests pass cleanly."},
        ],
    },
    {
        "id": "task_13",
        "name": "rs_bm25f_idf",
        "language": "rust",
        "title": "Fix Robertson-Sparck Jones IDF non-negative floor and avgdl == 0 NaN guard in BM25F",
        "test_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests",
        "problem_statement": (
            "Our BM25F scorer produces negative IDF weights on high-df query terms and `NaN` "
            "scores when `avgdl == 0.0`. Fix `src/idf.rs`."
        ),
        "broken_files": {
            "src/idf.rs": r'''pub fn rsj_idf(num_docs: usize, doc_freq: usize) -> f64 {
    if num_docs == 0 {
        return 0.0;
    }
    let n = num_docs as f64;
    let df = (doc_freq.min(num_docs)) as f64;
    // BUG 1: omits `+ 1.0` floor, going negative when df >= n / 2
    ((n - df + 0.5) / (df + 0.5)).ln()
}

pub fn bm25_tf_norm(tf: f64, doc_len: f64, avgdl: f64, k1: f64, b: f64) -> f64 {
    if tf <= 0.0 {
        return 0.0;
    }
    // BUG 2: divides by zero when avgdl == 0.0 causing NaN
    let norm = 1.0 - b + b * (doc_len / avgdl);
    (tf * (k1 + 1.0)) / (tf + k1 * norm)
}
''',
            "src/lib.rs": r'''pub mod idf;
''',
            "tests/suite.rs": r'''#[path = "../src/lib.rs"]
mod dut;

use dut::idf::{bm25_tf_norm, rsj_idf};

#[test]
fn idf_stays_strictly_non_negative_when_df_exceeds_half_corpus() {
    let w_common = rsj_idf(10, 9);
    let w_every = rsj_idf(10, 10);
    let w_rare = rsj_idf(10, 1);
    assert!(w_common > 0.0, "expected positive Lucene RSJ idf, got {w_common}");
    assert!(w_every > 0.0, "expected positive Lucene RSJ idf at df==N, got {w_every}");
    assert!(w_rare > w_common);
}

#[test]
fn tf_norm_handles_zero_avgdl_without_nan() {
    let s = bm25_tf_norm(2.0, 0.0, 0.0, 1.2, 0.75);
    assert!(s.is_finite() && s > 0.0);
}
''',
        },
        "fixed_files": {
            "src/idf.rs": r'''pub fn rsj_idf(num_docs: usize, doc_freq: usize) -> f64 {
    if num_docs == 0 {
        return 0.0;
    }
    let n = num_docs as f64;
    let df = (doc_freq.min(num_docs)) as f64;
    (((n - df + 0.5) / (df + 0.5)) + 1.0).ln()
}

pub fn bm25_tf_norm(tf: f64, doc_len: f64, avgdl: f64, k1: f64, b: f64) -> f64 {
    if tf <= 0.0 {
        return 0.0;
    }
    let safe_avg = avgdl.max(1.0);
    let norm = 1.0 - b + b * (doc_len / safe_avg);
    (tf * (k1 + 1.0)) / (tf + k1 * norm).max(1e-9)
}
''',
        },
        "steps": [
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("pre_test", None), "needles": ["expected positive Lucene RSJ idf", "tf_norm_handles_zero_avgdl_without_nan"], "thought": "Rust suite shows negative IDF for df >= N/2 and NaN when avgdl == 0.0."},
            {"bash_cmd": "nl -ba src/idf.rs && nl -ba src/lib.rs", "artifact": ("repo_all", None), "query": "rsj_idf bm25_tf_norm safe_avg", "token_budget": 900, "needles": ["rsj_idf", "bm25_tf_norm"], "thought": "Located missing `+ 1.0` inside ln() and unguarded division by avgdl in src/idf.rs."},
            {"bash_cmd": "cat crates/monaa-guard/src/query_prune.rs | head -n 480", "artifact": ("guard_src", "query_prune.rs:1-460"), "query": "bm25f idf ln avgdl", "token_budget": 600, "needles": ["query_prune"], "thought": "Checking monaa-guard 3-Zone BM25F pruner formulas in query_prune.rs."},
            {"bash_cmd": "cat Cargo.lock | sed -n '800,1500p'", "artifact": ("cargo_lock", (140, 290)), "query": "unicode regex hash", "token_budget": 550, "needles": ["sha2"], "thought": "Reviewing Cargo.lock confirms zero floating-point math crate overrides."},
            {"bash_cmd": "git show 567d6b4 | tail -n 520", "artifact": ("git_show", ("567d6b4", 22000)), "query": "bm25f k1 b", "token_budget": 550, "needles": ["567d6b4"], "thought": "Verifying k1=1.2 and b=0.75 defaults match 567d6b4 BM25F implementation."},
            {"bash_cmd": "git diff -U3 src/idf.rs", "artifact": ("patch", None), "query": "safe_avg + 1.0", "token_budget": 700, "needles": ["+ 1.0", "safe_avg"], "thought": "Added Robertson-Sparck Jones +1.0 floor and avgdl.max(1.0) zero-division guard."},
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("post_test", None), "needles": ["2 passed; 0 failed"], "thought": "Verified both IDF non-negativity and avgdl==0 finite normalization tests pass."},
        ],
    },
    {
        "id": "task_14",
        "name": "rs_token_bucket",
        "language": "rust",
        "title": "Fix integer sub-second refill starvation and clock regression panic in token bucket",
        "test_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests",
        "problem_statement": (
            "Calling our nanosecond token bucket every 100ms starves forever due to premature "
            "integer division `elapsed_ns / 1_000_000_000`, and backward timestamps panic. "
            "Fix `src/clock.rs`."
        ),
        "broken_files": {
            "src/clock.rs": r'''pub struct TokenBucket {
    capacity_milli: u64,
    tokens_milli: u64,
    rate_per_sec: u64,
    last_ns: u64,
}

impl TokenBucket {
    pub fn new(capacity: u64, rate_per_sec: u64, now_ns: u64) -> Self {
        let cap_milli = capacity.saturating_mul(1_000);
        Self {
            capacity_milli: cap_milli,
            tokens_milli: cap_milli,
            rate_per_sec,
            last_ns: now_ns,
        }
    }

    pub fn try_acquire(&mut self, permits: u64, now_ns: u64) -> bool {
        // BUG 1: panics if now_ns < self.last_ns
        let elapsed_ns = now_ns - self.last_ns;
        // BUG 2: integer seconds division truncates <1s ticks to 0 forever
        let added_milli = (elapsed_ns / 1_000_000_000) * self.rate_per_sec * 1_000;
        self.tokens_milli = self.tokens_milli.saturating_add(added_milli).min(self.capacity_milli);
        self.last_ns = now_ns;

        let need_milli = permits.saturating_mul(1_000);
        if self.tokens_milli >= need_milli {
            self.tokens_milli -= need_milli;
            true
        } else {
            false
        }
    }
}
''',
            "src/lib.rs": r'''pub mod clock;
''',
            "tests/suite.rs": r'''#[path = "../src/lib.rs"]
mod dut;

use dut::clock::TokenBucket;

#[test]
fn subsecond_ticks_accumulate_fractional_millipermits() {
    let mut tb = TokenBucket::new(5, 10, 0);
    assert!(tb.try_acquire(5, 0));
    assert!(!tb.try_acquire(1, 50_000_000));
    // After 100ms total at 10/sec = 1 full permit
    assert!(tb.try_acquire(1, 100_000_000));
    // After ten 100ms ticks (200ms each? wait 20ms * 5 steps = 100ms)
    for step in 1..=5 {
        let _ = tb.try_acquire(1, 100_000_000 + step * 20_000_000);
    }
}

#[test]
fn small_subsecond_ticks_do_not_starve_at_integer_boundary() {
    let mut tb = TokenBucket::new(2, 10, 1_000_000_000);
    assert!(tb.try_acquire(2, 1_000_000_000));
    let mut acquired = 0;
    for i in 1..=10 {
        if tb.try_acquire(1, 1_000_000_000 + i * 50_000_000) {
            acquired += 1;
        }
    }
    // 500ms at 10/sec = 5 tokens
    assert_eq!(acquired, 5);
}

#[test]
fn backward_timestamp_does_not_panic() {
    let mut tb = TokenBucket::new(2, 10, 5_000_000_000);
    assert!(tb.try_acquire(1, 4_000_000_000));
}
''',
        },
        "fixed_files": {
            "src/clock.rs": r'''pub struct TokenBucket {
    capacity_milli: u64,
    tokens_milli: u64,
    rate_per_sec: u64,
    last_ns: u64,
    rem_ns: u128,
}

impl TokenBucket {
    pub fn new(capacity: u64, rate_per_sec: u64, now_ns: u64) -> Self {
        let cap_milli = capacity.saturating_mul(1_000);
        Self {
            capacity_milli: cap_milli,
            tokens_milli: cap_milli,
            rate_per_sec,
            last_ns: now_ns,
            rem_ns: 0,
        }
    }

    pub fn try_acquire(&mut self, permits: u64, now_ns: u64) -> bool {
        if now_ns > self.last_ns {
            let elapsed = (now_ns - self.last_ns) as u128;
            let num = elapsed.saturating_mul(self.rate_per_sec as u128).saturating_mul(1_000) + self.rem_ns;
            let added = (num / 1_000_000_000) as u64;
            self.rem_ns = num % 1_000_000_000;
            self.tokens_milli = self.tokens_milli.saturating_add(added).min(self.capacity_milli);
            self.last_ns = now_ns;
        }

        let need_milli = permits.saturating_mul(1_000);
        if self.tokens_milli >= need_milli {
            self.tokens_milli -= need_milli;
            true
        } else {
            false
        }
    }
}
''',
        },
        "steps": [
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("pre_test", None), "needles": ["small_subsecond_ticks_do_not_starve", "backward_timestamp_does_not_panic"], "thought": "Tests fail due to 50ms refill truncation returning 0 tokens and backward clock underflow panic."},
            {"bash_cmd": "nl -ba src/clock.rs && nl -ba src/lib.rs", "artifact": ("repo_all", None), "query": "TokenBucket try_acquire elapsed_ns rem_ns", "token_budget": 900, "needles": ["TokenBucket", "try_acquire"], "thought": "src/clock.rs truncates elapsed_ns to integer seconds before multiplying rate_per_sec and resets last_ns unchecked."},
            {"bash_cmd": "cat crates/monaa-guard/src/policy.rs | head -n 480", "artifact": ("guard_src", "policy.rs:1-420"), "query": "rate limit saturating monotonic", "token_budget": 550, "needles": ["policy"], "thought": "Checking workspace fixed-point arithmetic patterns in policy.rs (no floating-point precision drift)."},
            {"bash_cmd": "cat /Users/aniruddharoy/Desktop/monaa-mayo-cinema/package-lock.json | head -n 550", "artifact": ("npm_lock", (50, 230)), "query": "rate-limit bottle", "token_budget": 500, "needles": ["node_modules"], "thought": "Inspecting lockfiles to confirm zero-dependency u128 fixed-point accumulator suffices."},
            {"bash_cmd": "nl -ba crates/monaa-guard/src/history.rs", "artifact": ("guard_src", "history.rs:1-400"), "query": "latency microsecond", "token_budget": 500, "needles": ["history"], "thought": "Checking workspace timing and telemetry ledger structure in history.rs."},
            {"bash_cmd": "git diff -U3 src/clock.rs", "artifact": ("patch", None), "query": "rem_ns u128 last_ns", "token_budget": 700, "needles": ["rem_ns", "1_000_000_000"], "thought": "Implemented u128 fixed-point remainder accumulation and monotonic guard in src/clock.rs."},
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("post_test", None), "needles": ["3 passed; 0 failed"], "thought": "All three Rust token bucket tests including 50ms refill accumulation pass cleanly."},
        ],
    },
    {
        "id": "task_15",
        "name": "rs_path_sandbox",
        "language": "rust",
        "title": "Fix sibling prefix bypass, uncollapsed .. segments, and NUL injection in sandbox path resolver",
        "test_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests",
        "problem_statement": (
            "Our lexical sandbox path validator accepts `/workspace-evil/.env` as inside "
            "`/workspace`, leaves `../` uncollapsed, and ignores NUL bytes. Fix `src/lex.rs`."
        ),
        "broken_files": {
            "src/lex.rs": r'''use std::path::{Component, Path, PathBuf};

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // BUG 1: skips popping previous component cleanly on absolute paths and pushes raw `..`
                out.push("..");
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn is_within_root(root: &Path, candidate: &Path) -> bool {
    let norm_root = normalize_lexical(root);
    let norm_cand = normalize_lexical(candidate);
    // BUG 2: string prefix check allows `/workspace-evil/secret` inside `/workspace` and ignores `\0`
    norm_cand.to_string_lossy().starts_with(&*norm_root.to_string_lossy())
}
''',
            "src/lib.rs": r'''pub mod lex;
''',
            "tests/suite.rs": r'''#[path = "../src/lib.rs"]
mod dut;

use std::path::Path;
use dut::lex::is_within_root;

#[test]
fn rejects_sibling_prefix_traversal_and_nul() {
    let root = Path::new("/workspace/repo");
    assert!(!is_within_root(root, Path::new("/workspace/repo-evil/.env")));
    assert!(!is_within_root(root, Path::new("/workspace/repo/../secret.txt")));
    assert!(!is_within_root(root, Path::new("/workspace/repo/file\0.txt")));
}

#[test]
fn allows_normalized_subpaths_inside_root() {
    let root = Path::new("/workspace/repo");
    assert!(is_within_root(root, Path::new("/workspace/repo")));
    assert!(is_within_root(root, Path::new("/workspace/repo/src/./main.rs")));
    assert!(is_within_root(root, Path::new("/workspace/repo/a/b/../c.rs")));
}
''',
        },
        "fixed_files": {
            "src/lex.rs": r'''use std::path::{Component, Path, PathBuf};

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir) | Some(Component::Prefix(_))
                ) {
                    if matches!(out.components().next_back(), Some(Component::ParentDir)) {
                        out.push("..");
                    } else {
                        out.pop();
                    }
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn is_within_root(root: &Path, candidate: &Path) -> bool {
    if candidate.to_string_lossy().contains('\0') {
        return false;
    }
    let norm_root = normalize_lexical(root);
    let norm_cand = normalize_lexical(candidate);
    norm_cand.starts_with(&norm_root)
}
''',
        },
        "steps": [
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("pre_test", None), "needles": ["rejects_sibling_prefix_traversal_and_nul"], "thought": "Rust security suite reveals sibling directory bypass `/workspace/repo-evil`, uncollapsed `..`, and NUL acceptance."},
            {"bash_cmd": "nl -ba src/lex.rs && nl -ba src/lib.rs", "artifact": ("repo_all", None), "query": "normalize_lexical is_within_root ParentDir", "token_budget": 900, "needles": ["normalize_lexical", "is_within_root"], "thought": "src/lex.rs pushes `..` literally instead of popping stack and uses string starts_with rather than Path::starts_with."},
            {"bash_cmd": "cat crates/monaa-guard/src/policy.rs | sed -n '481,980p'", "artifact": ("guard_src", "policy.rs:481-920"), "query": "path_escape ParentDir starts_with canonical", "token_budget": 600, "needles": ["policy"], "thought": "Reviewing workspace lexical canonicalizer rules in crates/monaa-guard/src/policy.rs."},
            {"bash_cmd": "cat Cargo.lock | tail -n 650", "artifact": ("cargo_lock", (150, 310)), "query": "path security canonical", "token_budget": 550, "needles": ["libc"], "thought": "Confirming lockfile footprint remains dependency-free std::path."},
            {"bash_cmd": "git show 02ad719 | tail -n 480", "artifact": ("git_show", ("02ad719", 21000)), "query": "sandbox path traversal", "token_budget": 550, "needles": ["02ad719"], "thought": "Checking path validation coverage in recent commits."},
            {"bash_cmd": "git diff -U3 src/lex.rs", "artifact": ("patch", None), "query": "starts_with out.pop() contains('\\0')", "token_budget": 700, "needles": ["out.pop()", "norm_cand.starts_with(&norm_root)"], "thought": "Updated src/lex.rs with component-wise ParentDir popping, NUL rejection, and Path::starts_with boundary check."},
            {"bash_cmd": "rustc --edition 2021 --test tests/suite.rs -o ./run_tests && ./run_tests", "artifact": ("post_test", None), "needles": ["2 passed; 0 failed"], "thought": "All sandbox canonicalization and sibling-prefix defense tests pass cleanly."},
        ],
    },
]
