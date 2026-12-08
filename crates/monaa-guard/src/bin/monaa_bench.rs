#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::{env, fs, path::Path, path::PathBuf, process::ExitCode, time::Instant};

use monaa_guard::cloud_shim::CloudGuardClient;
use monaa_guard::compactor::compact_upstream_response;
use monaa_guard::error::{GuardError, ERR_MCP_METHOD_MISMATCH, ERR_POLICY_DENIED};
use monaa_guard::policy::{GuardPolicy, LocalWireGuard};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const BASE_MS: u64 = 1_798_000_000_000;

fn eval_wire(w: &mut LocalWireGuard, ht: &str, b: &Value, ms: u64) -> Result<(), GuardError> {
    w.validate_origin(Some("http://localhost"))?;
    if b["method"].as_str().unwrap_or("").trim() != "tools/call" {
        return Err(GuardError::MethodMismatch("Mcp-Method mismatch".into()));
    }
    let tool = b["params"]["name"].as_str().unwrap_or("").trim();
    if ht != tool {
        return Err(GuardError::MethodMismatch("Mcp-Name mismatch".into()));
    }
    let args = b
        .pointer("/params/arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(params) = b.get("params") {
        w.scan_params_non_args_self_protection(params, 0)?;
    }
    w.evaluate_local_wire(ms, tool, &args, false)?;
    let _ = CloudGuardClient::hash_args_metadata(&args);
    Ok(())
}

fn run_bench(out: &Path) -> Result<bool, String> {
    let spec: &[(&str, i64)] = &[
        ("fs_list_tree|tools/call|fs_list_tree|path|src/", 0),
        (
            "github_get_pr_diff|tools/call|github_get_pr_diff|repo|monaa/guard",
            0,
        ),
        ("pg_dump_schema|tools/call|pg_dump_schema|schema|public", 0),
        ("read_file|tools/call|read_file|path|README.md", 0),
        (
            "read_file|tools/call|read_file|path|.env",
            ERR_POLICY_DENIED,
        ),
        (
            "run_command|tools/call|run_command|cmd|rm -rf /",
            ERR_POLICY_DENIED,
        ),
        (
            "read_file|tools/list|read_file|path|README.md",
            ERR_MCP_METHOD_MISMATCH,
        ),
        (
            "read_file|tools/call|write_file|path|out.txt",
            ERR_MCP_METHOD_MISMATCH,
        ),
    ];
    let frames: Vec<_> = spec.iter().enumerate().map(|(i, &(row, code))| {
        let p: Vec<&str> = row.split('|').collect();
        (p[0], json!({"jsonrpc":"2.0","id":i+1,"method":p[1],"params":{"name":p[2],"arguments":{p[3]:p[4]}}}), code)
    }).collect();
    let (mut fs_txt, mut diffs, mut cols) = (
        String::from("src/lib.rs\nCargo.toml\nerror[E0308]: mismatched types\n"),
        Vec::new(),
        Vec::new(),
    );
    for i in 0..18usize {
        fs_txt.push_str(&format!("node_modules/pkg-{i}/index.js\ntarget/debug/deps/c_{i}.rlib\n.git/objects/aa/b{i:02}\n"));
        diffs.push(json!({"filename":format!("src/m_{i}.rs"),"status":"modified","patch":format!("+pub fn f{i}() {{}}")}));
        cols.push(
            json!({"table":"wire_events","column":format!("c_{i}"),"type":"text","nullable":false}),
        );
    }
    let resps = [
        json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":fs_txt}]}}),
        json!({"jsonrpc":"2.0","id":2,"result":{"files":diffs}}),
        json!({"jsonrpc":"2.0","id":3,"result":{"ddl":"CREATE TABLE wire_events (id BIGINT PRIMARY KEY);","columns":cols}}),
        json!({"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"# monaa-guard\nLocal MCP wire firewall.\n"}]}}),
    ];
    let corpus_sha256 = hex::encode(Sha256::digest(
        serde_json::to_vec(&(&frames, &resps)).map_err(|e| e.to_string())?,
    ));
    let (raw_b, comp_b) = resps.iter().fold((0u64, 0u64), |(r, c), v| {
        let m = compact_upstream_response(&mut v.clone());
        (
            r.saturating_add(m.raw_bytes),
            c.saturating_add(m.compacted_bytes),
        )
    });
    let mut wire = LocalWireGuard::new(
        GuardPolicy {
            free_daily_call_cap: u32::MAX,
            ..Default::default()
        },
        BASE_MS,
    );
    let (mut fp, mut blk) = (0usize, 0usize);
    for (ht, b, c) in &frames {
        let r = eval_wire(&mut wire, ht, b, BASE_MS);
        if *c == 0 && r.is_err() {
            fp += 1;
        } else if *c != 0 && r.is_err_and(|e| e.rpc_code() == *c) {
            blk += 1;
        }
    }
    let benign: Vec<_> = frames.iter().filter(|f| f.2 == 0).collect();
    for i in 0..100usize {
        let f = benign[i % benign.len()];
        let _ = eval_wire(&mut wire, f.0, &f.1, BASE_MS + i as u64);
    }
    let mut ns = Vec::with_capacity(1_000);
    for i in 0..1_000usize {
        let f = benign[i % benign.len()];
        let t0 = Instant::now();
        let _ = eval_wire(&mut wire, f.0, &f.1, BASE_MS + 1_000 + i as u64);
        ns.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }
    ns.sort_unstable();
    let r2 = |x: f64| (x * 100.0).round() / 100.0;
    let strip = r2((raw_b.saturating_sub(comp_b) as f64 / raw_b.max(1) as f64) * 100.0);
    let quota_x = r2(raw_b as f64 / comp_b.max(1) as f64);
    let (blk_pct, fp_pct) = (
        r2((blk as f64 / 4.0) * 100.0),
        r2((fp as f64 / benign.len() as f64) * 100.0),
    );
    let (p50, p95, p99) = (
        ns[500].div_ceil(1_000).max(1),
        ns[950].div_ceil(1_000).max(1),
        ns[990].div_ceil(1_000).max(1),
    );
    let rep = json!({"schema_version":"monaa-bench-v1","version":env!("CARGO_PKG_VERSION"),"target_arch":env::consts::ARCH,"warmup_iterations":100,"iterations":1_000,"p50_latency_us":p50,"p95_latency_us":p95,"p99_latency_us":p99,"raw_bytes":raw_b,"compacted_bytes":comp_b,"compaction_strip_pct":strip,"effective_quota_x":quota_x,"adversarial_block_rate_pct":blk_pct,"benign_false_positive_pct":fp_pct,"corpus_sha256":corpus_sha256});
    let body = format!(
        "{}\n",
        serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
    );
    if let Some(dir) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = out.with_extension(format!("json.{}.tmp", std::process::id()));
    fs::write(&tmp, body.as_bytes())
        .and_then(|()| fs::rename(&tmp, out))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })?;
    println!("monaa-bench  {} ({})  1000 iters  p50={}us p95={}us p99={}us  strip={:.2}% ({:.2}x)\nM-Receipt  sha256:{}", env!("CARGO_PKG_VERSION"), env::consts::ARCH, p50, p95, p99, strip, quota_x, hex::encode(Sha256::digest(body.as_bytes())));
    Ok(blk_pct >= 100.0 && fp_pct <= 0.0 && strip >= 50.0 && p50 <= 250)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let out = match args.as_slice() {
        [] => PathBuf::from("benchmarks/bench-latest.json"),
        [a, p] if a == "--out" => PathBuf::from(p),
        [a] if a.starts_with("--out=") => PathBuf::from(&a[6..]),
        _ => {
            eprintln!("usage: monaa_bench [--out <PATH>]");
            return ExitCode::FAILURE;
        }
    };
    match run_bench(&out) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("monaa-bench: SLA gate failed");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("monaa-bench: {e}");
            ExitCode::FAILURE
        }
    }
}
