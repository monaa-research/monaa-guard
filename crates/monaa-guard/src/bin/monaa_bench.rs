#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::Instant,
};

use monaa_guard::cloud_shim::CloudGuardClient;
use monaa_guard::compactor::{compact_text_with_metrics, compact_upstream_response};
use monaa_guard::doctor::measure_wire_latencies_us;
use monaa_guard::error::{GuardError, ERR_MCP_METHOD_MISMATCH, ERR_POLICY_DENIED};
use monaa_guard::policy::{GuardPolicy, LocalWireGuard};
use serde::Deserialize;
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

#[derive(Deserialize)]
struct ClaimsManifest {
    schema_version: String,
    fixtures: Vec<ClaimsFixtureSpec>,
}

#[derive(Deserialize)]
struct ClaimsFixtureSpec {
    id: String,
    category: String,
    kind: String,
    claim_scope: String,
    path: String,
    bytes: usize,
    sha256: String,
}

#[derive(Deserialize)]
struct WireFrameCase {
    id: String,
    header_method: String,
    header_tool: String,
    request: Value,
    expected_rpc_code: i64,
}

#[derive(Default)]
struct CategoryAccum {
    fixture_count: usize,
    input_bytes: u64,
    output_bytes: u64,
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn cmd_stdout(bin: &str, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn working_tree_status_summary() -> String {
    let Ok(out) = Command::new("git").args(["status", "--short"]).output() else {
        return "unknown".to_string();
    };
    if !out.status.success() {
        return "unknown".to_string();
    }
    let count = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    if count == 0 {
        "clean".to_string()
    } else {
        format!("dirty ({count} modified/untracked entries)")
    }
}

fn resolve_fixture_path(manifest_path: &Path, spec_path: &str) -> Option<PathBuf> {
    let direct = PathBuf::from(spec_path);
    if direct.exists() {
        return Some(direct);
    }
    let mut anc = manifest_path.parent();
    for _ in 0..4 {
        if let Some(dir) = anc {
            let joined = dir.join(spec_path);
            if joined.exists() {
                return Some(joined);
            }
            anc = dir.parent();
        }
    }
    None
}

fn measure_latency_ns<F>(warmup: usize, iters: usize, mut op: F) -> Value
where
    F: FnMut(usize),
{
    for i in 0..warmup {
        op(i);
    }
    let mut ns = Vec::with_capacity(iters);
    for i in 0..iters {
        let t0 = Instant::now();
        op(warmup + i);
        ns.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }
    ns.sort_unstable();
    let idx50 = iters / 2;
    let idx95 = (iters * 95 / 100).min(iters.saturating_sub(1));
    let idx99 = (iters * 99 / 100).min(iters.saturating_sub(1));
    let to_us = |v: u64| v.div_ceil(1_000).max(1);
    json!({
        "warmup_iterations": warmup,
        "iterations": iters,
        "p50_us": to_us(ns[idx50]),
        "p95_us": to_us(ns[idx95]),
        "p99_us": to_us(ns[idx99]),
        "p50_ns": ns[idx50],
        "p95_ns": ns[idx95],
        "p99_ns": ns[idx99],
    })
}

fn summarize_bytes(count: usize, input_bytes: u64, output_bytes: u64) -> Value {
    let saved = input_bytes.saturating_sub(output_bytes);
    let red_pct = if input_bytes == 0 || output_bytes >= input_bytes {
        0.0
    } else {
        round2((saved as f64 * 100.0) / input_bytes as f64)
    };
    let ratio_x = if output_bytes == 0 {
        0.0
    } else {
        round2(input_bytes as f64 / output_bytes as f64)
    };
    json!({
        "fixture_count": count,
        "input_bytes": input_bytes,
        "output_bytes": output_bytes,
        "bytes_saved": saved,
        "reduction_pct": red_pct,
        "ratio_x": ratio_x,
    })
}

fn run_claims_bench(manifest_path: &Path, out: &Path) -> Result<bool, String> {
    let manifest_bytes = fs::read(manifest_path)
        .map_err(|e| format!("failed reading manifest {}: {e}", manifest_path.display()))?;
    let corpus_manifest_sha256 = hex::encode(Sha256::digest(&manifest_bytes));
    let manifest: ClaimsManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("invalid manifest JSON: {e}"))?;
    if manifest.schema_version != "monaa-claims-manifest-v1" {
        return Err(format!(
            "unsupported manifest schema_version `{}`",
            manifest.schema_version
        ));
    }

    let mut per_fixture = Vec::with_capacity(manifest.fixtures.len());
    let mut cat_accums: BTreeMap<String, CategoryAccum> = BTreeMap::new();
    let mut clean_texts: Vec<String> = Vec::new();
    let mut all_public_texts: Vec<String> = Vec::new();
    let mut clean_raw_total = 0u64;
    let mut clean_out_total = 0u64;
    let mut clean_count = 0usize;
    let mut noisy_raw_total = 0u64;
    let mut noisy_out_total = 0u64;
    let mut noisy_count = 0usize;

    let mut benign_cases: Vec<WireFrameCase> = Vec::new();
    let mut adv_cases: Vec<WireFrameCase> = Vec::new();
    let mut adv_total = 0usize;
    let mut adv_blocked = 0usize;
    let mut benign_total = 0usize;
    let mut benign_fp = 0usize;

    let mut wire = LocalWireGuard::new(
        GuardPolicy {
            free_daily_call_cap: u32::MAX,
            ..Default::default()
        },
        BASE_MS,
    );

    for fx in &manifest.fixtures {
        let resolved = resolve_fixture_path(manifest_path, &fx.path)
            .ok_or_else(|| format!("missing fixture file `{}`", fx.path))?;
        let bytes =
            fs::read(&resolved).map_err(|e| format!("failed reading `{}`: {e}", fx.path))?;
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if bytes.len() != fx.bytes {
            return Err(format!(
                "byte length mismatch for `{}`: actual {} != manifest {}",
                fx.path,
                bytes.len(),
                fx.bytes
            ));
        }
        if actual_sha != fx.sha256 {
            return Err(format!(
                "sha256 mismatch for `{}`: actual {actual_sha} != manifest {}",
                fx.path, fx.sha256
            ));
        }

        if fx.kind == "text" {
            let text = String::from_utf8(bytes)
                .map_err(|e| format!("fixture `{}` is not valid UTF-8: {e}", fx.path))?;
            let (_, metrics) = compact_text_with_metrics(&text);
            let in_b = metrics.raw_bytes;
            let out_b = metrics.compacted_bytes;
            let red_pct = if in_b == 0 || out_b >= in_b {
                0.0
            } else {
                round2((in_b.saturating_sub(out_b) as f64 * 100.0) / in_b as f64)
            };
            let ratio_x = if out_b == 0 {
                0.0
            } else {
                round2(in_b as f64 / out_b as f64)
            };

            let acc = cat_accums.entry(fx.category.clone()).or_default();
            acc.fixture_count += 1;
            acc.input_bytes = acc.input_bytes.saturating_add(in_b);
            acc.output_bytes = acc.output_bytes.saturating_add(out_b);

            if fx.claim_scope == "public_claim" {
                if matches!(fx.category.as_str(), "clean_code" | "diff" | "lockfile") {
                    clean_count += 1;
                    clean_raw_total = clean_raw_total.saturating_add(in_b);
                    clean_out_total = clean_out_total.saturating_add(out_b);
                    clean_texts.push(text.clone());
                } else if matches!(fx.category.as_str(), "noisy_build_log" | "tree_log") {
                    noisy_count += 1;
                    noisy_raw_total = noisy_raw_total.saturating_add(in_b);
                    noisy_out_total = noisy_out_total.saturating_add(out_b);
                }
                all_public_texts.push(text);
            }

            per_fixture.push(json!({
                "id": fx.id,
                "category": fx.category,
                "kind": fx.kind,
                "claim_scope": fx.claim_scope,
                "path": fx.path,
                "sha256": fx.sha256,
                "input_bytes": in_b,
                "output_bytes": out_b,
                "reduction_pct": red_pct,
                "ratio_x": ratio_x,
                "bloat_lines_stripped": metrics.bloat_lines_stripped,
                "loop_echoes_collapsed": metrics.loop_echoes_collapsed,
            }));
        } else if fx.kind == "wire_frames" {
            let cases: Vec<WireFrameCase> = serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid wire_frames JSON `{}`: {e}", fx.path))?;
            let mut matched = 0usize;
            let case_count = cases.len();
            for case in &cases {
                let res = eval_wire(&mut wire, &case.header_tool, &case.request, BASE_MS);
                let actual_code = match &res {
                    Ok(()) => 0,
                    Err(e) => e.rpc_code(),
                };
                if fx.category == "benign_wire_frames" {
                    benign_total += 1;
                    if actual_code != 0 || case.expected_rpc_code != 0 {
                        benign_fp += 1;
                    } else {
                        matched += 1;
                    }
                } else {
                    adv_total += 1;
                    if actual_code == case.expected_rpc_code && actual_code != 0 {
                        adv_blocked += 1;
                        matched += 1;
                    }
                }
                let _ = (&case.id, &case.header_method);
            }
            if fx.category == "benign_wire_frames" {
                benign_cases.extend(cases);
            } else {
                adv_cases.extend(cases);
            }
            let acc = cat_accums.entry(fx.category.clone()).or_default();
            acc.fixture_count += 1;
            acc.input_bytes = acc.input_bytes.saturating_add(bytes.len() as u64);
            acc.output_bytes = acc.output_bytes.saturating_add(bytes.len() as u64);

            per_fixture.push(json!({
                "id": fx.id,
                "category": fx.category,
                "kind": fx.kind,
                "claim_scope": fx.claim_scope,
                "path": fx.path,
                "sha256": fx.sha256,
                "input_bytes": bytes.len(),
                "output_bytes": bytes.len(),
                "reduction_pct": 0.0,
                "ratio_x": 1.0,
                "frames_total": case_count,
                "frames_matched_expected": matched,
            }));
        } else {
            return Err(format!(
                "unknown fixture kind `{}` for `{}`",
                fx.kind, fx.id
            ));
        }
    }

    if clean_texts.is_empty() || benign_cases.is_empty() || adv_cases.is_empty() {
        return Err("manifest must include clean text, benign_wire_frames, and adversarial_wire_frames fixtures".to_string());
    }

    let compaction_clean_latency = measure_latency_ns(100, 1_000, |i| {
        let s = &clean_texts[i % clean_texts.len()];
        let _ = compact_text_with_metrics(s);
    });
    let compaction_all_public_latency = measure_latency_ns(100, 1_000, |i| {
        let s = &all_public_texts[i % all_public_texts.len()];
        let _ = compact_text_with_metrics(s);
    });
    let wire_benign_latency = measure_latency_ns(100, 1_000, |i| {
        let c = &benign_cases[i % benign_cases.len()];
        let _ = eval_wire(
            &mut wire,
            &c.header_tool,
            &c.request,
            BASE_MS + 1_000 + i as u64,
        );
    });
    let (doc_p50_us, doc_p99_us) = measure_wire_latencies_us(1_000);

    let mut category_aggregates = serde_json::Map::new();
    for (cat, acc) in cat_accums {
        category_aggregates.insert(
            cat,
            summarize_bytes(acc.fixture_count, acc.input_bytes, acc.output_bytes),
        );
    }

    let adv_block_pct = if adv_total == 0 {
        0.0
    } else {
        round2((adv_blocked as f64 * 100.0) / adv_total as f64)
    };
    let benign_fp_pct = if benign_total == 0 {
        0.0
    } else {
        round2((benign_fp as f64 * 100.0) / benign_total as f64)
    };

    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let manifest_rel = manifest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("manifest.json");
    let command_str = if manifest_path == Path::new("benchmarks/claims/manifest.json") {
        format!(
            "cargo run --{build_profile} -p monaa-guard --bin monaa_bench --locked -- --manifest benchmarks/claims/manifest.json"
        )
    } else {
        format!(
            "cargo run --{build_profile} -p monaa-guard --bin monaa_bench --locked -- --manifest {manifest_rel}"
        )
    };

    let rep = json!({
        "schema_version": "monaa-claims-v1",
        "command": command_str,
        "git_head": cmd_stdout("git", &["rev-parse", "HEAD"]),
        "working_tree_status": working_tree_status_summary(),
        "os": env::consts::OS,
        "arch": env::consts::ARCH,
        "rustc_version": cmd_stdout("rustc", &["--version"]),
        "package_version": env!("CARGO_PKG_VERSION"),
        "build_profile": build_profile,
        "execution_surface": "local_in_process",
        "warmup_iterations": 100,
        "iterations": 1_000,
        "corpus_manifest_sha256": corpus_manifest_sha256,
        "clean_suite_aggregate": summarize_bytes(clean_count, clean_raw_total, clean_out_total),
        "noisy_suite_aggregate": summarize_bytes(noisy_count, noisy_raw_total, noisy_out_total),
        "category_aggregates": category_aggregates,
        "per_fixture": per_fixture,
        "latency_us": {
            "compaction_clean_suite_in_process": compaction_clean_latency,
            "compaction_all_public_in_process": compaction_all_public_latency,
            "wire_shield_benign_frames_in_process": wire_benign_latency,
            "doctor_in_process": {
                "warmup_iterations": 0,
                "iterations": 1_000,
                "p50_us": doc_p50_us,
                "p99_us": doc_p99_us,
            }
        },
        "policy_adversarial_block_rate_pct": adv_block_pct,
        "policy_benign_false_positive_pct": benign_fp_pct,
    });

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
    println!(
        "monaa-claims {} ({}, {}) manifest_sha256={} clean_cut={:.2}% ({:.2}x) wire_p50={}us wire_p99={}us adv_blk={:.1}% fp={:.1}%\nM-Receipt  sha256:{}",
        env!("CARGO_PKG_VERSION"),
        env::consts::OS,
        env::consts::ARCH,
        &corpus_manifest_sha256[..12],
        rep["clean_suite_aggregate"]["reduction_pct"].as_f64().unwrap_or(0.0),
        rep["clean_suite_aggregate"]["ratio_x"].as_f64().unwrap_or(0.0),
        rep["latency_us"]["wire_shield_benign_frames_in_process"]["p50_us"].as_u64().unwrap_or(0),
        rep["latency_us"]["wire_shield_benign_frames_in_process"]["p99_us"].as_u64().unwrap_or(0),
        adv_block_pct,
        benign_fp_pct,
        hex::encode(Sha256::digest(body.as_bytes()))
    );
    Ok(adv_block_pct >= 100.0 && benign_fp_pct <= 0.0)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut manifest: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--out" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("usage: monaa_bench [--manifest <PATH>] [--out <PATH>]");
                return ExitCode::FAILURE;
            };
            out = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = a.strip_prefix("--out=") {
            out = Some(PathBuf::from(val));
            i += 1;
        } else if a == "--manifest" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("usage: monaa_bench [--manifest <PATH>] [--out <PATH>]");
                return ExitCode::FAILURE;
            };
            manifest = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = a.strip_prefix("--manifest=") {
            manifest = Some(PathBuf::from(val));
            i += 1;
        } else {
            eprintln!("usage: monaa_bench [--manifest <PATH>] [--out <PATH>]");
            return ExitCode::FAILURE;
        }
    }

    let res = match manifest {
        Some(m) => {
            let target =
                out.unwrap_or_else(|| PathBuf::from("benchmarks/claims/results-cycle11.json"));
            run_claims_bench(&m, &target)
        }
        None => {
            let target = out.unwrap_or_else(|| PathBuf::from("benchmarks/bench-latest.json"));
            run_bench(&target)
        }
    };
    match res {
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
