#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

type DynResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[test]
fn claims_manifest_bench_generates_verified_category_results() -> DynResult<()> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir =
        std::env::temp_dir().join(format!("monaa_claims_tdd_{}_{}", std::process::id(), nanos));
    fs::create_dir_all(&tmp_dir)?;
    let out_file = tmp_dir.join("claims-results.json");

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .ok_or("missing workspace root")?
        .to_path_buf();
    let manifest_path = repo_root.join("benchmarks/claims/manifest.json");
    let manifest_sha = hex::encode(Sha256::digest(fs::read(&manifest_path)?));

    let bin = env!("CARGO_BIN_EXE_monaa_bench");
    let out = Command::new(bin)
        .current_dir(&repo_root)
        .args(["--manifest", "benchmarks/claims/manifest.json", "--out"])
        .arg(&out_file)
        .output()?;
    assert!(
        out.status.success(),
        "monaa_bench --manifest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: Value = serde_json::from_str(&fs::read_to_string(&out_file)?)?;
    assert_eq!(parsed["schema_version"], "monaa-claims-v1");
    assert_eq!(parsed["corpus_manifest_sha256"], manifest_sha);
    assert_eq!(parsed["policy_adversarial_block_rate_pct"], 100.0);
    assert_eq!(parsed["policy_benign_false_positive_pct"], 0.0);
    assert_eq!(parsed["execution_surface"], "local_in_process");

    let cats = parsed["category_aggregates"]
        .as_object()
        .ok_or("missing category_aggregates")?;
    for required in [
        "clean_code",
        "diff",
        "lockfile",
        "noisy_build_log",
        "tree_log",
        "benign_wire_frames",
        "adversarial_wire_frames",
    ] {
        assert!(cats.contains_key(required), "missing category {required}");
    }

    let clean_pct = parsed["clean_suite_aggregate"]["reduction_pct"]
        .as_f64()
        .unwrap_or(0.0);
    assert!(clean_pct > 50.0, "unexpectedly low clean_pct: {clean_pct}");

    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}
