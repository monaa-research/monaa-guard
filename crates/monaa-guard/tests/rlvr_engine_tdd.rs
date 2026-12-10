//! Integration tests validating the repo-local RLVR engine schemas, scripts,
//! risk scoring, claims ratchet, scope guard, safety scanner, and count consistency gate.

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crate lives under <repo>/crates/monaa-guard")
        .to_path_buf()
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_bash(script_rel: &str, args: &[&str], cwd: Option<&Path>) -> Output {
    let root = repo_root();
    let script = root.join(script_rel);
    let mut cmd = Command::new("bash");
    cmd.arg(&script)
        .args(args)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .current_dir(cwd.unwrap_or(&root));
    cmd.output().expect("execute rlvr bash script")
}

fn validate_state_against_schema(state: &Value, req: &[Value], label: &str) {
    let obj = state
        .as_object()
        .unwrap_or_else(|| panic!("{label} must be object"));
    for key in req {
        let k = key.as_str().expect("required key string");
        assert!(obj.contains_key(k), "{label} missing required key: {k}");
    }
    assert_eq!(state["schema"].as_str(), Some("rlvr-state-v1"));
    let phase = state["phase"].as_str().expect("phase string");
    assert!(
        ["REASON", "BUILD", "TEST", "VERIFY", "LEARN", "REFINE", "NEXT"].contains(&phase),
        "unexpected phase in {label}: {phase}"
    );
    let band = state["risk_band"].as_str().expect("risk_band string");
    assert!(
        ["low", "medium", "high", "critical"].contains(&band),
        "unexpected risk_band in {label}: {band}"
    );
    let score = state["risk_score"].as_u64().expect("risk_score u64");
    assert!(score <= 10, "risk_score out of range in {label}: {score}");
}

#[test]
fn t1_state_schema_and_live_state_valid() {
    let root = repo_root();
    let schema_raw =
        fs::read_to_string(root.join(".agents/rlvr/state.schema.json")).expect("read state.schema");
    let schema: Value = serde_json::from_str(&schema_raw).expect("parse state.schema.json");
    let req = schema["required"]
        .as_array()
        .expect("schema.required array");
    assert_eq!(req.len(), 14, "state.schema must require 14 keys");

    let seed_raw =
        fs::read_to_string(root.join(".agents/rlvr/state.seed.json")).expect("read state.seed");
    let seed: Value = serde_json::from_str(&seed_raw).expect("parse state.seed.json");
    validate_state_against_schema(&seed, req, "state.seed.json");

    assert_eq!(seed["schema"].as_str(), Some("rlvr-state-v1"));
    assert_eq!(seed["cycle_id"].as_str(), Some(""));
    assert_eq!(seed["task_id"].as_str(), Some(""));
    assert_eq!(seed["phase"].as_str(), Some("REASON"));
    assert_eq!(seed["iteration"].as_u64(), Some(0));
    assert_eq!(seed["risk_score"].as_u64(), Some(0));
    assert_eq!(seed["risk_band"].as_str(), Some("low"));
    assert!(seed["declared_scope"].as_array().is_some_and(Vec::is_empty));
    assert!(seed["gate0_sha256"]
        .as_object()
        .is_some_and(|m| m.is_empty()));
    assert!(seed["baseline"].is_object());
    assert!(seed["gates"].is_object());
    assert!(seed["learn_digest_history"]
        .as_array()
        .is_some_and(Vec::is_empty));
    assert!(seed["escalations"].as_array().is_some_and(Vec::is_empty));
    assert!(seed["stop_conditions_triggered"]
        .as_array()
        .is_some_and(Vec::is_empty));

    let live_path = root.join(".agents/rlvr/state.json");
    if live_path.is_file() {
        let state_raw = fs::read_to_string(live_path).expect("read state.json");
        let state: Value = serde_json::from_str(&state_raw).expect("parse state.json");
        validate_state_against_schema(&state, req, "state.json");
    }
}

#[test]
fn t2_spec_skill_and_rules_enforce_rlvr_naming_and_stop_schema() {
    let root = repo_root();
    let expected_files = [
        ".agents/rlvr/SPEC.md",
        ".agents/rlvr/state.schema.json",
        ".agents/rlvr/state.seed.json",
        ".agents/rlvr/claims-allowlist.txt",
        ".agents/rlvr/.gitignore",
        ".agents/rules/monaa-invariants.md",
        ".agents/skills/monaa-rlvr/SKILL.md",
        ".agents/skills/monaa-rlvr/reference/stop-block-schema.md",
        ".agents/skills/monaa-rlvr/reference/risk-scoring.md",
        ".agents/skills/monaa-rlvr/reference/gate-contract.md",
        ".agents/skills/monaa-rlvr/reference/retired-claims.md",
        ".agents/skills/monaa-rlvr/templates/cycle-report.md",
    ];
    for rel in expected_files {
        let p = root.join(rel);
        assert!(p.is_file(), "missing RLVR engine artifact: {rel}");
        let txt = fs::read_to_string(&p).expect("read artifact");
        assert!(
            !txt.to_ascii_lowercase().contains(concat!("rv", "lr")),
            "forbidden typo spelling found in {rel}"
        );
    }

    let skill_md =
        fs::read_to_string(root.join(".agents/skills/monaa-rlvr/SKILL.md")).expect("read SKILL.md");
    assert!(skill_md.lines().count() < 500, "SKILL.md must stay concise");
    assert!(skill_md.starts_with("---\nname: monaa-rlvr\n"));

    let spec = fs::read_to_string(root.join(".agents/rlvr/SPEC.md")).expect("read SPEC.md");
    for phase in [
        "REASON", "BUILD", "TEST", "VERIFY", "LEARN", "REFINE", "NEXT",
    ] {
        assert!(spec.contains(phase), "SPEC.md missing phase {phase}");
    }
    for field in [
        "Starting HEAD / Ending HEAD",
        "cargo fmt / clippy",
        "full suite",
        "Production files changed",
        "Tests changed",
        "Pre-existing dirty files preserved",
        "Tests weakened, deleted or ignored",
        "Unsafe / unwrap outside tests / lint suppressions added",
        "Secret-pattern scan",
        "Evidence directory",
        "Report path",
        "Next cycle recommendation",
        "AWAITING my \"NEXT\"",
    ] {
        assert!(
            spec.contains(field),
            "SPEC.md missing STOP BLOCK field {field}"
        );
    }
}

#[test]
fn t3_scripts_executable_syntax_ok_and_strict_exit_codes() {
    let root = repo_root();
    let scripts = [
        "scripts/rlvr/gate00_preserve.sh",
        "scripts/rlvr/gate01_fmt.sh",
        "scripts/rlvr/gate02_clippy.sh",
        "scripts/rlvr/gate03_test.sh",
        "scripts/rlvr/gate04_bench.sh",
        "scripts/rlvr/gate05_manifest.sh",
        "scripts/rlvr/gate06_claims.sh",
        "scripts/rlvr/gate07_scope.sh",
        "scripts/rlvr/gate08_safety.sh",
        "scripts/rlvr/gate09_counts.sh",
        "scripts/rlvr/rlvr_run.sh",
    ];
    for rel in scripts {
        let p = root.join(rel);
        assert!(p.is_file(), "missing gate script: {rel}");
        let mode = fs::metadata(&p)
            .expect("script metadata")
            .permissions()
            .mode();
        assert!(mode & 0o111 != 0, "script is not executable: {rel}");

        let syntax = Command::new("bash")
            .arg("-n")
            .arg(&p)
            .output()
            .expect("bash -n");
        assert!(
            syntax.status.success(),
            "bash -n failed for {rel}: {}",
            String::from_utf8_lossy(&syntax.stderr)
        );
    }

    // Invalid option should return exit code 2 (configuration error)
    let bad = run_bash(
        "scripts/rlvr/gate06_claims.sh",
        &["--nonexistent-flag"],
        None,
    );
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn t4_gate06_claims_catches_retired_strings_and_empty_allowlist_entries() {
    let tmp = TempDirGuard::new("rlvr_t4");
    let clean = tmp.path().join("clean.md");
    fs::write(
        &clean,
        "Local compaction reaches 75.24% (4.04x) on monaa_bench.\n",
    )
    .unwrap();

    let ok_out = run_bash(
        "scripts/rlvr/gate06_claims.sh",
        &["--root", tmp.path().to_str().unwrap(), "--json"],
        None,
    );
    assert_eq!(ok_out.status.code(), Some(0), "clean fixture should pass");

    let dirty = tmp.path().join("legacy.txt");
    let retired_pct = concat!("76.", "4%");
    let retired_lat = concat!("6-", "9 us");
    let retired_turn = concat!("17.", "8x pro tier");
    fs::write(
        &dirty,
        format!("Achieves {retired_pct} at {retired_lat} with {retired_turn}\n"),
    )
    .unwrap();

    let fail_out = run_bash(
        "scripts/rlvr/gate06_claims.sh",
        &["--root", tmp.path().to_str().unwrap(), "--json"],
        None,
    );
    assert_eq!(fail_out.status.code(), Some(1), "retired strings must fail");
    let v: Value = serde_json::from_slice(&fail_out.stdout).expect("parse gate06 json");
    assert_eq!(v["status"].as_str(), Some("FAIL"));
    assert_eq!(v["hit_count"].as_u64(), Some(1));
    let claims = v["hits"][0]["claims"].as_array().unwrap();
    let claim_strs: Vec<&str> = claims.iter().filter_map(|c| c.as_str()).collect();
    assert!(claim_strs.contains(&"C01_76_4_PCT"));
    assert!(claim_strs.contains(&"C03_6_9_US"));
    assert!(claim_strs.contains(&"C07_UNQUALIFIED_17_8X"));

    // Empty allowlist justification or blank entry must fail gate06
    let bad_allow = tmp.path().join("bad_allow.txt");
    fs::write(&bad_allow, "legacy.txt:1 |   \n").unwrap();
    let bad_allow_out = run_bash(
        "scripts/rlvr/gate06_claims.sh",
        &[
            "--root",
            tmp.path().to_str().unwrap(),
            "--allowlist",
            bad_allow.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(bad_allow_out.status.code(), Some(1));
    let bv: Value = serde_json::from_slice(&bad_allow_out.stdout).expect("parse allowlist fail");
    assert_eq!(bv["invalid_allowlist_count"].as_u64(), Some(1));
}

#[test]
fn t5_gate06_claims_honors_justified_allowlist_and_qualified_17_8x() {
    let tmp = TempDirGuard::new("rlvr_t5");
    let doc = tmp.path().join("notes.md");
    let retired_pct = concat!("76.", "4%");
    let kv_billing = concat!("17.", "8x historical cloud KV-prefix billing ratio");
    fs::write(
        &doc,
        format!("Historical note mentioning {retired_pct}\nUses {kv_billing}.\n"),
    )
    .unwrap();

    let allow = tmp.path().join("allow.txt");
    fs::write(&allow, "notes.md:1 | Cycle 11 historical disclosure\n").unwrap();

    let out = run_bash(
        "scripts/rlvr/gate06_claims.sh",
        &[
            "--root",
            tmp.path().to_str().unwrap(),
            "--allowlist",
            allow.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "qualified + justified allowlist should pass: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("parse gate06 json");
    assert_eq!(v["hit_count"].as_u64(), Some(0));
    assert_eq!(v["allowlisted_count"].as_u64(), Some(1));
}

#[test]
fn t6_gate09_counts_catches_arithmetic_mismatch_and_ambiguous_shorthand() {
    let tmp = TempDirGuard::new("rlvr_t6");
    let g3 = tmp.path().join("gate03.json");
    fs::write(
        &g3,
        r#"{"gate":"gate03_test","status":"PASS","exit_code":0,"passed":86,"failed":0,"ignored":2}"#,
    )
    .unwrap();

    let good = tmp.path().join("good.md");
    fs::write(
        &good,
        "STOP BLOCK\n- full suite: 86 passed, 0 failed, 2 ignored\n",
    )
    .unwrap();
    let pass_out = run_bash(
        "scripts/rlvr/gate09_counts.sh",
        &[
            "--report",
            good.to_str().unwrap(),
            "--gate03-json",
            g3.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(pass_out.status.code(), Some(0));

    // Wrong passed count (84 vs 86) must FAIL
    let wrong = tmp.path().join("wrong.md");
    fs::write(&wrong, "- full suite: 84 passed, 0 failed, 2 ignored\n").unwrap();
    let fail_wrong = run_bash(
        "scripts/rlvr/gate09_counts.sh",
        &[
            "--report",
            wrong.to_str().unwrap(),
            "--gate03-json",
            g3.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(fail_wrong.status.code(), Some(1));
    let fw: Value = serde_json::from_slice(&fail_wrong.stdout).unwrap();
    assert_eq!(fw["mismatches"][0]["kind"].as_str(), Some("passed"));

    // Cycle 11 ambiguous shorthand "1/1 ign" must FAIL
    let ambig = tmp.path().join("ambig.md");
    fs::write(
        &ambig,
        "- full suite: 86 passed, 0 failed, 2 ignored (1/1 ign)\n",
    )
    .unwrap();
    let fail_ambig = run_bash(
        "scripts/rlvr/gate09_counts.sh",
        &[
            "--report",
            ambig.to_str().unwrap(),
            "--gate03-json",
            g3.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(fail_ambig.status.code(), Some(1));
    let fa: Value = serde_json::from_slice(&fail_ambig.stdout).unwrap();
    assert_eq!(
        fa["mismatches"][0]["kind"].as_str(),
        Some("ambiguous_ignored_shorthand")
    );

    // Arithmetic breakdown mismatch must FAIL
    let bad_sum = tmp.path().join("bad_sum.md");
    fs::write(&bad_sum, "Breakdown: 30 + 20 = 86\n").unwrap();
    let fail_sum = run_bash(
        "scripts/rlvr/gate09_counts.sh",
        &[
            "--report",
            bad_sum.to_str().unwrap(),
            "--gate03-json",
            g3.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(fail_sum.status.code(), Some(1));
}

#[test]
fn t7_risk_scoring_maps_all_four_bands_deterministically() {
    let tmp = TempDirGuard::new("rlvr_t7");
    let state = tmp.path().join("state.json");
    fs::write(
        &state,
        r#"{
  "schema": "rlvr-state-v1",
  "cycle_id": "t7",
  "task_id": "risk",
  "phase": "REASON",
  "iteration": 0,
  "risk_score": 0,
  "risk_band": "low",
  "declared_scope": [],
  "gate0_sha256": {},
  "baseline": {},
  "gates": {},
  "learn_digest_history": [],
  "escalations": [],
  "stop_conditions_triggered": []
}"#,
    )
    .unwrap();

    let cases = [
        ("10", "1", "0", "0", "1", 0u64, "low"),
        ("100", "3", "1", "1", "1", 4u64, "medium"),
        ("100", "6", "2", "1", "0", 7u64, "high"),
        ("300", "8", "2", "2", "-1", 10u64, "critical"),
    ];
    for (dl, ft, cr, cl, td, exp_score, exp_band) in cases {
        let out = run_bash(
            "scripts/rlvr/rlvr_run.sh",
            &[
                "--state",
                state.to_str().unwrap(),
                "--compute-risk-only",
                "--no-write-state",
                "--diff-lines",
                dl,
                "--files-touched",
                ft,
                "--touches-critical",
                cr,
                "--claim-strings",
                cl,
                "--test-count-delta",
                td,
                "--json",
            ],
            None,
        );
        assert_eq!(out.status.code(), Some(0));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["risk_score"].as_u64(), Some(exp_score));
        assert_eq!(v["risk_band"].as_str(), Some(exp_band));
    }
}

#[test]
fn t8_scope_safety_and_thrash_controls_block_violations() {
    let tmp = TempDirGuard::new("rlvr_t8");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("audit")).unwrap();
    fs::write(repo.join("allowed.txt"), "v1\n").unwrap();
    fs::write(repo.join("protected.txt"), "keep-me\n").unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .expect("git cmd");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.invalid"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    // Modify protected.txt -> record its Gate 0 hash as baseline dirty
    fs::write(repo.join("protected.txt"), "dirty-baseline\n").unwrap();
    let shasum = Command::new("python3")
        .args([
            "-c",
            "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())",
            repo.join("protected.txt").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let dirty_hash = String::from_utf8(shasum.stdout).unwrap().trim().to_string();

    let state = tmp.path().join("state.json");
    let write_state = |history: &str| {
        fs::write(
            &state,
            format!(
                r#"{{
  "schema": "rlvr-state-v1",
  "cycle_id": "t8",
  "task_id": "safety",
  "phase": "REASON",
  "iteration": 1,
  "risk_score": 1,
  "risk_band": "low",
  "declared_scope": ["allowed.txt"],
  "gate0_sha256": {{"protected.txt": "{dirty_hash}"}},
  "baseline": {{}},
  "gates": {{}},
  "learn_digest_history": {history},
  "escalations": [],
  "stop_conditions_triggered": []
}}"#
            ),
        )
        .unwrap();
    };

    write_state("[]");
    fs::write(repo.join("allowed.txt"), "v2\n").unwrap();
    let pass_scope = run_bash(
        "scripts/rlvr/gate07_scope.sh",
        &[
            "--state",
            state.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(pass_scope.status.code(), Some(0));

    // Mutate protected dirty file outside declared_scope -> must FAIL
    fs::write(repo.join("protected.txt"), "tampered\n").unwrap();
    let fail_scope = run_bash(
        "scripts/rlvr/gate07_scope.sh",
        &[
            "--state",
            state.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(fail_scope.status.code(), Some(1));
    let sv: Value = serde_json::from_slice(&fail_scope.stdout).unwrap();
    assert_eq!(
        sv["integrity_mismatches"][0]["file"].as_str(),
        Some("protected.txt")
    );

    // Restore protected.txt and test out-of-scope untracked file
    fs::write(repo.join("protected.txt"), "dirty-baseline\n").unwrap();
    fs::write(repo.join("sneaky.rs"), "pub fn x() {}\n").unwrap();
    let fail_oos = run_bash(
        "scripts/rlvr/gate07_scope.sh",
        &[
            "--state",
            state.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(fail_oos.status.code(), Some(1));
    let oos: Value = serde_json::from_slice(&fail_oos.stdout).unwrap();
    assert_eq!(oos["out_of_scope"][0]["file"].as_str(), Some("sneaky.rs"));

    // gate08_safety catches production unwrap & fake AWS pattern & clean pass
    let clean_diff = tmp.path().join("clean.diff");
    fs::write(
        &clean_diff,
        "+++ b/crates/foo/src/lib.rs\n@@ -1,0 +1,1 @@\n+pub fn ok() -> u8 { 1 }\n",
    )
    .unwrap();
    let g8_ok = run_bash(
        "scripts/rlvr/gate08_safety.sh",
        &["--diff-file", clean_diff.to_str().unwrap(), "--json"],
        None,
    );
    assert_eq!(g8_ok.status.code(), Some(0));

    let bad_diff = tmp.path().join("bad.diff");
    let unw = concat!(".unw", "rap()");
    let fake_aws = concat!("AK", "IAIOSFODNN7EXAMPLE");
    fs::write(
        &bad_diff,
        format!(
            "+++ b/crates/foo/src/lib.rs\n@@ -1,0 +1,2 @@\n+let _ = Some(1){unw};\n+// {fake_aws}\n"
        ),
    )
    .unwrap();
    let g8_fail = run_bash(
        "scripts/rlvr/gate08_safety.sh",
        &["--diff-file", bad_diff.to_str().unwrap(), "--json"],
        None,
    );
    assert_eq!(g8_fail.status.code(), Some(1));
    let g8v: Value = serde_json::from_slice(&g8_fail.stdout).unwrap();
    assert!(!g8v["code_violations"].as_array().unwrap().is_empty());
    assert!(!g8v["secret_hits"].as_array().unwrap().is_empty());

    // Thrash stop condition fires when last two learn digests match
    write_state(r#"["deadbeef", "deadbeef"]"#);
    let thrash_out = run_bash(
        "scripts/rlvr/rlvr_run.sh",
        &[
            "--state",
            state.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--evidence-dir",
            tmp.path().to_str().unwrap(),
            "--no-write-state",
            "--json",
        ],
        None,
    );
    assert_eq!(thrash_out.status.code(), Some(1));
    let tv: Value = serde_json::from_slice(&thrash_out.stdout).unwrap();
    let stops: Vec<&str> = tv["stop_conditions_triggered"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert!(stops.contains(&"thrash"));
}
