#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use monaa_guard::share_card::{
    render_share_card_svg, render_terminal_qr_share_card, QrEccLevel, QrMatrix, ShareCardData,
    ShareCardSummary,
};

static SHARE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_share_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let id = SHARE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "monaa_share_test_{tag}_{}_{id}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn qr_matrix_encodes_v2_and_v3_finders_and_half_blocks() -> Result<(), Box<dyn std::error::Error>> {
    let qr_v2 = QrMatrix::encode_bytes(b"https://monaa.tech")?;
    assert_eq!(qr_v2.version, 2);
    assert_eq!(qr_v2.size, 25);
    assert_eq!(qr_v2.ecc, QrEccLevel::Medium);
    assert!(qr_v2.is_dark(0, 0));
    assert!(qr_v2.is_dark(0, 24));
    assert!(qr_v2.is_dark(24, 0));
    assert!(!qr_v2.is_dark(1, 1));
    assert!(qr_v2.is_dark(17, 8)); // dark module

    let blocks = qr_v2.render_half_blocks();
    assert_eq!(blocks.len(), 14);
    assert!(blocks
        .join("")
        .chars()
        .any(|c| c == '█' || c == '▀' || c == '▄'));

    let qr_v3 = QrMatrix::encode_bytes(b"https://monaa.tech/guard?ref=cli-v032-audit")?;
    assert_eq!(qr_v3.version, 3);
    assert_eq!(qr_v3.size, 29);
    Ok(())
}

#[test]
fn svg_and_terminal_cards_escape_xml_and_include_score_and_prompt(
) -> Result<(), Box<dyn std::error::Error>> {
    let data = ShareCardData::from_summary(
        "AUDIT & SHIELD",
        ShareCardSummary {
            reduction_percent: 84.5,
            tokens_saved: 12_345,
            bytes_saved: 49_380,
            usd_saved: 0.42,
            wire_p50_us: 10,
            setup_score: 88,
            shield_detail: "2 <.env> blocks".to_string(),
            scope_label: "4 sessions <30d>".to_string(),
        },
    );

    let term = render_terminal_qr_share_card(&data);
    assert!(term.contains("Setup Score:  88/100"));
    assert!(term.contains("$ npx -y monaa-guard audit"));
    assert!(term.contains("84.5%"));
    assert!(term.chars().any(|c| matches!(c, '█' | '▀' | '▄')));

    let svg = render_share_card_svg(&data)?;
    assert!(svg.contains("<g id=\"monaa-qr\" data-qr-modules=\"25\""));
    assert!(svg.contains("data-qr-quiet=\"32\""));
    assert!(svg.contains("clipPath id=\"logoClip\""));
    assert!(svg.contains("href=\"data:image/png;base64,"));
    assert!(svg.contains("#![forbid(unsafe_code)] · 100% Offline Rust"));
    // Verify 4-module white quiet zone separates QR bottom (228+200=428) from caption baseline (480)
    assert!(svg.contains("transform=\"translate(844, 228)\""));
    assert!(svg.contains("y=\"480\""));
    assert!(svg.contains("88/100"));
    assert!(svg.contains("&lt;.env&gt;"));
    assert!(svg.contains("AUDIT &amp; SHIELD"));
    assert!(svg.contains("npx -y monaa-guard audit"));
    Ok(())
}

#[test]
fn cli_audit_and_savings_export_qr_share_svg_cards() -> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_monaa-guard");
    let root = temp_share_dir("cli")?;
    let home = root.join("home");
    let claude = home.join(".claude").join("projects").join("sample");
    fs::create_dir_all(&claude)?;
    fs::write(
        claude.join("s1.jsonl"),
        serde_json::json!({
            "type": "tool_use",
            "name": "Bash",
            "input": {"command": "cat .env"}
        })
        .to_string(),
    )?;

    let audit_svg = root.join("audit.svg");
    let out_audit = Command::new(bin)
        .args(["audit", "--since", "30d", "--share-svg"])
        .arg(&audit_svg)
        .env("HOME", &home)
        .output()?;
    assert!(
        out_audit.status.success(),
        "audit --share-svg failed: {}",
        String::from_utf8_lossy(&out_audit.stderr)
    );
    let audit_xml = fs::read_to_string(&audit_svg)?;
    assert!(audit_xml.contains("id=\"monaa-qr\""));
    assert!(audit_xml.contains("/100"));

    let savings_svg = root.join("savings.svg");
    let out_savings = Command::new(bin)
        .args(["--shards-dir"])
        .arg(root.join("shards"))
        .args(["savings", "--share-svg"])
        .arg(&savings_svg)
        .env("HOME", &home)
        .output()?;
    assert!(
        out_savings.status.success(),
        "savings --share-svg failed: {}",
        String::from_utf8_lossy(&out_savings.stderr)
    );
    let savings_xml = fs::read_to_string(&savings_svg)?;
    assert!(savings_xml.contains("id=\"monaa-qr\""));
    assert!(savings_xml.contains("npx -y monaa-guard audit"));

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
