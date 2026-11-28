use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::GuardError;

pub const DEFAULT_CLOUD_BASE_URL: &str = "https://monaa.tech";
pub const UPGRADE_CTA_MESSAGE: &str =
    "Free local token compactor + 27 us wire shield remain 100% unlimited forever. Start your 7-day cloud trial (17.8x M-PrefixLock KV Cache + -32021 + M-ReceiptWORM + Day-1 MONAA Native AI Model priority) via `monaa-guard trial <email> --github <id>`, or upgrade at https://monaa.tech/guard (India: ₹9 No-AutoPay -> ₹999 | Global: $3.90 through Dec 31, 2026 -> $30/mo).";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudEntitlementStatus {
    RemoteVerified {
        renewal_warning: bool,
    },
    FreeLocalQuotaOnly {
        message: String,
        upgrade_cta: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedTokenFile {
    cert: String,
    saved_at_ms: u64,
}

pub fn resolve_cloud_base_url() -> String {
    std::env::var("MONAA_GUARD_CLOUD_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CLOUD_BASE_URL.to_string())
}

/// Validates syntactic `<payload>.<sig>` token format only (cryptographic verification runs server-side).
pub fn validate_cert_syntax(raw_cert: &str) -> Result<Zeroizing<String>, GuardError> {
    let trimmed = raw_cert.trim();
    let Some((part_a, part_b)) = trimmed.split_once('.') else {
        return Err(GuardError::License(
            "certificate must be formatted as <claims_b64url>.<sig_b64url>".to_string(),
        ));
    };
    if part_a.is_empty() || part_b.is_empty() || part_b.contains('.') {
        return Err(GuardError::License(
            "malformed MONAA_LICENSE_CERT segments".to_string(),
        ));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

pub fn save_persisted_cert(path: &Path, cert: &str, now_ms: u64) -> Result<(), GuardError> {
    let clean = validate_cert_syntax(cert)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let payload = PersistedTokenFile {
        cert: clean.to_string(),
        saved_at_ms: now_ms,
    };
    let json = serde_json::to_vec_pretty(&payload)
        .map_err(|e| GuardError::License(format!("failed serializing license file: {e}")))?;

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;

    #[cfg(unix)]
    {
        if let Ok(meta) = file.metadata() {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = fs::set_permissions(path, perms);
        }
    }

    file.write_all(&json)?;
    file.sync_all()?;
    Ok(())
}

pub fn load_persisted_cert(path: &Path) -> Option<Zeroizing<String>> {
    if let Ok(env_cert) = std::env::var("MONAA_LICENSE_CERT") {
        let trimmed = env_cert.trim();
        if !trimmed.is_empty() {
            return Some(Zeroizing::new(trimmed.to_string()));
        }
    }
    let raw = fs::read_to_string(path).ok()?;
    let parsed: PersistedTokenFile = serde_json::from_str(&raw).ok()?;
    Some(Zeroizing::new(parsed.cert))
}
