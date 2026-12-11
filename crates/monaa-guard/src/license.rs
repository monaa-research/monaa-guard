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
    "Free local token compactor + fail-closed wire shield (8-12 us p50 / 23-37 us p99 in-process) remain 100% unlimited forever. Start your 7-day cloud trial (M-PrefixLock Cloud KV-Prefix alignment + -32021 + M-ReceiptWORM + Day-1 MONAA Native AI Model priority) via `monaa-guard trial <email> --github <id>`, or upgrade at https://monaa.tech/guard (India: ₹9 No-AutoPay -> ₹999 | Global: $3.90 Month 1 -> $30/mo).";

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

fn parse_port_component(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || port_str.len() > 5 || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&p| p >= 1)
}

fn is_valid_hostname_chars(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Validates and canonicalizes a cloud guard base URL.
///
/// Non-loopback hosts MUST use `https://`. Plaintext `http://` is permitted ONLY for
/// strict loopback authorities (`127.0.0.1`, `localhost`, `[::1]`) for local harnesses.
pub fn validate_cloud_base_url(raw: &str) -> Result<String, crate::error::GuardError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(crate::error::GuardError::Config(
            "invalid cloud base URL: empty or contains illegal whitespace/control characters"
                .to_string(),
        ));
    }

    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(crate::error::GuardError::Config(format!(
            "invalid cloud base URL `{trimmed}`: missing scheme://authority"
        )));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(crate::error::GuardError::Config(format!(
            "unsupported cloud URL scheme `{scheme_raw}` (only https:// or loopback http:// allowed)"
        )));
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];
    if suffix.contains('?') || suffix.contains('#') {
        return Err(crate::error::GuardError::Config(format!(
            "cloud base URL `{trimmed}` must not contain query or fragment"
        )));
    }
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(crate::error::GuardError::Config(format!(
            "invalid cloud URL authority `{authority}`"
        )));
    }

    let (norm_host, canonical_authority, is_strict_loopback) = if let Some(after_open) =
        authority.strip_prefix('[')
    {
        let Some((inner, tail)) = after_open.split_once(']') else {
            return Err(crate::error::GuardError::Config(format!(
                "malformed IPv6 cloud URL authority `{authority}`"
            )));
        };
        let Ok(v6) = inner.parse::<std::net::Ipv6Addr>() else {
            return Err(crate::error::GuardError::Config(format!(
                "invalid IPv6 address in cloud URL authority `{authority}`"
            )));
        };
        let port = if tail.is_empty() {
            None
        } else {
            let Some(port_raw) = tail.strip_prefix(':') else {
                return Err(crate::error::GuardError::Config(format!(
                    "malformed port in IPv6 cloud URL authority `{authority}`"
                )));
            };
            Some(parse_port_component(port_raw).ok_or_else(|| {
                crate::error::GuardError::Config(format!("invalid port `{port_raw}` in cloud URL"))
            })?)
        };
        let norm = format!("[{v6}]");
        let canon = match port {
            Some(p) => format!("{norm}:{p}"),
            None => norm.clone(),
        };
        (norm, canon, v6.is_loopback())
    } else if let Some((h, port_raw)) = authority.split_once(':') {
        if port_raw.contains(':') || !is_valid_hostname_chars(h) {
            return Err(crate::error::GuardError::Config(format!(
                "invalid host/port in cloud URL authority `{authority}`"
            )));
        }
        let port = parse_port_component(port_raw).ok_or_else(|| {
            crate::error::GuardError::Config(format!("invalid port `{port_raw}` in cloud URL"))
        })?;
        let lower_h = h.to_ascii_lowercase();
        let loopback = matches!(lower_h.as_str(), "127.0.0.1" | "localhost");
        let canon = format!("{lower_h}:{port}");
        (lower_h, canon, loopback)
    } else {
        if !is_valid_hostname_chars(authority) {
            return Err(crate::error::GuardError::Config(format!(
                "invalid host in cloud URL authority `{authority}`"
            )));
        }
        let lower_h = authority.to_ascii_lowercase();
        let loopback = matches!(lower_h.as_str(), "127.0.0.1" | "localhost");
        (lower_h.clone(), lower_h, loopback)
    };

    if scheme == "http" && !is_strict_loopback {
        return Err(crate::error::GuardError::Config(format!(
            "plaintext http:// cloud URL rejected for non-loopback host `{norm_host}` (https:// required)"
        )));
    }

    Ok(format!("{scheme}://{canonical_authority}{suffix}"))
}

/// Resolves and validates `MONAA_GUARD_CLOUD_URL` (defaulting to `DEFAULT_CLOUD_BASE_URL`).
pub fn resolve_validated_cloud_base_url() -> Result<String, crate::error::GuardError> {
    match std::env::var("MONAA_GUARD_CLOUD_URL") {
        Ok(raw) => {
            let trimmed = raw.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                Ok(DEFAULT_CLOUD_BASE_URL.to_string())
            } else {
                validate_cloud_base_url(trimmed)
            }
        }
        Err(_) => Ok(DEFAULT_CLOUD_BASE_URL.to_string()),
    }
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
