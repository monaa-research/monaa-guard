use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::GuardError;

pub const DEFAULT_CLOUD_BASE_URL: &str = "https://monaa.tech";
pub const DEFAULT_PRO_MCP_URL: &str = "https://monaa.tech/mcp";
pub const PRO_MCP_URL_ENV: &str = "MONAA_PRO_MCP_URL";
pub const PRO_DELEGATED_ENV: &str = "MONAA_PRO_DELEGATED";
pub const PRO_LOCAL_BIN_REL_PATH: &str = ".monaa/bin/monaa-guard-pro";
pub const MAX_PRO_BRIDGE_BYTES: usize = 512 * 1024;
const MS_PER_DAY: u64 = 86_400_000;
pub const UPGRADE_CTA_MESSAGE: &str =
    "Free local token compactor + fail-closed wire shield (8-12 us p50 / 23-37 us p99 in-process) remain 100% unlimited forever. Start your 7-day cloud trial (M-PrefixLock Cloud KV-Prefix alignment + -32021 + M-ReceiptWORM + Day-1 MONAA Native AI Model priority) via `monaa-guard trial <email> --github <id>`, or upgrade at https://monaa.tech/guard (India: ₹9 No-AutoPay -> ₹999/30d | Global: $3.90 Month 1 -> $25/mo).";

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

/// Environment variable carrying the 32-byte Ed25519 verifying public key as 64 hex chars.
pub const LICENSE_PUBKEY_HEX_ENV: &str = "MONAA_LICENSE_PUBKEY_HEX";
/// Pinned production 32-byte Ed25519 verifying public key (derived in RAM from `https://monaa.tech/v1/pubkey`).
/// Overridable via `MONAA_LICENSE_PUBKEY_HEX` for isolated tests or Enterprise air-gapped deployments.
pub const DEFAULT_MONAA_LICENSE_PUBKEY_HEX: &str =
    "60e7278fdfa7bdabd0d6daa10e31bd3983d6da154160e398739adedd1454b2e9";
/// Upper bound on raw `MONAA_LICENSE_CERT` byte length accepted for RAM verification.
pub const MAX_LICENSE_CERT_BYTES: usize = 4_096;
const MAX_CERT_SUBJECT_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertLaneTier {
    Trial7dPro,
    Pro,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCertEntitlement {
    pub lane_tier: CertLaneTier,
    pub raw_tier: String,
    pub subject: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Deserialize)]
struct CertClaimsPayload {
    tier: String,
    #[serde(default)]
    expires_at_ms: u64,
    #[serde(default)]
    issued_at_ms: u64,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    github_id_hash: Option<String>,
    #[serde(default)]
    email_hash: Option<String>,
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes bytes using unpadded URL-safe Base64 (RFC 4648 Section 5).
pub fn encode_base64url_no_pad(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    for chunk in data.chunks(3) {
        match chunk {
            [a, b, c] => {
                let n = (u32::from(*a) << 16) | (u32::from(*b) << 8) | u32::from(*c);
                out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
                out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
                out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
                out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
            }
            [a, b] => {
                let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
                out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
                out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
                out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
            }
            [a] => {
                let n = u32::from(*a) << 16;
                out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
                out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            }
            _ => {}
        }
    }
    out
}

fn decode_b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strictly decodes canonical unpadded URL-safe Base64 without padding or non-zero trailing bits.
pub fn decode_base64url_no_pad(input: &str) -> Result<Vec<u8>, GuardError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 == 1 {
        return Err(GuardError::License(
            "invalid unpadded base64url length".to_string(),
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let (chunks, rem) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let v0 = decode_b64url_val(chunk[0])
            .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
        let v1 = decode_b64url_val(chunk[1])
            .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
        let v2 = decode_b64url_val(chunk[2])
            .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
        let v3 = decode_b64url_val(chunk[3])
            .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }
    match rem {
        [b0, b1] => {
            let v0 = decode_b64url_val(*b0)
                .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
            let v1 = decode_b64url_val(*b1)
                .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
            if (v1 & 0x0f) != 0 {
                return Err(GuardError::License(
                    "non-canonical base64url trailing bits".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [b0, b1, b2] => {
            let v0 = decode_b64url_val(*b0)
                .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
            let v1 = decode_b64url_val(*b1)
                .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
            let v2 = decode_b64url_val(*b2)
                .ok_or_else(|| GuardError::License("invalid base64url character".to_string()))?;
            if (v2 & 0x03) != 0 {
                return Err(GuardError::License(
                    "non-canonical base64url trailing bits".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => {}
    }

    Ok(out)
}

/// Parses a 32-byte Ed25519 verifying key from a 64-character hex string.
pub fn parse_verifying_key_hex(raw_hex: &str) -> Result<[u8; 32], GuardError> {
    let trimmed = raw_hex.trim();
    let decoded = hex::decode(trimmed)
        .map_err(|e| GuardError::License(format!("invalid Ed25519 public key hex: {e}")))?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| GuardError::License("Ed25519 public key must be exactly 32 bytes".to_string()))
}

/// Reads and validates `MONAA_LICENSE_PUBKEY_HEX`, falling back to the pinned production
/// `DEFAULT_MONAA_LICENSE_PUBKEY_HEX` when unset or blank. Still returns `None` (fail-closed)
/// if `MONAA_LICENSE_PUBKEY_HEX` is explicitly set to an invalid value.
pub fn resolve_verifying_key_from_env() -> Option<[u8; 32]> {
    match std::env::var(LICENSE_PUBKEY_HEX_ENV) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                parse_verifying_key_hex(DEFAULT_MONAA_LICENSE_PUBKEY_HEX).ok()
            } else {
                parse_verifying_key_hex(trimmed).ok()
            }
        }
        Err(_) => parse_verifying_key_hex(DEFAULT_MONAA_LICENSE_PUBKEY_HEX).ok(),
    }
}

/// Default relative path for a locally persisted Ed25519 trial/Pro certificate.
pub const DEFAULT_LOCAL_CERT_REL_PATH: &str = ".monaa/license.json";

impl VerifiedCertEntitlement {
    /// True when the verified Ed25519 cert authorizes offline air-gapped local Pro execution.
    pub fn is_enterprise_airgapped(&self) -> bool {
        matches!(self.raw_tier.as_str(), "ProByok" | "EnterpriseLocal")
    }

    /// Human-readable tier label for CLI activation and status messages.
    pub fn tier_display_label(&self) -> &'static str {
        match self.raw_tier.as_str() {
            "Trial7dPro" => "7-Day Pro Trial",
            "ProByok" | "EnterpriseLocal" => "Enterprise Air-Gapped Local",
            _ => "Cloud Pro (Remote Bridge + Local Wire-Shield)",
        }
    }

    /// Whole days remaining (rounded up) until certificate expiry.
    pub fn days_remaining(&self, now_ms: u64) -> u64 {
        self.expires_at_ms
            .saturating_sub(now_ms)
            .div_ceil(MS_PER_DAY)
    }
}

/// Resolves the canonical local license file path (`$HOME/.monaa/license.json`, fallback `.monaa/license.json`).
pub fn resolve_local_cert_path() -> std::path::PathBuf {
    if let Some(home) = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
    {
        return std::path::PathBuf::from(home).join(DEFAULT_LOCAL_CERT_REL_PATH);
    }
    std::path::PathBuf::from(DEFAULT_LOCAL_CERT_REL_PATH)
}

/// Returns `$HOME/.monaa/bin/monaa-guard-pro` when present as a regular file.
pub fn resolve_local_pro_binary_path() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))?;
    let cand = std::path::PathBuf::from(home).join(PRO_LOCAL_BIN_REL_PATH);
    cand.is_file().then_some(cand)
}

/// Validates and resolves `MONAA_PRO_MCP_URL` (default `https://monaa.tech/mcp`).
/// Allows `https://` for any host and plaintext `http://` strictly for loopback authorities.
pub fn resolve_validated_pro_mcp_url() -> Result<String, GuardError> {
    let raw = std::env::var(PRO_MCP_URL_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PRO_MCP_URL.to_string());
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(GuardError::Config(
            "invalid Pro MCP URL: illegal whitespace or control character".to_string(),
        ));
    }
    let Some((scheme_raw, rest)) = raw.split_once("://") else {
        return Err(GuardError::Config(
            "invalid Pro MCP URL: missing scheme://authority".to_string(),
        ));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(GuardError::Config(
            "unsupported Pro MCP URL scheme (only https:// or loopback http:// allowed)"
                .to_string(),
        ));
    }
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(GuardError::Config(
            "invalid Pro MCP URL authority".to_string(),
        ));
    }
    let host_only = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inner, _)) = after_open.split_once(']') else {
            return Err(GuardError::Config("malformed IPv6 authority".to_string()));
        };
        inner.to_ascii_lowercase()
    } else {
        authority
            .split_once(':')
            .map_or(authority, |(h, _)| h)
            .to_ascii_lowercase()
    };
    let is_loopback = matches!(host_only.as_str(), "127.0.0.1" | "localhost" | "::1");
    if scheme == "http" && !is_loopback {
        return Err(GuardError::Config(
            "plaintext http:// Pro MCP URL rejected for non-loopback host".to_string(),
        ));
    }
    Ok(raw)
}

/// Atomically writes `license.json` with `0600` permissions on Unix via temp-file rename.
pub fn save_persisted_cert_atomic(path: &Path, cert: &str, now_ms: u64) -> Result<(), GuardError> {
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
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("license.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)?;
    #[cfg(unix)]
    {
        if let Ok(meta) = file.metadata() {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = fs::set_permissions(&tmp_path, perms);
        }
    }
    file.write_all(&json)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Removes a persisted local license file if present.
pub fn delete_persisted_cert(path: &Path) -> Result<bool, GuardError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(GuardError::Io(e)),
    }
}

/// Loads and cryptographically verifies both the raw token string and entitlement claims in RAM.
pub fn load_verified_local_cert_and_entitlement(
    now_ms: u64,
) -> Option<(Zeroizing<String>, VerifiedCertEntitlement)> {
    let verifying_key = resolve_verifying_key_from_env()?;
    let raw_cert = load_persisted_cert(Path::new(DEFAULT_LOCAL_CERT_REL_PATH)).or_else(|| {
        let home_cert = resolve_local_cert_path();
        let raw = fs::read_to_string(home_cert).ok()?;
        let parsed: PersistedTokenFile = serde_json::from_str(&raw).ok()?;
        Some(Zeroizing::new(parsed.cert))
    })?;
    let ent = verify_ed25519_cert_in_ram(&verifying_key, &raw_cert, now_ms).ok()?;
    Some((raw_cert, ent))
}

/// Resolves and cryptographically verifies a local `MONAA_LICENSE_CERT` (env var, CWD
/// `.monaa/license.json`, or `$HOME/.monaa/license.json`) against `MONAA_LICENSE_PUBKEY_HEX`.
///
/// Strictly fail-closed: returns `None` on missing pubkey, missing cert, invalid signature,
/// expired window, or ineligible tier. Zero network calls.
pub fn resolve_verified_local_entitlement(now_ms: u64) -> Option<VerifiedCertEntitlement> {
    load_verified_local_cert_and_entitlement(now_ms).map(|(_, ent)| ent)
}

/// Extracts `<token>` from an `Authorization: Bearer <token>` header safely without byte-index panics.
pub fn extract_cert_from_bearer(auth_header: Option<&str>) -> Option<&str> {
    let raw = auth_header?.trim();
    let (scheme, rest) = raw.split_once([' ', '\t'])?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.len() > MAX_LICENSE_CERT_BYTES {
        None
    } else {
        Some(token)
    }
}

fn extract_clean_subject(claims: &CertClaimsPayload, claims_b64: &str) -> String {
    for candidate in [
        claims.sub.as_deref(),
        claims.subject.as_deref(),
        claims.github_id_hash.as_deref(),
        claims.email_hash.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let clean = candidate.trim();
        if !clean.is_empty()
            && clean.len() <= MAX_CERT_SUBJECT_BYTES
            && !clean.chars().any(char::is_control)
        {
            return clean.to_string();
        }
    }
    let digest = Sha256::digest(claims_b64.as_bytes());
    format!("cert:{}", hex::encode(&digest[..16]))
}

/// Verifies an Ed25519 `<claims_b64url>.<sig_b64url>` cert strictly in RAM (`0` network calls).
///
/// Accepts active non-expired `Trial7dPro`, `Pro`, or `ProByok` certificates and validates both
/// Ed25519 signature over `claims_b64url` ASCII bytes and `now_ms <= expires_at_ms`.
pub fn verify_ed25519_cert_in_ram(
    verifying_key: &[u8; 32],
    raw_cert: &str,
    now_ms: u64,
) -> Result<VerifiedCertEntitlement, GuardError> {
    let trimmed = raw_cert.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LICENSE_CERT_BYTES {
        return Err(GuardError::License(
            "missing or oversized MONAA_LICENSE_CERT".to_string(),
        ));
    }

    let (claims_b64, sig_b64) = trimmed
        .split_once('.')
        .ok_or_else(|| GuardError::License("malformed certificate segments".to_string()))?;
    if claims_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return Err(GuardError::License(
            "malformed certificate segment delimiters".to_string(),
        ));
    }

    let sig_vec = decode_base64url_no_pad(sig_b64)?;
    let sig_arr: [u8; 64] = sig_vec
        .as_slice()
        .try_into()
        .map_err(|_| GuardError::License("Ed25519 signature must be 64 bytes".to_string()))?;

    UnparsedPublicKey::new(&ED25519, verifying_key)
        .verify(claims_b64.as_bytes(), &sig_arr)
        .map_err(|_| GuardError::License("Ed25519 certificate verification failed".to_string()))?;

    let claims_bytes = decode_base64url_no_pad(claims_b64)?;
    let claims: CertClaimsPayload = serde_json::from_slice(&claims_bytes)
        .map_err(|_| GuardError::License("corrupted certificate claims JSON".to_string()))?;

    if claims.expires_at_ms == 0 || now_ms > claims.expires_at_ms {
        return Err(GuardError::License(
            "license certificate expired".to_string(),
        ));
    }
    if claims.issued_at_ms > 0 && claims.expires_at_ms < claims.issued_at_ms {
        return Err(GuardError::License(
            "invalid certificate validity window".to_string(),
        ));
    }

    let lane_tier = match claims.tier.as_str() {
        "Trial7dPro" => CertLaneTier::Trial7dPro,
        "Pro" | "ProByok" | "EnterpriseLocal" => CertLaneTier::Pro,
        other => {
            return Err(GuardError::License(format!(
                "tier `{other}` not eligible for priority lane"
            )));
        }
    };

    let subject = extract_clean_subject(&claims, claims_b64);
    Ok(VerifiedCertEntitlement {
        lane_tier,
        raw_tier: claims.tier,
        subject,
        expires_at_ms: claims.expires_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn mint_cert(kp: &Ed25519KeyPair, claims: &serde_json::Value) -> Result<String, GuardError> {
        let json_bytes =
            serde_json::to_vec(claims).map_err(|e| GuardError::License(e.to_string()))?;
        let claims_b64 = encode_base64url_no_pad(&json_bytes);
        let sig = kp.sign(claims_b64.as_bytes());
        let sig_b64 = encode_base64url_no_pad(sig.as_ref());
        Ok(format!("{claims_b64}.{sig_b64}"))
    }

    #[test]
    fn base64url_roundtrip_matches_rfc4648_vectors() -> Result<(), Box<dyn std::error::Error>> {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xbf], "-_-"),
        ];
        for (raw, encoded) in cases {
            if *raw != [0xfb, 0xff, 0xbf] {
                assert_eq!(encode_base64url_no_pad(raw), *encoded);
                assert_eq!(decode_base64url_no_pad(encoded)?, *raw);
            } else {
                let b64 = encode_base64url_no_pad(raw);
                assert_eq!(b64, "-_-_"[..4].to_string());
                assert_eq!(decode_base64url_no_pad("-_-_")?, *raw);
            }
        }
        assert!(decode_base64url_no_pad("Zg==").is_err());
        assert!(decode_base64url_no_pad("Zh").is_err());
        Ok(())
    }

    #[test]
    fn verifies_active_ed25519_trial_and_pro_and_rejects_expired_or_forged(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "failed generating ed25519 test keypair")?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| "failed parsing ed25519 pkcs8")?;
        let pk_bytes: [u8; 32] = kp.public_key().as_ref().try_into()?;
        let pk_hex = hex::encode(pk_bytes);
        assert_eq!(parse_verifying_key_hex(&pk_hex)?, pk_bytes);

        let now = 1_800_000_000_000u64;
        let trial_cert = mint_cert(
            &kp,
            &serde_json::json!({
                "tier": "Trial7dPro",
                "issued_at_ms": now - 1_000,
                "expires_at_ms": now + 604_800_000,
                "github_id_hash": "gh_trial_sub_1"
            }),
        )?;
        let trial_res = verify_ed25519_cert_in_ram(&pk_bytes, &trial_cert, now)?;
        assert_eq!(trial_res.lane_tier, CertLaneTier::Trial7dPro);
        assert_eq!(trial_res.subject, "gh_trial_sub_1");

        let pro_cert = mint_cert(
            &kp,
            &serde_json::json!({
                "tier": "Pro",
                "issued_at_ms": now - 1_000,
                "expires_at_ms": now + 2_592_000_000u64,
                "sub": "pro_sub_42"
            }),
        )?;
        let pro_res = verify_ed25519_cert_in_ram(&pk_bytes, &pro_cert, now)?;
        assert_eq!(pro_res.lane_tier, CertLaneTier::Pro);
        assert_eq!(pro_res.subject, "pro_sub_42");

        let pro_byok_cert = mint_cert(
            &kp,
            &serde_json::json!({
                "tier": "ProByok",
                "expires_at_ms": now + 100_000,
                "github_id_hash": "byok_sub_9"
            }),
        )?;
        let pro_byok_res = verify_ed25519_cert_in_ram(&pk_bytes, &pro_byok_cert, now)?;
        assert_eq!(pro_byok_res.lane_tier, CertLaneTier::Pro);

        let expired_cert = mint_cert(
            &kp,
            &serde_json::json!({
                "tier": "Trial7dPro",
                "issued_at_ms": now - 20_000,
                "expires_at_ms": now - 1,
                "github_id_hash": "expired_sub"
            }),
        )?;
        assert!(verify_ed25519_cert_in_ram(&pk_bytes, &expired_cert, now).is_err());

        let wrong_pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "wrong keypair gen failed")?;
        let wrong_kp = Ed25519KeyPair::from_pkcs8(wrong_pkcs8.as_ref())
            .map_err(|_| "wrong keypair parse failed")?;
        let forged = mint_cert(
            &wrong_kp,
            &serde_json::json!({
                "tier": "Pro",
                "expires_at_ms": now + 100_000,
                "sub": "attacker"
            }),
        )?;
        assert!(verify_ed25519_cert_in_ram(&pk_bytes, &forged, now).is_err());

        let promo_cert = mint_cert(
            &kp,
            &serde_json::json!({
                "tier": "FreePromo50",
                "expires_at_ms": now + 100_000,
                "github_id_hash": "free_sub"
            }),
        )?;
        assert!(verify_ed25519_cert_in_ram(&pk_bytes, &promo_cert, now).is_err());

        assert_eq!(
            extract_cert_from_bearer(Some("  bEaReR  abc.def  ")),
            Some("abc.def")
        );
        assert_eq!(
            extract_cert_from_bearer(Some("Bearer \u{00e9}")),
            Some("\u{00e9}")
        );
        assert_eq!(extract_cert_from_bearer(Some("Basic xyz")), None);
        assert!(UPGRADE_CTA_MESSAGE.contains("₹999/30d"));
        assert!(UPGRADE_CTA_MESSAGE.contains("$25/mo"));
        assert!(!UPGRADE_CTA_MESSAGE.contains("$30/mo"));

        Ok(())
    }
}
