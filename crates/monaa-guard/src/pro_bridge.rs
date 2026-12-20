use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

use crate::license::{
    load_verified_local_cert_and_entitlement, resolve_local_pro_binary_path,
    resolve_validated_pro_mcp_url, MAX_PRO_BRIDGE_BYTES, PRO_DELEGATED_ENV,
};
use crate::now_epoch_ms;
use crate::recovery::scrub_secrets;

/// True when `raw` carries recognizable secret/credential tokens (including diff-prefixed lines).
pub fn payload_has_sensitive_secrets(raw: &str) -> bool {
    if scrub_secrets(raw).1 > 0 {
        return true;
    }
    for line in raw.lines() {
        let stripped = line
            .strip_prefix('+')
            .or_else(|| line.strip_prefix('-'))
            .unwrap_or(line);
        if stripped != line && scrub_secrets(stripped).1 > 0 {
            return true;
        }
    }
    false
}

/// Attempts offline Enterprise binary delegation or safe remote Pro HTTP bridging.
/// Returns `None` when unentitled, secret-guarded, offline, or non-compliant (caller falls back
/// cleanly to local `Apache2FreePolicy`).
pub async fn maybe_route_pro_tool_call(
    tool_name: &str,
    req: &Value,
    compact_schema: bool,
) -> Option<Value> {
    if std::env::var(PRO_DELEGATED_ENV).ok().as_deref() == Some("1") {
        return None;
    }
    if !matches!(
        tool_name,
        "monaa_compact_payload" | "monaa_compact_github_pr" | "monaa_compact_url_or_gist"
    ) {
        return None;
    }
    let (cert, ent) = load_verified_local_cert_and_entitlement(now_epoch_ms())?;
    let raw_payload = if tool_name == "monaa_compact_payload" {
        req.pointer("/params/arguments/payload")
            .or_else(|| req.pointer("/params/arguments/content"))
            .and_then(Value::as_str)
    } else {
        None
    };

    let resp = if ent.is_enterprise_airgapped() {
        let pro_bin = resolve_local_pro_binary_path()?;
        delegate_to_local_pro_binary(&pro_bin, req, compact_schema).await?
    } else {
        if !raw_payload.is_none_or(|raw| {
            raw.len() <= MAX_PRO_BRIDGE_BYTES && !payload_has_sensitive_secrets(raw)
        }) {
            return None;
        }
        bridge_to_remote_pro_http(&cert, req).await?
    };

    let valid_non_inflated = raw_payload.is_none_or(|raw| {
        resp.pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.len() <= raw.len())
    });
    valid_non_inflated.then_some(resp)
}

async fn delegate_to_local_pro_binary(
    bin_path: &Path,
    req: &Value,
    compact_schema: bool,
) -> Option<Value> {
    let mut cmd = Command::new(bin_path);
    if compact_schema {
        cmd.arg("--compact-schema");
    }
    cmd.env(PRO_DELEGATED_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let req_bytes = serde_json::to_vec(req).ok()?;
    let mut stdin = child.stdin.take()?;
    let stdout = child.stdout.take()?;

    let io_fut = async {
        stdin.write_all(&req_bytes).await.ok()?;
        stdin.write_all(b"\n").await.ok()?;
        stdin.flush().await.ok()?;
        drop(stdin);
        let mut line = String::new();
        let mut reader = BufReader::new(stdout);
        let n = reader.read_line(&mut line).await.ok()?;
        if n == 0 {
            return None;
        }
        serde_json::from_str::<Value>(line.trim()).ok()
    };
    let resp = tokio::time::timeout(Duration::from_secs(3), io_fut)
        .await
        .ok()
        .flatten();
    let _ = child.kill().await;
    let _ = child.wait().await;
    resp.filter(|v| v.get("error").is_none())
}

async fn bridge_to_remote_pro_http(cert: &str, req: &Value) -> Option<Value> {
    let url = resolve_validated_pro_mcp_url().ok()?;
    let body = serde_json::to_vec(req).ok()?;
    if body.len() > MAX_PRO_BRIDGE_BYTES {
        return None;
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let resp = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", cert.trim()))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let parsed: Value = resp.json().await.ok()?;
    if parsed.get("error").is_some()
        || parsed
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return None;
    }
    Some(parsed)
}
