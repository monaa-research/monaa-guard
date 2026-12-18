use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::agents_registry::all_agent_profiles;
use crate::audit::AuditReport;
use crate::error::GuardError;
use crate::setup::SetupCoverage;
use crate::skill_graph::SkillGraphScanReport;

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn short_label(raw: &str, max_chars: usize) -> String {
    let count = raw.chars().count();
    if count <= max_chars {
        raw.to_string()
    } else {
        let prefix: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    }
}

#[derive(Debug, Clone)]
struct TopoBox {
    idx: usize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    column: &'static str,
    title: String,
    subtitle: String,
    badge: String,
    accent: &'static str,
    detail: String,
}

fn build_svg_topology(
    audit: &AuditReport,
    scan: &SkillGraphScanReport,
    coverage: &SetupCoverage,
) -> (String, String) {
    let mut boxes: Vec<TopoBox> = Vec::new();
    let mut edges_svg = String::new();

    // Column 1 (x = 34): Wire-Shield Hub + Agent Protection Summary
    let mut col1_y = 66i32;
    let hub_idx = boxes.len();
    boxes.push(TopoBox {
        idx: hub_idx,
        x: 34,
        y: col1_y,
        w: 290,
        h: 72,
        column: "agent",
        title: "MONAA-Guard Wire Shield".to_string(),
        subtitle: format!(
            "{} us p50 · Setup {}/100",
            audit.wire_shield_p50_us.max(8),
            audit.setup_targets_protected
        ),
        badge: "-32022 FAIL-CLOSED".to_string(),
        accent: "#8AB4F2",
        detail: format!(
            "Local fail-closed Wire-Shield ({} us p50): {}/{} detected agent configs wrapped; {} exposures flagged across {} local sessions.",
            audit.wire_shield_p50_us.max(8),
            coverage.protected_targets,
            coverage.detected_targets,
            audit.security_exposures_found,
            audit.sessions_scanned
        ),
    });
    col1_y += 90;

    let mut agent_entries: Vec<(String, bool)> = Vec::new();
    for a in &audit.unprotected_agents {
        agent_entries.push((a.clone(), false));
    }
    if coverage.protected_targets > 0 {
        agent_entries.insert(
            0,
            (
                format!("Wrapped Agents ({})", coverage.protected_targets),
                true,
            ),
        );
    }
    if agent_entries.is_empty() {
        agent_entries.push((
            format!("Registry ({} Agents Ready)", all_agent_profiles().len()),
            true,
        ));
    }
    for (name, is_safe) in agent_entries.into_iter().take(4) {
        let idx = boxes.len();
        boxes.push(TopoBox {
            idx,
            x: 34,
            y: col1_y,
            w: 290,
            h: 58,
            column: "agent",
            title: short_label(&name, 26),
            subtitle: if is_safe {
                "Wire-Shield active".to_string()
            } else {
                "Run `monaa-guard setup`".to_string()
            },
            badge: if is_safe { "SAFE" } else { "UNWIRED" }.to_string(),
            accent: if is_safe { "#1B7F4B" } else { "#CB171E" },
            detail: format!("Agent boundary: {name} (protected={is_safe})"),
        });
        col1_y += 72;
    }

    // Column 2 (x = 414): CLAUDE.md / AGENTS.md + Progressive SKILL.md DAG Nodes
    let mut col2_y = 66i32;
    let mut path_to_center: Vec<(String, i32, i32)> = Vec::new();
    let max_skill_nodes = 6usize;
    let shown_nodes: Vec<_> = scan.nodes.iter().take(max_skill_nodes).collect();

    if shown_nodes.is_empty() {
        let idx = boxes.len();
        boxes.push(TopoBox {
            idx,
            x: 414,
            y: col2_y,
            w: 310,
            h: 72,
            column: "skill",
            title: "SKILL.md Progressive DAG".to_string(),
            subtitle: "Run `skill-graph compile --yes`".to_string(),
            badge: "0 NODES".to_string(),
            accent: "#8AB4F2",
            detail: "No monolithic CLAUDE.md or .claude/skills/*/SKILL.md nodes found in current directory.".to_string(),
        });
        col2_y += 90;
    } else {
        for n in shown_nodes {
            let idx = boxes.len();
            let is_toxic = n.toxic_hits > 0;
            let cy = col2_y + 30;
            path_to_center.push((n.rel_path.clone(), 414, cy));
            boxes.push(TopoBox {
                idx,
                x: 414,
                y: col2_y,
                w: 310,
                h: 60,
                column: "skill",
                title: short_label(&n.rel_path, 31),
                subtitle: format!("{} · hop {} · {} B", n.kind, n.hop_depth, n.bytes),
                badge: if is_toxic {
                    format!("{} TOXIC", n.toxic_hits)
                } else {
                    "VERIFIED".to_string()
                },
                accent: if is_toxic { "#CB171E" } else { "#8AB4F2" },
                detail: format!(
                    "Graph node `{}` (kind={}, hop={}, {} bytes, {} toxic hits)",
                    n.rel_path, n.kind, n.hop_depth, n.bytes, n.toxic_hits
                ),
            });
            // Wire hub -> root hop-0 memory/skill nodes cleanly
            if n.hop_depth == 0 {
                edges_svg.push_str(&format!(
                    r##"<path class="topo-edge" data-col="skill" d="M 324 102 C 368 102, 370 {cy}, 414 {cy}" fill="none" stroke="{}" stroke-width="1.8" stroke-dasharray="4 3"/>"##,
                    if is_toxic { "#CB171E" } else { "#8AB4F2" }
                ));
            }
            col2_y += 74;
        }
    }

    // Column 3 (x = 816): Token Sinks & Toxic/Cycle Findings
    let mut col3_y = 66i32;
    if !scan.findings.is_empty() {
        for f in scan.findings.iter().take(3) {
            let idx = boxes.len();
            let cy = col3_y + 30;
            boxes.push(TopoBox {
                idx,
                x: 816,
                y: col3_y,
                w: 320,
                h: 60,
                column: "finding",
                title: short_label(&format!("{}: {}", f.rule_id, f.file), 32),
                subtitle: format!("hop {} · line {} · {}", f.hop_depth, f.line, f.severity),
                badge: f.kind.clone(),
                accent: "#CB171E",
                detail: format!(
                    "{} via `{}` — {}",
                    f.rule_id,
                    short_label(&f.via_edge, 64),
                    f.reason
                ),
            });
            edges_svg.push_str(&format!(
                r##"<path class="topo-edge" data-col="skill" d="M 724 140 C 770 140, 770 {cy}, 816 {cy}" fill="none" stroke="#CB171E" stroke-width="2"/>"##
            ));
            col3_y += 74;
        }
    }
    for sink in audit.top_token_sinks.iter().take(4) {
        let idx = boxes.len();
        let cy = col3_y + 30;
        boxes.push(TopoBox {
            idx,
            x: 816,
            y: col3_y,
            w: 320,
            h: 60,
            column: "sink",
            title: short_label(&sink.session_label, 30),
            subtitle: format!(
                "{} -> -{} tok ({:.1}%)",
                sink.source, sink.estimated_tokens_saveable, sink.reduction_percent
            ),
            badge: "TOKEN SINK".to_string(),
            accent: "#141413",
            detail: format!(
                "Session `{}` ({}): {} raw tok -> {} saveable ({:.1}% cut)",
                sink.session_label,
                sink.source,
                sink.raw_tokens,
                sink.estimated_tokens_saveable,
                sink.reduction_percent
            ),
        });
        edges_svg.push_str(&format!(
            r##"<path class="topo-edge" data-col="sink" d="M 324 102 C 560 102, 580 {cy}, 816 {cy}" fill="none" stroke="#D2CFC4" stroke-width="1.5"/>"##
        ));
        col3_y += 74;
    }
    if audit.top_token_sinks.is_empty() && scan.findings.is_empty() {
        let idx = boxes.len();
        boxes.push(TopoBox {
            idx,
            x: 816,
            y: col3_y,
            w: 320,
            h: 64,
            column: "sink",
            title: "Clean Local Workspace".to_string(),
            subtitle: "0 cycle/toxic alerts · 0 heavy sinks".to_string(),
            badge: "HEALTHY".to_string(),
            accent: "#1B7F4B",
            detail: "Zero Skill-DAG cycles, zero toxic script hops, and zero high-bloat local logs detected.".to_string(),
        });
        col3_y += 80;
    }

    // Also draw inter-skill DAG edges cleanly inside column 2
    for e in scan.edges.iter().take(16) {
        let from_pos = path_to_center.iter().find(|(p, _, _)| p == &e.from);
        let to_pos = path_to_center.iter().find(|(p, _, _)| p == &e.to);
        if let (Some((_, fx, fy)), Some((_, tx, ty))) = (from_pos, to_pos) {
            let ctrl_x = fx - 38;
            let color = if scan
                .findings
                .iter()
                .any(|f| f.file == e.to || f.via_edge.contains(&e.to))
            {
                "#CB171E"
            } else {
                "#8AB4F2"
            };
            edges_svg.push_str(&format!(
                r##"<path class="topo-edge" data-col="skill" d="M {fx} {fy} C {ctrl_x} {fy}, {ctrl_x} {ty}, {tx} {ty}" fill="none" stroke="{color}" stroke-width="2" marker-end="url(#arrow-blue)"/>"##
            ));
        }
    }

    let canvas_h = col1_y.max(col2_y).max(col3_y).max(300) + 28;
    let mut nodes_svg = String::new();
    for b in &boxes {
        let title_esc = escape_html(&b.title);
        let sub_esc = escape_html(&b.subtitle);
        let badge_esc = escape_html(&b.badge);
        let detail_esc = escape_html(&b.detail);
        let bx = b.x;
        let by = b.y;
        let bw = b.w;
        let bh = b.h;
        nodes_svg.push_str(&format!(
            r##"<g class="topo-node" data-idx="{}" data-col="{}" data-detail="{detail_esc}" tabindex="0" role="button">
  <rect x="{bx}" y="{by}" width="{bw}" height="{bh}" rx="6" fill="#FFFFFF" stroke="{}" stroke-width="1.5"/>
  <rect x="{bx}" y="{by}" width="5" height="{bh}" rx="2" fill="{}"/>
  <text x="{}" y="{}" font-family="'Bookman Old Style', Georgia, serif" font-size="13.5" font-weight="600" fill="#141413">{title_esc}</text>
  <text x="{}" y="{}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10.5" fill="#5C5A54">{sub_esc}</text>
  <text x="{}" y="{}" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10" font-weight="700" fill="{}">{badge_esc}</text>
</g>"##,
            b.idx,
            b.column,
            b.accent,
            b.accent,
            bx + 14,
            by + 23,
            bx + 14,
            by + 44,
            bx + bw - 12,
            by + 21,
            b.accent
        ));
    }

    let svg = format!(
        r##"<svg id="monaa-topo-svg" viewBox="0 0 1170 {canvas_h}" width="100%" height="{canvas_h}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="MONAA-Guard Wire and Skill DAG Topology">
  <defs>
    <marker id="arrow-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#8AB4F2"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="1170" height="{canvas_h}" rx="8" fill="#FAF9F5" stroke="#E5E2D9" stroke-width="1"/>
  <text x="34" y="38" font-family="ui-monospace, Menlo, monospace" font-size="11" font-weight="700" letter-spacing="1.2" fill="#5C5A54">1. AGENTS &amp; WIRE SHIELD</text>
  <text x="414" y="38" font-family="ui-monospace, Menlo, monospace" font-size="11" font-weight="700" letter-spacing="1.2" fill="#5C5A54">2. PROGRESSIVE SKILL.md DAG</text>
  <text x="816" y="38" font-family="ui-monospace, Menlo, monospace" font-size="11" font-weight="700" letter-spacing="1.2" fill="#5C5A54">3. SINK HOTSPOTS &amp; THREATS</text>
  {edges_svg}
  {nodes_svg}
</svg>"##
    );

    let default_detail = boxes
        .first()
        .map(|b| escape_html(&b.detail))
        .unwrap_or_else(|| "Click any node in the topology graph to inspect details.".to_string());
    (svg, default_detail)
}

/// Renders a 100% self-contained zero-CDN offline interactive HTML topology report.
pub fn render_audit_topology_html(
    audit: &AuditReport,
    scan: &SkillGraphScanReport,
    coverage: &SetupCoverage,
) -> String {
    let (svg, default_detail) = build_svg_topology(audit, scan, coverage);

    let mut skill_rows = String::new();
    for n in &scan.nodes {
        let status = if n.toxic_hits > 0 {
            format!("<span class=\"pill red\">{} TOXIC</span>", n.toxic_hits)
        } else {
            "<span class=\"pill ok\">CLEAN</span>".to_string()
        };
        skill_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{status}</td></tr>",
            escape_html(&n.rel_path),
            escape_html(&n.kind),
            n.hop_depth,
            n.bytes
        ));
    }
    if skill_rows.is_empty() {
        skill_rows.push_str(
            "<tr><td colspan=\"5\" class=\"muted\">No CLAUDE.md or SKILL.md nodes scanned in project root.</td></tr>",
        );
    }

    let mut finding_rows = String::new();
    for f in &scan.findings {
        finding_rows.push_str(&format!(
            "<tr><td><span class=\"pill red\">{}</span></td><td><code>{}:{}</code></td><td class=\"num\">{}</td><td><code>{}</code></td><td>{}</td></tr>",
            escape_html(&f.rule_id),
            escape_html(&f.file),
            f.line,
            f.hop_depth,
            escape_html(&f.via_edge),
            escape_html(&f.reason)
        ));
    }
    if finding_rows.is_empty() {
        finding_rows.push_str(
            "<tr><td colspan=\"5\"><span class=\"pill ok\">PASS</span> 0 cycles &amp; 0 multi-hop ToxicSkill payloads across reachable nodes.</td></tr>",
        );
    }

    let mut sink_rows = String::new();
    for s in &audit.top_token_sinks {
        sink_rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">-{} ({:.1}%)</td></tr>",
            escape_html(&s.source),
            escape_html(&s.session_label),
            s.raw_tokens,
            s.estimated_tokens_saveable,
            s.reduction_percent
        ));
    }
    if sink_rows.is_empty() {
        sink_rows.push_str(
            "<tr><td colspan=\"4\" class=\"muted\">No local session bloat sinks recorded in window.</td></tr>",
        );
    }

    let scan_badge = if scan.pass {
        "<span class=\"pill ok\">DAG PASS</span>"
    } else {
        "<span class=\"pill red\">THREAT / CYCLE</span>"
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>MONAA-Guard Offline Wire &amp; SKILL.md Topology</title>
  <style>
    :root {{
      --paper: #FAF9F5;
      --card: #FFFFFF;
      --ink: #141413;
      --muted: #5C5A54;
      --line: #E5E2D9;
      --red: #CB171E;
      --blue: #8AB4F2;
      --ok: #1B7F4B;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px 20px 56px;
      background: var(--paper);
      color: var(--ink);
      font-family: Lora, Georgia, "Times New Roman", serif;
      line-height: 1.5;
    }}
    .wrap {{ max-width: 1180px; margin: 0 auto; }}
    header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline;
      border-bottom: 1px solid var(--line); padding-bottom: 14px; margin-bottom: 20px;
    }}
    h1 {{ font-family: "Bookman Old Style", Georgia, serif; font-size: 24px; margin: 0; }}
    .sub {{ font-family: ui-monospace, Menlo, monospace; font-size: 12px; color: var(--muted); }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 18px; }}
    .card {{ background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; }}
    .k-label {{ font-family: ui-monospace, Menlo, monospace; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }}
    .k-val {{ font-family: "Bookman Old Style", Georgia, serif; font-size: 26px; font-weight: 700; margin-top: 4px; }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center; }}
    .btn {{
      background: var(--card); border: 1px solid var(--line); border-radius: 6px; padding: 6px 12px;
      font-family: ui-monospace, Menlo, monospace; font-size: 12px; cursor: pointer; color: var(--ink);
    }}
    .btn.active {{ border-color: var(--ink); background: #EFECE3; font-weight: 700; }}
    .inspector {{
      background: var(--card); border: 1px solid var(--line); border-left: 4px solid var(--blue);
      border-radius: 6px; padding: 10px 14px; margin: 12px 0 22px;
      font-family: ui-monospace, Menlo, monospace; font-size: 12.5px;
    }}
    .topo-node {{ cursor: pointer; }}
    .topo-node:hover rect {{ stroke-width: 2.3; }}
    h2 {{ font-family: "Bookman Old Style", Georgia, serif; font-size: 18px; margin: 22px 0 10px; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line); font-size: 13px; }}
    th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }}
    th {{ font-family: ui-monospace, Menlo, monospace; font-size: 11px; text-transform: uppercase; color: var(--muted); background: #F5F3EB; }}
    td.num {{ text-align: right; font-family: ui-monospace, Menlo, monospace; }}
    code {{ font-family: ui-monospace, Menlo, monospace; font-size: 12px; }}
    .pill {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-family: ui-monospace, Menlo, monospace; font-size: 11px; font-weight: 700; }}
    .pill.ok {{ background: #E6F4EC; color: var(--ok); }}
    .pill.red {{ background: #FCE8E8; color: var(--red); }}
    .muted {{ color: var(--muted); }}
  </style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>MONAA-Guard Wire &amp; SKILL.md Topology</h1>
      <div class="sub">v{} · 100% Offline Local Analysis · 0 External CDNs · Window: {}</div>
    </div>
    <div>{scan_badge}</div>
  </header>

  <section class="kpis">
    <div class="card">
      <div class="k-label">Setup Coverage Score</div>
      <div class="k-val">{}/100</div>
      <div class="sub">{}/{} agent configs protected</div>
    </div>
    <div class="card">
      <div class="k-label">SKILL.md DAG Graph</div>
      <div class="k-val">{} nodes · {} edges</div>
      <div class="sub">{} cycles · {} toxic findings</div>
    </div>
    <div class="card">
      <div class="k-label">30d Audit Savings ({} sessions)</div>
      <div class="k-val">{} tok ({:.1}%)</div>
      <div class="sub">~${:.2} USD est. saveable</div>
    </div>
    <div class="card">
      <div class="k-label">Wire-Shield (-32022)</div>
      <div class="k-val">{} us p50</div>
      <div class="sub">{} session exposures flagged</div>
    </div>
  </section>

  <div class="controls">
    <span class="k-label">Filter Graph:</span>
    <button class="btn active" data-filter="all">All Nodes</button>
    <button class="btn" data-filter="skill">SKILL.md DAG</button>
    <button class="btn" data-filter="agent">Agents &amp; Shield</button>
    <button class="btn" data-filter="sink">Token Sinks</button>
  </div>

  {svg}

  <div id="topo-inspector" class="inspector">{default_detail}</div>

  <h2>Skill Graph Nodes &amp; Multi-Hop Reachability</h2>
  <table>
    <thead><tr><th>Node Path</th><th>Kind</th><th>Hop Depth</th><th>Bytes</th><th>Status</th></tr></thead>
    <tbody>{skill_rows}</tbody>
  </table>

  <h2>Multi-Hop ToxicSkill &amp; Cycle Findings</h2>
  <table>
    <thead><tr><th>Rule</th><th>Source Line</th><th>Hop</th><th>Traversal Path</th><th>Diagnosis</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>

  <h2>Top Local Session Token Sinks</h2>
  <table>
    <thead><tr><th>Source</th><th>Session</th><th>Raw Tokens</th><th>Est. Saveable</th></tr></thead>
    <tbody>{sink_rows}</tbody>
  </table>
</div>
<script>
(function() {{
  var insp = document.getElementById("topo-inspector");
  var nodes = document.querySelectorAll(".topo-node");
  var edges = document.querySelectorAll(".topo-edge");
  var btns = document.querySelectorAll(".btn[data-filter]");
  nodes.forEach(function(n) {{
    n.addEventListener("click", function() {{
      if (insp) insp.textContent = n.getAttribute("data-detail") || "";
    }});
    n.addEventListener("keydown", function(ev) {{
      if (ev.key === "Enter" || ev.key === " ") {{
        ev.preventDefault();
        if (insp) insp.textContent = n.getAttribute("data-detail") || "";
      }}
    }});
  }});
  btns.forEach(function(b) {{
    b.addEventListener("click", function() {{
      var f = b.getAttribute("data-filter") || "all";
      btns.forEach(function(x) {{ x.classList.remove("active"); }});
      b.classList.add("active");
      nodes.forEach(function(n) {{
        var c = n.getAttribute("data-col");
        n.style.opacity = (f === "all" || c === f) ? "1" : "0.18";
      }});
      edges.forEach(function(e) {{
        var c = e.getAttribute("data-col");
        e.style.opacity = (f === "all" || c === f) ? "1" : "0.12";
      }});
    }});
  }});
}})();
</script>
</body>
</html>
"##,
        env!("CARGO_PKG_VERSION"),
        escape_html(&audit.since),
        audit.setup_score,
        audit.setup_targets_protected,
        audit.setup_targets_detected,
        scan.nodes_scanned,
        scan.edges_scanned,
        scan.cycles_detected,
        scan.toxic_findings_count,
        audit.sessions_scanned,
        audit.estimated_tokens_saveable,
        audit.estimated_reduction_percent,
        audit.estimated_usd_saveable,
        audit.wire_shield_p50_us.max(8),
        audit.security_exposures_found,
    )
}

/// Atomically writes an offline interactive HTML topology report to `path`.
pub fn write_audit_topology_html(path: &Path, html: &str) -> Result<(), GuardError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp = PathBuf::from(tmp_os);
    let mut f = File::create(&tmp)?;
    f.write_all(html.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{run_audit, AuditOptions};
    use crate::skill_graph::scan_skill_graph;

    #[test]
    fn offline_html_topology_contains_inline_svg_and_zero_external_cdns(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("monaa_html_topo_{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("CLAUDE.md"), "# Charter\n- Keep offline.\n")?;
        let audit = run_audit(&AuditOptions {
            since: "30d".to_string(),
            home_dir: Some(dir.clone()),
            project_dir: Some(dir.clone()),
            measure_wire_latency: false,
            ..Default::default()
        })?;
        let scan = scan_skill_graph(Some(&dir))?;
        let cov = crate::setup::inspect_setup_coverage(&dir, Some(&dir));
        let html = render_audit_topology_html(&audit, &scan, &cov);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("<svg "));
        assert!(!html.contains("<script src="));
        assert!(!html.contains("<link "));
        assert!(!html.contains("https://"));
        assert!(html.contains("SKILL.md"));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
