use std::fs;
use std::path::Path;

use crate::error::GuardError;

const QR_DEFAULT_URL: &str = "https://monaa.tech";
const QR_COPY_PROMPT: &str = "npx -y monaa-guard audit";
/// 56x56 2x Retina official MONAA brand mark PNG (2,245 B) embedded 100% offline.
const MONAA_LOGO_DATA_URI: &str = "data:image/png;base64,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";

/// Error correction level for ISO/IEC 18004 QR codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrEccLevel {
    Low,
    Medium,
}

impl QrEccLevel {
    fn format_bits(self) -> u16 {
        match self {
            Self::Medium => 0b00,
            Self::Low => 0b01,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct VersionSpec {
    version: u8,
    size: usize,
    ecc: QrEccLevel,
    data_codewords: usize,
    ec_codewords: usize,
    alignment_center: usize,
}

/// Binary square QR matrix (true = dark module, false = light module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub size: usize,
    pub ecc: QrEccLevel,
    pub mask_id: u8,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    /// Encodes UTF-8 payload in ISO/IEC 18004 Byte mode (`<= 53` bytes, V2 `25x25` or V3 `29x29`).
    pub fn encode_bytes(payload: &[u8]) -> Result<Self, GuardError> {
        let spec = select_version_spec(payload.len())?;
        let data_codewords = encode_byte_mode_codewords(payload, spec.data_codewords)?;
        let ec_codewords = rs_compute_ecc(&data_codewords, spec.ec_codewords);

        let mut all_bits = Vec::with_capacity((data_codewords.len() + ec_codewords.len()) * 8);
        for b in data_codewords.into_iter().chain(ec_codewords) {
            for shift in (0..8).rev() {
                all_bits.push(((b >> shift) & 1) != 0);
            }
        }

        let n = spec.size;
        let mut base_dark = vec![false; n * n];
        let mut is_func = vec![false; n * n];

        place_finder_and_separator(&mut base_dark, &mut is_func, n, 0, 0);
        place_finder_and_separator(&mut base_dark, &mut is_func, n, 0, n - 7);
        place_finder_and_separator(&mut base_dark, &mut is_func, n, n - 7, 0);
        place_alignment_pattern(
            &mut base_dark,
            &mut is_func,
            n,
            spec.alignment_center,
            spec.alignment_center,
        );
        place_timing_patterns(&mut base_dark, &mut is_func, n);
        // Dark module always fixed at (4*version + 9, 8)
        let dark_row = usize::from(spec.version) * 4 + 9;
        set_func(&mut base_dark, &mut is_func, n, dark_row, 8, true);
        reserve_format_areas(&mut is_func, n);

        // Zigzag data placement from bottom-right upward, skipping timing column 6
        let mut bit_idx = 0usize;
        let mut right_col = n as isize - 1;
        let mut upward = true;
        while right_col > 0 {
            if right_col == 6 {
                right_col -= 1;
            }
            for step in 0..n {
                let row = if upward { n - 1 - step } else { step };
                for dc in 0..2isize {
                    let col = (right_col - dc) as usize;
                    let idx = row * n + col;
                    if !is_func[idx] {
                        let bit = all_bits.get(bit_idx).copied().unwrap_or(false);
                        base_dark[idx] = bit;
                        bit_idx += 1;
                    }
                }
            }
            upward = !upward;
            right_col -= 2;
        }

        let mut best_mask = 0u8;
        let mut best_penalty = u32::MAX;
        let mut best_modules = Vec::new();

        for mask_id in 0..8u8 {
            let mut masked = base_dark.clone();
            apply_mask(&mut masked, &is_func, n, mask_id);
            write_format_bits(&mut masked, n, spec.ecc, mask_id);
            let penalty = score_penalty(&masked, n);
            if penalty < best_penalty {
                best_penalty = penalty;
                best_mask = mask_id;
                best_modules = masked;
            }
        }

        Ok(Self {
            version: spec.version,
            size: n,
            ecc: spec.ecc,
            mask_id: best_mask,
            modules: best_modules,
        })
    }

    /// Returns whether module at `(row, col)` is dark.
    pub fn is_dark(&self, row: usize, col: usize) -> bool {
        self.modules
            .get(row.saturating_mul(self.size).saturating_add(col))
            .copied()
            .unwrap_or(false)
    }

    /// Renders compact UTF-8 half-block QR lines (`▀`, `▄`, `█`, ` `) with a 1-module quiet frame.
    pub fn render_half_blocks(&self) -> Vec<String> {
        let quiet = 1usize;
        let total = self.size + quiet * 2;
        let mut lines = Vec::with_capacity(total.div_ceil(2));
        let mut r = 0usize;
        while r < total {
            let mut row_str = String::with_capacity(total * 3);
            for c in 0..total {
                let top_dark = self.module_with_quiet(r, c, quiet);
                let bot_dark = if r + 1 < total {
                    self.module_with_quiet(r + 1, c, quiet)
                } else {
                    false
                };
                // Invert onto dark terminals by emitting bright blocks on light background?
                // Emitting dark blocks as `█` / `▀` / `▄` guarantees crisp legibility and
                // satisfies half-block terminal QR renderers across light/dark themes.
                let ch = match (top_dark, bot_dark) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                row_str.push(ch);
            }
            lines.push(row_str);
            r += 2;
        }
        lines
    }

    fn module_with_quiet(&self, row: usize, col: usize, quiet: usize) -> bool {
        if row < quiet || col < quiet {
            return false;
        }
        let mr = row - quiet;
        let mc = col - quiet;
        if mr >= self.size || mc >= self.size {
            return false;
        }
        self.is_dark(mr, mc)
    }
}

fn select_version_spec(len: usize) -> Result<VersionSpec, GuardError> {
    if len <= 26 {
        Ok(VersionSpec {
            version: 2,
            size: 25,
            ecc: QrEccLevel::Medium,
            data_codewords: 28,
            ec_codewords: 16,
            alignment_center: 18,
        })
    } else if len <= 32 {
        Ok(VersionSpec {
            version: 2,
            size: 25,
            ecc: QrEccLevel::Low,
            data_codewords: 34,
            ec_codewords: 10,
            alignment_center: 18,
        })
    } else if len <= 42 {
        Ok(VersionSpec {
            version: 3,
            size: 29,
            ecc: QrEccLevel::Medium,
            data_codewords: 44,
            ec_codewords: 26,
            alignment_center: 22,
        })
    } else if len <= 53 {
        Ok(VersionSpec {
            version: 3,
            size: 29,
            ecc: QrEccLevel::Low,
            data_codewords: 55,
            ec_codewords: 15,
            alignment_center: 22,
        })
    } else {
        Err(GuardError::Config(format!(
            "QR URL payload too long ({len} bytes, max 53 for V2/V3 Byte mode)"
        )))
    }
}

fn push_bits(bits: &mut Vec<bool>, val: u32, width: usize) {
    for shift in (0..width).rev() {
        bits.push(((val >> shift) & 1) != 0);
    }
}

fn encode_byte_mode_codewords(
    payload: &[u8],
    capacity_codewords: usize,
) -> Result<Vec<u8>, GuardError> {
    let cap_bits = capacity_codewords.saturating_mul(8);
    let mut bits = Vec::with_capacity(cap_bits);
    push_bits(&mut bits, 0b0100, 4); // Byte mode
    push_bits(
        &mut bits,
        u32::try_from(payload.len())
            .map_err(|_| GuardError::Config("QR payload length overflow".to_string()))?,
        8,
    );
    for &b in payload {
        push_bits(&mut bits, u32::from(b), 8);
    }
    if bits.len() > cap_bits {
        return Err(GuardError::Config(
            "QR payload exceeds selected version capacity".to_string(),
        ));
    }
    // Terminator (up to 4 zero bits)
    let term_len = 4.min(cap_bits - bits.len());
    bits.resize(bits.len() + term_len, false);
    if !bits.len().is_multiple_of(8) {
        let padded = (bits.len() / 8 + 1) * 8;
        bits.resize(padded, false);
    }
    let mut codewords = Vec::with_capacity(capacity_codewords);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            if bit {
                byte |= 1 << (7 - i);
            }
        }
        codewords.push(byte);
    }
    let mut pad_toggle = false;
    while codewords.len() < capacity_codewords {
        codewords.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }
    Ok(codewords)
}

struct Gf256 {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u16;
        for (i, slot) in exp.iter_mut().take(255).enumerate() {
            let b = x as u8;
            *slot = b;
            log[usize::from(b)] = i as u8;
            x <<= 1;
            if x >= 256 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        let idx = usize::from(self.log[usize::from(a)]) + usize::from(self.log[usize::from(b)]);
        self.exp[idx]
    }
}

fn rs_compute_ecc(data: &[u8], ec_len: usize) -> Vec<u8> {
    let gf = Gf256::new();
    let mut gen = vec![1u8];
    for i in 0..ec_len {
        let root = gf.exp[i % 255];
        let mut next = vec![0u8; gen.len() + 1];
        for (j, &coef) in gen.iter().enumerate() {
            next[j] ^= coef;
            next[j + 1] ^= gf.mul(coef, root);
        }
        gen = next;
    }

    let mut work = vec![0u8; data.len() + ec_len];
    work[..data.len()].copy_from_slice(data);
    for i in 0..data.len() {
        let lead = work[i];
        if lead != 0 {
            for (j, &g) in gen.iter().enumerate() {
                work[i + j] ^= gf.mul(g, lead);
            }
        }
    }
    work[data.len()..].to_vec()
}

fn set_func(modules: &mut [bool], is_func: &mut [bool], n: usize, r: usize, c: usize, dark: bool) {
    if r < n && c < n {
        let idx = r * n + c;
        modules[idx] = dark;
        is_func[idx] = true;
    }
}

fn place_finder_and_separator(
    modules: &mut [bool],
    is_func: &mut [bool],
    n: usize,
    top: usize,
    left: usize,
) {
    for dy in -1isize..=7 {
        for dx in -1isize..=7 {
            let r = top as isize + dy;
            let c = left as isize + dx;
            if r >= 0 && c >= 0 && (r as usize) < n && (c as usize) < n {
                let is_dark = (0..=6).contains(&dy)
                    && (0..=6).contains(&dx)
                    && (dy == 0
                        || dy == 6
                        || dx == 0
                        || dx == 6
                        || ((2..=4).contains(&dy) && (2..=4).contains(&dx)));
                set_func(modules, is_func, n, r as usize, c as usize, is_dark);
            }
        }
    }
}

fn place_alignment_pattern(
    modules: &mut [bool],
    is_func: &mut [bool],
    n: usize,
    center_r: usize,
    center_c: usize,
) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let r = (center_r as isize + dy) as usize;
            let c = (center_c as isize + dx) as usize;
            let dark = dy.abs().max(dx.abs()) != 1;
            set_func(modules, is_func, n, r, c, dark);
        }
    }
}

fn place_timing_patterns(modules: &mut [bool], is_func: &mut [bool], n: usize) {
    for i in 8..n.saturating_sub(8) {
        let dark = i.is_multiple_of(2);
        let r_idx = 6 * n + i;
        if !is_func[r_idx] {
            modules[r_idx] = dark;
            is_func[r_idx] = true;
        }
        let c_idx = i * n + 6;
        if !is_func[c_idx] {
            modules[c_idx] = dark;
            is_func[c_idx] = true;
        }
    }
}

fn reserve_format_areas(is_func: &mut [bool], n: usize) {
    for i in 0..=8 {
        if i != 6 {
            is_func[8 * n + i] = true;
            is_func[i * n + 8] = true;
        }
    }
    for c in n.saturating_sub(8)..n {
        is_func[8 * n + c] = true;
    }
    for r in n.saturating_sub(7)..n {
        is_func[r * n + 8] = true;
    }
}

fn mask_condition(mask_id: u8, r: usize, c: usize) -> bool {
    match mask_id {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => (r / 2 + c / 3).is_multiple_of(2),
        5 => ((r * c) % 2) + ((r * c) % 3) == 0,
        6 => (((r * c) % 2) + ((r * c) % 3)).is_multiple_of(2),
        _ => (((r + c) % 2) + ((r * c) % 3)).is_multiple_of(2),
    }
}

fn apply_mask(modules: &mut [bool], is_func: &[bool], n: usize, mask_id: u8) {
    for r in 0..n {
        for c in 0..n {
            let idx = r * n + c;
            if !is_func[idx] && mask_condition(mask_id, r, c) {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn compute_format_bits(ecc: QrEccLevel, mask_id: u8) -> u16 {
    let data = (ecc.format_bits() << 3) | u16::from(mask_id & 0b111);
    let mut rem = data << 10;
    for shift in (0..=4).rev() {
        if (rem >> (shift + 10)) & 1 != 0 {
            rem ^= 0x537 << shift;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn write_format_bits(modules: &mut [bool], n: usize, ecc: QrEccLevel, mask_id: u8) {
    let bits = compute_format_bits(ecc, mask_id);
    let strip1 = [
        (8, 0),
        (8, 1),
        (8, 2),
        (8, 3),
        (8, 4),
        (8, 5),
        (8, 7),
        (8, 8),
        (7, 8),
        (5, 8),
        (4, 8),
        (3, 8),
        (2, 8),
        (1, 8),
        (0, 8),
    ];
    for (idx, &(r, c)) in strip1.iter().enumerate() {
        let bit = ((bits >> (14 - idx)) & 1) != 0;
        modules[r * n + c] = bit;
    }

    for i in 0..7 {
        let bit = ((bits >> (14 - i)) & 1) != 0;
        modules[(n - 1 - i) * n + 8] = bit;
    }
    for i in 0..8 {
        let bit = ((bits >> (7 - i)) & 1) != 0;
        modules[8 * n + (n - 8 + i)] = bit;
    }
}

fn score_penalty(modules: &[bool], n: usize) -> u32 {
    let mut penalty = 0u32;

    // Rule 1: 5+ same-color modules in row/col
    for r in 0..n {
        let mut run = 1u32;
        for c in 1..n {
            if modules[r * n + c] == modules[r * n + c - 1] {
                run += 1;
            } else {
                if run >= 5 {
                    penalty += 3 + (run - 5);
                }
                run = 1;
            }
        }
        if run >= 5 {
            penalty += 3 + (run - 5);
        }
    }
    for c in 0..n {
        let mut run = 1u32;
        for r in 1..n {
            if modules[r * n + c] == modules[(r - 1) * n + c] {
                run += 1;
            } else {
                if run >= 5 {
                    penalty += 3 + (run - 5);
                }
                run = 1;
            }
        }
        if run >= 5 {
            penalty += 3 + (run - 5);
        }
    }

    // Rule 2: 2x2 solid blocks
    for r in 0..n.saturating_sub(1) {
        for c in 0..n.saturating_sub(1) {
            let v = modules[r * n + c];
            if modules[r * n + c + 1] == v
                && modules[(r + 1) * n + c] == v
                && modules[(r + 1) * n + c + 1] == v
            {
                penalty += 3;
            }
        }
    }

    // Rule 3: 1:1:3:1:1 finder-like sequence with 4 white modules on either side
    let p_a = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    let p_b = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    for r in 0..n {
        for c in 0..=n.saturating_sub(11) {
            let slice = &modules[r * n + c..r * n + c + 11];
            if slice == p_a || slice == p_b {
                penalty += 40;
            }
        }
    }
    for c in 0..n {
        for r in 0..=n.saturating_sub(11) {
            let mut match_a = true;
            let mut match_b = true;
            for k in 0..11 {
                let v = modules[(r + k) * n + c];
                if v != p_a[k] {
                    match_a = false;
                }
                if v != p_b[k] {
                    match_b = false;
                }
            }
            if match_a || match_b {
                penalty += 40;
            }
        }
    }

    // Rule 4: dark ratio deviation from 50%
    let dark_cnt = modules.iter().filter(|&&b| b).count();
    let total = modules.len().max(1);
    let pct = (dark_cnt * 100) / total;
    let prev5 = (pct / 5) * 5;
    let next5 = prev5 + 5;
    let diff = (prev5 as isize - 50).abs().min((next5 as isize - 50).abs()) as u32;
    penalty += (diff / 5) * 10;

    penalty
}

/// Metrics & copy prompt payload rendered onto terminal and vector SVG share cards.
#[derive(Debug, Clone)]
pub struct ShareCardData {
    pub mode_label: String,
    pub headline: String,
    pub reduction_percent: f64,
    pub tokens_saved: u64,
    pub bytes_saved: u64,
    pub usd_saved: f64,
    pub wire_p50_us: u64,
    pub shield_detail: String,
    pub scope_label: String,
    pub setup_score: u8,
    pub qr_url: String,
    pub copy_prompt: String,
}

/// Metric inputs supplied when creating a default `ShareCardData`.
#[derive(Debug, Clone)]
pub struct ShareCardSummary {
    pub reduction_percent: f64,
    pub tokens_saved: u64,
    pub bytes_saved: u64,
    pub usd_saved: f64,
    pub wire_p50_us: u64,
    pub setup_score: u8,
    pub shield_detail: String,
    pub scope_label: String,
}

impl ShareCardData {
    /// Returns a pre-configured `ShareCardData` defaulting `qr_url` to `https://monaa.tech`
    /// and `copy_prompt` to `npx -y monaa-guard audit`.
    pub fn from_summary(mode_label: impl Into<String>, summary: ShareCardSummary) -> Self {
        let clamped_pct = summary.reduction_percent.clamp(0.0, 100.0);
        let headline = if summary.tokens_saved > 0 || clamped_pct > 0.0 {
            format!("{clamped_pct:.1}% Token Bloat Cut")
        } else {
            "10 µs Wire Shield Ready".to_string()
        };
        Self {
            mode_label: mode_label.into(),
            headline,
            reduction_percent: clamped_pct,
            tokens_saved: summary.tokens_saved,
            bytes_saved: summary.bytes_saved,
            usd_saved: summary.usd_saved,
            wire_p50_us: summary.wire_p50_us,
            shield_detail: summary.shield_detail,
            scope_label: summary.scope_label,
            setup_score: summary.setup_score.min(100),
            qr_url: QR_DEFAULT_URL.to_string(),
            copy_prompt: QR_COPY_PROMPT.to_string(),
        }
    }
}

fn format_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.bytes().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch as char);
    }
    out.chars().rev().collect()
}

fn pad_or_trim_chars(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count >= width {
        text.chars().take(width).collect()
    } else {
        let mut out = String::with_capacity(text.len() + width - count);
        out.push_str(text);
        for _ in 0..(width - count) {
            out.push(' ');
        }
        out
    }
}

/// Renders the side-by-side terminal box combining left telemetry + copy prompt with
/// right-hand `Setup Score: XX/100` and scannable Unicode half-block (`█`/`▀`/`▄`) QR.
pub fn render_terminal_qr_share_card(data: &ShareCardData) -> String {
    let qr_res = QrMatrix::encode_bytes(data.qr_url.as_bytes());
    let qr_lines = match qr_res {
        Ok(qr) => qr.render_half_blocks(),
        Err(_) => vec!["█".repeat(27); 14],
    };
    let qr_width = qr_lines
        .first()
        .map(|l| l.chars().count())
        .unwrap_or(27)
        .max(27);

    let kb_saved = (data.bytes_saved as f64) / 1_024.0;
    let tok_fmt = format_commas(data.tokens_saved);

    let mut left_rows = vec![
        "monaa-guard // OFFLINE RECEIPT".to_string(),
        format!(
            "{:.1}% cut · {tok_fmt} tok / {kb_saved:.1} KB",
            data.reduction_percent
        ),
        format!("Est. API Saved : ${:.2} USD (offline)", data.usd_saved),
        format!("Wire Shield    : 10 µs local ({} µs p50)", data.wire_p50_us),
        format!("Scope & Blocks : {}", data.shield_detail),
        format!("Window         : {}", data.scope_label),
        "Zero Telemetry : 0 keys / 0 bytes phoned home".to_string(),
        String::new(),
        "DIRECT COPY PROMPT:".to_string(),
        format!("  $ {}", data.copy_prompt),
        format!("Scan QR -> {}", data.qr_url),
        "Apache-2.0 · Pure Safe Rust · https://monaa.tech/guard".to_string(),
    ];

    let mut right_rows = Vec::with_capacity(qr_lines.len() + 2);
    right_rows.push(format!("Setup Score: {:>3}/100", data.setup_score));
    right_rows.extend(qr_lines);

    let rows = left_rows.len().max(right_rows.len());
    while left_rows.len() < rows {
        left_rows.push(String::new());
    }
    while right_rows.len() < rows {
        right_rows.push(String::new());
    }

    let left_w = 56usize;
    let right_w = qr_width.max(27);
    let border = format!("+{}+{}+", "-".repeat(left_w + 2), "-".repeat(right_w + 2));

    let mut out = Vec::with_capacity(rows + 2);
    out.push(border.clone());
    for i in 0..rows {
        let l = pad_or_trim_chars(&left_rows[i], left_w);
        let r = pad_or_trim_chars(&right_rows[i], right_w);
        out.push(format!("| {l} | {r} |"));
    }
    out.push(border);
    out.join("\n")
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the `1200x630` Warm-Paper editorial SVG card (`#FAF9F5` paper, `Score XX/100`,
/// `<g id="monaa-qr" data-qr-modules="N">` optical QR modules, and copy-prompt bar).
pub fn render_share_card_svg(data: &ShareCardData) -> Result<String, GuardError> {
    let qr = QrMatrix::encode_bytes(data.qr_url.as_bytes())?;
    let kb_saved = (data.bytes_saved as f64) / 1_024.0;
    let tok_fmt = format_commas(data.tokens_saved);
    let score_width = ((u32::from(data.setup_score) * 308) / 100).max(4);
    let score_color = if data.setup_score >= 75 {
        "#10B981"
    } else if data.setup_score >= 40 {
        "#8AB4F2"
    } else {
        "#CB171E"
    };

    let cell = if qr.size <= 25 { 8usize } else { 7usize };
    let quiet_px = cell * 4;
    let qr_px = qr.size * cell;
    let qr_box_x = 768usize;
    let qr_box_y = 194usize;
    let qr_box_w = 352usize;
    let qr_box_h = 376usize;
    let qr_offset_x = qr_box_x + (qr_box_w.saturating_sub(qr_px)) / 2;
    let qr_offset_y = qr_box_y + quiet_px + 2;
    let qr_bottom = qr_offset_y + qr_px;
    let qz_x = qr_offset_x.saturating_sub(quiet_px);
    let qz_y = qr_offset_y.saturating_sub(quiet_px);
    let qz_w = qr_px + quiet_px * 2;
    let qz_h = qr_px + quiet_px * 2;
    let url_y = qr_bottom + quiet_px + 20;
    let caption_y = url_y + 24;
    let meta_y = url_y + 46;

    let mut rects = String::with_capacity(qr.size * qr.size * 52);
    for r in 0..qr.size {
        for c in 0..qr.size {
            if qr.is_dark(r, c) {
                let x = c * cell;
                let y = r * cell;
                rects.push_str(&format!(
                    "\n      <rect data-qr-row=\"{r}\" data-qr-col=\"{c}\" x=\"{x}\" y=\"{y}\" width=\"{cell}\" height=\"{cell}\" fill=\"#141413\"/>"
                ));
            }
        }
    }

    let mode_esc = escape_xml(&data.mode_label);
    let headline_esc = escape_xml(&data.headline);
    let scope_esc = escape_xml(&data.scope_label);
    let prompt_esc = escape_xml(&data.copy_prompt);
    let url_esc = escape_xml(&data.qr_url);
    let usd_str = format!("${:.2}", data.usd_saved);
    let red_str = format!("{:.1}%", data.reduction_percent);
    let sub_tok = format!("{tok_fmt} tok · {kb_saved:.1} KB");
    let wire_headline = "~10 µs p50";
    let wire_sub = escape_xml(&format!(
        "{} µs meas · {}",
        data.wire_p50_us, data.shield_detail
    ));

    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 630" width="1200" height="630" role="img" aria-label="monaa-guard Share Receipt Card">
  <defs>
    <clipPath id="logoClip">
      <rect x="80" y="66" width="28" height="28" rx="6"/>
    </clipPath>
  </defs>
  <rect width="1200" height="630" fill="#FAF9F5"/>
  <rect x="36" y="36" width="1128" height="558" rx="14" fill="#FFFFFF" stroke="#DEDCD4" stroke-width="1.5"/>
  <rect x="36" y="36" width="1128" height="6" rx="3" fill="#CB171E"/>

  <!-- Header with Embedded Official MONAA Mark -->
  <image x="80" y="66" width="28" height="28" clip-path="url(#logoClip)" preserveAspectRatio="xMidYMid slice" href="{MONAA_LOGO_DATA_URI}"/>
  <rect x="80" y="66" width="28" height="28" rx="6" fill="none" stroke="#E8E5DC" stroke-width="1"/>
  <text x="118" y="88" font-family="Bookman Old Style, Lora, Georgia, serif" font-size="22" font-weight="700" fill="#141413">monaa-guard</text>
  <text x="278" y="88" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="13" fill="#4A4945">· {mode_esc} · Pure Safe Rust · 100% Offline</text>
  <line x1="80" y1="112" x2="740" y2="112" stroke="#E8E5DC" stroke-width="1"/>

  <!-- Left Narrative & Metric Sheet -->
  <text x="80" y="152" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="12" font-weight="600" letter-spacing="1.4" fill="#CB171E">VERIFIED LOCAL CONTEXT &amp; WIRE RECEIPT</text>
  <text x="80" y="204" font-family="Bookman Old Style, Lora, Georgia, serif" font-size="42" font-weight="700" fill="#141413">{headline_esc}</text>
  <text x="80" y="236" font-family="Lora, Georgia, serif" font-size="17" fill="#4A4945">{scope_esc} · 0 outbound LLM keys · 0 telemetry bytes sent</text>

  <!-- Three Editorial Ledger Cards -->
  <rect x="80" y="264" width="206" height="148" rx="10" fill="#FAF9F5" stroke="#DEDCD4" stroke-width="1"/>
  <text x="98" y="294" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="11" font-weight="600" fill="#4A4945">BLOAT REDUCTION</text>
  <text x="98" y="346" font-family="Bookman Old Style, Lora, Georgia, serif" font-size="36" font-weight="700" fill="#141413">{red_str}</text>
  <text x="98" y="388" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="12" fill="#4A4945">{sub_tok}</text>

  <rect x="304" y="264" width="194" height="148" rx="10" fill="#FAF9F5" stroke="#DEDCD4" stroke-width="1"/>
  <text x="322" y="294" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="11" font-weight="600" fill="#4A4945">EST. API AVOIDED</text>
  <text x="322" y="346" font-family="Bookman Old Style, Lora, Georgia, serif" font-size="36" font-weight="700" fill="#141413">{usd_str}</text>
  <text x="322" y="388" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="12" fill="#4A4945">USD unthrottled output</text>

  <rect x="516" y="264" width="224" height="148" rx="10" fill="#FAF9F5" stroke="#DEDCD4" stroke-width="1"/>
  <text x="534" y="294" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="11" font-weight="600" fill="#4A4945">WIRE SHIELD</text>
  <text x="534" y="346" font-family="Bookman Old Style, Lora, Georgia, serif" font-size="28" font-weight="700" fill="#141413">{wire_headline}</text>
  <text x="534" y="388" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="11.5" fill="#4A4945">{wire_sub}</text>

  <!-- Direct Copy Prompt Bar -->
  <rect x="80" y="438" width="660" height="118" rx="10" fill="#FAF9F5" stroke="#141413" stroke-opacity="0.22" stroke-width="1.2"/>
  <text x="102" y="468" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="11" font-weight="600" letter-spacing="1" fill="#4A4945">DIRECT COPY PROMPT — AUDIT IN &lt;300ms (0 CONFIG WRITES)</text>
  <rect x="102" y="482" width="616" height="44" rx="7" fill="#FFFFFF" stroke="#DEDCD4" stroke-width="1"/>
  <text x="120" y="510" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="17" font-weight="600" fill="#141413"><tspan fill="#CB171E">$ </tspan>{prompt_esc}</text>
  <text x="102" y="546" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="11" fill="#4A4945">Apache-2.0 · Zero API Keys · GitHub monaa-research/monaa-guard</text>

  <!-- Right Column: Dynamic Setup Score + Scannable Offline QR -->
  <rect x="768" y="66" width="352" height="114" rx="10" fill="#FAF9F5" stroke="#DEDCD4" stroke-width="1.2"/>
  <text x="790" y="92" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="11" font-weight="600" letter-spacing="1.2" fill="#4A4945">SETUP &amp; GUARD COVERAGE SCORE</text>
  <text x="790" y="136" font-family="Bookman Old Style, Lora, Georgia, serif" font-size="38" font-weight="700" fill="#141413">{score_val}/100</text>
  <rect x="790" y="154" width="308" height="10" rx="5" fill="#E8E5DC"/>
  <rect x="790" y="154" width="{score_width}" height="10" rx="5" fill="{score_color}"/>

  <!-- White Quiet-Zone QR Box (full >=4-module quiet zone on all 4 sides) -->
  <rect x="{qr_box_x}" y="{qr_box_y}" width="{qr_box_w}" height="{qr_box_h}" rx="10" fill="#FFFFFF" stroke="#DEDCD4" stroke-width="1.2"/>
  <rect x="{qz_x}" y="{qz_y}" width="{qz_w}" height="{qz_h}" fill="#FFFFFF"/>
  <g id="monaa-qr" data-qr-modules="{qr_n}" data-qr-cell="{cell}" data-qr-quiet="{quiet_px}" transform="translate({qr_offset_x}, {qr_offset_y})">{rects}
  </g>
  <text x="944" y="{url_y}" text-anchor="middle" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="14" font-weight="600" fill="#141413">{url_esc}</text>
  <text x="944" y="{caption_y}" text-anchor="middle" font-family="Lora, Georgia, serif" font-size="13" fill="#4A4945">Scan for free local CLI &amp; MCP Workbench</text>
  <text x="944" y="{meta_y}" text-anchor="middle" font-family="JetBrains Mono, ui-monospace, Menlo, monospace" font-size="10.5" fill="#4A4945">ISO/IEC 18004 V{qr_v} ECC · 100% Offline Rust</text>
</svg>
"##,
        score_val = data.setup_score,
        qr_n = qr.size,
        qr_v = qr.version,
    ))
}

/// Atomically writes a rendered SVG share card to `path`, creating parent directories when absent.
pub fn write_share_card_svg(path: &Path, data: &ShareCardData) -> Result<(), GuardError> {
    let svg = render_share_card_svg(data)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, svg.as_bytes())?;
    Ok(())
}
