pub fn rsj_idf(num_docs: usize, doc_freq: usize) -> f64 {
    if num_docs == 0 {
        return 0.0;
    }
    let n = num_docs as f64;
    let df = (doc_freq.min(num_docs)) as f64;
    // BUG 1: omits `+ 1.0` floor, going negative when df >= n / 2
    ((n - df + 0.5) / (df + 0.5)).ln()
}

pub fn bm25_tf_norm(tf: f64, doc_len: f64, avgdl: f64, k1: f64, b: f64) -> f64 {
    if tf <= 0.0 {
        return 0.0;
    }
    // BUG 2: divides by zero when avgdl == 0.0 causing NaN
    let norm = 1.0 - b + b * (doc_len / avgdl);
    (tf * (k1 + 1.0)) / (tf + k1 * norm)
}
