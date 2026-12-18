#[path = "../src/lib.rs"]
mod dut;

use dut::idf::{bm25_tf_norm, rsj_idf};

#[test]
fn idf_stays_strictly_non_negative_when_df_exceeds_half_corpus() {
    let w_common = rsj_idf(10, 9);
    let w_every = rsj_idf(10, 10);
    let w_rare = rsj_idf(10, 1);
    assert!(w_common > 0.0, "expected positive Lucene RSJ idf, got {w_common}");
    assert!(w_every > 0.0, "expected positive Lucene RSJ idf at df==N, got {w_every}");
    assert!(w_rare > w_common);
}

#[test]
fn tf_norm_handles_zero_avgdl_without_nan() {
    let s = bm25_tf_norm(2.0, 0.0, 0.0, 1.2, 0.75);
    assert!(s.is_finite() && s > 0.0);
}
