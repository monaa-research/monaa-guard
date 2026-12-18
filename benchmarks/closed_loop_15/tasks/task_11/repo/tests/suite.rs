#[path = "../src/lib.rs"]
mod dut;

use dut::ring::SlidingWindow;

#[test]
fn inclusive_cutoff_keeps_exact_boundary_sample() {
    let mut win = SlidingWindow::new(1_000);
    win.record(5_000, 10);
    win.record(5_500, 20);
    assert_eq!(win.total_in_window(6_000), 30);
    assert_eq!(win.total_in_window(6_001), 20);
}

#[test]
fn early_epoch_does_not_underflow() {
    let mut win = SlidingWindow::new(5_000);
    win.record(100, 7);
    win.record(400, 3);
    assert_eq!(win.total_in_window(500), 10);
}
