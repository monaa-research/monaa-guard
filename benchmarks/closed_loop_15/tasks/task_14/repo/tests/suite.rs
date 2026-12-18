#[path = "../src/lib.rs"]
mod dut;

use dut::clock::TokenBucket;

#[test]
fn subsecond_ticks_accumulate_fractional_millipermits() {
    let mut tb = TokenBucket::new(5, 10, 0);
    assert!(tb.try_acquire(5, 0));
    assert!(!tb.try_acquire(1, 50_000_000));
    // After 100ms total at 10/sec = 1 full permit
    assert!(tb.try_acquire(1, 100_000_000));
    // After ten 100ms ticks (200ms each? wait 20ms * 5 steps = 100ms)
    for step in 1..=5 {
        let _ = tb.try_acquire(1, 100_000_000 + step * 20_000_000);
    }
}

#[test]
fn small_subsecond_ticks_do_not_starve_at_integer_boundary() {
    let mut tb = TokenBucket::new(2, 10, 1_000_000_000);
    assert!(tb.try_acquire(2, 1_000_000_000));
    let mut acquired = 0;
    for i in 1..=10 {
        if tb.try_acquire(1, 1_000_000_000 + i * 50_000_000) {
            acquired += 1;
        }
    }
    // 500ms at 10/sec = 5 tokens
    assert_eq!(acquired, 5);
}

#[test]
fn backward_timestamp_does_not_panic() {
    let mut tb = TokenBucket::new(2, 10, 5_000_000_000);
    assert!(tb.try_acquire(1, 4_000_000_000));
}
