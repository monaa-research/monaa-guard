pub struct TokenBucket {
    capacity_milli: u64,
    tokens_milli: u64,
    rate_per_sec: u64,
    last_ns: u64,
}

impl TokenBucket {
    pub fn new(capacity: u64, rate_per_sec: u64, now_ns: u64) -> Self {
        let cap_milli = capacity.saturating_mul(1_000);
        Self {
            capacity_milli: cap_milli,
            tokens_milli: cap_milli,
            rate_per_sec,
            last_ns: now_ns,
        }
    }

    pub fn try_acquire(&mut self, permits: u64, now_ns: u64) -> bool {
        // BUG 1: panics if now_ns < self.last_ns
        let elapsed_ns = now_ns - self.last_ns;
        // BUG 2: integer seconds division truncates <1s ticks to 0 forever
        let added_milli = (elapsed_ns / 1_000_000_000) * self.rate_per_sec * 1_000;
        self.tokens_milli = self.tokens_milli.saturating_add(added_milli).min(self.capacity_milli);
        self.last_ns = now_ns;

        let need_milli = permits.saturating_mul(1_000);
        if self.tokens_milli >= need_milli {
            self.tokens_milli -= need_milli;
            true
        } else {
            false
        }
    }
}
