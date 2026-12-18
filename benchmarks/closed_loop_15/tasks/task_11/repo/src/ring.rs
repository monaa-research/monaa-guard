use std::collections::VecDeque;

pub struct SlidingWindow {
    window_ms: u64,
    events: VecDeque<(u64, u64)>,
    running_sum: u64,
}

impl SlidingWindow {
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms,
            events: VecDeque::new(),
            running_sum: 0,
        }
    }

    pub fn record(&mut self, ts_ms: u64, weight: u64) {
        self.events.push_back((ts_ms, weight));
        self.running_sum = self.running_sum.saturating_add(weight);
        self.evict(ts_ms);
    }

    pub fn evict(&mut self, now_ms: u64) {
        // BUG 1: panics on underflow when now_ms < self.window_ms
        let cutoff = now_ms - self.window_ms;
        // BUG 2: <= drops inclusive boundary sample ts == cutoff
        while let Some(&(ts, w)) = self.events.front() {
            if ts <= cutoff {
                self.events.pop_front();
                self.running_sum = self.running_sum.saturating_sub(w);
            } else {
                break;
            }
        }
    }

    pub fn total_in_window(&mut self, now_ms: u64) -> u64 {
        self.evict(now_ms);
        self.running_sum
    }
}
