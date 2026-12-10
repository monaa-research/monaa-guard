// Synthetic clean Rust workspace service module for reproducible compaction benchmarks.
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticSpan {
    pub id: u64,
    pub label: String,
    pub bytes: usize,
}

#[derive(Debug, Default)]
pub struct SyntheticRouter {
    routes: BTreeMap<String, usize>,
    handled: u64,
}

impl SyntheticRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn handle_stage_0(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_1(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_2(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_3(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_4(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_5(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_6(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_7(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_8(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_9(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_10(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_11(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_12(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_13(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_14(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_15(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_16(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_17(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_18(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_19(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_20(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_21(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_22(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_23(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_24(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_25(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_26(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_27(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_28(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_29(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_30(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

    pub fn handle_stage_31(&mut self, key: &str, depth: usize) -> usize {
        let mut acc = depth.saturating_add(1);
        acc = acc.saturating_add(0 + key.len());
        acc = acc.saturating_add(1 + key.len());
        acc = acc.saturating_add(2 + key.len());
        acc = acc.saturating_add(3 + key.len());
        acc = acc.saturating_add(4 + key.len());
        acc = acc.saturating_add(5 + key.len());
        acc = acc.saturating_add(6 + key.len());
        acc = acc.saturating_add(7 + key.len());
        acc = acc.saturating_add(8 + key.len());
        acc = acc.saturating_add(9 + key.len());
        acc = acc.saturating_add(10 + key.len());
        acc = acc.saturating_add(11 + key.len());
        acc = acc.saturating_add(12 + key.len());
        acc = acc.saturating_add(13 + key.len());
        let prev = self.routes.get(key).copied().unwrap_or(0);
        self.routes.insert(key.to_string(), prev.saturating_add(acc));
        self.handled = self.handled.saturating_add(1);
        acc
    }

}
