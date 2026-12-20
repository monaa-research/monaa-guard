#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

pub mod agents_registry;
pub mod audit;
pub mod audit_html;
pub mod ci_gate;
pub mod cli;
pub mod cloud_shim;
pub mod compactor;
pub mod doctor;
pub mod error;
pub mod history;
pub mod hook;
pub mod init;
pub mod license;
pub mod mcp;
pub mod memory_diet;
pub mod policy;
pub mod pro_bridge;
pub mod query_prune;
pub mod recovery;
pub mod router;
pub mod scaffold;
pub mod schema_pin;
pub mod setup;
pub mod share_card;
pub mod skill_graph;
pub mod stats;
pub mod telemetry;
pub mod url_fetch;
pub mod wrap;

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
