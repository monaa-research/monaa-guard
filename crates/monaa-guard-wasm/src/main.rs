#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

pub fn main() {
    monaa_guard_wasm::dispatch_wasm_mailbox();
}
