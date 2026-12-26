// SPDX-License-Identifier: Apache-2.0
//! `drp` — headless harness for DRP Portal.

fn main() {
    env_logger::init();
    println!(
        "drp {} — Phase 1 harness (probe/capture/record/bench)",
        env!("CARGO_PKG_VERSION")
    );
}
