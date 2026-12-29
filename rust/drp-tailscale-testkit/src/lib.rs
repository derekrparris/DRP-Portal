// SPDX-License-Identifier: Apache-2.0
//! Test-only helper: runs libtailscale's `tstestcontrol` (a Tailscale control
//! server, DERP relay and STUN server on 127.0.0.1) in a child process, so
//! `drp-tailscale` integration tests can bring up real tsnet nodes on a real
//! tailnet with no network access and no auth key.
//!
//! The control server runs out-of-process because the Go runtime of
//! `tstestcontrol` cannot share an address space with the Go runtime linked
//! into `drp-tailscale` (duplicate runtime symbols, corrupted allocator state).
//!
//! Build the helper first:
//! `bash scripts/build-tailscale-testcontrol.sh`

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// A running local test control server (child process).
pub struct TestControl {
    pub url: String,
    child: Mutex<Child>,
}

impl TestControl {
    /// Locate the helper executable built by
    /// `scripts/build-tailscale-testcontrol.sh`.
    pub fn helper_path() -> PathBuf {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .expect("drp-tailscale-testkit lives in rust/drp-tailscale-testkit");
        root.join("vendor")
            .join("build")
            .join("tailscale-testcontrol")
            .join("tstestcontrol-helper")
    }

    /// Spawn the helper and wait for it to print its control URL.
    pub fn start() -> Result<Self, String> {
        let helper = Self::helper_path();
        if !helper.is_file() {
            return Err(format!(
                "{} not found — run scripts/build-tailscale-testcontrol.sh",
                helper.display()
            ));
        }
        let mut child = Command::new(&helper)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", helper.display()))?;
        let stdout = child.stdout.take().ok_or("no stdout from helper")?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("read control url: {e}"))?;
        let url = line.trim().to_string();
        if !url.starts_with("http://") {
            let _ = child.kill();
            return Err(format!("helper did not print a control URL: {url:?}"));
        }
        // Keep draining stdout so the helper never blocks on a full pipe.
        std::thread::spawn(move || for _ in reader.lines() {});
        Ok(Self {
            url,
            child: Mutex::new(child),
        })
    }

    /// Stop the helper process.
    pub fn stop(&self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for TestControl {
    fn drop(&mut self) {
        self.stop();
    }
}

static CONTROL: OnceLock<TestControl> = OnceLock::new();

/// The control URL of the process-wide test control server, starting it on
/// first use. The server stays alive for the whole test process.
pub fn control_url() -> &'static str {
    let ctl = CONTROL.get_or_init(|| {
        // Retry briefly: a freshly spawned helper may take a moment to bind.
        let mut last = String::new();
        for _ in 0..20 {
            match TestControl::start() {
                Ok(c) => return c,
                Err(e) => {
                    last = e;
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
        panic!("could not start local test control server: {last}");
    });
    &ctl.url
}
