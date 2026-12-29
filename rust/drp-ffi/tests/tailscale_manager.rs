// SPDX-License-Identifier: Apache-2.0
//! TailscaleManager FFI object tests against a local test tailnet.

use drp_ffi::TailscaleManager;
use drp_tailscale_testkit::control_url;

#[test]
fn manager_starts_reaches_running_and_signs_out() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let manager = TailscaleManager::new();

    // Not started yet: status is an error, is_running is false.
    assert!(!manager.is_running());
    assert!(manager.status().is_err());

    let status = manager
        .start(
            "drp-ffi-test".into(),
            state_dir.to_string_lossy().into_owned(),
            Some(control_url().to_string()),
        )
        .expect("start");
    // Right after start the node is not necessarily Running yet.
    assert!(status.hostname == "drp-ffi-test" || !status.hostname.is_empty());

    let running = manager.wait_running(30_000).expect("wait_running");
    assert_eq!(running.state, "Running");
    assert!(!running.ips.is_empty(), "running node has a tailnet IP");
    assert!(manager.is_running());

    // status() also reports Running.
    assert_eq!(manager.status().unwrap().state, "Running");

    // start() on a running node returns its current status without restarting.
    let again = manager.start(
        "drp-ffi-test".into(),
        state_dir.to_string_lossy().into_owned(),
        Some(control_url().to_string()),
    );
    assert!(again.is_ok());

    // Foreground hook keeps a healthy node.
    let fg = manager.on_foreground().expect("on_foreground");
    assert_eq!(fg.state, "Running");

    // sign_out closes the node and wipes the state dir.
    manager.sign_out().expect("sign_out");
    assert!(!manager.is_running());
    assert!(!state_dir.exists(), "state dir removed on sign out");
    assert!(
        manager.status().is_err(),
        "status after sign out is an error"
    );
}

#[test]
fn manager_start_creates_state_dir() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("nested").join("state");
    assert!(!state_dir.exists());
    let manager = TailscaleManager::new();
    let _ = manager.start(
        "drp-ffi-dir".into(),
        state_dir.to_string_lossy().into_owned(),
        Some(control_url().to_string()),
    );
    assert!(state_dir.exists(), "start creates the state dir");
    let _ = manager.sign_out();
}
